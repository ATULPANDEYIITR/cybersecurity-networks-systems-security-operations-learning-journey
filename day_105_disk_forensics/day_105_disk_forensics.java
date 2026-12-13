import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Disk Forensics Evidence Analyzer
 *
 * Java 17 implementation.
 *
 * Analyzes:
 * - Filesystem metadata
 * - File timestamps
 * - Browser history records
 * - Deleted-file evidence
 * - SHA-256 verification
 *
 * Input: CSV evidence manifest.
 * Output: JSON forensic report.
 */
public class DiskForensics {

    private static final long MAX_FILE_SIZE = 100L * 1024 * 1024;
    private static final int MAX_ROWS = 1_000_000;

    private static final List<String> FIELDS = List.of(
        "artifact_type", "path", "source",
        "created_utc", "modified_utc", "accessed_utc",
        "size_bytes", "sha256", "url", "title", "deleted"
    );

    private static final Set<String> VALID_TYPES = Set.of(
        "filesystem", "browser_history", "deleted_file", "metadata"
    );

    private static final Pattern HASH_PATTERN =
        Pattern.compile("^[a-fA-F0-9]{64}$");

    private record Evidence(
        String type,
        String path,
        String source,
        String created,
        String modified,
        String accessed,
        Long size,
        String hash,
        String url,
        String title,
        boolean deleted,
        String verification
    ) {}

    private static String parseTimestamp(String value) {
        if (value.isBlank()) return null;

        try {
            return OffsetDateTime.parse(value.trim())
                .toInstant()
                .toString();
        } catch (DateTimeParseException ex) {
            throw new IllegalArgumentException(
                "Invalid timestamp: " + value
            );
        }
    }

    private static Long parseSize(String value) {
        if (value.isBlank()) return null;

        try {
            long size = Long.parseLong(value.trim());

            if (size < 0) {
                throw new IllegalArgumentException(
                    "File size cannot be negative"
                );
            }

            return size;
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Invalid file size");
        }
    }

    private static String calculateSHA256(Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        try (var input = Files.newInputStream(path)) {
            byte[] buffer = new byte[1024 * 1024];
            int bytesRead;

            while ((bytesRead = input.read(buffer)) != -1) {
                digest.update(buffer, 0, bytesRead);
            }
        }

        StringBuilder result = new StringBuilder();

        for (byte value : digest.digest()) {
            result.append(String.format("%02x", value & 0xff));
        }

        return result.toString();
    }

    private static boolean isInside(Path root, Path candidate) {
        return candidate.startsWith(root);
    }

    private static Evidence analyze(
        Map<String, String> row,
        Path root
    ) throws Exception {

        String type = row.get("artifact_type")
            .trim().toLowerCase();

        if (!VALID_TYPES.contains(type)) {
            throw new IllegalArgumentException(
                "Unsupported artifact type: " + type
            );
        }

        String path = row.get("path").trim();
        String source = row.get("source").trim();

        String created = parseTimestamp(row.get("created_utc"));
        String modified = parseTimestamp(row.get("modified_utc"));
        String accessed = parseTimestamp(row.get("accessed_utc"));

        Long size = parseSize(row.get("size_bytes"));

        String hash = row.get("sha256").trim().toLowerCase();

        if (!hash.isEmpty() && !HASH_PATTERN.matcher(hash).matches()) {
            throw new IllegalArgumentException("Invalid SHA-256 hash");
        }

        String url = row.get("url").trim();
        String title = row.get("title").trim();

        String deletedValue = row.get("deleted")
            .trim().toLowerCase();

        boolean deleted = Set.of("true", "1", "yes")
            .contains(deletedValue);

        String verification = "not_requested";

        if (!hash.isEmpty() && !path.isEmpty() &&
            type.equals("filesystem")) {

            Path candidate = root.resolve(path).normalize();

            if (!isInside(root, candidate)) {
                throw new IllegalArgumentException(
                    "Path escapes evidence directory"
                );
            }

            if (Files.isRegularFile(candidate)) {
                verification = calculateSHA256(candidate).equals(hash)
                    ? "match"
                    : "mismatch";
            } else {
                verification = "file_unavailable";
            }
        }

        return new Evidence(
            type, path, source,
            created, modified, accessed,
            size, hash, url, title,
            deleted, verification
        );
    }

    private static List<String> parseCSVLine(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false;

        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);

            if (quoted) {
                if (c == '"' && i + 1 < line.length()
                    && line.charAt(i + 1) == '"') {
                    field.append('"');
                    i++;
                } else if (c == '"') {
                    quoted = false;
                } else {
                    field.append(c);
                }
            } else if (c == '"') {
                if (!field.isEmpty()) {
                    throw new IllegalArgumentException(
                        "Invalid CSV quote placement"
                    );
                }
                quoted = true;
            } else if (c == ',') {
                fields.add(field.toString());
                field.setLength(0);
            } else {
                field.append(c);
            }
        }

        if (quoted) {
            throw new IllegalArgumentException("Unclosed CSV quotation");
        }

        fields.add(field.toString());

        return fields;
    }

    private static String escapeJSON(String value) {
        if (value == null) return "null";

        StringBuilder output = new StringBuilder("\"");

        for (char c : value.toCharArray()) {
            switch (c) {
                case '"': output.append("\\\""); break;
                case '\\': output.append("\\\\"); break;
                case '\n': output.append("\\n"); break;
                case '\r': output.append("\\r"); break;
                case '\t': output.append("\\t"); break;
                default:
                    if (c < 32) {
                        output.append(String.format("\\u%04x", (int)c));
                    } else {
                        output.append(c);
                    }
            }
        }

        return output.append('"').toString();
    }

    private static String buildReport(
        Path root,
        List<Evidence> evidence,
        List<String> errors
    ) {

        Map<String, Integer> types = new TreeMap<>();
        Map<String, Integer> hashes = new TreeMap<>();

        int deletedCount = 0;

        for (Evidence item : evidence) {
            types.merge(item.type(), 1, Integer::sum);
            hashes.merge(item.verification(), 1, Integer::sum);

            if (item.deleted()) deletedCount++;
        }

        StringBuilder json = new StringBuilder();

        json.append("{\n");
        json.append("\"report_version\":\"1.0\",\n");
        json.append("\"generated_utc\":")
            .append(escapeJSON(Instant.now().toString()))
            .append(",\n");

        json.append("\"evidence_directory\":")
            .append(escapeJSON(root.toString()))
            .append(",\n");

        json.append("\"summary\":{\n");
        json.append("\"total_records\":").append(evidence.size()).append(",");
        json.append("\"invalid_records\":").append(errors.size()).append(",");
        json.append("\"deleted_file_records\":").append(deletedCount).append(",");
        json.append("\"artifact_types\":").append(toJSON(types)).append(",");
        json.append("\"hash_verification\":").append(toJSON(hashes));
        json.append("},\n");

        json.append("\"evidence\":[\n");

        for (int i = 0; i < evidence.size(); i++) {
            Evidence e = evidence.get(i);

            if (i > 0) json.append(",");

            json.append("{")
                .append("\"artifact_type\":").append(escapeJSON(e.type())).append(",")
                .append("\"path\":").append(escapeJSON(e.path())).append(",")
                .append("\"source\":").append(escapeJSON(e.source())).append(",")
                .append("\"created_utc\":").append(escapeJSON(e.created())).append(",")
                .append("\"modified_utc\":").append(escapeJSON(e.modified())).append(",")
                .append("\"accessed_utc\":").append(escapeJSON(e.accessed())).append(",")
                .append("\"size_bytes\":").append(e.size() == null ? "null" : e.size()).append(",")
                .append("\"sha256\":").append(escapeJSON(e.hash())).append(",")
                .append("\"url\":").append(escapeJSON(e.url())).append(",")
                .append("\"title\":").append(escapeJSON(e.title())).append(",")
                .append("\"deleted\":").append(e.deleted()).append(",")
                .append("\"hash_verification\":")
                .append(escapeJSON(e.verification()))
                .append("}");
        }

        json.append("\n],\n\"validation_errors\":[\n");

        for (int i = 0; i < errors.size(); i++) {
            if (i > 0) json.append(",");

            json.append(escapeJSON(errors.get(i)));
        }

        json.append("\n]\n}");

        return json.toString();
    }

    private static String toJSON(Map<String, Integer> values) {
        StringBuilder output = new StringBuilder("{");
        boolean first = true;

        for (var entry : values.entrySet()) {
            if (!first) output.append(",");
            first = false;

            output.append(escapeJSON(entry.getKey()))
                .append(":")
                .append(entry.getValue());
        }

        return output.append("}").toString();
    }

    private static void execute(String[] args) throws Exception {
        Map<String, String> options = new HashMap<>();

        if (args.length != 4 && args.length != 6) {
            throw new IllegalArgumentException(
                "Usage: java DiskForensics --manifest evidence.csv "
                + "--root ./evidence [--output report.json]"
            );
        }

        for (int i = 0; i < args.length; i += 2) {
            if (!args[i].startsWith("--") ||
                options.put(args[i], args[i + 1]) != null) {
                throw new IllegalArgumentException(
                    "Invalid or duplicate argument"
                );
            }
        }

        if (!options.containsKey("--manifest") ||
            !options.containsKey("--root")) {
            throw new IllegalArgumentException(
                "Manifest and root are required"
            );
        }

        Path root = Paths.get(options.get("--root"))
            .toRealPath();

        Path manifest = Paths.get(options.get("--manifest"))
            .toRealPath();

        Path output = Paths.get(
            options.getOrDefault("--output", "forensic_report.json")
        ).toAbsolutePath().normalize();

        if (!Files.isDirectory(root) || !Files.isRegularFile(manifest)) {
            throw new IllegalArgumentException("Invalid input paths");
        }

        if (Files.size(manifest) > MAX_FILE_SIZE) {
            throw new IllegalArgumentException("Manifest too large");
        }

        if (output.equals(manifest) || isInside(root, output)) {
            throw new IllegalArgumentException("Unsafe output path");
        }

        List<Evidence> evidence = new ArrayList<>();
        List<String> errors = new ArrayList<>();

        try (BufferedReader reader = Files.newBufferedReader(
            manifest, StandardCharsets.UTF_8
        )) {

            String headerLine = reader.readLine();

            if (headerLine == null) {
                throw new IllegalArgumentException("Missing CSV header");
            }

            if (headerLine.startsWith("\uFEFF")) {
                headerLine = headerLine.substring(1);
            }

            List<String> headers = parseCSVLine(headerLine);

            for (String field : FIELDS) {
                if (!headers.contains(field)) {
                    throw new IllegalArgumentException(
                        "Missing CSV column: " + field
                    );
                }
            }

            String line;
            int lineNumber = 1;

            while ((line = reader.readLine()) != null) {
                lineNumber++;

                if (lineNumber > MAX_ROWS + 1) {
                    throw new IllegalArgumentException(
                        "Maximum record count exceeded"
                    );
                }

                try {
                    List<String> values = parseCSVLine(line);

                    if (values.size() != headers.size()) {
                        throw new IllegalArgumentException(
                            "CSV column count mismatch"
                        );
                    }

                    Map<String, String> row = new LinkedHashMap<>();

                    for (int i = 0; i < headers.size(); i++) {
                        row.put(headers.get(i), values.get(i));
                    }

                    evidence.add(analyze(row, root));

                } catch (Exception ex) {
                    errors.add(
                        "{\"line\":" + lineNumber +
                        ",\"error\":" + escapeJSON(ex.getMessage()) + "}"
                    );
                }
            }
        }

        String report = buildReport(root, evidence, errors);

        Path parent = output.getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }

        Path temporary = output.resolveSibling(
            output.getFileName() + ".tmp"
        );

        try {
            try (BufferedWriter writer = Files.newBufferedWriter(
                temporary, StandardCharsets.UTF_8
            )) {
                writer.write(report);
            }

            try {
                Files.move(
                    temporary,
                    output,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING
                );
            } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
                Files.move(
                    temporary,
                    output,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING
                );
            }

        } finally {
            Files.deleteIfExists(temporary);
        }

        System.out.println("Valid records: " + evidence.size());
        System.out.println("Invalid records: " + errors.size());
        System.out.println("Report saved: " + output);
    }

    public static void main(String[] args) {
        try {
            execute(args);
        } catch (Exception ex) {
            System.err.println(
                "Forensic analysis failed: " + ex.getMessage()
            );
            System.exit(2);
        }
    }
}
