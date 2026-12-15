import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/*
 * Windows Forensics Artifact Analyzer
 * Java 17 implementation.
 *
 * Input: Normalized forensic CSV.
 * Output: JSON forensic report.
 */

public class WindowsForensics {

    private static final Set<String> ARTIFACTS = Set.of(
        "prefetch", "amcache", "shimcache", "eventlog", "registry"
    );

    private static final List<String> REQUIRED_COLUMNS = List.of(
        "timestamp", "artifact", "path",
        "sha256", "event_id", "details"
    );

    private static final Pattern HASH_PATTERN =
        Pattern.compile("^[a-fA-F0-9]{64}$");

    private static final Pattern EVENT_PATTERN =
        Pattern.compile("^\\d+$");

    static class Record {
        String timestamp;
        String artifact;
        String path;
        String normalizedPath;
        String sha256;
        String eventId;
        String details;
        String classification;
        String explanation;

        Record(Map<String, String> values) {
            timestamp = values.get("timestamp");
            artifact = values.get("artifact").toLowerCase(Locale.ROOT);
            path = values.get("path");
            normalizedPath = normalizePath(path);
            sha256 = values.get("sha256").toLowerCase(Locale.ROOT);
            eventId = values.get("event_id");
            details = values.get("details");

            String[] result = classify(this);
            classification = result[0];
            explanation = result[1];
        }
    }

    static String normalizePath(String path) {
        return path.trim()
            .replace('/', '\\')
            .toLowerCase(Locale.ROOT);
    }

    static boolean validTimestamp(String timestamp) {
        try {
            OffsetDateTime.parse(timestamp);
            return true;
        } catch (DateTimeParseException exception) {
            return false;
        }
    }

    static List<List<String>> parseCSV(String content) {
        List<List<String>> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();

        StringBuilder field = new StringBuilder();
        boolean quoted = false;
        boolean fieldStarted = false;

        for (int i = 0; i < content.length(); i++) {
            char c = content.charAt(i);

            if (quoted) {
                if (c == '"') {
                    if (i + 1 < content.length()
                        && content.charAt(i + 1) == '"') {
                        field.append('"');
                        i++;
                    } else {
                        quoted = false;
                    }
                } else {
                    field.append(c);
                }
            } else if (c == '"') {
                if (fieldStarted) {
                    throw new IllegalArgumentException(
                        "Unexpected CSV quote"
                    );
                }

                quoted = true;
                fieldStarted = true;

            } else if (c == ',') {
                row.add(field.toString());
                field.setLength(0);
                fieldStarted = false;

            } else if (c == '\n') {
                row.add(field.toString());
                rows.add(row);

                row = new ArrayList<>();
                field.setLength(0);
                fieldStarted = false;

            } else if (c != '\r') {
                field.append(c);
                fieldStarted = true;
            }
        }

        if (quoted) {
            throw new IllegalArgumentException(
                "Unterminated CSV quoted field"
            );
        }

        if (fieldStarted || !field.isEmpty() || !row.isEmpty()) {
            row.add(field.toString());
            rows.add(row);
        }

        return rows;
    }

    static String[] classify(Record record) {
        String details = record.details.toLowerCase(Locale.ROOT);

        if (record.artifact.equals("prefetch")) {
            return new String[] {
                "execution_evidence",
                "Prefetch execution-related artifact"
            };
        }

        if (record.artifact.equals("eventlog")
            && Set.of("1", "4688").contains(record.eventId)) {
            return new String[] {
                "execution_evidence",
                "Process creation event"
            };
        }

        if (record.artifact.equals("amcache")) {
            return new String[] {
                "inventory_evidence",
                "Application inventory evidence"
            };
        }

        if (record.artifact.equals("shimcache")) {
            return new String[] {
                "compatibility_evidence",
                "Application compatibility evidence; not proof of execution"
            };
        }

        if (record.artifact.equals("registry")) {
            List<String> indicators = Arrays.asList(
                "currentversion\\run",
                "currentversion\\runonce",
                "services\\",
                "winlogon",
                "image file execution options"
            );

            for (String indicator : indicators) {
                if (details.contains(indicator)) {
                    return new String[] {
                        "persistence_indicator",
                        "Potential persistence registry entry"
                    };
                }
            }

            return new String[] {
                "registry_evidence",
                "Registry artifact"
            };
        }

        return new String[] {
            "informational",
            "Unclassified evidence"
        };
    }

    static List<Record> loadRecords(Path input) throws IOException {
        String content = Files.readString(
            input, StandardCharsets.UTF_8
        );

        if (content.startsWith("\uFEFF")) {
            content = content.substring(1);
        }

        List<List<String>> rows = parseCSV(content);

        if (rows.isEmpty()) {
            throw new IllegalArgumentException("Empty CSV file");
        }

        List<String> headers = new ArrayList<>();

        for (String header : rows.get(0)) {
            headers.add(header.trim());
        }

        if (new LinkedHashSet<>(headers).size() != headers.size()) {
            throw new IllegalArgumentException("Duplicate CSV headers");
        }

        Map<String, Integer> indexes = new LinkedHashMap<>();

        for (int i = 0; i < headers.size(); i++) {
            indexes.put(headers.get(i), i);
        }

        for (String required : REQUIRED_COLUMNS) {
            if (!indexes.containsKey(required)) {
                throw new IllegalArgumentException(
                    "Missing CSV column: " + required
                );
            }
        }

        List<Record> records = new ArrayList<>();

        for (int line = 1; line < rows.size(); line++) {
            List<String> row = rows.get(line);

            if (row.size() != headers.size()) {
                throw new IllegalArgumentException(
                    "Invalid CSV columns at line " + (line + 1)
                );
            }

            Map<String, String> values = new LinkedHashMap<>();

            for (String header : REQUIRED_COLUMNS) {
                values.put(
                    header,
                    row.get(indexes.get(header)).trim()
                );
            }

            Record record = new Record(values);

            if (!ARTIFACTS.contains(record.artifact)) {
                throw new IllegalArgumentException(
                    "Invalid artifact at line " + (line + 1)
                );
            }

            if (!validTimestamp(record.timestamp)) {
                throw new IllegalArgumentException(
                    "Invalid timestamp at line " + (line + 1)
                );
            }

            if (record.path.isEmpty()) {
                throw new IllegalArgumentException(
                    "Missing path at line " + (line + 1)
                );
            }

            if (!record.sha256.isEmpty()
                && !HASH_PATTERN.matcher(record.sha256).matches()) {
                throw new IllegalArgumentException(
                    "Invalid SHA-256 at line " + (line + 1)
                );
            }

            if (!record.eventId.isEmpty()
                && !EVENT_PATTERN.matcher(record.eventId).matches()) {
                throw new IllegalArgumentException(
                    "Invalid event ID at line " + (line + 1)
                );
            }

            records.add(record);
        }

        return records;
    }

    static String escapeJson(String value) {
        StringBuilder result = new StringBuilder();

        for (char c : value.toCharArray()) {
            switch (c) {
                case '"': result.append("\\\""); break;
                case '\\': result.append("\\\\"); break;
                case '\n': result.append("\\n"); break;
                case '\r': result.append("\\r"); break;
                case '\t': result.append("\\t"); break;
                case '\b': result.append("\\b"); break;
                case '\f': result.append("\\f"); break;
                default:
                    if (c < 32) {
                        result.append(String.format(
                            "\\u%04x", (int) c
                        ));
                    } else {
                        result.append(c);
                    }
            }
        }

        return result.toString();
    }

    static String jsonString(String value) {
        return "\"" + escapeJson(value) + "\"";
    }

    static String jsonArray(Iterable<String> values) {
        List<String> result = new ArrayList<>();

        for (String value : values) {
            result.add(jsonString(value));
        }

        return "[" + String.join(", ", result) + "]";
    }

    static String generateReport(List<Record> records) {
        Map<String, List<Record>> groups = new TreeMap<>();

        Map<String, Integer> counts = new TreeMap<>();

        for (String artifact : ARTIFACTS) {
            counts.put(artifact, 0);
        }

        for (Record record : records) {
            groups.computeIfAbsent(
                record.normalizedPath,
                key -> new ArrayList<>()
            ).add(record);

            counts.merge(record.artifact, 1, Integer::sum);
        }

        StringBuilder out = new StringBuilder();

        out.append("{\n");
        out.append("  \"report_type\": ")
            .append(jsonString("Windows Forensic Artifact Analysis"))
            .append(",\n");

        out.append("  \"record_count\": ")
            .append(records.size()).append(",\n");

        out.append("  \"unique_paths\": ")
            .append(groups.size()).append(",\n");

        out.append("  \"artifact_summary\": {\n");

        int index = 0;

        for (Map.Entry<String, Integer> entry : counts.entrySet()) {
            out.append("    ")
                .append(jsonString(entry.getKey()))
                .append(": ")
                .append(entry.getValue());

            if (++index < counts.size()) {
                out.append(",");
            }

            out.append("\n");
        }

        out.append("  },\n");
        out.append("  \"findings\": [\n");

        index = 0;

        for (Map.Entry<String, List<Record>> group : groups.entrySet()) {
            List<Record> entries = group.getValue();

            Set<String> artifacts = new java.util.TreeSet<>();
            Set<String> hashes = new java.util.TreeSet<>();
            Set<String> executionSources = new java.util.TreeSet<>();
            Set<String> inventorySources = new java.util.TreeSet<>();

            boolean persistence = false;

            String first = entries.get(0).timestamp;
            String last = first;

            for (Record record : entries) {
                artifacts.add(record.artifact);

                if (!record.sha256.isEmpty()) {
                    hashes.add(record.sha256);
                }

                if (record.classification.equals("execution_evidence")) {
                    executionSources.add(record.artifact);
                }

                if (record.artifact.equals("amcache")
                    || record.artifact.equals("shimcache")) {
                    inventorySources.add(record.artifact);
                }

                if (record.classification.equals("persistence_indicator")) {
                    persistence = true;
                }

                if (record.timestamp.compareTo(first) < 0) {
                    first = record.timestamp;
                }

                if (record.timestamp.compareTo(last) > 0) {
                    last = record.timestamp;
                }
            }

            String assessment = persistence
                ? "POTENTIAL_PERSISTENCE"
                : !executionSources.isEmpty()
                    ? "EXECUTION_EVIDENCE"
                    : !inventorySources.isEmpty()
                        ? "INVENTORY_OR_COMPATIBILITY_ONLY"
                        : "REVIEW_REQUIRED";

            if (index++ > 0) {
                out.append(",\n");
            }

            out.append("    {\n");

            out.append("      \"path\": ")
                .append(jsonString(entries.get(0).path))
                .append(",\n");

            out.append("      \"normalized_path\": ")
                .append(jsonString(group.getKey()))
                .append(",\n");

            out.append("      \"artifact_count\": ")
                .append(entries.size()).append(",\n");

            out.append("      \"artifacts\": ")
                .append(jsonArray(artifacts)).append(",\n");

            out.append("      \"sha256_values\": ")
                .append(jsonArray(hashes)).append(",\n");

            out.append("      \"execution_corroborated\": ")
                .append(!executionSources.isEmpty()).append(",\n");

            out.append("      \"execution_sources\": ")
                .append(jsonArray(executionSources)).append(",\n");

            out.append("      \"inventory_sources\": ")
                .append(jsonArray(inventorySources)).append(",\n");

            out.append("      \"persistence_indicator\": ")
                .append(persistence).append(",\n");

            out.append("      \"first_observed\": ")
                .append(jsonString(first)).append(",\n");

            out.append("      \"last_observed\": ")
                .append(jsonString(last)).append(",\n");

            out.append("      \"assessment\": ")
                .append(jsonString(assessment)).append("\n");

            out.append("    }");
        }

        out.append("\n  ],\n");

        out.append("  \"limitations\": [\n");
        out.append("    \"Prefetch is execution-related evidence, not definitive attribution.\",\n");
        out.append("    \"Amcache does not independently prove execution.\",\n");
        out.append("    \"Shimcache does not independently prove execution.\",\n");
        out.append("    \"Registry indicators require contextual validation.\",\n");
        out.append("    \"Missing artifacts do not establish that an event did not occur.\",\n");
        out.append("    \"Timestamps must be interpreted using their original time zones.\"\n");
        out.append("  ]\n");
        out.append("}\n");

        return out.toString();
    }

    public static void main(String[] args) {
        if (args.length < 1 || args.length > 2) {
            System.err.println(
                "Usage: java WindowsForensics.java input.csv [output.json]"
            );
            System.exit(1);
        }

        try {
            Path input = Path.of(args[0]).toAbsolutePath().normalize();

            Path output = args.length == 2
                ? Path.of(args[1]).toAbsolutePath().normalize()
                : Path.of("windows_forensics_report.json")
                    .toAbsolutePath().normalize();

            if (input.equals(output)) {
                throw new IllegalArgumentException(
                    "Output cannot overwrite the evidence CSV"
                );
            }

            if (!Files.isRegularFile(input)) {
                throw new IllegalArgumentException(
                    "Input must be a regular file"
                );
            }

            List<Record> records = loadRecords(input);
            String report = generateReport(records);

            try (BufferedWriter writer = Files.newBufferedWriter(
                output,
                StandardCharsets.UTF_8
            )) {
                writer.write(report);
            }

            System.out.println("Analysis completed successfully.");
            System.out.println("Records analyzed: " + records.size());
            System.out.println("Report: " + output);

        } catch (IOException | IllegalArgumentException exception) {
            System.err.println(
                "Analysis failed: " + exception.getMessage()
            );
            System.exit(1);
        }
    }
}
