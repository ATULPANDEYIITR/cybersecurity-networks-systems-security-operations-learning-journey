import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

public class LinuxForensics {

    private static final Map<String, List<Pattern>> PATTERNS =
        new LinkedHashMap<>();

    static {
        PATTERNS.put("bash_history", compile(
            "curl.*\\|\\s*(sudo\\s+)?(ba)?sh",
            "wget.*\\|\\s*(sudo\\s+)?(ba)?sh",
            "\\buseradd\\b",
            "\\busermod\\b",
            "\\bchmod\\s+[0-7]*777\\b",
            "\\bbase64\\s+-d\\b",
            "\\brm\\s+-rf\\b",
            "\\bcrontab\\b",
            "authorized_keys"
        ));

        PATTERNS.put("authentication", compile(
            "Failed password",
            "Invalid user",
            "authentication failure",
            "Accepted password",
            "Accepted publickey",
            "session opened",
            "session closed"
        ));

        PATTERNS.put("cron", compile(
            "curl|wget",
            "base64",
            "/tmp/",
            "/dev/shm/",
            "\\bnc\\b",
            "\\bchmod\\b",
            "\\bpython[23]?\\b",
            "\\bperl\\b"
        ));

        PATTERNS.put("ssh", compile(
            "ssh-rsa",
            "ssh-ed25519",
            "command=",
            "no-pty",
            "permitopen=",
            "from="
        ));
    }

    private static List<Pattern> compile(String... expressions) {
        List<Pattern> patterns = new ArrayList<>();

        for (String expression : expressions) {
            patterns.add(
                Pattern.compile(expression, Pattern.CASE_INSENSITIVE)
            );
        }

        return patterns;
    }

    private static String escape(String value) {
        return value
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t");
    }

    private static String sha256(Path path)
            throws IOException, NoSuchAlgorithmException {

        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        try (var input = Files.newInputStream(path)) {
            byte[] buffer = new byte[8192];
            int bytes;

            while ((bytes = input.read(buffer)) != -1) {
                digest.update(buffer, 0, bytes);
            }
        }

        return HexFormat.of().formatHex(digest.digest());
    }

    private static String metadata(Path path) {
        try {
            BasicFileAttributes attributes = Files.readAttributes(
                path,
                BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS
            );

            StringBuilder result = new StringBuilder();

            result.append("{")
                .append("\"path\":\"").append(escape(path.toString()))
                .append("\",")
                .append("\"size\":").append(attributes.size())
                .append(",")
                .append("\"directory\":").append(attributes.isDirectory())
                .append(",")
                .append("\"symbolic_link\":").append(attributes.isSymbolicLink())
                .append(",")
                .append("\"modified\":\"")
                .append(attributes.lastModifiedTime().toInstant())
                .append("\"");

            if (attributes.isRegularFile()) {
                try {
                    result.append(",\"sha256\":\"")
                        .append(sha256(path))
                        .append("\"");
                } catch (Exception error) {
                    result.append(",\"sha256\":null");
                }
            }

            try {
                PosixFileAttributes posix = Files.readAttributes(
                    path,
                    PosixFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS
                );

                result.append(",\"permissions\":\"")
                    .append(posix.permissions())
                    .append("\"")
                    .append(",\"owner\":\"")
                    .append(escape(posix.owner().getName()))
                    .append("\"")
                    .append(",\"group\":\"")
                    .append(escape(posix.group().getName()))
                    .append("\"");
            } catch (UnsupportedOperationException ignored) {
                result.append(",\"posix_supported\":false");
            }

            result.append("}");

            return result.toString();

        } catch (IOException error) {
            return "{\"path\":\"" + escape(path.toString())
                + "\",\"error\":\"" + escape(error.getMessage()) + "\"}";
        }
    }

    private static String analyzeFile(Path path, String category) {
        StringBuilder findings = new StringBuilder();
        findings.append("{\"path\":\"")
            .append(escape(path.toString()))
            .append("\",\"findings\":[");

        boolean first = true;
        int lineNumber = 0;

        try (BufferedReader reader = Files.newBufferedReader(
                path, StandardCharsets.UTF_8)) {

            String line;

            while ((line = reader.readLine()) != null) {
                lineNumber++;

                List<String> matches = new ArrayList<>();

                for (Pattern pattern : PATTERNS.get(category)) {
                    if (pattern.matcher(line).find()) {
                        matches.add(pattern.pattern());
                    }
                }

                if (matches.isEmpty()) continue;

                if (!first) findings.append(",");
                first = false;

                if (line.length() > 1000) {
                    line = line.substring(0, 1000);
                }

                findings.append("{\"line\":")
                    .append(lineNumber)
                    .append(",\"content\":\"")
                    .append(escape(line))
                    .append("\",\"matched_patterns\":[");

                for (int i = 0; i < matches.size(); i++) {
                    if (i > 0) findings.append(",");
                    findings.append("\"")
                        .append(escape(matches.get(i)))
                        .append("\"");
                }

                findings.append("]}");
            }

        } catch (IOException error) {
            return "{\"path\":\"" + escape(path.toString())
                + "\",\"error\":\"" + escape(error.getMessage()) + "\"}";
        }

        findings.append("],\"metadata\":")
            .append(metadata(path))
            .append("}");

        return findings.toString();
    }

    private static List<Path> discover(
            Path root,
            String category) throws IOException {

        List<Path> paths = new ArrayList<>();

        switch (category) {
            case "bash_history" -> {
                paths.add(root.resolve("root/.bash_history"));

                Path home = root.resolve("home");

                if (Files.isDirectory(home, LinkOption.NOFOLLOW_LINKS)) {
                    try (var stream = Files.list(home)) {
                        stream.filter(path -> Files.isDirectory(
                                path, LinkOption.NOFOLLOW_LINKS))
                            .map(path -> path.resolve(".bash_history"))
                            .forEach(paths::add);
                    }
                }
            }

            case "authentication" -> {
                paths.add(root.resolve("var/log/auth.log"));
                paths.add(root.resolve("var/log/secure"));
            }

            case "cron" -> {
                paths.add(root.resolve("etc/crontab"));
                paths.add(root.resolve("etc/cron.d"));
                paths.add(root.resolve("var/spool/cron"));
                paths.add(root.resolve("var/spool/cron/crontabs"));
            }

            case "ssh" -> {
                paths.add(root.resolve("root/.ssh/authorized_keys"));
                paths.add(root.resolve("etc/ssh/sshd_config"));
            }
        }

        return paths;
    }

    private static List<String> analyzeCategory(
            Path root,
            String category) throws IOException {

        List<String> results = new ArrayList<>();

        for (Path candidate : discover(root, category)) {
            if (Files.isSymbolicLink(candidate)) continue;

            if (Files.isRegularFile(candidate, LinkOption.NOFOLLOW_LINKS)) {
                results.add(analyzeFile(candidate, category));
            } else if (Files.isDirectory(
                    candidate, LinkOption.NOFOLLOW_LINKS)
                    && category.equals("cron")) {

                try (var stream = Files.list(candidate)) {
                    for (Path file : stream.toList()) {
                        if (Files.isRegularFile(
                                file, LinkOption.NOFOLLOW_LINKS)) {
                            results.add(analyzeFile(file, category));
                        }
                    }
                }
            }
        }

        return results;
    }

    private static List<String> filesystem(
            Path root,
            int limit) throws IOException {

        List<String> results = new ArrayList<>();

        Files.walkFileTree(root, new SimpleFileVisitor<>() {

            @Override
            public FileVisitResult visitFile(
                    Path file,
                    BasicFileAttributes attributes) {

                if (results.size() >= limit) {
                    return FileVisitResult.TERMINATE;
                }

                results.add(metadata(file));
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(
                    Path file,
                    IOException error) {

                results.add("{\"path\":\"" + escape(file.toString())
                    + "\",\"error\":\"" + escape(error.getMessage()) + "\"}");

                return results.size() >= limit
                    ? FileVisitResult.TERMINATE
                    : FileVisitResult.CONTINUE;
            }
        });

        return results;
    }

    public static void main(String[] args) {
        try {
            Path root = Path.of("/");
            Path output = Path.of("linux_forensics_report.json");
            int limit = 10000;

            for (int i = 0; i < args.length; i++) {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException(
                        "Missing argument value."
                    );
                }

                switch (args[i]) {
                    case "--root" -> root = Path.of(args[++i]);
                    case "--output" -> output = Path.of(args[++i]);
                    case "--limit" -> limit = Integer.parseInt(args[++i]);
                    default -> throw new IllegalArgumentException(
                        "Unknown argument: " + args[i]
                    );
                }
            }

            root = root.toRealPath();

            if (!Files.isDirectory(root)) {
                throw new IllegalArgumentException(
                    "Evidence root must be a directory."
                );
            }

            if (limit <= 0) {
                throw new IllegalArgumentException(
                    "Limit must be positive."
                );
            }

            if (Files.exists(output, LinkOption.NOFOLLOW_LINKS)) {
                throw new IllegalArgumentException(
                    "Output file already exists."
                );
            }

            StringBuilder report = new StringBuilder();

            report.append("{\"generated_at\":\"")
                .append(Instant.now())
                .append("\",\"read_only\":true,\"results\":{");

            boolean first = true;

            for (String category : PATTERNS.keySet()) {
                if (!first) report.append(",");
                first = false;

                report.append("\"").append(category).append("\":[");

                List<String> items = analyzeCategory(root, category);

                report.append(String.join(",", items)).append("]");
            }

            report.append(",\"filesystem\":[")
                .append(String.join(",", filesystem(root, limit)))
                .append("]}}");

            Files.writeString(
                output,
                report.toString(),
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE
            );

            System.out.println("Forensic analysis completed.");
            System.out.println("Report: " + output);

        } catch (Exception error) {
            System.err.println("Error: " + error.getMessage());
            System.exit(1);
        }
    }
}
