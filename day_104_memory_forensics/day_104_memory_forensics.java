/*
 * Memory Forensics Analyzer
 * Java 17
 *
 * Offline memory-forensics analysis:
 * Processes, network connections, DLLs, handles and memory regions.
 *
 * Input format: tab-separated records.
 *
 * PROCESS      pid  ppid  name  path  signer
 * CONNECTION   pid  local  remote  state
 * DLL          pid  name  path  signer
 * HANDLE       pid  type  target
 * REGION       pid  address  size  protection  type
 *
 * Compile:
 * javac MemoryForensics.java
 *
 * Run:
 * java MemoryForensics input.tsv
 */

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class MemoryForensics {

    private static final int MAX_RECORDS = 100000;
    private static final int MAX_LINE_LENGTH = 16384;
    private static final int MAX_TEXT_LENGTH = 4096;

    private static final Set<String> SUSPICIOUS_PROCESSES = Set.of(
        "mimikatz.exe",
        "procdump.exe",
        "nanodump.exe"
    );

    private static final Pattern HANDLE_TARGET =
        Pattern.compile("^PID:(\\d+)$", Pattern.CASE_INSENSITIVE);

    record Process(
        long pid,
        long ppid,
        String name,
        String path,
        String signer
    ) {}

    record Connection(
        long pid,
        String local,
        String remote,
        String state
    ) {}

    record DLL(
        long pid,
        String name,
        String path,
        String signer
    ) {}

    record Handle(
        long pid,
        String type,
        String target
    ) {}

    record Region(
        long pid,
        String address,
        long size,
        String protection,
        String type
    ) {}

    record Finding(
        String severity,
        String category,
        long pid,
        String description,
        String evidence
    ) {}

    private final Map<Long, Process> processes = new HashMap<>();
    private final List<Connection> connections = new ArrayList<>();
    private final List<DLL> dlls = new ArrayList<>();
    private final List<Handle> handles = new ArrayList<>();
    private final List<Region> regions = new ArrayList<>();
    private final List<Finding> findings = new ArrayList<>();

    private static long parseInteger(String value, String field) {
        if (!value.matches("\\d{1,19}")) {
            throw new IllegalArgumentException(
                "Invalid " + field + ": " + value
            );
        }

        try {
            return Long.parseLong(value);
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException(
                "Invalid " + field + ": " + value
            );
        }
    }

    private static String validateText(String value, String field) {
        String result = value.strip();

        if (
            result.isEmpty() ||
            result.length() > MAX_TEXT_LENGTH ||
            result.chars().anyMatch(c -> c < 32)
        ) {
            throw new IllegalArgumentException("Invalid " + field);
        }

        return result;
    }

    private void add(
        String severity,
        String category,
        long pid,
        String description,
        String evidence
    ) {
        findings.add(new Finding(
            severity, category, pid, description, evidence
        ));
    }

    private void parse(String line, int lineNumber) {
        if (line.length() > MAX_LINE_LENGTH) {
            throw new IllegalArgumentException(
                "Line " + lineNumber + ": record too long"
            );
        }

        if (line.isBlank() || line.stripLeading().startsWith("#")) {
            return;
        }

        String[] fields = line.split("\t", -1);
        String type = fields[0].toUpperCase(Locale.ROOT);

        try {
            switch (type) {
                case "PROCESS" -> {
                    if (fields.length != 6) {
                        throw new IllegalArgumentException("Invalid PROCESS fields");
                    }

                    long pid = parseInteger(fields[1], "PID");
                    long ppid = parseInteger(fields[2], "PPID");

                    if (pid == 0 || processes.containsKey(pid)) {
                        throw new IllegalArgumentException("Invalid or duplicate PID");
                    }

                    processes.put(pid, new Process(
                        pid,
                        ppid,
                        validateText(fields[3], "process name"),
                        validateText(fields[4], "process path"),
                        validateText(fields[5], "process signer")
                    ));
                }

                case "CONNECTION" -> {
                    if (fields.length != 5) {
                        throw new IllegalArgumentException("Invalid CONNECTION fields");
                    }

                    connections.add(new Connection(
                        parseInteger(fields[1], "PID"),
                        validateText(fields[2], "local address"),
                        validateText(fields[3], "remote address"),
                        validateText(fields[4], "state").toUpperCase(Locale.ROOT)
                    ));
                }

                case "DLL" -> {
                    if (fields.length != 5) {
                        throw new IllegalArgumentException("Invalid DLL fields");
                    }

                    dlls.add(new DLL(
                        parseInteger(fields[1], "PID"),
                        validateText(fields[2], "DLL name"),
                        validateText(fields[3], "DLL path"),
                        validateText(fields[4], "signer")
                    ));
                }

                case "HANDLE" -> {
                    if (fields.length != 4) {
                        throw new IllegalArgumentException("Invalid HANDLE fields");
                    }

                    handles.add(new Handle(
                        parseInteger(fields[1], "PID"),
                        validateText(fields[2], "handle type"),
                        validateText(fields[3], "handle target")
                    ));
                }

                case "REGION" -> {
                    if (fields.length != 6) {
                        throw new IllegalArgumentException("Invalid REGION fields");
                    }

                    long size = parseInteger(fields[3], "region size");

                    if (size == 0) {
                        throw new IllegalArgumentException(
                            "Region size must be positive"
                        );
                    }

                    regions.add(new Region(
                        parseInteger(fields[1], "PID"),
                        validateText(fields[2], "address"),
                        size,
                        validateText(fields[4], "protection").toUpperCase(Locale.ROOT),
                        validateText(fields[5], "region type").toUpperCase(Locale.ROOT)
                    ));
                }

                default -> throw new IllegalArgumentException(
                    "Unknown record type or incorrect field count"
                );
            }

        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                "Line " + lineNumber + ": " + exception.getMessage()
            );
        }
    }

    private void validateReferences() {
        List<Long> references = new ArrayList<>();

        connections.forEach(c -> references.add(c.pid()));
        dlls.forEach(d -> references.add(d.pid()));
        handles.forEach(h -> references.add(h.pid()));
        regions.forEach(r -> references.add(r.pid()));

        for (long pid : references) {
            if (!processes.containsKey(pid)) {
                throw new IllegalArgumentException(
                    "Record references unknown PID " + pid
                );
            }
        }
    }

    private static boolean suspiciousPath(String path) {
        String normalized = "\\" + path.toLowerCase(Locale.ROOT)
            .replace('/', '\\');

        return normalized.contains("\\temp\\")
            || normalized.contains("\\tmp\\")
            || normalized.contains("\\downloads\\")
            || normalized.contains("\\appdata\\local\\temp\\");
    }

    private void analyze() {
        for (Process process : processes.values()) {
            if (SUSPICIOUS_PROCESSES.contains(
                process.name().toLowerCase(Locale.ROOT)
            )) {
                add(
                    "HIGH",
                    "PROCESS",
                    process.pid(),
                    "Known memory-analysis or credential-dumping tool name",
                    process.name()
                );
            }

            if (
                process.ppid() != 0 &&
                !processes.containsKey(process.ppid())
            ) {
                add(
                    "MEDIUM",
                    "PROCESS",
                    process.pid(),
                    "Parent process absent from supplied snapshot",
                    "PPID=" + process.ppid()
                );
            }
        }

        for (DLL dll : dlls) {
            String signer = dll.signer().toUpperCase(Locale.ROOT);

            if (
                Set.of("UNSIGNED", "UNKNOWN", "NONE").contains(signer) &&
                suspiciousPath(dll.path())
            ) {
                add(
                    "HIGH",
                    "DLL",
                    dll.pid(),
                    "Unverified DLL loaded from a writable-style path",
                    dll.name() + " | " + dll.path() + " | " + dll.signer()
                );
            }
        }

        for (Region region : regions) {
            if (
                region.protection().equals("RWX") ||
                region.protection().equals("WX")
            ) {
                add(
                    "HIGH",
                    "INJECTED_CODE",
                    region.pid(),
                    "Memory region has simultaneous write and execute permissions",
                    "Address=" + region.address()
                        + "; Size=" + region.size()
                        + "; Protection=" + region.protection()
                        + "; Type=" + region.type()
                );

            } else if (
                Set.of("RX", "X").contains(region.protection()) &&
                Set.of("PRIVATE", "MEM_PRIVATE").contains(region.type())
            ) {
                add(
                    "MEDIUM",
                    "INJECTED_CODE",
                    region.pid(),
                    "Executable private memory region requires investigation",
                    "Address=" + region.address()
                        + "; Size=" + region.size()
                        + "; Protection=" + region.protection()
                );
            }
        }

        for (Handle handle : handles) {
            String type = handle.type().toLowerCase(Locale.ROOT);

            if (!type.equals("process") && !type.equals("thread")) {
                continue;
            }

            Matcher matcher = HANDLE_TARGET.matcher(handle.target());

            if (matcher.matches()) {
                long target = parseInteger(matcher.group(1), "target PID");

                if (target != handle.pid()) {
                    add(
                        "INFO",
                        "HANDLE",
                        handle.pid(),
                        "Cross-process or cross-thread handle observed",
                        "Type=" + handle.type() + "; Target PID=" + target
                    );
                }
            }
        }

        for (Connection connection : connections) {
            if (
                connection.state().equals("ESTABLISHED") ||
                connection.state().equals("SYN_SENT")
            ) {
                add(
                    "INFO",
                    "NETWORK",
                    connection.pid(),
                    "Active or pending network connection observed",
                    connection.local() + " -> " + connection.remote()
                        + "; State=" + connection.state()
                );
            }
        }

        Map<String, Integer> severityOrder = Map.of(
            "HIGH", 0,
            "MEDIUM", 1,
            "INFO", 2
        );

        findings.sort(
            Comparator
                .comparingInt((Finding f) -> severityOrder.get(f.severity()))
                .thenComparingLong(Finding::pid)
                .thenComparing(Finding::category)
        );
    }

    private static String escapeJson(String value) {
        StringBuilder result = new StringBuilder();

        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> result.append("\\\"");
                case '\\' -> result.append("\\\\");
                case '\n' -> result.append("\\n");
                case '\r' -> result.append("\\r");
                case '\t' -> result.append("\\t");
                default -> {
                    if (c < 32) {
                        result.append(String.format("\\u%04x", (int) c));
                    } else {
                        result.append(c);
                    }
                }
            }
        }

        return result.toString();
    }

    private String report() {
        long high = findings.stream()
            .filter(f -> f.severity().equals("HIGH")).count();

        long medium = findings.stream()
            .filter(f -> f.severity().equals("MEDIUM")).count();

        long info = findings.stream()
            .filter(f -> f.severity().equals("INFO")).count();

        StringBuilder output = new StringBuilder();

        output.append("{\n");
        output.append("  \"summary\": {\n");
        output.append("    \"processes\": ").append(processes.size()).append(",\n");
        output.append("    \"connections\": ").append(connections.size()).append(",\n");
        output.append("    \"dlls\": ").append(dlls.size()).append(",\n");
        output.append("    \"handles\": ").append(handles.size()).append(",\n");
        output.append("    \"memory_regions\": ").append(regions.size()).append(",\n");
        output.append("    \"findings\": ").append(findings.size()).append(",\n");
        output.append("    \"high\": ").append(high).append(",\n");
        output.append("    \"medium\": ").append(medium).append(",\n");
        output.append("    \"info\": ").append(info).append("\n");
        output.append("  },\n");
        output.append("  \"findings\": [\n");

        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);

            output.append("    {\n");
            output.append("      \"severity\": \"")
                .append(escapeJson(f.severity())).append("\",\n");
            output.append("      \"category\": \"")
                .append(escapeJson(f.category())).append("\",\n");
            output.append("      \"pid\": ").append(f.pid()).append(",\n");
            output.append("      \"description\": \"")
                .append(escapeJson(f.description())).append("\",\n");
            output.append("      \"evidence\": \"")
                .append(escapeJson(f.evidence())).append("\"\n");
            output.append("    }");

            if (i + 1 < findings.size()) {
                output.append(",");
            }

            output.append("\n");
        }

        output.append("  ]\n");
        output.append("}\n");

        return output.toString();
    }

    public static void main(String[] args) {
        if (args.length > 1) {
            System.err.println("Usage: java MemoryForensics [input.tsv]");
            System.exit(1);
        }

        try {
            MemoryForensics analyzer = new MemoryForensics();

            if (args.length == 1) {
                try (BufferedReader reader = Files.newBufferedReader(
                    Path.of(args[0]), StandardCharsets.UTF_8
                )) {
                    analyzer.load(reader);
                }
            } else {
                analyzer.load(
                    new BufferedReader(
                        new java.io.InputStreamReader(System.in)
                    )
                );
            }

            analyzer.validateReferences();
            analyzer.analyze();

            System.out.print(analyzer.report());

        } catch (IOException | IllegalArgumentException exception) {
            System.err.println("Error: " + exception.getMessage());
            System.exit(1);
        }
    }

    private void load(BufferedReader reader) throws IOException {
        String line;
        int lineNumber = 0;
        int count = 0;

        while ((line = reader.readLine()) != null) {
            lineNumber++;

            if (!line.isBlank() && !line.stripLeading().startsWith("#")) {
                if (++count > MAX_RECORDS) {
                    throw new IllegalArgumentException(
                        "Maximum record count exceeded"
                    );
                }
            }

            parse(line, lineNumber);
        }
    }
}
