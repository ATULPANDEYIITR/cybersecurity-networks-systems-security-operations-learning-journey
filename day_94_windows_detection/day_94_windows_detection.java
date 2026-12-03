import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/*
 * Enterprise Windows Detection and Monitoring
 *
 * Java 17
 * Standard library only.
 *
 * Provides:
 * - Process monitoring
 * - PowerShell inspection
 * - Encoded command identification
 * - Persistence configuration assessment
 * - Security policy evaluation
 * - Review workflow and audit trail
 * - Structured report export
 */

public class WindowsDetection {

    enum Severity {
        LOW(1),
        MEDIUM(2),
        HIGH(3),
        CRITICAL(4);

        private final int rank;

        Severity(int rank) {
            this.rank = rank;
        }

        public int rank() {
            return rank;
        }
    }

    enum DetectionType {
        SUSPICIOUS_PROCESS,
        ENCODED_POWERSHELL,
        SUSPICIOUS_ARGUMENT,
        PERSISTENCE,
        UNUSUAL_EXECUTION
    }

    enum ReviewDecision {
        PENDING,
        CONFIRMED,
        FALSE_POSITIVE
    }

    enum PolicyStatus {
        PASS,
        FAIL,
        NEEDS_REVIEW
    }

    record ProcessRecord(
        int pid,
        String name,
        String executable,
        String commandLine,
        String parentName,
        String username
    ) {
        ProcessRecord {
            if (pid <= 0) {
                throw new IllegalArgumentException(
                    "PID must be positive."
                );
            }

            requireText(name, "Process name");

            executable = executable == null ? "" : executable;
            commandLine = commandLine == null ? "" : commandLine;
            parentName = parentName == null ? "" : parentName;
            username = username == null ? "UNKNOWN" : username;

            if (commandLine.length() > 32768) {
                throw new IllegalArgumentException(
                    "Command line exceeds 32 KB."
                );
            }
        }
    }

    record PersistenceRecord(
        String category,
        String name,
        String location,
        String command,
        boolean writableByUser
    ) {
        PersistenceRecord {
            requireText(category, "Persistence category");
            requireText(name, "Persistence name");
            requireText(location, "Persistence location");

            command = command == null ? "" : command;

            if (command.length() > 32768) {
                throw new IllegalArgumentException(
                    "Persistence command is too long."
                );
            }
        }
    }

    record SecurityFinding(
        String id,
        Instant timestamp,
        DetectionType type,
        Severity severity,
        String description,
        String evidence,
        Integer pid,
        List<String> indicators,
        ReviewDecision decision
    ) {
        SecurityFinding {
            indicators = List.copyOf(indicators);
        }

        SecurityFinding withDecision(ReviewDecision newDecision) {
            return new SecurityFinding(
                id,
                timestamp,
                type,
                severity,
                description,
                evidence,
                pid,
                indicators,
                newDecision
            );
        }
    }

    record PolicyResult(
        PolicyStatus status,
        List<String> violations,
        int unresolvedHighRisk
    ) {
        PolicyResult {
            violations = List.copyOf(violations);
        }
    }

    interface DetectionRule<T> {
        List<SecurityFinding> evaluate(T input);
    }

    static void requireText(String value, String label) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(
                label + " cannot be empty."
            );
        }
    }

    static final class FindingFactory {

        static SecurityFinding create(
            DetectionType type,
            Severity severity,
            String description,
            String evidence,
            Integer pid,
            List<String> indicators
        ) {
            return new SecurityFinding(
                UUID.randomUUID().toString(),
                Instant.now(),
                type,
                severity,
                description,
                evidence.length() > 2000
                    ? evidence.substring(0, 2000)
                    : evidence,
                pid,
                indicators,
                ReviewDecision.PENDING
            );
        }
    }

    static final class PowerShellRule
            implements DetectionRule<ProcessRecord> {

        private static final Pattern ENCODED_PATTERN =
            Pattern.compile(
                "(?i)(?:^|\\s)-(?:encodedcommand|enc|ec|e)\\s+(?:\"([^\"]+)\"|'([^']+)'|(\\S+))"
            );

        private static final Set<String> SUSPICIOUS_TOKENS = Set.of(
            "downloadstring",
            "invoke-expression",
            "frombase64string",
            "start-bitstransfer",
            "invoke-webrequest",
            "amsiutils",
            "virtualalloc",
            "reflection.assembly"
        );

        @Override
        public List<SecurityFinding> evaluate(ProcessRecord process) {
            String name = process.name().toLowerCase(Locale.ROOT);
            String command = process.commandLine();
            String lower = command.toLowerCase(Locale.ROOT);

            if (!name.contains("powershell") && !name.contains("pwsh")) {
                return List.of();
            }

            List<SecurityFinding> findings = new ArrayList<>();

            Matcher matcher = ENCODED_PATTERN.matcher(command);

            if (matcher.find()) {
                String encoded = matcher.group(1) != null
                    ? matcher.group(1)
                    : matcher.group(2) != null
                        ? matcher.group(2)
                        : matcher.group(3);

                List<String> indicators = new ArrayList<>();
                indicators.add("Encoded PowerShell argument");

                try {
                    byte[] decoded = Base64.getDecoder().decode(encoded);

                    if (decoded.length > 0 && decoded.length % 2 == 0) {
                        String content = new String(
                            decoded,
                            StandardCharsets.UTF_16LE
                        );

                        indicators.add("Decoded UTF-16LE content");

                        String decodedLower =
                            content.toLowerCase(Locale.ROOT);

                        for (String token : SUSPICIOUS_TOKENS) {
                            if (decodedLower.contains(token)) {
                                indicators.add(
                                    "Suspicious decoded token: " + token
                                );
                            }
                        }
                    }
                } catch (IllegalArgumentException ignored) {
                    indicators.add("Encoded argument could not be decoded");
                }

                findings.add(FindingFactory.create(
                    DetectionType.ENCODED_POWERSHELL,
                    Severity.HIGH,
                    "Encoded PowerShell command detected.",
                    command,
                    process.pid(),
                    indicators
                ));
            }

            List<String> arguments = List.of(
                "-windowstyle hidden",
                "-w hidden",
                "-executionpolicy bypass",
                "-ep bypass",
                "-noprofile",
                "-noninteractive"
            );

            List<String> matches = arguments.stream()
                .filter(lower::contains)
                .toList();

            if (!matches.isEmpty()) {
                findings.add(FindingFactory.create(
                    DetectionType.SUSPICIOUS_ARGUMENT,
                    Severity.MEDIUM,
                    "Unusual PowerShell execution arguments.",
                    command,
                    process.pid(),
                    matches
                ));
            }

            List<String> tokens = SUSPICIOUS_TOKENS.stream()
                .filter(lower::contains)
                .toList();

            if (!tokens.isEmpty()) {
                findings.add(FindingFactory.create(
                    DetectionType.SUSPICIOUS_PROCESS,
                    Severity.HIGH,
                    "Suspicious PowerShell command content.",
                    command,
                    process.pid(),
                    tokens
                ));
            }

            return findings;
        }
    }

    static final class ProcessRule
            implements DetectionRule<ProcessRecord> {

        private static final Set<String> MONITORED = Set.of(
            "mimikatz.exe",
            "procdump.exe",
            "psexec.exe",
            "mshta.exe",
            "regsvr32.exe",
            "rundll32.exe",
            "wscript.exe",
            "cscript.exe"
        );

        private static final Set<String> OFFICE = Set.of(
            "winword.exe",
            "excel.exe",
            "outlook.exe",
            "powerpnt.exe"
        );

        private static final List<String> WRITABLE_PATHS = List.of(
            "\\appdata\\local\\temp\\",
            "\\appdata\\roaming\\",
            "\\users\\public\\",
            "\\downloads\\"
        );

        @Override
        public List<SecurityFinding> evaluate(ProcessRecord process) {
            List<SecurityFinding> findings = new ArrayList<>();

            String name = process.name().toLowerCase(Locale.ROOT);
            String executable = process.executable()
                .toLowerCase(Locale.ROOT);
            String parent = process.parentName()
                .toLowerCase(Locale.ROOT);

            if (MONITORED.contains(name)) {
                findings.add(FindingFactory.create(
                    DetectionType.SUSPICIOUS_PROCESS,
                    Severity.MEDIUM,
                    "Monitored executable requires investigation.",
                    process.executable(),
                    process.pid(),
                    List.of(name)
                ));
            }

            WRITABLE_PATHS.stream()
                .filter(executable::contains)
                .findFirst()
                .ifPresent(directory -> findings.add(
                    FindingFactory.create(
                        DetectionType.UNUSUAL_EXECUTION,
                        Severity.HIGH,
                        "Process runs from a user-writable directory.",
                        process.executable(),
                        process.pid(),
                        List.of(directory)
                    )
                ));

            if (OFFICE.contains(parent)) {
                findings.add(FindingFactory.create(
                    DetectionType.UNUSUAL_EXECUTION,
                    Severity.HIGH,
                    "Office application launched a child process.",
                    parent + " -> " + name,
                    process.pid(),
                    List.of("Office process ancestry")
                ));
            }

            return findings;
        }
    }

    static final class PersistenceRule
            implements DetectionRule<PersistenceRecord> {

        private static final Set<String> CATEGORIES = Set.of(
            "run_key",
            "runonce_key",
            "scheduled_task",
            "startup_folder",
            "service",
            "wmi_subscription",
            "winlogon",
            "appinit_dll"
        );

        @Override
        public List<SecurityFinding> evaluate(
            PersistenceRecord record
        ) {
            List<String> indicators = new ArrayList<>();

            String category = record.category()
                .toLowerCase(Locale.ROOT);

            String command = record.command()
                .toLowerCase(Locale.ROOT);

            if (CATEGORIES.contains(category)) {
                indicators.add("Persistence category: " + category);
            }

            if (record.writableByUser()) {
                indicators.add("User-writable persistence location");
            }

            if (
                command.contains("\\appdata\\") ||
                command.contains("\\users\\public\\") ||
                command.contains("\\downloads\\")
            ) {
                indicators.add("Command uses writable directory");
            }

            for (String token : List.of(
                "downloadstring",
                "invoke-expression",
                "frombase64string",
                "amsiutils"
            )) {
                if (command.contains(token)) {
                    indicators.add("Suspicious command token: " + token);
                }
            }

            if (indicators.isEmpty()) {
                return List.of();
            }

            Severity severity = record.writableByUser()
                ? Severity.HIGH
                : Severity.MEDIUM;

            return List.of(FindingFactory.create(
                DetectionType.PERSISTENCE,
                severity,
                "Potential persistence configuration detected.",
                record.name() + " at " + record.location(),
                null,
                indicators
            ));
        }
    }

    static final class GovernancePolicy {

        private final int minimumReviews;
        private final Severity blockingSeverity;
        private final boolean requireAllFindingsReviewed;

        GovernancePolicy(
            int minimumReviews,
            Severity blockingSeverity,
            boolean requireAllFindingsReviewed
        ) {
            if (minimumReviews < 0) {
                throw new IllegalArgumentException(
                    "Minimum reviews cannot be negative."
                );
            }

            this.minimumReviews = minimumReviews;
            this.blockingSeverity = blockingSeverity;
            this.requireAllFindingsReviewed =
                requireAllFindingsReviewed;
        }

        PolicyResult evaluate(
            List<SecurityFinding> findings,
            int completedReviews
        ) {
            List<String> violations = new ArrayList<>();

            if (completedReviews < minimumReviews) {
                violations.add("Required security reviews are incomplete.");
            }

            int unresolved = (int) findings.stream()
                .filter(finding ->
                    finding.severity().rank() >= blockingSeverity.rank()
                )
                .filter(finding ->
                    finding.decision() == ReviewDecision.PENDING
                )
                .count();

            if (unresolved > 0) {
                violations.add(
                    unresolved + " unresolved high-risk findings."
                );
            }

            if (requireAllFindingsReviewed) {
                long pending = findings.stream()
                    .filter(finding ->
                        finding.decision() == ReviewDecision.PENDING
                    )
                    .count();

                if (pending > 0) {
                    violations.add(
                        pending + " findings require review."
                    );
                }
            }

            PolicyStatus status = violations.isEmpty()
                ? PolicyStatus.PASS
                : PolicyStatus.FAIL;

            return new PolicyResult(status, violations, unresolved);
        }
    }

    static final class DetectionService {

        private final Map<Integer, ProcessRecord> processes =
            new HashMap<>();

        private final Map<String, PersistenceRecord> persistence =
            new HashMap<>();

        private final List<SecurityFinding> findings =
            new ArrayList<>();

        private final ProcessRule processRule = new ProcessRule();
        private final PowerShellRule powerShellRule =
            new PowerShellRule();
        private final PersistenceRule persistenceRule =
            new PersistenceRule();

        void addProcess(ProcessRecord process) {
            if (processes.putIfAbsent(process.pid(), process) != null) {
                throw new IllegalArgumentException(
                    "Duplicate process PID: " + process.pid()
                );
            }
        }

        void addPersistence(PersistenceRecord record) {
            String key = record.category() + ":" + record.name();

            if (persistence.putIfAbsent(key, record) != null) {
                throw new IllegalArgumentException(
                    "Duplicate persistence record: " + key
                );
            }
        }

        void execute() {
            findings.clear();

            for (ProcessRecord process : processes.values()) {
                findings.addAll(processRule.evaluate(process));
                findings.addAll(powerShellRule.evaluate(process));
            }

            for (PersistenceRecord record : persistence.values()) {
                findings.addAll(persistenceRule.evaluate(record));
            }
        }

        List<SecurityFinding> findings() {
            return Collections.unmodifiableList(findings);
        }

        void reviewFinding(
            String id,
            ReviewDecision decision
        ) {
            if (decision == ReviewDecision.PENDING) {
                throw new IllegalArgumentException(
                    "A review action must be CONFIRMED or FALSE_POSITIVE."
                );
            }

            boolean found = false;

            for (int i = 0; i < findings.size(); i++) {
                SecurityFinding finding = findings.get(i);

                if (finding.id().equals(id)) {
                    findings.set(i, finding.withDecision(decision));
                    found = true;
                    break;
                }
            }

            if (!found) {
                throw new IllegalArgumentException(
                    "Finding does not exist: " + id
                );
            }
        }

        Map<Severity, Long> statistics() {
            EnumMap<Severity, Long> result =
                new EnumMap<>(Severity.class);

            for (Severity severity : Severity.values()) {
                result.put(
                    severity,
                    findings.stream()
                        .filter(item -> item.severity() == severity)
                        .count()
                );
            }

            return result;
        }
    }

    static final class ReportService {

        static String escape(String value) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }

        static void exportCsv(
            List<SecurityFinding> findings,
            Path destination
        ) throws IOException {
            Path absolute = destination.toAbsolutePath();
            Path parent = absolute.getParent();

            if (parent != null) {
                Files.createDirectories(parent);
            }

            Path temporary = Files.createTempFile(
                parent,
                "windows-detection-",
                ".tmp"
            );

            try {
                try (BufferedWriter writer = Files.newBufferedWriter(
                    temporary,
                    StandardCharsets.UTF_8
                )) {
                    writer.write(
                        "Timestamp,Type,Severity,PID,Description,Evidence,Decision,Indicators"
                    );
                    writer.newLine();

                    for (SecurityFinding finding : findings) {
                        writer.write(String.join(",",
                            escape(finding.timestamp().toString()),
                            escape(finding.type().name()),
                            escape(finding.severity().name()),
                            escape(String.valueOf(finding.pid())),
                            escape(finding.description()),
                            escape(finding.evidence()),
                            escape(finding.decision().name()),
                            escape(String.join("; ", finding.indicators()))
                        ));
                        writer.newLine();
                    }
                }

                Files.move(
                    temporary,
                    absolute,
                    StandardCopyOption.REPLACE_EXISTING
                );
            } catch (IOException exception) {
                Files.deleteIfExists(temporary);
                throw exception;
            }
        }
    }

    static List<ProcessRecord> sampleProcesses() {
        String encoded = Base64.getEncoder().encodeToString(
            "Invoke-Expression".getBytes(
                StandardCharsets.UTF_16LE
            )
        );

        return List.of(
            new ProcessRecord(
                100,
                "explorer.exe",
                "C:\\Windows\\explorer.exe",
                "explorer.exe",
                "winlogon.exe",
                "SYSTEM"
            ),
            new ProcessRecord(
                200,
                "powershell.exe",
                "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "powershell.exe -NoProfile -EncodedCommand " + encoded,
                "winword.exe",
                "user"
            ),
            new ProcessRecord(
                300,
                "unknown.exe",
                "C:\\Users\\Public\\unknown.exe",
                "unknown.exe --background",
                "explorer.exe",
                "user"
            )
        );
    }

    static List<PersistenceRecord> samplePersistence() {
        return List.of(
            new PersistenceRecord(
                "run_key",
                "Updater",
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "C:\\Users\\Public\\updater.exe",
                true
            ),
            new PersistenceRecord(
                "scheduled_task",
                "DailyMaintenance",
                "\\Microsoft\\Windows\\DailyMaintenance",
                "maintenance.exe",
                false
            )
        );
    }

    static void runTests() {
        DetectionService service = new DetectionService();

        for (ProcessRecord process : sampleProcesses()) {
            service.addProcess(process);
        }

        for (PersistenceRecord record : samplePersistence()) {
            service.addPersistence(record);
        }

        service.execute();

        if (service.findings().isEmpty()) {
            throw new AssertionError("Detection test failed.");
        }

        GovernancePolicy policy = new GovernancePolicy(
            2,
            Severity.HIGH,
            false
        );

        PolicyResult result = policy.evaluate(
            service.findings(),
            1
        );

        if (result.status() != PolicyStatus.FAIL) {
            throw new AssertionError("Policy enforcement failed.");
        }

        String id = service.findings().get(0).id();

        service.reviewFinding(
            id,
            ReviewDecision.FALSE_POSITIVE
        );

        try {
            new ProcessRecord(
                -1,
                "invalid.exe",
                "",
                "",
                "",
                ""
            );
            throw new AssertionError("Invalid PID accepted.");
        } catch (IllegalArgumentException expected) {
            // Expected validation failure.
        }

        System.out.println("All Java 17 tests passed.");
    }

    public static void main(String[] args) {
        try {
            if (
                args.length > 0 &&
                args[0].equalsIgnoreCase("--test")
            ) {
                runTests();
                return;
            }

            DetectionService service = new DetectionService();

            sampleProcesses().forEach(service::addProcess);
            samplePersistence().forEach(service::addPersistence);

            service.execute();

            System.out.println("WINDOWS SECURITY DETECTION");
            System.out.println("==========================");

            for (SecurityFinding finding : service.findings()) {
                System.out.printf(
                    "%n[%s] %s%nPID: %s%n%s%nEvidence: %s%n",
                    finding.severity(),
                    finding.type(),
                    finding.pid(),
                    finding.description(),
                    finding.evidence()
                );

                System.out.println(
                    "Indicators: " +
                    String.join(", ", finding.indicators())
                );
            }

            System.out.println("\nSEVERITY STATISTICS");

            service.statistics().forEach(
                (severity, count) ->
                    System.out.println(severity + ": " + count)
            );

            GovernancePolicy policy = new GovernancePolicy(
                2,
                Severity.HIGH,
                false
            );

            PolicyResult result = policy.evaluate(
                service.findings(),
                2
            );

            System.out.println(
                "\nSecurity assessment: " + result.status()
            );

            result.violations().forEach(
                System.out::println
            );

            ReportService.exportCsv(
                service.findings(),
                Path.of("windows_detection_report.csv")
            );

            System.out.println(
                "CSV report created successfully."
            );

        } catch (Exception exception) {
            System.err.println(
                "SECURITY MONITORING ERROR: " +
                exception.getMessage()
            );
            System.exit(1);
        }
    }
}
