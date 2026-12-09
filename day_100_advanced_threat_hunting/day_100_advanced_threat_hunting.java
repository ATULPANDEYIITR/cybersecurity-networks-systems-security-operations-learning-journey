import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/*
 * Enterprise Advanced Threat Hunting Platform
 */

public class AdvancedThreatHunting {

    enum EventType {
        PROCESS,
        AUTHENTICATION,
        NETWORK,
        FILE,
        SERVICE,
        SCHEDULED_TASK,
        REMOTE_ACCESS
    }

    enum Severity {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    enum FindingStatus {
        OPEN,
        INVESTIGATING,
        CONFIRMED,
        FALSE_POSITIVE,
        CLOSED
    }

    record SecurityEvent(
        String id,
        Instant timestamp,
        String host,
        String user,
        EventType type,
        String process,
        String parentProcess,
        String commandLine,
        String destination,
        String sourceIp,
        boolean success,
        boolean privileged
    ) {
        SecurityEvent {
            if (id == null || id.isBlank()) {
                throw new IllegalArgumentException("Event ID is required");
            }

            Objects.requireNonNull(timestamp, "Timestamp is required");
            Objects.requireNonNull(type, "Event type is required");

            if (host == null || host.isBlank()) {
                throw new IllegalArgumentException("Host is required");
            }

            if (user == null || user.isBlank()) {
                throw new IllegalArgumentException("User is required");
            }

            process = process == null ? "" : process;
            parentProcess = parentProcess == null ? "" : parentProcess;
            commandLine = commandLine == null ? "" : commandLine;
            destination = destination == null ? "" : destination;
            sourceIp = sourceIp == null ? "" : sourceIp;
        }
    }

    record Finding(
        String id,
        String ruleId,
        String title,
        Severity severity,
        List<String> eventIds,
        List<String> affectedHosts,
        String explanation,
        double confidence,
        List<String> indicators,
        Instant createdAt
    ) {
        Finding {
            eventIds = List.copyOf(eventIds);
            affectedHosts = List.copyOf(affectedHosts);
            indicators = List.copyOf(indicators);

            if (confidence < 0 || confidence > 1) {
                throw new IllegalArgumentException(
                    "Confidence must be between zero and one"
                );
            }
        }

        static Finding create(
            String ruleId,
            String title,
            Severity severity,
            List<SecurityEvent> events,
            String explanation,
            double confidence,
            List<String> indicators
        ) {
            return new Finding(
                UUID.randomUUID().toString(),
                ruleId,
                title,
                severity,
                events.stream()
                    .map(SecurityEvent::id)
                    .distinct()
                    .toList(),
                events.stream()
                    .map(SecurityEvent::host)
                    .distinct()
                    .toList(),
                explanation,
                confidence,
                indicators,
                Instant.now()
            );
        }
    }

    interface DetectionRule {
        String id();
        List<Finding> evaluate(List<SecurityEvent> events);
    }

    static final class LivingOffTheLandRule
        implements DetectionRule {

        private static final Set<String> TOOLS = Set.of(
            "powershell.exe",
            "pwsh.exe",
            "certutil.exe",
            "mshta.exe",
            "rundll32.exe",
            "wmic.exe",
            "regsvr32.exe",
            "bitsadmin.exe"
        );

        private static final List<String> PATTERNS = List.of(
            "-encodedcommand",
            "downloadstring",
            "frombase64string",
            "invoke-expression",
            "invoke-webrequest",
            "http://",
            "https://"
        );

        @Override
        public String id() {
            return "TH-001";
        }

        @Override
        public List<Finding> evaluate(List<SecurityEvent> events) {
            List<Finding> findings = new ArrayList<>();

            for (SecurityEvent event : events) {
                if (event.type() != EventType.PROCESS) {
                    continue;
                }

                String process = event.process().toLowerCase();
                String command = event.commandLine().toLowerCase();

                if (!TOOLS.contains(process)) {
                    continue;
                }

                List<String> matches = PATTERNS.stream()
                    .filter(command::contains)
                    .toList();

                if (!matches.isEmpty()) {
                    findings.add(Finding.create(
                        id(),
                        "Suspicious native utility execution",
                        Severity.HIGH,
                        List.of(event),
                        "A native administrative tool was executed with "
                            + "arguments requiring investigation.",
                        0.85,
                        matches
                    ));
                }
            }

            return findings;
        }
    }

    static final class PersistenceRule implements DetectionRule {

        private static final List<String> PATTERNS = List.of(
            "currentversion\\run",
            "runonce",
            "startup",
            "schtasks /create",
            "new-service",
            "create service",
            "systemd"
        );

        @Override
        public String id() {
            return "TH-002";
        }

        @Override
        public List<Finding> evaluate(List<SecurityEvent> events) {
            List<Finding> findings = new ArrayList<>();

            for (SecurityEvent event : events) {
                boolean relevantType = switch (event.type()) {
                    case PROCESS, FILE, SERVICE, SCHEDULED_TASK -> true;
                    default -> false;
                };

                if (!relevantType) {
                    continue;
                }

                String command = event.commandLine().toLowerCase();

                List<String> matches = PATTERNS.stream()
                    .filter(command::contains)
                    .toList();

                if (!matches.isEmpty()) {
                    findings.add(Finding.create(
                        id(),
                        "Persistence modification indicator",
                        Severity.HIGH,
                        List.of(event),
                        "An event contains a startup, service, or "
                            + "scheduled execution indicator.",
                        0.80,
                        matches
                    ));
                }
            }

            return findings;
        }
    }

    static final class AuthenticationRule implements DetectionRule {

        private final int threshold;
        private final Duration window;

        AuthenticationRule(int threshold, Duration window) {
            if (threshold < 2 || window.isZero() || window.isNegative()) {
                throw new IllegalArgumentException(
                    "Invalid authentication policy"
                );
            }

            this.threshold = threshold;
            this.window = window;
        }

        @Override
        public String id() {
            return "TH-003";
        }

        @Override
        public List<Finding> evaluate(List<SecurityEvent> events) {
            Map<String, List<SecurityEvent>> groups = new HashMap<>();

            events.stream()
                .filter(e ->
                    e.type() == EventType.AUTHENTICATION &&
                    !e.success()
                )
                .forEach(e -> {
                    String key = e.host() + "|" + e.user() + "|" +
                        e.sourceIp();

                    groups.computeIfAbsent(
                        key,
                        ignored -> new ArrayList<>()
                    ).add(e);
                });

            List<Finding> findings = new ArrayList<>();

            for (var entry : groups.entrySet()) {
                List<SecurityEvent> group = entry.getValue();

                group.sort(
                    Comparator.comparing(SecurityEvent::timestamp)
                );

                int left = 0;

                for (int right = 0; right < group.size(); right++) {
                    while (
                        Duration.between(
                            group.get(left).timestamp(),
                            group.get(right).timestamp()
                        ).compareTo(window) > 0
                    ) {
                        left++;
                    }

                    if (right - left + 1 >= threshold) {
                        List<SecurityEvent> selected =
                            new ArrayList<>(
                                group.subList(left, right + 1)
                            );

                        findings.add(Finding.create(
                            id(),
                            "Authentication failure burst",
                            Severity.MEDIUM,
                            selected,
                            "Repeated failed authentication attempts "
                                + "within the configured time window.",
                            0.90,
                            List.of(
                                "source=" + selected.get(0).sourceIp(),
                                "count=" + selected.size()
                            )
                        ));

                        break;
                    }
                }
            }

            return findings;
        }
    }

    static final class LateralMovementRule
        implements DetectionRule {

        private static final Set<String> REMOTE_TOOLS = Set.of(
            "psexec.exe",
            "wmic.exe",
            "winrs.exe",
            "ssh",
            "powershell.exe"
        );

        @Override
        public String id() {
            return "TH-004";
        }

        @Override
        public List<Finding> evaluate(List<SecurityEvent> events) {
            List<Finding> findings = new ArrayList<>();

            for (SecurityEvent event : events) {
                if (
                    event.type() != EventType.REMOTE_ACCESS &&
                    event.type() != EventType.PROCESS &&
                    event.type() != EventType.NETWORK
                ) {
                    continue;
                }

                List<String> indicators = new ArrayList<>();

                if (REMOTE_TOOLS.contains(event.process().toLowerCase())) {
                    indicators.add("remote_tool=" + event.process());
                }

                String command = event.commandLine().toLowerCase();

                if (
                    command.contains("invoke-command") ||
                    command.contains("enter-pssession") ||
                    command.contains("admin$") ||
                    command.contains("c$")
                ) {
                    indicators.add("remote_execution_pattern");
                }

                if (!event.destination().isBlank()) {
                    indicators.add("destination=" + event.destination());
                }

                if (!indicators.isEmpty()) {
                    findings.add(Finding.create(
                        id(),
                        "Potential lateral movement",
                        Severity.HIGH,
                        List.of(event),
                        "Remote execution or administrative access "
                            + "requires verification.",
                        0.78,
                        indicators
                    ));
                }
            }

            return findings;
        }
    }

    static final class RareEventRule implements DetectionRule {

        private final int threshold;

        RareEventRule(int threshold) {
            this.threshold = threshold;
        }

        @Override
        public String id() {
            return "TH-005";
        }

        @Override
        public List<Finding> evaluate(List<SecurityEvent> events) {
            Map<String, Long> counts = events.stream()
                .filter(e -> e.type() == EventType.PROCESS)
                .collect(Collectors.groupingBy(
                    e -> e.process().toLowerCase(),
                    Collectors.counting()
                ));

            return events.stream()
                .filter(e -> e.type() == EventType.PROCESS)
                .filter(e ->
                    counts.getOrDefault(
                        e.process().toLowerCase(),
                        0L
                    ) <= threshold
                )
                .map(e -> Finding.create(
                    id(),
                    "Rare process execution",
                    Severity.MEDIUM,
                    List.of(e),
                    "Process execution frequency is low in the "
                        + "observed dataset.",
                    0.55,
                    List.of(
                        "process=" + e.process(),
                        "frequency=" + counts.get(e.process().toLowerCase())
                    )
                ))
                .toList();
        }
    }

    static final class Repository {
        private final Map<String, SecurityEvent> events =
            new HashMap<>();

        public synchronized void ingest(SecurityEvent event) {
            Objects.requireNonNull(event);

            if (events.containsKey(event.id())) {
                throw new IllegalArgumentException(
                    "Duplicate event: " + event.id()
                );
            }

            events.put(event.id(), event);
        }

        public synchronized List<SecurityEvent> snapshot() {
            return events.values().stream()
                .sorted(
                    Comparator.comparing(SecurityEvent::timestamp)
                )
                .toList();
        }

        public synchronized int size() {
            return events.size();
        }
    }

    static final class HuntingService {

        private final List<DetectionRule> rules;
        private final Repository repository;

        HuntingService(
            Repository repository,
            List<DetectionRule> rules
        ) {
            this.repository = Objects.requireNonNull(repository);
            this.rules = List.copyOf(rules);

            if (this.rules.isEmpty()) {
                throw new IllegalArgumentException(
                    "At least one detection rule is required"
                );
            }
        }

        public List<Finding> execute() {
            List<SecurityEvent> snapshot = repository.snapshot();
            List<Finding> results = new ArrayList<>();

            for (DetectionRule rule : rules) {
                try {
                    results.addAll(rule.evaluate(snapshot));
                } catch (RuntimeException exception) {
                    System.err.println(
                        "Rule failure " + rule.id() + ": " +
                        exception.getMessage()
                    );
                }
            }

            results.sort(
                Comparator
                    .comparing(
                        Finding::severity,
                        Comparator.reverseOrder()
                    )
                    .thenComparing(
                        Finding::confidence,
                        Comparator.reverseOrder()
                    )
            );

            return List.copyOf(results);
        }
    }

    static void writeReport(
        List<Finding> findings,
        Path destination
    ) throws IOException {
        List<String> lines = new ArrayList<>();

        lines.add("ADVANCED THREAT HUNTING REPORT");
        lines.add("Generated: " + Instant.now());
        lines.add("Finding count: " + findings.size());
        lines.add("");

        for (Finding finding : findings) {
            lines.add(
                "[" + finding.severity() + "] " +
                finding.ruleId() + " - " + finding.title()
            );

            lines.add("Confidence: " + finding.confidence());
            lines.add("Explanation: " + finding.explanation());
            lines.add("Hosts: " + finding.affectedHosts());
            lines.add("Events: " + finding.eventIds());
            lines.add("Indicators: " + finding.indicators());
            lines.add("");
        }

        Path absolute = destination.toAbsolutePath();
        Path parent = absolute.getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }

        Path temporary = absolute.resolveSibling(
            absolute.getFileName() + ".tmp"
        );

        Files.write(
            temporary,
            lines,
            StandardCharsets.UTF_8
        );

        try {
            Files.move(
                temporary,
                absolute,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                java.nio.file.StandardCopyOption.ATOMIC_MOVE
            );
        } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
            Files.move(
                temporary,
                absolute,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING
            );
        }
    }

    static void runTests() {
        Repository repository = new Repository();

        SecurityEvent event = new SecurityEvent(
            "TEST-001",
            Instant.now(),
            "WS-01",
            "analyst",
            EventType.PROCESS,
            "powershell.exe",
            "winword.exe",
            "-EncodedCommand QUJD",
            "",
            "",
            true,
            false
        );

        repository.ingest(event);

        boolean rejected = false;

        try {
            repository.ingest(event);
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }

        if (!rejected) {
            throw new AssertionError("Duplicate ID test failed");
        }

        var rule = new LivingOffTheLandRule();

        if (rule.evaluate(repository.snapshot()).isEmpty()) {
            throw new AssertionError("Detection test failed");
        }

        System.out.println("All Java tests passed.");
    }

    static List<SecurityEvent> sampleEvents() {
        Instant now = Instant.now();

        List<SecurityEvent> events = new ArrayList<>();

        events.add(new SecurityEvent(
            "JAVA-001",
            now,
            "WS-101",
            "analyst",
            EventType.PROCESS,
            "powershell.exe",
            "winword.exe",
            "-EncodedCommand QUJD",
            "",
            "",
            true,
            false
        ));

        events.add(new SecurityEvent(
            "JAVA-002",
            now.minusSeconds(60),
            "SRV-01",
            "admin",
            EventType.SCHEDULED_TASK,
            "schtasks.exe",
            "cmd.exe",
            "schtasks /create /tn Maintenance",
            "",
            "",
            true,
            true
        ));

        events.add(new SecurityEvent(
            "JAVA-003",
            now.minusSeconds(90),
            "WS-201",
            "operator",
            EventType.REMOTE_ACCESS,
            "psexec.exe",
            "cmd.exe",
            "remote administration",
            "SRV-02",
            "192.0.2.20",
            true,
            true
        ));

        for (int i = 0; i < 6; i++) {
            events.add(new SecurityEvent(
                "JAVA-AUTH-" + i,
                now.minusSeconds(300 - i * 20),
                "VPN-01",
                "administrator",
                EventType.AUTHENTICATION,
                "",
                "",
                "",
                "",
                "198.51.100.25",
                false,
                false
            ));
        }

        return events;
    }

    public static void main(String[] args) {
        try {
            if (args.length > 0 && args[0].equals("--test")) {
                runTests();
                return;
            }

            Repository repository = new Repository();

            for (SecurityEvent event : sampleEvents()) {
                repository.ingest(event);
            }

            List<DetectionRule> rules = List.of(
                new LivingOffTheLandRule(),
                new PersistenceRule(),
                new AuthenticationRule(
                    5,
                    Duration.ofMinutes(10)
                ),
                new LateralMovementRule(),
                new RareEventRule(3)
            );

            HuntingService service = new HuntingService(
                repository,
                rules
            );

            List<Finding> findings = service.execute();

            writeReport(
                findings,
                Path.of("threat_hunt_report.txt")
            );

            System.out.println(
                "Events analyzed: " + repository.size()
            );

            System.out.println(
                "Findings generated: " + findings.size()
            );

            for (Finding finding : findings) {
                System.out.println(
                    "[" + finding.severity() + "] " +
                    finding.ruleId() + ": " + finding.title()
                );
            }

        } catch (IOException | RuntimeException exception) {
            System.err.println(
                "Hunting execution failed: " + exception.getMessage()
            );
            System.exit(1);
        }
    }
}
