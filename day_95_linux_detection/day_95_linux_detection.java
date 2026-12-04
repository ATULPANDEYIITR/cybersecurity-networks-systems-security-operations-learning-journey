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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Enterprise Linux Security Detection and Governance System.
 *
 * Java 17 implementation covering:
 * - Process anomaly detection
 * - SSH authentication monitoring
 * - Privilege escalation detection
 * - Persistence monitoring
 * - Security event correlation
 * - Investigation and resolution workflow
 */

public class LinuxSecurityDetection {

    // -----------------------------------------------------
    // Enumerations
    // -----------------------------------------------------

    enum Severity {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    enum Category {
        PROCESS,
        SSH,
        PRIVILEGE,
        PERSISTENCE
    }

    enum InvestigationState {
        NEW,
        INVESTIGATING,
        CONFIRMED,
        FALSE_POSITIVE,
        RESOLVED
    }

    // -----------------------------------------------------
    // Exceptions
    // -----------------------------------------------------

    static class SecurityException extends RuntimeException {

        SecurityException(String message) {
            super(message);
        }
    }

    // -----------------------------------------------------
    // Domain records
    // -----------------------------------------------------

    record SecurityEvent(
        String eventId,
        Instant timestamp,
        Category category,
        String username,
        String sourceIp,
        Integer processId,
        Map<String, String> attributes
    ) {

        SecurityEvent {

            Objects.requireNonNull(eventId);
            Objects.requireNonNull(timestamp);
            Objects.requireNonNull(category);
            Objects.requireNonNull(username);
            Objects.requireNonNull(attributes);

            if (!eventId.matches("[a-zA-Z0-9_-]{1,100}")) {
                throw new SecurityException("Invalid event ID");
            }

            if (!username.matches("[a-zA-Z0-9_.-]{1,64}")) {
                throw new SecurityException("Invalid username");
            }

            if (
                timestamp.isAfter(Instant.now().plusSeconds(60))
            ) {
                throw new SecurityException("Future event timestamp");
            }

            if (
                processId != null &&
                processId <= 0
            ) {
                throw new SecurityException("Invalid process ID");
            }

            if (
                sourceIp != null &&
                !sourceIp.isBlank() &&
                !validIPv4(sourceIp)
            ) {
                throw new SecurityException("Invalid source IPv4 address");
            }

            attributes = Map.copyOf(attributes);
        }
    }

    record Detection(
        String id,
        String ruleId,
        String title,
        String description,
        Severity severity,
        List<String> evidence,
        Instant timestamp
    ) {

        Detection {

            Objects.requireNonNull(id);
            Objects.requireNonNull(ruleId);
            Objects.requireNonNull(severity);

            evidence = List.copyOf(evidence);
        }

        static Detection create(
            String ruleId,
            String title,
            String description,
            Severity severity,
            List<String> evidence
        ) {

            return new Detection(
                UUID.randomUUID().toString(),
                ruleId,
                title,
                description,
                severity,
                evidence,
                Instant.now()
            );
        }
    }

    record DetectionPolicy(
        int failedSSHThreshold,
        Duration sshWindow,
        int maximumEvents,
        Set<String> suspiciousProcessNames,
        List<String> sensitiveCommands,
        List<String> persistenceDirectories
    ) {

        DetectionPolicy {

            if (
                failedSSHThreshold < 1 ||
                sshWindow.isNegative() ||
                sshWindow.isZero() ||
                maximumEvents < 1
            ) {
                throw new SecurityException("Invalid detection policy");
            }

            suspiciousProcessNames = Set.copyOf(
                suspiciousProcessNames
            );

            sensitiveCommands = List.copyOf(sensitiveCommands);
            persistenceDirectories = List.copyOf(
                persistenceDirectories
            );
        }

        static DetectionPolicy standard() {

            return new DetectionPolicy(
                5,
                Duration.ofMinutes(10),
                100000,
                Set.of(
                    "xmrig",
                    "kinsing",
                    "kdevtmpfsi",
                    "cryptominer",
                    "reverse-shell",
                    "reverse_shell"
                ),
                List.of(
                    "chmod u+s",
                    "chmod 4755",
                    "setcap",
                    "usermod -aG sudo",
                    "usermod -aG wheel",
                    "visudo"
                ),
                List.of(
                    "/etc/systemd/system",
                    "/etc/cron.d",
                    "/etc/cron.daily",
                    "/etc/cron.hourly",
                    "/etc/cron.weekly"
                )
            );
        }
    }

    // -----------------------------------------------------
    // Validation
    // -----------------------------------------------------

    private static boolean validIPv4(String ip) {

        String[] parts = ip.split("\\.", -1);

        if (parts.length != 4) {
            return false;
        }

        for (String part : parts) {

            if (
                part.isEmpty() ||
                part.length() > 3 ||
                !part.matches("\\d+")
            ) {
                return false;
            }

            try {
                int value = Integer.parseInt(part);

                if (value > 255) {
                    return false;
                }
            } catch (NumberFormatException error) {
                return false;
            }
        }

        return true;
    }

    // -----------------------------------------------------
    // Process detection service
    // -----------------------------------------------------

    interface DetectionRule {
        List<Detection> evaluate(SecurityEvent event);
    }

    static class ProcessDetectionService implements DetectionRule {

        private final DetectionPolicy policy;

        private static final List<Pattern> COMMAND_PATTERNS = List.of(
            Pattern.compile("/tmp/[^\\s]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("/dev/shm/[^\\s]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("curl\\s+[^|]+\\|\\s*(sh|bash)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("wget\\s+[^|]+\\|\\s*(sh|bash)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\bnc\\s+-[el]", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\bncat\\s+--exec", Pattern.CASE_INSENSITIVE)
        );

        ProcessDetectionService(DetectionPolicy policy) {
            this.policy = policy;
        }

        @Override
        public List<Detection> evaluate(SecurityEvent event) {

            if (event.category() != Category.PROCESS) {
                return List.of();
            }

            String name = event.attributes()
                .getOrDefault("name", "")
                .toLowerCase();

            String command = event.attributes()
                .getOrDefault("command", "");

            List<String> evidence = new ArrayList<>();

            if (policy.suspiciousProcessNames().contains(name)) {
                evidence.add("Known suspicious process: " + name);
            }

            for (Pattern pattern : COMMAND_PATTERNS) {

                if (pattern.matcher(command).find()) {
                    evidence.add(
                        "Suspicious command pattern: " + pattern.pattern()
                    );
                }
            }

            List<Detection> results = new ArrayList<>();

            if (!evidence.isEmpty()) {

                results.add(Detection.create(
                    "PROC-001",
                    "Suspicious process execution",
                    "Process identity or command matches suspicious indicators",
                    Severity.HIGH,
                    evidence
                ));
            }

            if (Boolean.parseBoolean(
                event.attributes().getOrDefault(
                    "writable_location", "false"
                )
            )) {

                results.add(Detection.create(
                    "PROC-002",
                    "Writable-directory execution",
                    "Process executes from a writable location",
                    Severity.MEDIUM,
                    List.of(
                        event.attributes().getOrDefault(
                            "executable", "unknown"
                        )
                    )
                ));
            }

            if (Boolean.parseBoolean(
                event.attributes().getOrDefault(
                    "deleted_executable", "false"
                )
            )) {

                results.add(Detection.create(
                    "PROC-003",
                    "Deleted executable remains active",
                    "Running process references a deleted executable",
                    Severity.HIGH,
                    List.of("PID: " + event.processId())
                ));
            }

            return results;
        }
    }

    // -----------------------------------------------------
    // SSH detection service
    // -----------------------------------------------------

    static class SSHDetectionService implements DetectionRule {

        private final DetectionPolicy policy;

        private final Map<String, List<SecurityEvent>> attempts =
            new ConcurrentHashMap<>();

        SSHDetectionService(DetectionPolicy policy) {
            this.policy = policy;
        }

        @Override
        public List<Detection> evaluate(SecurityEvent event) {

            if (event.category() != Category.SSH) {
                return List.of();
            }

            String source = event.sourceIp() == null ||
                event.sourceIp().isBlank()
                ? event.username()
                : event.sourceIp();

            List<SecurityEvent> records = attempts.computeIfAbsent(
                source,
                ignored -> new CopyOnWriteArrayList<>()
            );

            synchronized (records) {

                records.add(event);

                Instant cutoff = event.timestamp().minus(
                    policy.sshWindow()
                );

                records.removeIf(
                    item -> item.timestamp().isBefore(cutoff)
                );

                List<SecurityEvent> failures = records.stream()
                    .filter(item ->
                        "failed".equals(
                            item.attributes().get("result")
                        )
                    )
                    .toList();

                List<SecurityEvent> successes = records.stream()
                    .filter(item ->
                        "success".equals(
                            item.attributes().get("result")
                        )
                    )
                    .toList();

                List<Detection> results = new ArrayList<>();

                if (failures.size() >= policy.failedSSHThreshold()) {

                    results.add(Detection.create(
                        "SSH-001",
                        "Possible SSH brute-force activity",
                        "Repeated failed SSH authentication from " + source,
                        Severity.HIGH,
                        List.of(
                            "Source: " + source,
                            "Attempts: " + failures.size(),
                            "Window: " + policy.sshWindow()
                        )
                    ));
                }

                if (successes.size() >= 3) {

                    results.add(Detection.create(
                        "SSH-002",
                        "Repeated successful SSH sessions",
                        "Multiple successful SSH authentications observed",
                        Severity.MEDIUM,
                        List.of(
                            "Source: " + source,
                            "Successful sessions: " + successes.size()
                        )
                    ));
                }

                return results;
            }
        }

        void cleanup(Instant cutoff) {

            attempts.values().forEach(records -> {
                synchronized (records) {
                    records.removeIf(
                        event -> event.timestamp().isBefore(cutoff)
                    );
                }
            });

            attempts.entrySet().removeIf(
                entry -> entry.getValue().isEmpty()
            );
        }
    }

    // -----------------------------------------------------
    // Privilege detection service
    // -----------------------------------------------------

    static class PrivilegeDetectionService implements DetectionRule {

        private final DetectionPolicy policy;

        PrivilegeDetectionService(DetectionPolicy policy) {
            this.policy = policy;
        }

        @Override
        public List<Detection> evaluate(SecurityEvent event) {

            if (event.category() != Category.PRIVILEGE) {
                return List.of();
            }

            String command = event.attributes()
                .getOrDefault("command", "")
                .toLowerCase();

            List<String> evidence = policy.sensitiveCommands()
                .stream()
                .filter(command::contains)
                .map(item -> "Sensitive operation: " + item)
                .collect(Collectors.toCollection(ArrayList::new));

            String original = event.attributes().get("original_uid");
            String effective = event.attributes().get("effective_uid");

            if (original != null && effective != null) {

                try {

                    if (
                        Integer.parseInt(original) != 0 &&
                        Integer.parseInt(effective) == 0
                    ) {
                        evidence.add(
                            "Unexpected transition to effective UID 0"
                        );
                    }

                } catch (NumberFormatException error) {
                    throw new SecurityException(
                        "Invalid UID information"
                    );
                }
            }

            if (evidence.isEmpty()) {
                return List.of();
            }

            return List.of(Detection.create(
                "PRIV-001",
                "Suspicious privilege modification",
                "Sensitive privilege operation detected",
                Severity.CRITICAL,
                evidence
            ));
        }
    }

    // -----------------------------------------------------
    // Persistence detection service
    // -----------------------------------------------------

    static class PersistenceDetectionService implements DetectionRule {

        private final DetectionPolicy policy;

        PersistenceDetectionService(DetectionPolicy policy) {
            this.policy = policy;
        }

        @Override
        public List<Detection> evaluate(SecurityEvent event) {

            if (event.category() != Category.PERSISTENCE) {
                return List.of();
            }

            String filePath = event.attributes().get("file_path");

            if (filePath == null || !filePath.startsWith("/")) {
                throw new SecurityException(
                    "Persistence path must be absolute"
                );
            }

            if (
                java.util.Arrays.asList(filePath.split("/"))
                    .contains("..")
            ) {
                throw new SecurityException("Path traversal rejected");
            }

            boolean modified = Boolean.parseBoolean(
                event.attributes().getOrDefault("modified", "false")
            );

            if (!modified) {
                return List.of();
            }

            boolean monitored = policy.persistenceDirectories()
                .stream()
                .anyMatch(directory ->
                    filePath.equals(directory) ||
                    filePath.startsWith(directory + "/")
                );

            if (!monitored) {
                return List.of();
            }

            boolean unexpectedOwner = Boolean.parseBoolean(
                event.attributes().getOrDefault(
                    "unexpected_owner", "false"
                )
            );

            return List.of(Detection.create(
                "PERSIST-001",
                "Persistence configuration modified",
                "Monitored startup configuration has changed",
                unexpectedOwner ? Severity.HIGH : Severity.MEDIUM,
                List.of(
                    "Modified file: " + filePath,
                    "Unexpected owner: " + unexpectedOwner
                )
            ));
        }
    }

    // -----------------------------------------------------
    // Investigation workflow
    // -----------------------------------------------------

    static class Investigation {

        private final Detection detection;

        private InvestigationState state = InvestigationState.NEW;

        private final List<String> auditTrail = new ArrayList<>();

        Investigation(Detection detection) {
            this.detection = detection;
            auditTrail.add("Created at " + Instant.now());
        }

        synchronized void begin() {

            if (state != InvestigationState.NEW) {
                throw new SecurityException(
                    "Investigation cannot start from current state"
                );
            }

            state = InvestigationState.INVESTIGATING;
            auditTrail.add("Investigation started at " + Instant.now());
        }

        synchronized void resolve(InvestigationState result) {

            if (state != InvestigationState.INVESTIGATING) {
                throw new SecurityException(
                    "Only active investigations can be resolved"
                );
            }

            if (
                result != InvestigationState.CONFIRMED &&
                result != InvestigationState.FALSE_POSITIVE &&
                result != InvestigationState.RESOLVED
            ) {
                throw new SecurityException(
                    "Invalid investigation resolution"
                );
            }

            state = result;

            auditTrail.add(
                "Resolved as " + result + " at " + Instant.now()
            );
        }

        InvestigationState state() {
            return state;
        }

        Detection detection() {
            return detection;
        }

        List<String> auditTrail() {
            return List.copyOf(auditTrail);
        }
    }

    // -----------------------------------------------------
    // Enterprise monitoring service
    // -----------------------------------------------------

    static class SecurityMonitoringService {

        private final DetectionPolicy policy;

        private final List<SecurityEvent> events =
            new CopyOnWriteArrayList<>();

        private final List<Detection> detections =
            new CopyOnWriteArrayList<>();

        private final Set<String> eventIds =
            ConcurrentHashMap.newKeySet();

        private final List<DetectionRule> rules;

        SecurityMonitoringService(DetectionPolicy policy) {

            this.policy = policy;

            this.rules = List.of(
                new ProcessDetectionService(policy),
                new SSHDetectionService(policy),
                new PrivilegeDetectionService(policy),
                new PersistenceDetectionService(policy)
            );
        }

        void ingest(SecurityEvent event) {

            Objects.requireNonNull(event);

            if (!eventIds.add(event.eventId())) {
                throw new SecurityException("Duplicate event ID");
            }

            if (events.size() >= policy.maximumEvents()) {
                eventIds.remove(event.eventId());
                throw new SecurityException("Event capacity exceeded");
            }

            try {

                List<Detection> generated = rules.stream()
                    .map(rule -> rule.evaluate(event))
                    .flatMap(List::stream)
                    .toList();

                events.add(event);
                detections.addAll(generated);

            } catch (RuntimeException error) {

                eventIds.remove(event.eventId());
                throw error;
            }
        }

        List<Detection> getDetections() {

            return detections.stream()
                .sorted(
                    Comparator.comparing(
                        Detection::severity
                    ).reversed()
                )
                .toList();
        }

        Map<Severity, Long> severityReport() {

            return detections.stream()
                .collect(Collectors.groupingBy(
                    Detection::severity,
                    Collectors.counting()
                ));
        }

        List<Investigation> createInvestigations() {

            return getDetections().stream()
                .map(Investigation::new)
                .toList();
        }

        void printReport() {

            System.out.println(
                "\n===== LINUX SECURITY ENTERPRISE REPORT ====="
            );

            System.out.println("Events processed: " + events.size());

            System.out.println(
                "Detections generated: " + detections.size()
            );

            for (Detection detection : getDetections()) {

                System.out.println("\nRule: " + detection.ruleId());
                System.out.println("Title: " + detection.title());
                System.out.println("Severity: " + detection.severity());

                System.out.println("Evidence:");

                detection.evidence().forEach(
                    item -> System.out.println("  - " + item)
                );
            }

            System.out.println("\nSeverity distribution:");

            severityReport().forEach(
                (severity, count) ->
                    System.out.println(severity + ": " + count)
            );
        }
    }

    // -----------------------------------------------------
    // Event construction
    // -----------------------------------------------------

    static SecurityEvent event(
        String id,
        Category category,
        String username,
        String ip,
        Integer pid,
        Map<String, String> attributes
    ) {

        return new SecurityEvent(
            id,
            Instant.now(),
            category,
            username,
            ip,
            pid,
            attributes
        );
    }

    // -----------------------------------------------------
    // Tests
    // -----------------------------------------------------

    static void runTests() {

        DetectionPolicy policy = DetectionPolicy.standard();

        SecurityMonitoringService service =
            new SecurityMonitoringService(policy);

        service.ingest(event(
            "P-001",
            Category.PROCESS,
            "root",
            null,
            4100,
            Map.of(
                "name", "xmrig",
                "command", "/tmp/xmrig --config config.json",
                "writable_location", "true"
            )
        ));

        for (int index = 0; index < 7; index++) {

            service.ingest(event(
                "SSH-" + index,
                Category.SSH,
                "admin",
                "203.0.113.45",
                null,
                Map.of("result", "failed")
            ));
        }

        service.ingest(event(
            "PRIV-001",
            Category.PRIVILEGE,
            "developer",
            null,
            null,
            Map.of(
                "command", "chmod u+s /usr/local/bin/application",
                "original_uid", "1000",
                "effective_uid", "0"
            )
        ));

        service.ingest(event(
            "PERSIST-001",
            Category.PERSISTENCE,
            "root",
            null,
            null,
            Map.of(
                "file_path", "/etc/cron.d/unknown-job",
                "modified", "true",
                "unexpected_owner", "true"
            )
        ));

        List<Detection> results = service.getDetections();

        if (results.size() < 4) {
            throw new SecurityException("Detection test failed");
        }

        Set<String> ruleIds = results.stream()
            .map(Detection::ruleId)
            .collect(Collectors.toSet());

        for (String required : List.of(
            "PROC-001",
            "SSH-001",
            "PRIV-001",
            "PERSIST-001"
        )) {
            if (!ruleIds.contains(required)) {
                throw new SecurityException(
                    "Missing detection: " + required
                );
            }
        }

        Investigation investigation =
            service.createInvestigations().get(0);

        investigation.begin();

        investigation.resolve(
            InvestigationState.CONFIRMED
        );

        if (
            investigation.state() !=
            InvestigationState.CONFIRMED
        ) {
            throw new SecurityException(
                "Investigation state transition failed"
            );
        }

        System.out.println("All Java 17 tests passed.");
    }

    // -----------------------------------------------------
    // Main
    // -----------------------------------------------------

    public static void main(String[] args) {

        try {

            if (
                args.length > 0 &&
                args[0].equalsIgnoreCase("test")
            ) {
                runTests();
                return;
            }

            DetectionPolicy policy = DetectionPolicy.standard();

            SecurityMonitoringService service =
                new SecurityMonitoringService(policy);

            service.ingest(event(
                "PROC-001",
                Category.PROCESS,
                "root",
                null,
                4100,
                Map.of(
                    "name", "xmrig",
                    "command", "/tmp/xmrig --config config.json",
                    "writable_location", "true",
                    "deleted_executable", "false"
                )
            ));

            for (int index = 0; index < 7; index++) {

                service.ingest(event(
                    "SSH-" + index,
                    Category.SSH,
                    "admin",
                    "203.0.113.45",
                    null,
                    Map.of("result", "failed")
                ));
            }

            service.ingest(event(
                "PRIV-001",
                Category.PRIVILEGE,
                "developer",
                null,
                null,
                Map.of(
                    "command", "chmod u+s /usr/local/bin/application",
                    "original_uid", "1000",
                    "effective_uid", "0"
                )
            ));

            service.ingest(event(
                "PERSIST-001",
                Category.PERSISTENCE,
                "root",
                null,
                null,
                Map.of(
                    "file_path", "/etc/cron.d/unknown-job",
                    "modified", "true",
                    "unexpected_owner", "true"
                )
            ));

            service.printReport();

        } catch (SecurityException error) {

            System.err.println(
                "Monitoring failure: " + error.getMessage()
            );

            System.exit(1);
        }
    }
}
