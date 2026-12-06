import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalDouble;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Collectors;

/*
 * Enterprise Network IDS/IPS Management System.
 *
 * Java 17
 * No external dependencies.
 *
 * Architectural components:
 * - Domain records
 * - Sensor authorization service
 * - Versioned rule registry
 * - Signature detection service
 * - Anomaly detection service
 * - IPS response controller
 * - Alert correlation
 * - Monitoring and audit reporting
 */

public class NetworkSecuritySystem {

    enum Severity {
        LOW, MEDIUM, HIGH, CRITICAL
    }

    enum DetectionType {
        SIGNATURE, ANOMALY
    }

    enum Action {
        LOG, ALERT, BLOCK
    }

    enum SensorState {
        ACTIVE, DISABLED
    }

    enum Protocol {
        TCP, UDP, ICMP
    }

    record NetworkEvent(
        String sourceIP,
        String destinationIP,
        int sourcePort,
        int destinationPort,
        Protocol protocol,
        String payload,
        long bytes,
        Instant timestamp,
        String sensorID
    ) {
        NetworkEvent {
            Objects.requireNonNull(sourceIP);
            Objects.requireNonNull(destinationIP);
            Objects.requireNonNull(protocol);
            Objects.requireNonNull(payload);
            Objects.requireNonNull(timestamp);
            Objects.requireNonNull(sensorID);

            if (!validIPv4(sourceIP) || !validIPv4(destinationIP)) {
                throw new IllegalArgumentException("Invalid IPv4 address");
            }

            if (sourcePort < 0 || sourcePort > 65535 ||
                destinationPort < 0 || destinationPort > 65535) {
                throw new IllegalArgumentException("Invalid network port");
            }

            if (bytes < 0 || payload.length() > 65536) {
                throw new IllegalArgumentException("Invalid event size");
            }

            if (timestamp.isAfter(Instant.now().plusSeconds(60))) {
                throw new IllegalArgumentException("Future event timestamp");
            }
        }
    }

    record Sensor(
        String id,
        String name,
        String networkPrefix,
        SensorState state
    ) {
        Sensor {
            Objects.requireNonNull(id);
            Objects.requireNonNull(name);
            Objects.requireNonNull(networkPrefix);
            Objects.requireNonNull(state);

            if (id.isBlank() || name.isBlank()) {
                throw new IllegalArgumentException("Invalid sensor identity");
            }
        }

        boolean contains(String ip) {
            return ip.startsWith(networkPrefix);
        }
    }

    record DetectionRule(
        String id,
        String name,
        String expression,
        Severity severity,
        Action action,
        boolean enabled,
        Pattern compiled
    ) {
        static DetectionRule create(
            String id,
            String name,
            String expression,
            Severity severity,
            Action action
        ) {
            if (id == null || id.isBlank() ||
                name == null || name.isBlank() ||
                expression == null || expression.isBlank()) {
                throw new IllegalArgumentException("Incomplete rule");
            }

            if (expression.length() > 500) {
                throw new IllegalArgumentException("Rule expression too long");
            }

            try {
                Pattern pattern = Pattern.compile(
                    expression,
                    Pattern.CASE_INSENSITIVE
                );

                return new DetectionRule(
                    id, name, expression, severity, action,
                    true, pattern
                );
            } catch (PatternSyntaxException exception) {
                throw new IllegalArgumentException(
                    "Invalid detection expression", exception
                );
            }
        }

        DetectionRule withEnabled(boolean value) {
            return new DetectionRule(
                id, name, expression, severity,
                action, value, compiled
            );
        }
    }

    record Finding(
        String ruleID,
        String name,
        DetectionType type,
        Severity severity,
        Action action,
        String description
    ) {}

    record SecurityAlert(
        UUID id,
        UUID eventID,
        String sourceIP,
        String destinationIP,
        String sensorID,
        String ruleID,
        DetectionType detectionType,
        Severity severity,
        Action action,
        String description,
        Instant timestamp,
        boolean blocked,
        int correlationCount
    ) {
        SecurityAlert withResponse(boolean wasBlocked, int count) {
            return new SecurityAlert(
                id, eventID, sourceIP, destinationIP, sensorID,
                ruleID, detectionType, severity, action,
                description, timestamp, wasBlocked, count
            );
        }
    }

    static class SecurityException extends RuntimeException {
        SecurityException(String message) {
            super(message);
        }
    }

    static class SensorService {
        private final Map<String, Sensor> sensors = new HashMap<>();
        private final Map<String, Long> eventCounts = new HashMap<>();

        void register(Sensor sensor) {
            if (sensors.putIfAbsent(sensor.id(), sensor) != null) {
                throw new SecurityException("Duplicate sensor");
            }

            eventCounts.put(sensor.id(), 0L);
        }

        Sensor authorize(NetworkEvent event) {
            Sensor sensor = sensors.get(event.sensorID());

            if (sensor == null || sensor.state() != SensorState.ACTIVE) {
                throw new SecurityException("Sensor is unavailable");
            }

            if (!sensor.contains(event.sourceIP())) {
                throw new SecurityException("Unauthorized network source");
            }

            eventCounts.merge(sensor.id(), 1L, Long::sum);
            return sensor;
        }

        Map<String, Long> metrics() {
            return Map.copyOf(eventCounts);
        }
    }

    static class RuleService {
        private final Map<String, DetectionRule> rules = new HashMap<>();
        private long version = 0;

        void add(DetectionRule rule) {
            if (rules.putIfAbsent(rule.id(), rule) != null) {
                throw new SecurityException("Duplicate detection rule");
            }

            version++;
        }

        void setEnabled(String id, boolean enabled) {
            DetectionRule current = rules.get(id);

            if (current == null) {
                throw new SecurityException("Rule not found");
            }

            rules.put(id, current.withEnabled(enabled));
            version++;
        }

        void remove(String id) {
            if (rules.remove(id) == null) {
                throw new SecurityException("Rule not found");
            }

            version++;
        }

        List<DetectionRule> activeRules() {
            return rules.values().stream()
                .filter(DetectionRule::enabled)
                .sorted(Comparator.comparing(DetectionRule::id))
                .toList();
        }

        long version() {
            return version;
        }
    }

    static class SignatureService {
        List<Finding> inspect(
            NetworkEvent event,
            List<DetectionRule> rules
        ) {
            List<Finding> findings = new ArrayList<>();

            for (DetectionRule rule : rules) {
                if (rule.compiled().matcher(event.payload()).find()) {
                    findings.add(new Finding(
                        rule.id(),
                        rule.name(),
                        DetectionType.SIGNATURE,
                        rule.severity(),
                        rule.action(),
                        "Signature matched: " + rule.name()
                    ));
                }
            }

            return findings;
        }
    }

    static class AnomalyService {
        private final int windowSize;
        private final int minimumSamples;
        private final double threshold;

        private final Map<String, Deque<Double>> history = new HashMap<>();

        AnomalyService(int windowSize, int minimumSamples, double threshold) {
            if (minimumSamples < 2 ||
                windowSize < minimumSamples ||
                threshold <= 0) {
                throw new IllegalArgumentException(
                    "Invalid anomaly configuration"
                );
            }

            this.windowSize = windowSize;
            this.minimumSamples = minimumSamples;
            this.threshold = threshold;
        }

        OptionalDouble inspect(NetworkEvent event) {
            String key = event.sensorID() + ":" + event.sourceIP();

            Deque<Double> samples = history.computeIfAbsent(
                key, ignored -> new ArrayDeque<>()
            );

            OptionalDouble score = OptionalDouble.empty();

            if (samples.size() >= minimumSamples) {
                double mean = samples.stream()
                    .mapToDouble(Double::doubleValue)
                    .average()
                    .orElse(0);

                double variance = samples.stream()
                    .mapToDouble(value -> Math.pow(value - mean, 2))
                    .average()
                    .orElse(0);

                double deviation = Math.sqrt(variance);

                if (deviation > 0) {
                    double z = (event.bytes() - mean) / deviation;

                    if (z > threshold) {
                        score = OptionalDouble.of(z);
                    }
                } else if (event.bytes() > mean) {
                    score = OptionalDouble.of(Double.POSITIVE_INFINITY);
                }
            }

            samples.addLast((double) event.bytes());

            if (samples.size() > windowSize) {
                samples.removeFirst();
            }

            return score;
        }
    }

    static class IPSService {
        private final Set<String> blockedAddresses = new HashSet<>();

        boolean apply(SecurityAlert alert) {
            if (alert.action() != Action.BLOCK) {
                return false;
            }

            return blockedAddresses.add(alert.sourceIP()) ||
                blockedAddresses.contains(alert.sourceIP());
        }

        boolean isBlocked(String ip) {
            return blockedAddresses.contains(ip);
        }

        Set<String> blockedAddresses() {
            return Set.copyOf(blockedAddresses);
        }
    }

    static class CorrelationService {
        private record CorrelationKey(String sourceIP, String ruleID) {}

        private record Occurrence(Instant timestamp, int count) {}

        private final Map<CorrelationKey, Occurrence> occurrences =
            new HashMap<>();

        private final long windowSeconds;

        CorrelationService(long windowSeconds) {
            this.windowSeconds = windowSeconds;
        }

        int record(SecurityAlert alert) {
            CorrelationKey key = new CorrelationKey(
                alert.sourceIP(), alert.ruleID()
            );

            Occurrence previous = occurrences.get(key);

            if (previous != null &&
                !alert.timestamp().isAfter(
                    previous.timestamp().plusSeconds(windowSeconds)
                )) {
                int count = previous.count() + 1;

                occurrences.put(
                    key,
                    new Occurrence(alert.timestamp(), count)
                );

                return count;
            }

            occurrences.put(
                key,
                new Occurrence(alert.timestamp(), 1)
            );

            return 1;
        }
    }

    static class MonitoringService {
        private final SensorService sensors = new SensorService();
        private final RuleService rules = new RuleService();
        private final SignatureService signatures = new SignatureService();
        private final AnomalyService anomalies =
            new AnomalyService(50, 10, 3.0);
        private final IPSService ips = new IPSService();
        private final CorrelationService correlations =
            new CorrelationService(60);

        private final List<SecurityAlert> alerts = new ArrayList<>();
        private long processedEvents = 0;

        MonitoringService() {}

        SensorService sensors() {
            return sensors;
        }

        RuleService rules() {
            return rules;
        }

        List<SecurityAlert> process(NetworkEvent event) {
            Objects.requireNonNull(event);

            if (ips.isBlocked(event.sourceIP())) {
                throw new SecurityException("Source is blocked");
            }

            sensors.authorize(event);
            processedEvents++;

            List<Finding> findings = new ArrayList<>(
                signatures.inspect(event, rules.activeRules())
            );

            OptionalDouble anomaly = anomalies.inspect(event);

            if (anomaly.isPresent()) {
                findings.add(new Finding(
                    "ANOMALY-001",
                    "Traffic Volume Anomaly",
                    DetectionType.ANOMALY,
                    Severity.HIGH,
                    Action.ALERT,
                    "Statistical anomaly score: " +
                        anomaly.getAsDouble()
                ));
            }

            List<SecurityAlert> generated = new ArrayList<>();

            for (Finding finding : findings) {
                SecurityAlert alert = new SecurityAlert(
                    UUID.randomUUID(),
                    UUID.randomUUID(),
                    event.sourceIP(),
                    event.destinationIP(),
                    event.sensorID(),
                    finding.ruleID(),
                    finding.type(),
                    finding.severity(),
                    finding.action(),
                    finding.description(),
                    Instant.now(),
                    false,
                    1
                );

                int count = correlations.record(alert);
                boolean blocked = ips.apply(alert);

                SecurityAlert completed =
                    alert.withResponse(blocked, count);

                alerts.add(completed);
                generated.add(completed);
            }

            return List.copyOf(generated);
        }

        void report() {
            Map<Severity, Long> severityCounts =
                alerts.stream().collect(
                    Collectors.groupingBy(
                        SecurityAlert::severity,
                        () -> new EnumMap<>(Severity.class),
                        Collectors.counting()
                    )
                );

            System.out.println("\nENTERPRISE SECURITY REPORT");
            System.out.println("Processed events: " + processedEvents);
            System.out.println("Total alerts: " + alerts.size());
            System.out.println("Rule version: " + rules.version());

            severityCounts.forEach((severity, count) ->
                System.out.println(severity + ": " + count)
            );

            System.out.println("Blocked addresses: " +
                ips.blockedAddresses());

            System.out.println("Sensor metrics: " + sensors.metrics());
        }

        List<SecurityAlert> alerts() {
            return List.copyOf(alerts);
        }
    }

    private static boolean validIPv4(String ip) {
        String[] parts = ip.split("\\.", -1);

        if (parts.length != 4) return false;

        for (String part : parts) {
            if (!part.matches("\\d{1,3}")) return false;

            int value = Integer.parseInt(part);

            if (value > 255) return false;

            if (part.length() > 1 && part.startsWith("0")) {
                return false;
            }
        }

        return true;
    }

    public static void main(String[] args) {
        try {
            MonitoringService system = new MonitoringService();

            system.sensors().register(new Sensor(
                "sensor-001",
                "Corporate Application Sensor",
                "10.0.0.",
                SensorState.ACTIVE
            ));

            system.rules().add(DetectionRule.create(
                "SIG-001",
                "SQL Injection",
                "union\\s+select|or\\s+1\\s*=\\s*1",
                Severity.CRITICAL,
                Action.BLOCK
            ));

            system.rules().add(DetectionRule.create(
                "SIG-002",
                "Directory Traversal",
                "\\.\\./",
                Severity.HIGH,
                Action.ALERT
            ));

            system.rules().add(DetectionRule.create(
                "SIG-003",
                "Command Injection",
                ";\\s*(cat|wget|curl)",
                Severity.HIGH,
                Action.ALERT
            ));

            for (long bytes : new long[] {
                500, 510, 490, 505, 515,
                495, 520, 500, 510, 505
            }) {
                system.process(new NetworkEvent(
                    "10.0.0.10",
                    "10.0.0.20",
                    50000,
                    443,
                    Protocol.TCP,
                    "GET /health HTTP/1.1",
                    bytes,
                    Instant.now(),
                    "sensor-001"
                ));
            }

            List<SecurityAlert> detected = system.process(
                new NetworkEvent(
                    "10.0.0.30",
                    "10.0.0.20",
                    52000,
                    443,
                    Protocol.TCP,
                    "' OR 1=1 UNION SELECT password",
                    800,
                    Instant.now(),
                    "sensor-001"
                )
            );

            for (SecurityAlert alert : detected) {
                System.out.println(
                    "ALERT " + alert.severity() +
                    " | " + alert.description() +
                    " | blocked=" + alert.blocked()
                );
            }

            // Rule lifecycle management.
            system.rules().setEnabled("SIG-002", false);

            // The source was blocked by the critical signature.
            try {
                system.process(new NetworkEvent(
                    "10.0.0.30",
                    "10.0.0.20",
                    52000,
                    443,
                    Protocol.TCP,
                    "normal request",
                    100,
                    Instant.now(),
                    "sensor-001"
                ));

                throw new IllegalStateException(
                    "Blocked source was accepted"
                );
            } catch (SecurityException expected) {
                System.out.println("IPS enforcement validated.");
            }

            // Sensor authorization failure.
            try {
                system.process(new NetworkEvent(
                    "192.168.1.10",
                    "10.0.0.20",
                    50000,
                    443,
                    Protocol.TCP,
                    "normal request",
                    100,
                    Instant.now(),
                    "sensor-001"
                ));

                throw new IllegalStateException(
                    "Unauthorized network was accepted"
                );
            } catch (SecurityException expected) {
                System.out.println("Sensor authorization validated.");
            }

            system.report();

        } catch (RuntimeException exception) {
            System.err.println(
                "Monitoring system failure: " + exception.getMessage()
            );

            System.exit(1);
        }
    }
}
