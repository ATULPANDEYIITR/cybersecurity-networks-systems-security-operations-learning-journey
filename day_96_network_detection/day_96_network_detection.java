import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Enterprise Network Detection and Monitoring System.
 *
 * Java 17, no third-party dependencies.
 */
public class NetworkDetectionEnterprise {

    enum Protocol {
        TCP, UDP, ICMP, DNS, HTTP, HTTPS, SSH, OTHER
    }

    enum DetectionType {
        PORT_SCAN,
        HOST_SCAN,
        BEACONING,
        DNS_ANOMALY,
        UNUSUAL_PROTOCOL,
        SUSPICIOUS_CONNECTION
    }

    enum Severity {
        LOW, MEDIUM, HIGH, CRITICAL
    }

    enum EventStatus {
        ACCEPTED, REJECTED
    }

    static class NetworkDetectionException extends RuntimeException {
        NetworkDetectionException(String message) {
            super(message);
        }
    }

    record NetworkEvent(
        Instant timestamp,
        String sourceIP,
        String destinationIP,
        int sourcePort,
        int destinationPort,
        Protocol protocol,
        long bytesSent,
        long bytesReceived,
        String dnsQuery,
        boolean connectionAllowed
    ) {
        NetworkEvent {
            Objects.requireNonNull(timestamp, "Timestamp required");
            Objects.requireNonNull(sourceIP, "Source IP required");
            Objects.requireNonNull(destinationIP, "Destination IP required");
            Objects.requireNonNull(protocol, "Protocol required");

            if (!isValidIP(sourceIP) || !isValidIP(destinationIP)) {
                throw new NetworkDetectionException("Invalid IP address.");
            }

            if (sourcePort < 1 || sourcePort > 65535 ||
                destinationPort < 1 || destinationPort > 65535) {
                throw new NetworkDetectionException("Invalid network port.");
            }

            if (bytesSent < 0 || bytesReceived < 0) {
                throw new NetworkDetectionException("Negative traffic volume.");
            }

            if (dnsQuery != null && dnsQuery.length() > 253) {
                throw new NetworkDetectionException("DNS query too long.");
            }
        }

        private static boolean isValidIP(String value) {
            if (value.contains(":")) {
                return value.matches("[0-9a-fA-F:]+");
            }

            if (!Pattern.matches(
                "(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\\.){3}"
                + "(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])",
                value
            )) {
                return false;
            }

            return true;
        }
    }

    record DetectionPolicy(
        int portScanThreshold,
        int hostScanThreshold,
        Duration scanWindow,
        int beaconMinimum,
        double beaconTolerance,
        int dnsMaximumLength,
        double dnsEntropyThreshold,
        Set<Integer> suspiciousPorts,
        Set<Protocol> allowedProtocols
    ) {
        DetectionPolicy {
            if (portScanThreshold < 2 || hostScanThreshold < 2 ||
                beaconMinimum < 3 || scanWindow.isNegative() ||
                scanWindow.isZero() ||
                beaconTolerance < 0 ||
                dnsMaximumLength < 1 ||
                dnsEntropyThreshold < 0) {
                throw new IllegalArgumentException("Invalid policy.");
            }

            suspiciousPorts = Set.copyOf(suspiciousPorts);
            allowedProtocols = Set.copyOf(allowedProtocols);
        }

        static DetectionPolicy standard() {
            return new DetectionPolicy(
                10,
                10,
                Duration.ofSeconds(60),
                5,
                0.20,
                70,
                3.5,
                Set.of(4444, 5555, 6667, 31337, 12345),
                Set.of(
                    Protocol.TCP, Protocol.UDP, Protocol.ICMP,
                    Protocol.DNS, Protocol.HTTP, Protocol.HTTPS,
                    Protocol.SSH
                )
            );
        }
    }

    record DetectionAlert(
        DetectionType type,
        Severity severity,
        String sourceIP,
        String destinationIP,
        Instant timestamp,
        String description,
        Map<String, String> evidence
    ) {
        DetectionAlert {
            evidence = Map.copyOf(evidence);
        }
    }

    interface DetectionRule {
        List<DetectionAlert> evaluate(NetworkEvent event);
    }

    static final class AlertRepository {
        private final List<DetectionAlert> alerts = new ArrayList<>();
        private final Set<String> deduplicationKeys = new HashSet<>();

        boolean save(DetectionAlert alert) {
            String key = alert.type() + "|" +
                alert.sourceIP() + "|" + alert.description();

            if (!deduplicationKeys.add(key)) {
                return false;
            }

            alerts.add(alert);
            return true;
        }

        List<DetectionAlert> findAll() {
            return List.copyOf(alerts);
        }

        Map<DetectionType, Long> countByType() {
            return alerts.stream().collect(
                Collectors.groupingBy(
                    DetectionAlert::type,
                    () -> new EnumMap<>(DetectionType.class),
                    Collectors.counting()
                )
            );
        }
    }

    static final class NetworkDetectionService {
        private final DetectionPolicy policy;
        private final AlertRepository repository;

        private final Map<String, List<NetworkEvent>> sourceHistory =
            new HashMap<>();

        private final Map<String, List<Instant>> connectionHistory =
            new HashMap<>();

        private long acceptedEvents;
        private long rejectedEvents;

        NetworkDetectionService(
            DetectionPolicy policy,
            AlertRepository repository
        ) {
            this.policy = Objects.requireNonNull(policy);
            this.repository = Objects.requireNonNull(repository);
        }

        private DetectionAlert createAlert(
            DetectionType type,
            Severity severity,
            NetworkEvent event,
            String description,
            Map<String, String> evidence
        ) {
            return new DetectionAlert(
                type,
                severity,
                event.sourceIP(),
                event.destinationIP(),
                event.timestamp(),
                description,
                evidence
            );
        }

        private double entropy(String value) {
            Map<Character, Integer> counts = new HashMap<>();

            for (char character : value.toLowerCase().toCharArray()) {
                counts.merge(character, 1, Integer::sum);
            }

            double result = 0.0;

            for (int count : counts.values()) {
                double probability = (double) count / value.length();
                result -= probability * Math.log(probability) /
                    Math.log(2);
            }

            return result;
        }

        private List<DetectionAlert> detectScanning(
            NetworkEvent event,
            List<NetworkEvent> history
        ) {
            Instant cutoff = event.timestamp().minus(policy.scanWindow());

            Set<Integer> ports = new TreeSet<>();
            Set<String> hosts = new HashSet<>();

            for (NetworkEvent previous : history) {
                if (!previous.timestamp().isBefore(cutoff)) {
                    ports.add(previous.destinationPort());
                    hosts.add(previous.destinationIP());
                }
            }

            List<DetectionAlert> results = new ArrayList<>();

            if (ports.size() >= policy.portScanThreshold()) {
                results.add(createAlert(
                    DetectionType.PORT_SCAN,
                    Severity.HIGH,
                    event,
                    "Multiple destination ports contacted.",
                    Map.of("uniquePorts", ports.toString())
                ));
            }

            if (hosts.size() >= policy.hostScanThreshold()) {
                results.add(createAlert(
                    DetectionType.HOST_SCAN,
                    Severity.HIGH,
                    event,
                    "Multiple destination hosts contacted.",
                    Map.of("uniqueHosts", Integer.toString(hosts.size()))
                ));
            }

            return results;
        }

        private DetectionAlert detectBeaconing(NetworkEvent event) {
            String key = event.sourceIP() + "|" +
                event.destinationIP() + "|" + event.destinationPort();

            List<Instant> times = connectionHistory.computeIfAbsent(
                key,
                ignored -> new ArrayList<>()
            );

            times.add(event.timestamp());

            if (times.size() < policy.beaconMinimum()) {
                return null;
            }

            List<Double> intervals = new ArrayList<>();

            for (int i = 1; i < times.size(); i++) {
                double interval = Duration.between(
                    times.get(i - 1),
                    times.get(i)
                ).toMillis();

                if (interval <= 0) return null;

                intervals.add(interval);
            }

            double average = intervals.stream()
                .mapToDouble(Double::doubleValue)
                .average()
                .orElse(0);

            if (average == 0) return null;

            double variance = intervals.stream()
                .mapToDouble(value -> Math.pow(value - average, 2))
                .average()
                .orElse(0);

            double coefficient = Math.sqrt(variance) / average;

            if (coefficient <= policy.beaconTolerance()) {
                return createAlert(
                    DetectionType.BEACONING,
                    Severity.HIGH,
                    event,
                    "Regular periodic connection pattern.",
                    Map.of(
                        "averageIntervalMs", Double.toString(average),
                        "coefficientOfVariation",
                        Double.toString(coefficient)
                    )
                );
            }

            return null;
        }

        private DetectionAlert detectDNS(NetworkEvent event) {
            if (event.dnsQuery() == null ||
                event.dnsQuery().isBlank()) {
                return null;
            }

            String query = event.dnsQuery()
                .toLowerCase()
                .replaceFirst("\\.$", "");

            String[] labels = query.split("\\.", -1);

            boolean malformed = query.length() > 253 ||
                query.isBlank();

            for (String label : labels) {
                if (label.isEmpty() || label.length() > 63 ||
                    !label.matches(
                        "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
                    )) {
                    malformed = true;
                    break;
                }
            }

            if (malformed) {
                return createAlert(
                    DetectionType.DNS_ANOMALY,
                    Severity.MEDIUM,
                    event,
                    "Malformed DNS query.",
                    Map.of("query", query)
                );
            }

            double score = entropy(labels[0]);

            if (query.length() > policy.dnsMaximumLength() ||
                labels[0].length() > 45 ||
                score >= policy.dnsEntropyThreshold()) {
                return createAlert(
                    DetectionType.DNS_ANOMALY,
                    Severity.HIGH,
                    event,
                    "Suspicious DNS query characteristics.",
                    Map.of(
                        "query", query,
                        "entropy", Double.toString(score)
                    )
                );
            }

            return null;
        }

        private DetectionAlert detectProtocol(NetworkEvent event) {
            if (!policy.allowedProtocols().contains(event.protocol())) {
                return createAlert(
                    DetectionType.UNUSUAL_PROTOCOL,
                    Severity.MEDIUM,
                    event,
                    "Protocol is outside the configured allowlist.",
                    Map.of("protocol", event.protocol().name())
                );
            }

            return null;
        }

        private List<DetectionAlert> detectConnections(
            NetworkEvent event
        ) {
            List<DetectionAlert> results = new ArrayList<>();

            if (policy.suspiciousPorts().contains(
                event.destinationPort()
            )) {
                results.add(createAlert(
                    DetectionType.SUSPICIOUS_CONNECTION,
                    Severity.HIGH,
                    event,
                    "Connection targets a suspicious port.",
                    Map.of(
                        "destinationPort",
                        Integer.toString(event.destinationPort())
                    )
                ));
            }

            if (!event.connectionAllowed()) {
                results.add(createAlert(
                    DetectionType.SUSPICIOUS_CONNECTION,
                    Severity.MEDIUM,
                    event,
                    "Connection denied by network policy.",
                    Map.of("destination", event.destinationIP())
                ));
            }

            return results;
        }

        public synchronized List<DetectionAlert> process(
            NetworkEvent event
        ) {
            Objects.requireNonNull(event);

            acceptedEvents++;

            List<NetworkEvent> history = sourceHistory.computeIfAbsent(
                event.sourceIP(),
                ignored -> new ArrayList<>()
            );

            history.add(event);

            List<DetectionAlert> candidates = new ArrayList<>();

            candidates.addAll(detectScanning(event, history));

            DetectionAlert beacon = detectBeaconing(event);
            DetectionAlert dns = detectDNS(event);
            DetectionAlert protocol = detectProtocol(event);

            if (beacon != null) candidates.add(beacon);
            if (dns != null) candidates.add(dns);
            if (protocol != null) candidates.add(protocol);

            candidates.addAll(detectConnections(event));

            List<DetectionAlert> acceptedAlerts = new ArrayList<>();

            for (DetectionAlert alert : candidates) {
                if (repository.save(alert)) {
                    acceptedAlerts.add(alert);
                }
            }

            return List.copyOf(acceptedAlerts);
        }

        public synchronized List<DetectionAlert> processBatch(
            List<NetworkEvent> events
        ) {
            List<NetworkEvent> ordered = events.stream()
                .sorted(Comparator.comparing(NetworkEvent::timestamp))
                .toList();

            List<DetectionAlert> results = new ArrayList<>();

            for (NetworkEvent event : ordered) {
                results.addAll(process(event));
            }

            return List.copyOf(results);
        }

        public Map<String, Long> getMetrics() {
            return Map.of(
                "acceptedEvents", acceptedEvents,
                "rejectedEvents", rejectedEvents
            );
        }

        public void recordRejectedEvent() {
            rejectedEvents++;
        }
    }

    static List<NetworkEvent> createDemoEvents() {
        Instant base = Instant.parse("2026-12-05T10:00:00Z");

        List<NetworkEvent> events = new ArrayList<>();

        for (int i = 0; i < 12; i++) {
            events.add(new NetworkEvent(
                base.plusSeconds(i * 2L),
                "192.0.2.10",
                "198.51.100.20",
                40000 + i,
                1000 + i,
                Protocol.TCP,
                100,
                200,
                null,
                true
            ));
        }

        for (int i = 0; i < 7; i++) {
            events.add(new NetworkEvent(
                base.plusSeconds(120 + i * 30L),
                "192.0.2.30",
                "203.0.113.50",
                45000,
                443,
                Protocol.HTTPS,
                500,
                1000,
                null,
                true
            ));
        }

        events.add(new NetworkEvent(
            base.plusSeconds(360),
            "192.0.2.40",
            "198.51.100.53",
            53000,
            53,
            Protocol.DNS,
            80,
            120,
            "a8x9k2m4p7q1v6z3b5n8.example.com",
            true
        ));

        events.add(new NetworkEvent(
            base.plusSeconds(420),
            "192.0.2.50",
            "203.0.113.90",
            42000,
            4444,
            Protocol.OTHER,
            100,
            50,
            null,
            true
        ));

        return events;
    }

    static void runTests() {
        AlertRepository repository = new AlertRepository();

        DetectionPolicy testPolicy = new DetectionPolicy(
            3,
            3,
            Duration.ofSeconds(60),
            5,
            0.20,
            70,
            3.5,
            Set.of(4444, 5555),
            Set.of(Protocol.TCP, Protocol.UDP, Protocol.HTTPS)
        );

        NetworkDetectionService service =
            new NetworkDetectionService(testPolicy, repository);

        Instant base = Instant.parse("2026-12-05T10:00:00Z");

        for (int i = 0; i < 3; i++) {
            service.process(new NetworkEvent(
                base.plusSeconds(i),
                "192.0.2.80",
                "198.51.100.1",
                40000 + i,
                1000 + i,
                Protocol.TCP,
                100,
                100,
                null,
                true
            ));
        }

        if (!repository.findAll().stream().anyMatch(
            alert -> alert.type() == DetectionType.PORT_SCAN
        )) {
            throw new AssertionError("Port scan test failed.");
        }

        boolean rejected = false;

        try {
            new NetworkEvent(
                base,
                "192.0.2.1",
                "198.51.100.1",
                0,
                443,
                Protocol.TCP,
                0,
                0,
                null,
                true
            );
        } catch (NetworkDetectionException exception) {
            rejected = true;
        }

        if (!rejected) {
            throw new AssertionError("Port validation test failed.");
        }

        System.out.println("Java tests passed.");
    }

    public static void main(String[] args) {
        try {
            AlertRepository repository = new AlertRepository();

            NetworkDetectionService service =
                new NetworkDetectionService(
                    DetectionPolicy.standard(),
                    repository
                );

            service.processBatch(createDemoEvents());

            System.out.println("ENTERPRISE NETWORK DETECTION REPORT");
            System.out.println("===================================");

            for (DetectionAlert alert : repository.findAll()) {
                System.out.println(
                    "\n[" + alert.severity() + "] " + alert.type()
                );

                System.out.println("Source: " + alert.sourceIP());
                System.out.println(
                    "Destination: " + alert.destinationIP()
                );
                System.out.println("Description: " + alert.description());
                System.out.println("Evidence: " + alert.evidence());
            }

            System.out.println("\nAGGREGATED RESULTS");
            System.out.println(repository.countByType());
            System.out.println("METRICS: " + service.getMetrics());

            runTests();

        } catch (Exception exception) {
            System.err.println(
                "Network detection failure: " + exception.getMessage()
            );
            System.exit(1);
        }
    }
}
