import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Enterprise Network Security Monitoring.
 *
 * Monitors connection, DNS, HTTP, TLS, file and protocol telemetry.
 *
 * Java version: 17
 * Dependencies: Java standard library
 *
 * Compile:
 *   javac NetworkSecurityMonitor.java
 *
 * Run:
 *   java NetworkSecurityMonitor
 *   java NetworkSecurityMonitor --test
 */
public class NetworkSecurityMonitor {

    enum Severity {
        INFO, LOW, MEDIUM, HIGH, CRITICAL
    }

    enum EventType {
        CONNECTION, DNS, HTTP, TLS, FILE, PROTOCOL
    }

    enum Protocol {
        TCP, UDP, ICMP
    }

    record NetworkEvent(
        String id,
        Instant timestamp,
        EventType type,
        String sourceIP,
        String destinationIP,
        Protocol protocol,
        int sourcePort,
        int destinationPort,
        long bytesSent,
        long bytesReceived,
        Map<String, String> metadata
    ) {
        NetworkEvent {
            if (id == null || id.isBlank()) {
                throw new ValidationException("Event ID is required");
            }

            if (timestamp == null || type == null || protocol == null) {
                throw new ValidationException("Missing event attributes");
            }

            validateIPv4(sourceIP);
            validateIPv4(destinationIP);

            if (
                sourcePort < 0 || sourcePort > 65535 ||
                destinationPort < 0 || destinationPort > 65535
            ) {
                throw new ValidationException("Invalid network port");
            }

            if (bytesSent < 0 || bytesReceived < 0) {
                throw new ValidationException("Negative traffic volume");
            }

            metadata = metadata == null
                ? Map.of()
                : Map.copyOf(metadata);
        }
    }

    record SecurityAlert(
        String id,
        Instant timestamp,
        Severity severity,
        String category,
        String sourceIP,
        String destinationIP,
        String description,
        Map<String, String> evidence
    ) {
        SecurityAlert {
            evidence = Map.copyOf(evidence);
        }
    }

    record MonitorPolicy(
        int connectionThreshold,
        int dnsThreshold,
        long windowSeconds,
        long largeTransferThreshold,
        Set<Integer> monitoredPorts,
        Set<String> deprecatedTLSVersions
    ) {
        MonitorPolicy {
            if (
                connectionThreshold < 1 ||
                dnsThreshold < 1 ||
                windowSeconds < 1 ||
                largeTransferThreshold < 1
            ) {
                throw new ValidationException("Invalid monitoring policy");
            }

            monitoredPorts = Set.copyOf(monitoredPorts);
            deprecatedTLSVersions = Set.copyOf(deprecatedTLSVersions);
        }

        static MonitorPolicy standard() {
            return new MonitorPolicy(
                5,
                8,
                60,
                10_000_000,
                Set.of(4444, 5555, 6667, 31337),
                Set.of("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
            );
        }
    }

    static class ValidationException extends RuntimeException {
        ValidationException(String message) {
            super(message);
        }
    }

    static class ThreatIntelligence {
        private final Set<String> maliciousIPs = Set.of(
            "198.51.100.66",
            "203.0.113.99"
        );

        private final Set<String> suspiciousDomains = Set.of(
            "malware.example",
            "command-control.example"
        );

        private final Set<String> suspiciousHashes = Set.of(
            "a".repeat(64),
            "b".repeat(64)
        );

        boolean checkIP(String ip) {
            return maliciousIPs.contains(ip);
        }

        boolean checkDomain(String domain) {
            return suspiciousDomains.contains(domain);
        }

        boolean checkHash(String hash) {
            return suspiciousHashes.contains(hash);
        }
    }

    static class SlidingWindow {
        private final long windowSeconds;
        private final Deque<Instant> timestamps = new ArrayDeque<>();

        SlidingWindow(long windowSeconds) {
            this.windowSeconds = windowSeconds;
        }

        int add(Instant timestamp) {
            timestamps.addLast(timestamp);
            prune(timestamp);
            return timestamps.size();
        }

        private void prune(Instant current) {
            while (!timestamps.isEmpty()) {
                Instant oldest = timestamps.peekFirst();

                if (
                    oldest.isAfter(current) ||
                    current.getEpochSecond() - oldest.getEpochSecond()
                        <= windowSeconds
                ) {
                    break;
                }

                timestamps.removeFirst();
            }
        }
    }

    interface EventAnalyzer {
        void analyze(
            NetworkEvent event,
            AlertService alerts,
            ThreatIntelligence intelligence,
            MonitorPolicy policy
        );
    }

    static class AlertService {
        private final List<SecurityAlert> alerts = new ArrayList<>();

        void emit(
            NetworkEvent event,
            Severity severity,
            String category,
            String description,
            Map<String, String> evidence
        ) {
            alerts.add(
                new SecurityAlert(
                    UUID.randomUUID().toString(),
                    Instant.now(),
                    severity,
                    category,
                    event.sourceIP(),
                    event.destinationIP(),
                    description,
                    evidence
                )
            );
        }

        List<SecurityAlert> all() {
            return Collections.unmodifiableList(alerts);
        }

        long count(Severity severity) {
            return alerts.stream()
                .filter(alert -> alert.severity() == severity)
                .count();
        }
    }

    static class ConnectionAnalyzer implements EventAnalyzer {
        private final Map<String, SlidingWindow> windows = new HashMap<>();

        @Override
        public void analyze(
            NetworkEvent event,
            AlertService alerts,
            ThreatIntelligence intelligence,
            MonitorPolicy policy
        ) {
            SlidingWindow window = windows.computeIfAbsent(
                event.sourceIP(),
                key -> new SlidingWindow(policy.windowSeconds())
            );

            int count = window.add(event.timestamp());

            if (count >= policy.connectionThreshold()) {
                alerts.emit(
                    event,
                    Severity.MEDIUM,
                    "CONNECTION_BURST",
                    "High connection frequency detected",
                    Map.of("connectionCount", String.valueOf(count))
                );
            }

            if (policy.monitoredPorts().contains(event.destinationPort())) {
                alerts.emit(
                    event,
                    Severity.HIGH,
                    "SUSPICIOUS_PORT",
                    "Connection to a monitored destination port",
                    Map.of(
                        "port",
                        String.valueOf(event.destinationPort())
                    )
                );
            }

            if (event.bytesSent() > policy.largeTransferThreshold()) {
                alerts.emit(
                    event,
                    Severity.MEDIUM,
                    "HIGH_OUTBOUND_VOLUME",
                    "Large outbound traffic volume",
                    Map.of(
                        "bytesSent",
                        String.valueOf(event.bytesSent())
                    )
                );
            }
        }
    }

    static class DNSAnalyzer implements EventAnalyzer {
        private static final Pattern DOMAIN_LABEL = Pattern.compile(
            "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
        );

        private final Map<String, SlidingWindow> windows = new HashMap<>();

        @Override
        public void analyze(
            NetworkEvent event,
            AlertService alerts,
            ThreatIntelligence intelligence,
            MonitorPolicy policy
        ) {
            String domain = validateDomain(
                event.metadata().get("query")
            );

            int count = windows.computeIfAbsent(
                event.sourceIP(),
                key -> new SlidingWindow(policy.windowSeconds())
            ).add(event.timestamp());

            if (intelligence.checkDomain(domain)) {
                alerts.emit(
                    event,
                    Severity.CRITICAL,
                    "SUSPICIOUS_DNS",
                    "DNS query matched a suspicious indicator",
                    Map.of("domain", domain)
                );
            }

            if (count >= policy.dnsThreshold()) {
                alerts.emit(
                    event,
                    Severity.MEDIUM,
                    "DNS_BURST",
                    "High DNS query frequency",
                    Map.of("queryCount", String.valueOf(count))
                );
            }

            int firstLabelLength = domain.split("\\.")[0].length();

            if (domain.length() > 100 || firstLabelLength >= 45) {
                alerts.emit(
                    event,
                    Severity.HIGH,
                    "DNS_TUNNELING_INDICATOR",
                    "Long DNS label requires investigation",
                    Map.of("domain", domain)
                );
            }
        }
    }

    static class HTTPAnalyzer implements EventAnalyzer {
        private static final Set<String> METHODS = Set.of(
            "GET", "POST", "PUT", "DELETE",
            "PATCH", "HEAD", "OPTIONS"
        );

        @Override
        public void analyze(
            NetworkEvent event,
            AlertService alerts,
            ThreatIntelligence intelligence,
            MonitorPolicy policy
        ) {
            String method = event.metadata()
                .getOrDefault("method", "")
                .toUpperCase(Locale.ROOT);

            if (!METHODS.contains(method)) {
                throw new ValidationException("Unsupported HTTP method");
            }

            int status;

            try {
                status = Integer.parseInt(
                    event.metadata().getOrDefault("status", "200")
                );
            } catch (NumberFormatException exception) {
                throw new ValidationException("Invalid HTTP status");
            }

            if (status < 100 || status > 599) {
                throw new ValidationException("HTTP status outside range");
            }

            if (method.equals("CONNECT") || method.equals("TRACE")) {
                alerts.emit(
                    event,
                    Severity.MEDIUM,
                    "HTTP_METHOD_ANOMALY",
                    "HTTP method requires policy verification",
                    Map.of("method", method)
                );
            }

            String host = event.metadata().get("host");

            if (host != null) {
                host = validateDomain(host);

                if (intelligence.checkDomain(host)) {
                    alerts.emit(
                        event,
                        Severity.CRITICAL,
                        "HTTP_SUSPICIOUS_HOST",
                        "HTTP hostname matches a local indicator",
                        Map.of("host", host)
                    );
                }
            }

            if (status >= 500) {
                alerts.emit(
                    event,
                    Severity.LOW,
                    "HTTP_SERVER_ERROR",
                    "HTTP server error observed",
                    Map.of("status", String.valueOf(status))
                );
            }
        }
    }

    static class TLSAnalyzer implements EventAnalyzer {
        @Override
        public void analyze(
            NetworkEvent event,
            AlertService alerts,
            ThreatIntelligence intelligence,
            MonitorPolicy policy
        ) {
            String version = event.metadata()
                .getOrDefault("version", "UNKNOWN");

            String cipher = event.metadata()
                .getOrDefault("cipher", "UNKNOWN");

            if (policy.deprecatedTLSVersions().contains(version)) {
                alerts.emit(
                    event,
                    Severity.HIGH,
                    "WEAK_TLS_VERSION",
                    "Deprecated TLS protocol version observed",
                    Map.of("version", version)
                );
            }

            if (version.equals("UNKNOWN")) {
                alerts.emit(
                    event,
                    Severity.LOW,
                    "UNKNOWN_TLS_VERSION",
                    "TLS version metadata unavailable",
                    Map.of()
                );
            }

            if (cipher.equals("UNKNOWN") || cipher.isBlank()) {
                alerts.emit(
                    event,
                    Severity.LOW,
                    "TLS_CIPHER_UNAVAILABLE",
                    "TLS cipher metadata unavailable",
                    Map.of()
                );
            }
        }
    }

    static class FileAnalyzer implements EventAnalyzer {
        private static final Pattern SHA256 = Pattern.compile(
            "[a-fA-F0-9]{64}"
        );

        @Override
        public void analyze(
            NetworkEvent event,
            AlertService alerts,
            ThreatIntelligence intelligence,
            MonitorPolicy policy
        ) {
            String hash = event.metadata()
                .getOrDefault("sha256", "")
                .toLowerCase(Locale.ROOT);

            if (!SHA256.matcher(hash).matches()) {
                throw new ValidationException("Invalid SHA-256 hash");
            }

            if (intelligence.checkHash(hash)) {
                alerts.emit(
                    event,
                    Severity.CRITICAL,
                    "MALICIOUS_FILE_HASH",
                    "File hash matched a suspicious indicator",
                    Map.of("sha256", hash)
                );
            }

            long size;

            try {
                size = Long.parseLong(
                    event.metadata().getOrDefault("size", "0")
                );
            } catch (NumberFormatException exception) {
                throw new ValidationException("Invalid file size");
            }

            if (size < 0) {
                throw new ValidationException("Negative file size");
            }

            if (size > 100_000_000) {
                alerts.emit(
                    event,
                    Severity.MEDIUM,
                    "LARGE_FILE_TRANSFER",
                    "Large file transfer requires investigation",
                    Map.of("size", String.valueOf(size))
                );
            }
        }
    }

    static class ProtocolAnalyzer implements EventAnalyzer {
        @Override
        public void analyze(
            NetworkEvent event,
            AlertService alerts,
            ThreatIntelligence intelligence,
            MonitorPolicy policy
        ) {
            Set<String> flags = new HashSet<>();

            String raw = event.metadata().getOrDefault("flags", "");

            if (!raw.isBlank()) {
                for (String flag : raw.split(",")) {
                    String normalized = flag.trim();

                    if (!Set.of("SYN", "ACK", "FIN", "RST", "PSH", "URG")
                        .contains(normalized)) {
                        throw new ValidationException("Unknown TCP flag");
                    }

                    flags.add(normalized);
                }
            }

            if (flags.contains("SYN") && flags.contains("FIN")) {
                alerts.emit(
                    event,
                    Severity.HIGH,
                    "TCP_FLAG_ANOMALY",
                    "SYN and FIN flags observed together",
                    Map.of("flags", String.join(",", flags))
                );
            }

            if (flags.contains("SYN") && flags.contains("RST")) {
                alerts.emit(
                    event,
                    Severity.MEDIUM,
                    "TCP_RESET_ANOMALY",
                    "SYN and RST flags observed together",
                    Map.of("flags", String.join(",", flags))
                );
            }
        }
    }

    static class MonitoringService {
        private final MonitorPolicy policy;
        private final ThreatIntelligence intelligence;
        private final AlertService alerts;

        private final Map<EventType, EventAnalyzer> analyzers =
            new EnumMap<>(EventType.class);

        private final Set<String> processedIDs = new HashSet<>();
        private final Map<String, Long> protocolCounts = new HashMap<>();

        private long processed;
        private long duplicates;
        private long invalid;

        MonitoringService(
            MonitorPolicy policy,
            ThreatIntelligence intelligence
        ) {
            this.policy = policy;
            this.intelligence = intelligence;
            this.alerts = new AlertService();

            analyzers.put(EventType.CONNECTION, new ConnectionAnalyzer());
            analyzers.put(EventType.DNS, new DNSAnalyzer());
            analyzers.put(EventType.HTTP, new HTTPAnalyzer());
            analyzers.put(EventType.TLS, new TLSAnalyzer());
            analyzers.put(EventType.FILE, new FileAnalyzer());
            analyzers.put(EventType.PROTOCOL, new ProtocolAnalyzer());
        }

        void process(NetworkEvent event) {
            if (processedIDs.contains(event.id())) {
                duplicates++;
                return;
            }

            if (intelligence.checkIP(event.destinationIP())) {
                alerts.emit(
                    event,
                    Severity.CRITICAL,
                    "THREAT_INTELLIGENCE_IP",
                    "Destination IP matched a local indicator",
                    Map.of()
                );
            }

            // Mark only successfully processed events as complete.
            // Invalid events remain eligible for corrected re-ingestion.
            try {
                analyzers.get(event.type()).analyze(
                    event,
                    alerts,
                    intelligence,
                    policy
                );

                processedIDs.add(event.id());
                processed++;
                protocolCounts.merge(
                    event.protocol().name(),
                    1L,
                    Long::sum
                );
            } catch (ValidationException exception) {
                invalid++;
                throw exception;
            }
        }

        void printReport() {
            System.out.println("\nNETWORK SECURITY MONITORING");
            System.out.println("===========================");

            System.out.println("Processed: " + processed);
            System.out.println("Duplicates: " + duplicates);
            System.out.println("Invalid: " + invalid);
            System.out.println("Alerts: " + alerts.all().size());

            System.out.println("\nProtocol distribution:");

            protocolCounts.forEach(
                (protocol, count) ->
                    System.out.println(protocol + ": " + count)
            );

            System.out.println("\nSeverity distribution:");

            for (Severity severity : Severity.values()) {
                System.out.println(
                    severity + ": " + alerts.count(severity)
                );
            }

            System.out.println("\nAlerts:");

            alerts.all().forEach(alert -> {
                System.out.println(
                    "[" + alert.severity() + "] " +
                    alert.category() + " | " +
                    alert.sourceIP() + " -> " +
                    alert.destinationIP()
                );

                System.out.println("  " + alert.description());
            });
        }

        List<SecurityAlert> getAlerts() {
            return alerts.all();
        }

        long getProcessed() {
            return processed;
        }

        long getDuplicates() {
            return duplicates;
        }

        long getInvalid() {
            return invalid;
        }
    }

    static void validateIPv4(String address) {
        if (address == null) {
            throw new ValidationException("IP address is required");
        }

        String[] parts = address.split("\\.", -1);

        if (parts.length != 4) {
            throw new ValidationException("Invalid IPv4 address");
        }

        for (String part : parts) {
            if (!part.matches("0|[1-9]\\d{0,2}")) {
                throw new ValidationException("Invalid IPv4 component");
            }

            int value = Integer.parseInt(part);

            if (value > 255) {
                throw new ValidationException("IPv4 component exceeds 255");
            }
        }
    }

    static String validateDomain(String domain) {
        if (domain == null) {
            throw new ValidationException("DNS domain is required");
        }

        String normalized = domain.toLowerCase(Locale.ROOT);

        if (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }

        if (normalized.isEmpty() || normalized.length() > 253) {
            throw new ValidationException("Invalid DNS domain length");
        }

        for (String label : normalized.split("\\.", -1)) {
            if (
                label.isEmpty() ||
                label.length() > 63 ||
                !Pattern.matches(
                    "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                    label
                )
            ) {
                throw new ValidationException("Invalid DNS label");
            }
        }

        return normalized;
    }

    static List<NetworkEvent> sampleEvents() {
        Instant now = Instant.now();

        List<NetworkEvent> events = new ArrayList<>();

        events.add(new NetworkEvent(
            "JAVA-001", now, EventType.CONNECTION,
            "10.0.0.10", "203.0.113.20",
            Protocol.TCP, 50001, 443, 500, 1000, Map.of()
        ));

        events.add(new NetworkEvent(
            "JAVA-002", now, EventType.DNS,
            "10.0.0.10", "10.0.0.53",
            Protocol.UDP, 53001, 53, 100, 200,
            Map.of("query", "example.com")
        ));

        events.add(new NetworkEvent(
            "JAVA-003", now, EventType.HTTP,
            "10.0.0.10", "203.0.113.20",
            Protocol.TCP, 50002, 80, 500, 1000,
            Map.of(
                "method", "GET",
                "host", "example.com",
                "status", "200"
            )
        ));

        events.add(new NetworkEvent(
            "JAVA-004", now, EventType.TLS,
            "10.0.0.10", "203.0.113.20",
            Protocol.TCP, 50003, 443, 100, 200,
            Map.of(
                "version", "TLSv1.3",
                "cipher", "TLS_AES_256_GCM_SHA384"
            )
        ));

        events.add(new NetworkEvent(
            "JAVA-005", now, EventType.FILE,
            "10.0.0.10", "203.0.113.20",
            Protocol.TCP, 50004, 443, 500, 1000,
            Map.of("sha256", "c".repeat(64), "size", "1024")
        ));

        events.add(new NetworkEvent(
            "JAVA-006", now, EventType.CONNECTION,
            "10.0.0.11", "198.51.100.66",
            Protocol.TCP, 50100, 4444, 500, 1000, Map.of()
        ));

        events.add(new NetworkEvent(
            "JAVA-007", now, EventType.DNS,
            "10.0.0.12", "10.0.0.53",
            Protocol.UDP, 53002, 53, 100, 200,
            Map.of("query", "malware.example")
        ));

        events.add(new NetworkEvent(
            "JAVA-008", now, EventType.TLS,
            "10.0.0.13", "203.0.113.25",
            Protocol.TCP, 50101, 443, 100, 200,
            Map.of("version", "TLSv1.0", "cipher", "UNKNOWN")
        ));

        events.add(new NetworkEvent(
            "JAVA-009", now, EventType.HTTP,
            "10.0.0.14", "203.0.113.30",
            Protocol.TCP, 50102, 80, 500, 1000,
            Map.of(
                "method", "POST",
                "host", "example.com",
                "status", "503"
            )
        ));

        events.add(new NetworkEvent(
            "JAVA-010", now, EventType.PROTOCOL,
            "10.0.0.15", "203.0.113.40",
            Protocol.TCP, 50103, 443, 100, 200,
            Map.of("flags", "SYN,FIN")
        ));

        return List.copyOf(events);
    }

    static void runTests() {
        MonitoringService service = new MonitoringService(
            MonitorPolicy.standard(),
            new ThreatIntelligence()
        );

        NetworkEvent valid = sampleEvents().get(0);

        service.process(valid);
        service.process(valid);

        if (service.getProcessed() != 1 || service.getDuplicates() != 1) {
            throw new AssertionError("Duplicate handling failed");
        }

        NetworkEvent malicious = sampleEvents().get(5);
        service.process(malicious);

        boolean found = service.getAlerts().stream()
            .anyMatch(
                alert -> alert.category().equals("THREAT_INTELLIGENCE_IP")
            );

        if (!found) {
            throw new AssertionError("Threat intelligence test failed");
        }

        boolean invalidRejected = false;

        try {
            new NetworkEvent(
                "INVALID", Instant.now(), EventType.CONNECTION,
                "999.1.1.1", "203.0.113.20",
                Protocol.TCP, 1000, 443, 0, 0, Map.of()
            );
        } catch (ValidationException exception) {
            invalidRejected = true;
        }

        if (!invalidRejected) {
            throw new AssertionError("IPv4 validation test failed");
        }

        try {
            validateDomain("invalid domain");
            throw new AssertionError("DNS validation test failed");
        } catch (ValidationException expected) {
            // Expected rejection.
        }

        System.out.println("All Java 17 tests passed.");
    }

    public static void main(String[] args) {
        try {
            if (args.length > 0 && args[0].equals("--test")) {
                runTests();
                return;
            }

            MonitoringService service = new MonitoringService(
                MonitorPolicy.standard(),
                new ThreatIntelligence()
            );

            for (NetworkEvent event : sampleEvents()) {
                try {
                    service.process(event);
                } catch (ValidationException exception) {
                    System.err.println(
                        "Rejected event " + event.id() +
                        ": " + exception.getMessage()
                    );
                }
            }

            service.printReport();

        } catch (Exception exception) {
            System.err.println(
                "Monitoring failure: " + exception.getMessage()
            );

            System.exit(1);
        }
    }
}
