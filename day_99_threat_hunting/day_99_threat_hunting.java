import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalDouble;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.stream.Collectors;

/**
 * Enterprise Threat Hunting and Behavioral Investigation System.
 *
 * Java 17.
 *
 * Models:
 * - Hypothesis-driven hunting
 * - Security telemetry
 * - Historical behavioral baselines
 * - Anomaly detection
 * - Detection correlation
 * - Analyst investigations
 * - Evidence tracking
 * - State transitions
 * - Reporting
 */

public class ThreatHuntingEnterprise {

    enum EventCategory {
        AUTHENTICATION,
        NETWORK,
        PROCESS,
        FILE,
        PRIVILEGE
    }

    enum Severity {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    enum InvestigationStatus {
        CREATED,
        INVESTIGATING,
        CONFIRMED,
        BENIGN,
        INCONCLUSIVE,
        CLOSED
    }

    static class HuntingException extends RuntimeException {
        HuntingException(String message) {
            super(message);
        }
    }

    static class ValidationException extends HuntingException {
        ValidationException(String message) {
            super(message);
        }
    }

    static class StateException extends HuntingException {
        StateException(String message) {
            super(message);
        }
    }

    record SecurityEvent(
        String id,
        Instant timestamp,
        EventCategory category,
        String host,
        String user,
        String action,
        String sourceIp,
        String destination,
        String process,
        boolean success,
        Map<String, Object> attributes
    ) {
        SecurityEvent {
            requireText(id, "event id");
            requireText(host, "host");
            requireText(user, "user");
            requireText(action, "action");

            Objects.requireNonNull(timestamp, "timestamp");
            Objects.requireNonNull(category, "category");

            if (attributes == null) {
                attributes = Map.of();
            }

            if (attributes.size() > 100) {
                throw new ValidationException(
                    "Too many event attributes."
                );
            }

            attributes = Collections.unmodifiableMap(
                new HashMap<>(attributes)
            );
        }

        private static void requireText(String value, String name) {
            if (value == null || value.isBlank() || value.length() > 256) {
                throw new ValidationException(
                    "Invalid " + name
                );
            }
        }

        boolean flag(String key) {
            return Boolean.TRUE.equals(attributes.get(key));
        }

        double number(String key) {
            Object value = attributes.get(key);

            if (value instanceof Number number) {
                return number.doubleValue();
            }

            return 0;
        }
    }

    record Hypothesis(
        String id,
        String title,
        EventCategory category,
        double threshold,
        Duration investigationWindow,
        Set<String> indicators
    ) {
        Hypothesis {
            SecurityEvent.requireText(id, "hypothesis id");
            SecurityEvent.requireText(title, "hypothesis title");

            Objects.requireNonNull(category);
            Objects.requireNonNull(investigationWindow);

            if (threshold < 0 || threshold > 100) {
                throw new ValidationException(
                    "Threshold must be between 0 and 100."
                );
            }

            if (investigationWindow.isZero() ||
                investigationWindow.isNegative()) {
                throw new ValidationException(
                    "Invalid investigation window."
                );
            }

            indicators = Set.copyOf(indicators);
        }
    }

    record RiskAssessment(
        double score,
        Severity severity,
        List<String> reasons
    ) {
        RiskAssessment {
            reasons = List.copyOf(reasons);
        }
    }

    record Detection(
        String id,
        String hypothesisId,
        String user,
        String host,
        List<String> eventIds,
        RiskAssessment assessment,
        Instant createdAt
    ) {
        Detection {
            eventIds = List.copyOf(eventIds);
            Objects.requireNonNull(assessment);
            Objects.requireNonNull(createdAt);
        }
    }

    static class EventRepository {
        private final int maximumCapacity;

        private final Map<String, SecurityEvent> events =
            new ConcurrentHashMap<>();

        EventRepository(int maximumCapacity) {
            if (maximumCapacity < 1) {
                throw new ValidationException(
                    "Capacity must be positive."
                );
            }

            this.maximumCapacity = maximumCapacity;
        }

        synchronized boolean insert(SecurityEvent event) {
            SecurityEvent previous = events.get(event.id());

            if (previous != null) {
                if (!previous.equals(event)) {
                    throw new ValidationException(
                        "Conflicting duplicate event."
                    );
                }

                return false;
            }

            if (events.size() >= maximumCapacity) {
                throw new HuntingException(
                    "Event capacity reached; archive or expire events."
                );
            }

            events.put(event.id(), event);

            return true;
        }

        List<SecurityEvent> query(
            EventCategory category,
            Instant start,
            Instant end
        ) {
            if (start.isAfter(end)) {
                throw new ValidationException(
                    "Invalid time range."
                );
            }

            return events.values().stream()
                .filter(event -> event.category() == category)
                .filter(event -> !event.timestamp().isBefore(start))
                .filter(event -> !event.timestamp().isAfter(end))
                .sorted(
                    java.util.Comparator.comparing(
                        SecurityEvent::timestamp
                    )
                )
                .toList();
        }

        int size() {
            return events.size();
        }
    }

    static class BehavioralBaseline {
        private final int minimumSamples;

        private final Map<String, List<Double>> samples =
            new ConcurrentHashMap<>();

        BehavioralBaseline(int minimumSamples) {
            if (minimumSamples < 2) {
                throw new ValidationException(
                    "Minimum samples must be at least two."
                );
            }

            this.minimumSamples = minimumSamples;
        }

        private String key(SecurityEvent event) {
            return event.user() + "|" +
                   event.host() + "|" +
                   event.action();
        }

        void train(List<SecurityEvent> historical) {
            Map<String, Map<java.time.LocalDate, Long>> daily =
                new HashMap<>();

            for (SecurityEvent event : historical) {
                String key = key(event);

                var day = event.timestamp()
                    .atZone(java.time.ZoneOffset.UTC)
                    .toLocalDate();

                daily.computeIfAbsent(key, ignored -> new HashMap<>())
                    .merge(day, 1L, Long::sum);
            }

            daily.forEach((key, days) -> {
                List<Double> values = days.values().stream()
                    .map(Long::doubleValue)
                    .toList();

                samples.put(key, new ArrayList<>(values));
            });
        }

        OptionalDouble zScore(
            SecurityEvent event,
            double observedCount
        ) {
            List<Double> values = samples.get(key(event));

            if (values == null || values.size() < minimumSamples) {
                return OptionalDouble.empty();
            }

            double mean = values.stream()
                .mapToDouble(Double::doubleValue)
                .average()
                .orElse(0);

            double variance = values.stream()
                .mapToDouble(value -> Math.pow(value - mean, 2))
                .average()
                .orElse(0);

            double deviation = Math.max(
                Math.sqrt(variance),
                1.0
            );

            return OptionalDouble.of(
                (observedCount - mean) / deviation
            );
        }
    }

    static class RiskPolicy {

        RiskAssessment evaluate(SecurityEvent event) {
            double score = 0;
            List<String> reasons = new ArrayList<>();

            switch (event.category()) {
                case AUTHENTICATION -> {
                    if (!event.success()) {
                        score += 20;
                        reasons.add("Failed authentication");
                    }

                    if (event.number("failureCount") >= 5) {
                        score += 25;
                        reasons.add("Repeated authentication failures");
                    }

                    if (event.flag("unusualLocation")) {
                        score += 20;
                        reasons.add("Unusual login location");
                    }

                    if (event.flag("privilegedAccount")) {
                        score += 15;
                        reasons.add("Privileged account activity");
                    }
                }

                case NETWORK -> {
                    if (event.flag("rareDestination")) {
                        score += 25;
                        reasons.add("Rare network destination");
                    }

                    if (event.flag("unusualPort")) {
                        score += 15;
                        reasons.add("Unusual destination port");
                    }

                    if (event.flag("highEgress")) {
                        score += 30;
                        reasons.add("Unusual outbound traffic");
                    }
                }

                case PROCESS -> {
                    if (event.flag("suspiciousParent")) {
                        score += 25;
                        reasons.add("Suspicious parent process");
                    }

                    if (event.flag("encodedCommand")) {
                        score += 30;
                        reasons.add("Encoded command execution");
                    }

                    if (event.flag("unsignedBinary")) {
                        score += 20;
                        reasons.add("Unsigned executable");
                    }
                }

                case FILE -> {
                    if (event.flag("sensitiveFile")) {
                        score += 20;
                        reasons.add("Sensitive file access");
                    }

                    if (event.flag("massModification")) {
                        score += 35;
                        reasons.add("Mass file modification");
                    }
                }

                case PRIVILEGE -> {
                    score += 20;
                    reasons.add("Privilege-related activity");

                    if (event.flag("unexpectedElevation")) {
                        score += 35;
                        reasons.add("Unexpected privilege elevation");
                    }
                }
            }

            score = Math.min(score, 100);

            Severity severity;

            if (score >= 80) {
                severity = Severity.CRITICAL;
            } else if (score >= 60) {
                severity = Severity.HIGH;
            } else if (score >= 35) {
                severity = Severity.MEDIUM;
            } else {
                severity = Severity.LOW;
            }

            return new RiskAssessment(
                score,
                severity,
                reasons
            );
        }
    }

    static class Investigation {
        private final String id;
        private final Detection detection;
        private final String analyst;

        private InvestigationStatus status =
            InvestigationStatus.CREATED;

        private final List<String> evidence = new ArrayList<>();
        private final List<String> history = new ArrayList<>();

        private String conclusion = "";

        Investigation(
            String id,
            Detection detection,
            String analyst
        ) {
            this.id = id;
            this.detection = detection;
            this.analyst = analyst;

            history.add("CREATED");
        }

        synchronized void transition(
            InvestigationStatus next,
            String evidenceItem,
            String conclusion
        ) {
            Set<InvestigationStatus> allowed =
                switch (status) {
                    case CREATED -> Set.of(
                        InvestigationStatus.INVESTIGATING,
                        InvestigationStatus.CLOSED
                    );

                    case INVESTIGATING -> Set.of(
                        InvestigationStatus.CONFIRMED,
                        InvestigationStatus.BENIGN,
                        InvestigationStatus.INCONCLUSIVE
                    );

                    case CONFIRMED, BENIGN -> Set.of(
                        InvestigationStatus.CLOSED
                    );

                    case INCONCLUSIVE -> Set.of(
                        InvestigationStatus.INVESTIGATING,
                        InvestigationStatus.CLOSED
                    );

                    case CLOSED -> Set.of();
                };

            if (!allowed.contains(next)) {
                throw new StateException(
                    "Invalid investigation transition: " +
                    status + " -> " + next
                );
            }

            if (
                Set.of(
                    InvestigationStatus.CONFIRMED,
                    InvestigationStatus.BENIGN,
                    InvestigationStatus.INCONCLUSIVE
                ).contains(next) &&
                (conclusion == null || conclusion.isBlank())
            ) {
                throw new ValidationException(
                    "Investigation conclusion required."
                );
            }

            if (evidenceItem != null && !evidenceItem.isBlank()) {
                evidence.add(evidenceItem);
            }

            this.conclusion = conclusion == null
                ? this.conclusion
                : conclusion;

            status = next;
            history.add(next.name());
        }

        String id() {
            return id;
        }

        InvestigationStatus status() {
            return status;
        }

        List<String> evidence() {
            return List.copyOf(evidence);
        }
    }

    static class InvestigationService {
        private final Map<String, Investigation> investigations =
            new ConcurrentHashMap<>();

        Investigation create(Detection detection, String analyst) {
            SecurityEvent.requireText(analyst, "analyst");

            String id = sha256(
                detection.id() + ":" + analyst
            ).substring(0, 20);

            Investigation investigation = new Investigation(
                id,
                detection,
                analyst
            );

            Investigation previous = investigations.putIfAbsent(
                id,
                investigation
            );

            if (previous != null) {
                throw new HuntingException(
                    "Investigation already exists."
                );
            }

            return investigation;
        }

        int count() {
            return investigations.size();
        }

        List<Investigation> all() {
            return List.copyOf(investigations.values());
        }
    }

    static class HuntingService {
        private final EventRepository repository =
            new EventRepository(100000);

        private final BehavioralBaseline baseline =
            new BehavioralBaseline(3);

        private final RiskPolicy riskPolicy = new RiskPolicy();

        private final InvestigationService investigationService =
            new InvestigationService();

        private final Map<String, Hypothesis> hypotheses =
            new ConcurrentHashMap<>();

        private final Map<String, Detection> detections =
            new ConcurrentHashMap<>();

        private final LongAdder ingestedEvents = new LongAdder();

        void registerHypothesis(Hypothesis hypothesis) {
            if (hypotheses.putIfAbsent(
                hypothesis.id(),
                hypothesis
            ) != null) {
                throw new ValidationException(
                    "Duplicate hypothesis."
                );
            }
        }

        void ingest(SecurityEvent event) {
            if (repository.insert(event)) {
                ingestedEvents.increment();
            }
        }

        void trainBaseline(List<SecurityEvent> historical) {
            baseline.train(historical);
        }

        List<Detection> hunt(
            String hypothesisId,
            Instant start,
            Instant end
        ) {
            Hypothesis hypothesis = hypotheses.get(hypothesisId);

            if (hypothesis == null) {
                throw new HuntingException(
                    "Unknown hypothesis."
                );
            }

            List<SecurityEvent> events = repository.query(
                hypothesis.category(),
                start,
                end
            );

            Map<String, List<SecurityEvent>> grouped =
                events.stream().collect(
                    Collectors.groupingBy(
                        event -> event.user() + "|" + event.host()
                    )
                );

            List<Detection> results = new ArrayList<>();

            for (List<SecurityEvent> group : grouped.values()) {
                double score = 0;

                Set<String> reasons = new TreeSet<>();

                for (SecurityEvent event : group) {
                    RiskAssessment assessment =
                        riskPolicy.evaluate(event);

                    score = Math.max(score, assessment.score());

                    reasons.addAll(assessment.reasons());
                }

                SecurityEvent representative = group.get(0);

                OptionalDouble deviation = baseline.zScore(
                    representative,
                    group.size()
                );

                if (deviation.isPresent() &&
                    deviation.getAsDouble() >= 3.0) {

                    score = Math.min(100, score + 20);

                    reasons.add(
                        "Behavioral frequency exceeds baseline"
                    );
                }

                if (score < hypothesis.threshold()) {
                    continue;
                }

                List<String> eventIds = group.stream()
                    .map(SecurityEvent::id)
                    .sorted()
                    .toList();

                String detectionId = sha256(
                    hypothesis.id() + "|" +
                    String.join("|", eventIds)
                ).substring(0, 20);

                Severity severity = riskPolicy
                    .evaluate(group.stream()
                        .max(java.util.Comparator.comparingDouble(
                            event -> riskPolicy.evaluate(event).score()
                        ))
                        .orElseThrow())
                    .severity();

                if (score >= 80) {
                    severity = Severity.CRITICAL;
                } else if (score >= 60) {
                    severity = Severity.HIGH;
                } else if (score >= 35) {
                    severity = Severity.MEDIUM;
                } else {
                    severity = Severity.LOW;
                }

                Detection detection = new Detection(
                    detectionId,
                    hypothesis.id(),
                    representative.user(),
                    representative.host(),
                    eventIds,
                    new RiskAssessment(
                        score,
                        severity,
                        new ArrayList<>(reasons)
                    ),
                    Instant.now()
                );

                detections.put(detectionId, detection);
                results.add(detection);
            }

            return results;
        }

        Investigation createInvestigation(
            String detectionId,
            String analyst
        ) {
            Detection detection = detections.get(detectionId);

            if (detection == null) {
                throw new HuntingException(
                    "Detection not found."
                );
            }

            return investigationService.create(
                detection,
                analyst
            );
        }

        void printReport() {
            Map<Severity, Long> severityCounts =
                detections.values().stream()
                    .collect(Collectors.groupingBy(
                        detection -> detection.assessment().severity(),
                        () -> new EnumMap<>(Severity.class),
                        Collectors.counting()
                    ));

            System.out.println("\nENTERPRISE HUNTING REPORT");
            System.out.println("=========================");
            System.out.println(
                "Events ingested: " + ingestedEvents.sum()
            );
            System.out.println(
                "Stored events: " + repository.size()
            );
            System.out.println(
                "Hypotheses: " + hypotheses.size()
            );
            System.out.println(
                "Detections: " + detections.size()
            );
            System.out.println(
                "Investigations: " + investigationService.count()
            );

            severityCounts.forEach((severity, count) ->
                System.out.println(severity + ": " + count)
            );
        }
    }

    private static String sha256(String input) {
        try {
            MessageDigest digest =
                MessageDigest.getInstance("SHA-256");

            byte[] result = digest.digest(
                input.getBytes(StandardCharsets.UTF_8)
            );

            StringBuilder builder = new StringBuilder();

            for (byte value : result) {
                builder.append(
                    String.format("%02x", value)
                );
            }

            return builder.toString();

        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }

    public static void main(String[] args) {
        try {
            HuntingService service = new HuntingService();

            service.registerHypothesis(
                new Hypothesis(
                    "TH-001",
                    "Potential compromised account",
                    EventCategory.AUTHENTICATION,
                    50,
                    Duration.ofHours(1),
                    Set.of(
                        "repeated_failures",
                        "unusual_location"
                    )
                )
            );

            Instant now = Instant.now();

            SecurityEvent first = new SecurityEvent(
                "EV-001",
                now.minusSeconds(120),
                EventCategory.AUTHENTICATION,
                "workstation-01",
                "analyst01",
                "login",
                "192.0.2.10",
                "",
                "",
                false,
                Map.of(
                    "failureCount", 8,
                    "unusualLocation", true,
                    "privilegedAccount", true
                )
            );

            SecurityEvent second = new SecurityEvent(
                "EV-002",
                now.minusSeconds(90),
                EventCategory.AUTHENTICATION,
                "workstation-01",
                "analyst01",
                "login",
                "192.0.2.10",
                "",
                "",
                true,
                Map.of(
                    "failureCount", 8,
                    "unusualLocation", true
                )
            );

            SecurityEvent third = new SecurityEvent(
                "EV-003",
                now.minusSeconds(60),
                EventCategory.PROCESS,
                "server-01",
                "service01",
                "process_start",
                "192.0.2.20",
                "",
                "powershell",
                true,
                Map.of(
                    "encodedCommand", true,
                    "suspiciousParent", true
                )
            );

            service.ingest(first);
            service.ingest(second);
            service.ingest(third);

            List<Detection> detections = service.hunt(
                "TH-001",
                now.minusSeconds(3600),
                now
            );

            for (Detection detection : detections) {
                System.out.println("\nDetection: " + detection.id());
                System.out.println(
                    "User: " + detection.user()
                );
                System.out.println(
                    "Host: " + detection.host()
                );
                System.out.println(
                    "Risk: " + detection.assessment().score()
                );
                System.out.println(
                    "Severity: " + detection.assessment().severity()
                );

                detection.assessment().reasons().forEach(
                    reason -> System.out.println(" - " + reason)
                );

                Investigation investigation =
                    service.createInvestigation(
                        detection.id(),
                        "security-analyst"
                    );

                investigation.transition(
                    InvestigationStatus.INVESTIGATING,
                    "Correlated authentication telemetry.",
                    null
                );

                System.out.println(
                    "Investigation: " + investigation.id()
                );
            }

            service.printReport();

        } catch (HuntingException exception) {
            System.err.println(
                "Hunting operation failed: " + exception.getMessage()
            );

            System.exit(1);
        }
    }
}
