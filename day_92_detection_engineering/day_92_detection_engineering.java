import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/*
 * Detection Engineering
 *
 * Enterprise security detection and governance model.
 *
 * Java 17 features:
 * - Records and immutable domain objects
 * - Interfaces and policy objects
 * - Enums and state transitions
 * - Generics and collections
 * - Streams and analytical reporting
 * - Custom exceptions
 * - Sliding-window detection
 * - Behavioral baselines
 * - Alert correlation
 * - Detection performance evaluation
 *
 * Compile:
 * javac DetectionEngineering.java
 *
 * Run:
 * java DetectionEngineering
 */

public class DetectionEngineering {

    // ========================================================
    // 1. DOMAIN TYPES
    // ========================================================

    enum Severity {
        LOW, MEDIUM, HIGH, CRITICAL
    }

    enum DetectionType {
        SIGNATURE, THRESHOLD, BEHAVIORAL
    }

    enum EventState {
        RECEIVED,
        VALIDATED,
        EVALUATED,
        DETECTED,
        PROCESSED,
        FAILED
    }

    static class DetectionException extends RuntimeException {
        DetectionException(String message) {
            super(message);
        }
    }

    static class ValidationException extends RuntimeException {
        ValidationException(String message) {
            super(message);
        }
    }

    // ========================================================
    // 2. IMMUTABLE SECURITY EVENT
    // ========================================================

    record SecurityEvent(
        String id,
        Instant timestamp,
        String user,
        String sourceIp,
        String eventType,
        Map<String, Double> numericFeatures,
        Map<String, Boolean> booleanFeatures
    ) {
        SecurityEvent {
            Objects.requireNonNull(id);
            Objects.requireNonNull(timestamp);
            Objects.requireNonNull(user);
            Objects.requireNonNull(sourceIp);
            Objects.requireNonNull(eventType);

            if (
                id.isBlank() ||
                user.isBlank() ||
                sourceIp.isBlank() ||
                eventType.isBlank()
            ) {
                throw new ValidationException(
                    "Required event attributes cannot be blank"
                );
            }

            numericFeatures = Collections.unmodifiableMap(
                new HashMap<>(numericFeatures)
            );

            booleanFeatures = Collections.unmodifiableMap(
                new HashMap<>(booleanFeatures)
            );

            for (double value : numericFeatures.values()) {
                if (!Double.isFinite(value) || value < 0) {
                    throw new ValidationException(
                        "Invalid numeric event feature"
                    );
                }
            }
        }

        double numeric(String key) {
            return numericFeatures.getOrDefault(key, 0.0);
        }

        boolean bool(String key) {
            return booleanFeatures.getOrDefault(key, false);
        }
    }

    // ========================================================
    // 3. DETECTION RESULT
    // ========================================================

    record Detection(
        String id,
        String eventId,
        String ruleId,
        DetectionType type,
        Severity severity,
        double confidence,
        String reason,
        Instant detectedAt
    ) {
        Detection {
            Objects.requireNonNull(id);
            Objects.requireNonNull(eventId);
            Objects.requireNonNull(ruleId);
            Objects.requireNonNull(type);
            Objects.requireNonNull(severity);
            Objects.requireNonNull(reason);
            Objects.requireNonNull(detectedAt);

            if (
                !Double.isFinite(confidence) ||
                confidence < 0 ||
                confidence > 1
            ) {
                throw new ValidationException(
                    "Confidence must be between 0 and 1"
                );
            }
        }
    }

    // ========================================================
    // 4. EVENT STATE MACHINE
    // ========================================================

    static class EventLifecycle {

        private EventState state = EventState.RECEIVED;

        private static final Map<EventState, Set<EventState>> TRANSITIONS =
            Map.of(
                EventState.RECEIVED,
                Set.of(EventState.VALIDATED, EventState.FAILED),

                EventState.VALIDATED,
                Set.of(EventState.EVALUATED, EventState.FAILED),

                EventState.EVALUATED,
                Set.of(EventState.DETECTED, EventState.PROCESSED,
                       EventState.FAILED),

                EventState.DETECTED,
                Set.of(EventState.PROCESSED, EventState.FAILED),

                EventState.PROCESSED,
                Set.of(),

                EventState.FAILED,
                Set.of()
            );

        public void transition(EventState next) {
            if (!TRANSITIONS.get(state).contains(next)) {
                throw new DetectionException(
                    "Invalid transition: " + state + " -> " + next
                );
            }

            state = next;
        }

        public EventState getState() {
            return state;
        }
    }

    // ========================================================
    // 5. DETECTION POLICY INTERFACE
    // ========================================================

    interface DetectionPolicy {
        boolean matches(SecurityEvent event);

        String ruleId();

        String description();

        DetectionType type();

        Severity severity();

        double confidence();
    }

    record RulePolicy(
        String ruleId,
        String description,
        DetectionType type,
        Severity severity,
        double confidence,
        Predicate<SecurityEvent> condition,
        boolean enabled
    ) implements DetectionPolicy {

        RulePolicy {
            Objects.requireNonNull(ruleId);
            Objects.requireNonNull(description);
            Objects.requireNonNull(type);
            Objects.requireNonNull(severity);
            Objects.requireNonNull(condition);

            if (
                ruleId.isBlank() ||
                !Double.isFinite(confidence) ||
                confidence < 0 ||
                confidence > 1
            ) {
                throw new ValidationException("Invalid rule policy");
            }
        }

        @Override
        public boolean matches(SecurityEvent event) {
            return enabled && condition.test(event);
        }
    }

    // ========================================================
    // 6. POLICY REGISTRY
    // ========================================================

    static class PolicyRegistry {

        private final Map<String, DetectionPolicy> policies =
            new HashMap<>();

        public void register(DetectionPolicy policy) {
            if (policies.containsKey(policy.ruleId())) {
                throw new ValidationException(
                    "Duplicate policy: " + policy.ruleId()
                );
            }

            policies.put(policy.ruleId(), policy);
        }

        public List<DetectionPolicy> activePolicies() {
            return policies.values()
                .stream()
                .filter(policy ->
                    !(policy instanceof RulePolicy rule) ||
                    rule.enabled()
                )
                .toList();
        }
    }

    // ========================================================
    // 7. BEHAVIORAL BASELINE SERVICE
    // ========================================================

    record Baseline(
        double mean,
        double standardDeviation,
        int sampleSize
    ) {}

    static class BehavioralDetectionService {

        private final Map<String, Baseline> baselines =
            new HashMap<>();

        private final double threshold;

        BehavioralDetectionService(double threshold) {
            if (threshold <= 0) {
                throw new ValidationException(
                    "Behavioral threshold must be positive"
                );
            }

            this.threshold = threshold;
        }

        public void train(
            String user,
            String eventType,
            List<Double> observations
        ) {
            if (observations.size() < 2) {
                throw new ValidationException(
                    "Insufficient baseline observations"
                );
            }

            if (
                observations.stream().anyMatch(
                    value ->
                        value == null ||
                        !Double.isFinite(value) ||
                        value < 0
                )
            ) {
                throw new ValidationException(
                    "Invalid baseline observations"
                );
            }

            double mean = observations.stream()
                .mapToDouble(Double::doubleValue)
                .average()
                .orElseThrow();

            double variance = observations.stream()
                .mapToDouble(value ->
                    Math.pow(value - mean, 2)
                )
                .sum() / (observations.size() - 1);

            String key = user + ":" + eventType;

            baselines.put(
                key,
                new Baseline(
                    mean,
                    Math.sqrt(variance),
                    observations.size()
                )
            );
        }

        public double score(SecurityEvent event) {
            Baseline baseline = baselines.get(
                event.user() + ":" + event.eventType()
            );

            if (baseline == null) {
                return 0;
            }

            double value = event.numeric("bytes_out");

            if (baseline.standardDeviation() == 0) {
                return value == baseline.mean()
                    ? 0
                    : (value > baseline.mean()
                        ? Double.POSITIVE_INFINITY
                        : Double.NEGATIVE_INFINITY);
            }

            return (
                value - baseline.mean()
            ) / baseline.standardDeviation();
        }

        public boolean isAnomalous(SecurityEvent event) {
            return score(event) >= threshold;
        }
    }

    // ========================================================
    // 8. SLIDING-WINDOW DETECTION
    // ========================================================

    static class AuthenticationPolicy {

        private final int threshold;
        private final Duration window;

        private final Map<String, Deque<Instant>> failures =
            new HashMap<>();

        AuthenticationPolicy(int threshold, Duration window) {
            if (threshold < 1 || window.isNegative() || window.isZero()) {
                throw new ValidationException(
                    "Invalid authentication window"
                );
            }

            this.threshold = threshold;
            this.window = window;
        }

        public int count(SecurityEvent event) {
            if (!event.eventType().equals("authentication_failure")) {
                return 0;
            }

            Deque<Instant> queue = failures.computeIfAbsent(
                event.sourceIp(),
                key -> new ArrayDeque<>()
            );

            Instant cutoff = event.timestamp().minus(window);

            while (
                !queue.isEmpty() &&
                queue.peekFirst().isBefore(cutoff)
            ) {
                queue.removeFirst();
            }

            queue.addLast(event.timestamp());

            return queue.size();
        }

        public boolean matches(SecurityEvent event) {
            return count(event) >= threshold;
        }
    }

    // ========================================================
    // 9. ALERT CORRELATION
    // ========================================================

    static class AlertCorrelationService {

        private final Duration cooldown;

        private final Map<String, Instant> lastAlerts =
            new HashMap<>();

        AlertCorrelationService(Duration cooldown) {
            if (cooldown.isNegative()) {
                throw new ValidationException(
                    "Invalid alert cooldown"
                );
            }

            this.cooldown = cooldown;
        }

        public boolean allow(
            SecurityEvent event,
            String ruleId
        ) {
            String key = event.user() + ":" + ruleId;

            Instant previous = lastAlerts.get(key);

            if (previous != null) {
                if (
                    !event.timestamp().isBefore(previous) &&
                    Duration.between(
                        previous,
                        event.timestamp()
                    ).compareTo(cooldown) < 0
                ) {
                    return false;
                }
            }

            lastAlerts.put(key, event.timestamp());

            return true;
        }
    }

    // ========================================================
    // 10. DETECTION SERVICE
    // ========================================================

    static class DetectionService {

        private final PolicyRegistry registry =
            new PolicyRegistry();

        private final BehavioralDetectionService behavior =
            new BehavioralDetectionService(2.5);

        private final AuthenticationPolicy authentication =
            new AuthenticationPolicy(
                5,
                Duration.ofMinutes(5)
            );

        private final AlertCorrelationService correlation =
            new AlertCorrelationService(
                Duration.ofMinutes(10)
            );

        private final List<Detection> detections =
            new ArrayList<>();

        private final Set<String> processedEvents =
            new HashSet<>();

        public void register(DetectionPolicy policy) {
            registry.register(policy);
        }

        public void train(
            String user,
            String eventType,
            List<Double> observations
        ) {
            behavior.train(user, eventType, observations);
        }

        private void addDetection(
            SecurityEvent event,
            String ruleId,
            DetectionType type,
            Severity severity,
            double confidence,
            String reason
        ) {
            if (!correlation.allow(event, ruleId)) {
                return;
            }

            detections.add(
                new Detection(
                    UUID.randomUUID().toString(),
                    event.id(),
                    ruleId,
                    type,
                    severity,
                    confidence,
                    reason,
                    event.timestamp()
                )
            );
        }

        public EventState process(SecurityEvent event) {
            if (!processedEvents.add(event.id())) {
                throw new DetectionException(
                    "Duplicate event: " + event.id()
                );
            }

            EventLifecycle lifecycle = new EventLifecycle();

            try {
                lifecycle.transition(EventState.VALIDATED);

                boolean detected = false;

                lifecycle.transition(EventState.EVALUATED);

                for (DetectionPolicy policy : registry.activePolicies()) {
                    if (policy.matches(event)) {
                        addDetection(
                            event,
                            policy.ruleId(),
                            policy.type(),
                            policy.severity(),
                            policy.confidence(),
                            policy.description()
                        );

                        detected = true;
                    }
                }

                int failures = authentication.count(event);

                if (failures >= 5) {
                    addDetection(
                        event,
                        "AUTH-BURST-001",
                        DetectionType.THRESHOLD,
                        Severity.HIGH,
                        0.95,
                        failures + " failures within five minutes"
                    );

                    detected = true;
                }

                if (
                    event.eventType().equals("data_transfer") &&
                    behavior.isAnomalous(event)
                ) {
                    double score = behavior.score(event);

                    addDetection(
                        event,
                        "BEHAVIOR-EXFIL-001",
                        DetectionType.BEHAVIORAL,
                        Severity.CRITICAL,
                        Math.min(
                            0.99,
                            0.70 + Math.max(0, score) * 0.05
                        ),
                        "Behavioral deviation z=" + score
                    );

                    detected = true;
                }

                if (detected) {
                    lifecycle.transition(EventState.DETECTED);
                }

                lifecycle.transition(EventState.PROCESSED);

                return lifecycle.getState();

            } catch (RuntimeException exception) {
                lifecycle.transition(EventState.FAILED);
                throw exception;
            }
        }

        public List<Detection> getDetections() {
            return Collections.unmodifiableList(detections);
        }
    }

    // ========================================================
    // 11. EVALUATION SERVICE
    // ========================================================

    record Metrics(
        int truePositive,
        int falsePositive,
        int falseNegative,
        int trueNegative
    ) {
        double precision() {
            int denominator = truePositive + falsePositive;

            return denominator == 0
                ? 0
                : (double) truePositive / denominator;
        }

        double recall() {
            int denominator = truePositive + falseNegative;

            return denominator == 0
                ? 0
                : (double) truePositive / denominator;
        }

        double f1() {
            double p = precision();
            double r = recall();

            return p + r == 0 ? 0 : 2 * p * r / (p + r);
        }

        double falsePositiveRate() {
            int denominator = falsePositive + trueNegative;

            return denominator == 0
                ? 0
                : (double) falsePositive / denominator;
        }
    }

    static class EvaluationService {

        public Metrics evaluate(
            List<SecurityEvent> events,
            List<Detection> detections,
            Set<String> maliciousIds
        ) {
            Set<String> eventIds = events.stream()
                .map(SecurityEvent::id)
                .collect(Collectors.toSet());

            if (!eventIds.containsAll(maliciousIds)) {
                throw new ValidationException(
                    "Ground-truth contains unknown event IDs"
                );
            }

            Set<String> predicted = detections.stream()
                .map(Detection::eventId)
                .collect(Collectors.toSet());

            int tp = 0;
            int fp = 0;
            int fn = 0;
            int tn = 0;

            for (String eventId : eventIds) {
                boolean actual = maliciousIds.contains(eventId);
                boolean detected = predicted.contains(eventId);

                if (actual && detected) tp++;
                else if (!actual && detected) fp++;
                else if (actual) fn++;
                else tn++;
            }

            return new Metrics(tp, fp, fn, tn);
        }
    }

    // ========================================================
    // 12. THRESHOLD CALIBRATION
    // ========================================================

    record CalibrationResult(
        double threshold,
        Metrics metrics
    ) {}

    static class CalibrationService {

        public List<CalibrationResult> calibrate(
            List<Double> values,
            List<Boolean> labels,
            List<Double> thresholds
        ) {
            if (
                values.isEmpty() ||
                values.size() != labels.size() ||
                thresholds.isEmpty()
            ) {
                throw new ValidationException(
                    "Invalid calibration dataset"
                );
            }

            List<CalibrationResult> results = new ArrayList<>();

            for (double threshold : thresholds) {
                int tp = 0;
                int fp = 0;
                int fn = 0;
                int tn = 0;

                for (int i = 0; i < values.size(); i++) {
                    boolean predicted = values.get(i) >= threshold;
                    boolean actual = labels.get(i);

                    if (predicted && actual) tp++;
                    else if (predicted) fp++;
                    else if (actual) fn++;
                    else tn++;
                }

                results.add(
                    new CalibrationResult(
                        threshold,
                        new Metrics(tp, fp, fn, tn)
                    )
                );
            }

            return List.copyOf(results);
        }
    }

    // ========================================================
    // 13. SAMPLE DATA
    // ========================================================

    static List<SecurityEvent> createEvents() {
        Instant base = Instant.parse("2026-12-01T08:00:00Z");

        List<SecurityEvent> events = new ArrayList<>();

        events.add(new SecurityEvent(
            "EVT-001", base, "admin01", "10.0.0.5",
            "privileged_access", Map.of(),
            Map.of("managed_device", true)
        ));

        events.add(new SecurityEvent(
            "EVT-002", base.plusSeconds(60), "admin02", "10.0.0.9",
            "privileged_access", Map.of(),
            Map.of("managed_device", false)
        ));

        events.add(new SecurityEvent(
            "EVT-003", base.plusSeconds(120), "analyst01", "10.0.0.12",
            "data_transfer", Map.of("bytes_out", 108.0), Map.of()
        ));

        events.add(new SecurityEvent(
            "EVT-004", base.plusSeconds(180), "analyst01", "10.0.0.12",
            "data_transfer", Map.of("bytes_out", 500.0), Map.of()
        ));

        events.add(new SecurityEvent(
            "EVT-005", base.plusSeconds(240), "user01", "192.0.2.10",
            "authentication_success", Map.of(), Map.of()
        ));

        events.add(new SecurityEvent(
            "EVT-006", base.plusSeconds(300), "user02", "198.51.100.20",
            "file_execution", Map.of(),
            Map.of("malicious_hash", true)
        ));

        for (int i = 0; i < 8; i++) {
            events.add(new SecurityEvent(
                String.format("EVT-%03d", i + 7),
                base.plusSeconds((10L + i) * 60),
                "unknown_user",
                "203.0.113.55",
                "authentication_failure",
                Map.of(),
                Map.of()
            ));
        }

        return List.copyOf(events);
    }

    // ========================================================
    // 14. EXECUTION
    // ========================================================

    public static void main(String[] args) {

        DetectionService service = new DetectionService();

        service.register(new RulePolicy(
            "PRIV-001",
            "Unmanaged privileged access",
            DetectionType.SIGNATURE,
            Severity.HIGH,
            0.98,
            event ->
                event.eventType().equals("privileged_access") &&
                !event.bool("managed_device"),
            true
        ));

        service.register(new RulePolicy(
            "MALWARE-001",
            "Known malicious file execution",
            DetectionType.SIGNATURE,
            Severity.CRITICAL,
            0.999,
            event ->
                event.eventType().equals("file_execution") &&
                event.bool("malicious_hash"),
            true
        ));

        service.train(
            "analyst01",
            "data_transfer",
            List.of(
                100.0, 110.0, 95.0, 105.0, 115.0,
                100.0, 108.0, 98.0, 102.0, 112.0
            )
        );

        List<SecurityEvent> events = createEvents();

        for (SecurityEvent event : events) {
            service.process(event);
        }

        Set<String> maliciousIds = Set.of(
            "EVT-002",
            "EVT-004",
            "EVT-006",
            "EVT-010"
        );

        EvaluationService evaluator = new EvaluationService();

        Metrics metrics = evaluator.evaluate(
            events,
            service.getDetections(),
            maliciousIds
        );

        System.out.println("ENTERPRISE DETECTION REPORT");
        System.out.println("====================================");

        for (Detection detection : service.getDetections()) {
            System.out.printf(
                "%s | %s | %s | %.3f | %s%n",
                detection.eventId(),
                detection.ruleId(),
                detection.severity(),
                detection.confidence(),
                detection.reason()
            );
        }

        System.out.println("\nPERFORMANCE METRICS");

        System.out.println("TP: " + metrics.truePositive());
        System.out.println("FP: " + metrics.falsePositive());
        System.out.println("FN: " + metrics.falseNegative());
        System.out.println("TN: " + metrics.trueNegative());

        System.out.printf("Precision: %.4f%n", metrics.precision());
        System.out.printf("Recall: %.4f%n", metrics.recall());
        System.out.printf("F1-score: %.4f%n", metrics.f1());

        System.out.printf(
            "False positive rate: %.4f%n",
            metrics.falsePositiveRate()
        );

        CalibrationService calibrator = new CalibrationService();

        List<CalibrationResult> calibration =
            calibrator.calibrate(
                List.of(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0),
                List.of(
                    false, false, false, true,
                    false, true, true, true
                ),
                List.of(3.0, 4.0, 5.0, 6.0)
            );

        System.out.println("\nTHRESHOLD CALIBRATION");

        calibration.forEach(result ->
            System.out.printf(
                "Threshold %.1f | Precision %.3f | Recall %.3f | F1 %.3f%n",
                result.threshold(),
                result.metrics().precision(),
                result.metrics().recall(),
                result.metrics().f1()
            )
        );

        System.out.println(
            "\nTotal detections: " + service.getDetections().size()
        );
    }
}
