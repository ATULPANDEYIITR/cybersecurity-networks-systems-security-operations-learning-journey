import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * Enterprise Security Incident Triage and Assessment System.
 *
 * Java 17.
 *
 * Models:
 * - Security alert ingestion and validation.
 * - Asset and identity inventory.
 * - Alert correlation.
 * - Affected-resource scoping.
 * - Severity and confidence assessment.
 * - Incident management and state transitions.
 * - Triage policy evaluation.
 * - Audit timelines.
 *
 * Run:
 * javac IncidentTriage.java
 * java IncidentTriage
 */
public class IncidentTriage {

    // -----------------------------------------------------------------------
    // Domain enumerations
    // -----------------------------------------------------------------------

    enum Severity {
        INFORMATIONAL(1),
        LOW(2),
        MEDIUM(3),
        HIGH(4),
        CRITICAL(5);

        private final int level;

        Severity(int level) {
            this.level = level;
        }

        int level() {
            return level;
        }

        static Severity fromScore(int score) {
            if (score >= 100) return CRITICAL;
            if (score >= 80) return HIGH;
            if (score >= 55) return MEDIUM;
            if (score >= 30) return LOW;
            return INFORMATIONAL;
        }
    }

    enum Confidence {
        LOW, MEDIUM, HIGH
    }

    enum AlertStatus {
        NEW, VALIDATED, INVALID
    }

    enum IncidentStatus {
        OPEN,
        INVESTIGATING,
        CONTAINED,
        RESOLVED,
        FALSE_POSITIVE
    }

    enum Criticality {
        LOW, MEDIUM, HIGH, CRITICAL
    }

    enum TriageDecision {
        ESCALATE,
        INVESTIGATE,
        MONITOR,
        CLOSE
    }

    // -----------------------------------------------------------------------
    // Exceptions
    // -----------------------------------------------------------------------

    static class TriageException extends RuntimeException {
        TriageException(String message) {
            super(message);
        }
    }

    static class ValidationException extends TriageException {
        ValidationException(String message) {
            super(message);
        }
    }

    static class TransitionException extends TriageException {
        TransitionException(String message) {
            super(message);
        }
    }

    // -----------------------------------------------------------------------
    // Validation utility
    // -----------------------------------------------------------------------

    static String requireText(String value, String field) {
        if (
            value == null ||
            value.isBlank() ||
            value.length() > 500
        ) {
            throw new ValidationException("Invalid " + field);
        }

        return value.trim();
    }

    static <T> T requireNonNull(T value, String field) {
        if (value == null) {
            throw new ValidationException(field + " is required.");
        }

        return value;
    }

    // -----------------------------------------------------------------------
    // Immutable domain records
    // -----------------------------------------------------------------------

    record Host(
        String id,
        String hostname,
        Criticality criticality,
        String environment,
        String businessUnit,
        boolean internetExposed
    ) {
        Host {
            requireText(id, "host ID");
            requireText(hostname, "hostname");
            requireNonNull(criticality, "criticality");
            requireText(environment, "environment");
            requireText(businessUnit, "business unit");
        }
    }

    record Account(
        String id,
        String type,
        int privilegeLevel,
        String businessUnit,
        boolean privileged,
        boolean serviceAccount
    ) {
        Account {
            requireText(id, "account ID");
            requireText(type, "account type");
            requireText(businessUnit, "business unit");

            if (privilegeLevel < 0 || privilegeLevel > 10) {
                throw new ValidationException(
                    "Privilege level must be 0-10."
                );
            }
        }
    }

    record Evidence(
        String evidenceType,
        String description,
        String source,
        Instant observedAt
    ) {
        Evidence {
            requireText(evidenceType, "evidence type");
            requireText(description, "evidence description");
            requireText(source, "evidence source");
            requireNonNull(observedAt, "evidence timestamp");
        }
    }

    record TimelineEvent(
        Instant timestamp,
        String event,
        String actor,
        String details
    ) {
        TimelineEvent {
            requireNonNull(timestamp, "timeline timestamp");
            requireText(event, "event");
            requireText(actor, "actor");
            requireText(details, "details");
        }
    }

    // -----------------------------------------------------------------------
    // Mutable alert aggregate
    // -----------------------------------------------------------------------

    static final class SecurityAlert {

        private final String id;
        private final String ruleId;
        private final String title;
        private final String source;

        private final Instant observedAt;
        private final Instant receivedAt;

        private final Set<String> hostIds;
        private final Set<String> accountIds;
        private final Set<String> indicators;

        private final Severity severity;
        private final Confidence confidence;
        private final List<Evidence> evidence;

        private AlertStatus status = AlertStatus.NEW;
        private final List<String> validationErrors = new ArrayList<>();

        SecurityAlert(
            String id,
            String ruleId,
            String title,
            String source,
            Instant observedAt,
            Instant receivedAt,
            Set<String> hostIds,
            Set<String> accountIds,
            Set<String> indicators,
            Severity severity,
            Confidence confidence,
            List<Evidence> evidence
        ) {
            this.id = requireText(id, "alert ID");
            this.ruleId = requireText(ruleId, "rule ID");
            this.title = requireText(title, "title");
            this.source = requireText(source, "source");

            this.observedAt = requireNonNull(
                observedAt, "observation timestamp"
            );

            this.receivedAt = requireNonNull(
                receivedAt, "receipt timestamp"
            );

            this.hostIds = immutableIdentifiers(hostIds);
            this.accountIds = immutableIdentifiers(accountIds);
            this.indicators = immutableIdentifiers(indicators);

            this.severity = requireNonNull(severity, "severity");
            this.confidence = requireNonNull(confidence, "confidence");

            this.evidence = List.copyOf(evidence);

            if (this.evidence.size() > 100) {
                throw new ValidationException("Evidence limit exceeded.");
            }
        }

        private static Set<String> immutableIdentifiers(
            Set<String> identifiers
        ) {
            if (identifiers == null) {
                return Set.of();
            }

            Set<String> copy = new LinkedHashSet<>();

            for (String id : identifiers) {
                copy.add(requireText(id, "entity identifier"));
            }

            return Collections.unmodifiableSet(copy);
        }

        boolean validate() {
            validationErrors.clear();

            if (observedAt.isAfter(receivedAt.plus(Duration.ofMinutes(5)))) {
                validationErrors.add(
                    "Observation timestamp is too far in the future."
                );
            }

            if (hostIds.isEmpty() && accountIds.isEmpty()) {
                validationErrors.add(
                    "No identifiable affected entity."
                );
            }

            status = validationErrors.isEmpty()
                ? AlertStatus.VALIDATED
                : AlertStatus.INVALID;

            return status == AlertStatus.VALIDATED;
        }

        Set<String> entities() {
            Set<String> result = new HashSet<>();

            hostIds.forEach(id -> result.add("H:" + id));
            accountIds.forEach(id -> result.add("A:" + id));
            indicators.forEach(id -> result.add("I:" + id));

            return result;
        }

        String id() { return id; }
        String title() { return title; }
        Instant observedAt() { return observedAt; }
        Set<String> hostIds() { return hostIds; }
        Set<String> accountIds() { return accountIds; }
        Set<String> indicators() { return indicators; }
        Severity severity() { return severity; }
        Confidence confidence() { return confidence; }
        AlertStatus status() { return status; }

        List<String> validationErrors() {
            return List.copyOf(validationErrors);
        }
    }

    // -----------------------------------------------------------------------
    // Asset inventory service
    // -----------------------------------------------------------------------

    static final class AssetInventory {

        private final Map<String, Host> hosts = new HashMap<>();
        private final Map<String, Account> accounts = new HashMap<>();

        void registerHost(Host host) {
            if (hosts.putIfAbsent(host.id(), host) != null) {
                throw new ValidationException(
                    "Duplicate host: " + host.id()
                );
            }
        }

        void registerAccount(Account account) {
            if (accounts.putIfAbsent(account.id(), account) != null) {
                throw new ValidationException(
                    "Duplicate account: " + account.id()
                );
            }
        }

        Scope determineScope(List<SecurityAlert> alerts) {
            Set<String> hostIds = alerts.stream()
                .flatMap(a -> a.hostIds().stream())
                .collect(Collectors.toCollection(LinkedHashSet::new));

            Set<String> accountIds = alerts.stream()
                .flatMap(a -> a.accountIds().stream())
                .collect(Collectors.toCollection(LinkedHashSet::new));

            List<Host> knownHosts = hostIds.stream()
                .filter(hosts::containsKey)
                .map(hosts::get)
                .toList();

            List<Account> knownAccounts = accountIds.stream()
                .filter(accounts::containsKey)
                .map(accounts::get)
                .toList();

            Set<String> unknownHosts = hostIds.stream()
                .filter(id -> !hosts.containsKey(id))
                .collect(Collectors.toSet());

            Set<String> unknownAccounts = accountIds.stream()
                .filter(id -> !accounts.containsKey(id))
                .collect(Collectors.toSet());

            Set<String> criticalHosts = knownHosts.stream()
                .filter(h -> h.criticality() == Criticality.CRITICAL)
                .map(Host::id)
                .collect(Collectors.toSet());

            Set<String> exposedHosts = knownHosts.stream()
                .filter(Host::internetExposed)
                .map(Host::id)
                .collect(Collectors.toSet());

            Set<String> privilegedAccounts = knownAccounts.stream()
                .filter(Account::privileged)
                .map(Account::id)
                .collect(Collectors.toSet());

            Set<String> serviceAccounts = knownAccounts.stream()
                .filter(Account::serviceAccount)
                .map(Account::id)
                .collect(Collectors.toSet());

            return new Scope(
                hostIds,
                accountIds,
                unknownHosts,
                unknownAccounts,
                criticalHosts,
                exposedHosts,
                privilegedAccounts,
                serviceAccounts
            );
        }
    }

    // -----------------------------------------------------------------------
    // Scope value object
    // -----------------------------------------------------------------------

    record Scope(
        Set<String> hostIds,
        Set<String> accountIds,
        Set<String> unknownHosts,
        Set<String> unknownAccounts,
        Set<String> criticalHosts,
        Set<String> internetExposedHosts,
        Set<String> privilegedAccounts,
        Set<String> serviceAccounts
    ) {
        Scope {
            hostIds = Set.copyOf(hostIds);
            accountIds = Set.copyOf(accountIds);
            unknownHosts = Set.copyOf(unknownHosts);
            unknownAccounts = Set.copyOf(unknownAccounts);
            criticalHosts = Set.copyOf(criticalHosts);
            internetExposedHosts = Set.copyOf(internetExposedHosts);
            privilegedAccounts = Set.copyOf(privilegedAccounts);
            serviceAccounts = Set.copyOf(serviceAccounts);
        }
    }

    // -----------------------------------------------------------------------
    // Alert correlation
    // -----------------------------------------------------------------------

    static final class CorrelationService {

        private final Duration correlationWindow;

        CorrelationService(Duration correlationWindow) {
            this.correlationWindow = requireNonNull(
                correlationWindow, "correlation window"
            );

            if (
                correlationWindow.isNegative() ||
                correlationWindow.isZero()
            ) {
                throw new ValidationException(
                    "Correlation window must be positive."
                );
            }
        }

        List<List<SecurityAlert>> correlate(
            List<SecurityAlert> alerts
        ) {
            List<SecurityAlert> valid = alerts.stream()
                .filter(a -> a.status() == AlertStatus.VALIDATED)
                .sorted(Comparator.comparing(SecurityAlert::observedAt))
                .toList();

            Map<String, Set<String>> entityIndex = new HashMap<>();
            Map<String, SecurityAlert> byId = new LinkedHashMap<>();

            for (SecurityAlert alert : valid) {
                byId.put(alert.id(), alert);

                for (String entity : alert.entities()) {
                    entityIndex.computeIfAbsent(
                        entity,
                        key -> new LinkedHashSet<>()
                    ).add(alert.id());
                }
            }

            Set<String> remaining = new LinkedHashSet<>(byId.keySet());
            List<List<SecurityAlert>> groups = new ArrayList<>();

            while (!remaining.isEmpty()) {
                String root = remaining.iterator().next();
                remaining.remove(root);

                ArrayDeque<String> queue = new ArrayDeque<>();
                queue.add(root);

                List<SecurityAlert> group = new ArrayList<>();

                while (!queue.isEmpty()) {
                    SecurityAlert current = byId.get(queue.removeFirst());
                    group.add(current);

                    Set<String> candidates = new HashSet<>();

                    for (String entity : current.entities()) {
                        candidates.addAll(
                            entityIndex.getOrDefault(entity, Set.of())
                        );
                    }

                    for (String candidateId : candidates) {
                        if (!remaining.contains(candidateId)) {
                            continue;
                        }

                        SecurityAlert candidate = byId.get(candidateId);

                        Duration difference = Duration.between(
                            current.observedAt(),
                            candidate.observedAt()
                        ).abs();

                        if (
                            difference.compareTo(correlationWindow) <= 0
                        ) {
                            remaining.remove(candidateId);
                            queue.addLast(candidateId);
                        }
                    }
                }

                groups.add(List.copyOf(group));
            }

            return List.copyOf(groups);
        }
    }

    // -----------------------------------------------------------------------
    // Risk assessment
    // -----------------------------------------------------------------------

    record Assessment(
        int riskScore,
        Severity severity,
        Confidence confidence,
        List<String> rationale
    ) {
        Assessment {
            if (riskScore < 0 || riskScore > 100) {
                throw new ValidationException("Invalid risk score.");
            }

            rationale = List.copyOf(rationale);
        }
    }

    static final class RiskAssessmentService {

        Assessment assess(
            List<SecurityAlert> alerts,
            Scope scope
        ) {
            if (alerts.isEmpty()) {
                throw new ValidationException(
                    "Cannot assess an empty alert group."
                );
            }

            int maxSeverity = alerts.stream()
                .mapToInt(a -> a.severity().level())
                .max()
                .orElseThrow();

            boolean highConfidence = alerts.stream()
                .anyMatch(a -> a.confidence() == Confidence.HIGH);

            boolean mediumConfidence = alerts.stream()
                .anyMatch(a -> a.confidence() == Confidence.MEDIUM);

            int score = maxSeverity * 12;
            List<String> rationale = new ArrayList<>();

            rationale.add("Maximum alert severity: " + score);

            Confidence confidence = Confidence.LOW;

            if (highConfidence) {
                score += 15;
                confidence = Confidence.HIGH;
                rationale.add("High confidence: +15");
            } else if (mediumConfidence) {
                score += 8;
                confidence = Confidence.MEDIUM;
                rationale.add("Medium confidence: +8");
            }

            if (!scope.criticalHosts().isEmpty()) {
                score += 20;
                rationale.add("Critical infrastructure: +20");
            }

            if (!scope.internetExposedHosts().isEmpty()) {
                score += 10;
                rationale.add("Internet exposure: +10");
            }

            if (!scope.privilegedAccounts().isEmpty()) {
                score += 20;
                rationale.add("Privileged account: +20");
            }

            if (
                !scope.unknownHosts().isEmpty() ||
                !scope.unknownAccounts().isEmpty()
            ) {
                score += 10;
                rationale.add("Unknown inventory entities: +10");
            }

            if (alerts.size() >= 5) {
                score += 10;
                rationale.add("Multiple correlated alerts: +10");
            }

            if (scope.hostIds().size() >= 5) {
                score += 5;
                rationale.add("Broad host scope: +5");
            }

            score = Math.min(score, 100);

            return new Assessment(
                score,
                Severity.fromScore(score),
                confidence,
                rationale
            );
        }
    }

    // -----------------------------------------------------------------------
    // Policy object
    // -----------------------------------------------------------------------

    static final class TriagePolicy {

        TriageDecision evaluate(
            Assessment assessment,
            Scope scope
        ) {
            if (assessment.severity() == Severity.CRITICAL) {
                return TriageDecision.ESCALATE;
            }

            if (
                assessment.severity() == Severity.HIGH &&
                assessment.confidence() != Confidence.LOW
            ) {
                return TriageDecision.ESCALATE;
            }

            if (
                !scope.criticalHosts().isEmpty() ||
                !scope.privilegedAccounts().isEmpty()
            ) {
                return TriageDecision.ESCALATE;
            }

            if (
                assessment.severity() == Severity.HIGH ||
                assessment.severity() == Severity.MEDIUM
            ) {
                return TriageDecision.INVESTIGATE;
            }

            if (assessment.confidence() == Confidence.LOW) {
                return TriageDecision.MONITOR;
            }

            return assessment.severity() == Severity.LOW
                ? TriageDecision.MONITOR
                : TriageDecision.CLOSE;
        }
    }

    // -----------------------------------------------------------------------
    // Incident aggregate and lifecycle
    // -----------------------------------------------------------------------

    static final class Incident {

        private static final Map<IncidentStatus, Set<IncidentStatus>>
            TRANSITIONS = buildTransitions();

        private final String id;
        private final String title;
        private final Set<String> alertIds;
        private final Set<String> hostIds;
        private final Set<String> accountIds;
        private final Set<String> indicators;

        private final Severity severity;
        private final Confidence confidence;
        private final int riskScore;

        private IncidentStatus status;
        private final Instant createdAt;
        private Instant updatedAt;

        private final List<String> rationale;
        private final List<TimelineEvent> timeline;

        Incident(
            List<SecurityAlert> alerts,
            Assessment assessment
        ) {
            if (alerts.isEmpty()) {
                throw new ValidationException("Empty incident.");
            }

            this.id = "INC-" + UUID.randomUUID();
            this.title = "Security incident: " + alerts.get(0).title();

            this.alertIds = alerts.stream()
                .map(SecurityAlert::id)
                .collect(Collectors.toUnmodifiableSet());

            this.hostIds = alerts.stream()
                .flatMap(a -> a.hostIds().stream())
                .collect(Collectors.toUnmodifiableSet());

            this.accountIds = alerts.stream()
                .flatMap(a -> a.accountIds().stream())
                .collect(Collectors.toUnmodifiableSet());

            this.indicators = alerts.stream()
                .flatMap(a -> a.indicators().stream())
                .collect(Collectors.toUnmodifiableSet());

            this.severity = assessment.severity();
            this.confidence = assessment.confidence();
            this.riskScore = assessment.riskScore();

            this.status = IncidentStatus.OPEN;
            this.createdAt = Instant.now();
            this.updatedAt = createdAt;

            this.rationale = assessment.rationale();
            this.timeline = new ArrayList<>();

            addEvent(
                "INCIDENT_CREATED",
                "SYSTEM",
                "Incident created from correlated alerts."
            );
        }

        private static Map<IncidentStatus, Set<IncidentStatus>>
        buildTransitions() {
            Map<IncidentStatus, Set<IncidentStatus>> result =
                new EnumMap<>(IncidentStatus.class);

            result.put(
                IncidentStatus.OPEN,
                Set.of(
                    IncidentStatus.INVESTIGATING,
                    IncidentStatus.CONTAINED,
                    IncidentStatus.FALSE_POSITIVE
                )
            );

            result.put(
                IncidentStatus.INVESTIGATING,
                Set.of(
                    IncidentStatus.CONTAINED,
                    IncidentStatus.RESOLVED,
                    IncidentStatus.FALSE_POSITIVE
                )
            );

            result.put(
                IncidentStatus.CONTAINED,
                Set.of(
                    IncidentStatus.INVESTIGATING,
                    IncidentStatus.RESOLVED
                )
            );

            result.put(
                IncidentStatus.RESOLVED,
                Set.of(IncidentStatus.INVESTIGATING)
            );

            result.put(
                IncidentStatus.FALSE_POSITIVE,
                Set.of()
            );

            return Collections.unmodifiableMap(result);
        }

        void transition(
            IncidentStatus next,
            String actor,
            String reason
        ) {
            requireText(actor, "actor");
            requireText(reason, "reason");

            if (!TRANSITIONS.get(status).contains(next)) {
                throw new TransitionException(
                    "Transition " + status + " -> " + next + " rejected."
                );
            }

            IncidentStatus previous = status;
            status = next;
            updatedAt = Instant.now();

            addEvent(
                "STATUS_CHANGED",
                actor,
                previous + " -> " + next + "; " + reason
            );
        }

        private void addEvent(
            String event,
            String actor,
            String details
        ) {
            timeline.add(new TimelineEvent(
                Instant.now(),
                event,
                actor,
                details
            ));
        }

        String id() { return id; }
        String title() { return title; }
        Severity severity() { return severity; }
        Confidence confidence() { return confidence; }
        IncidentStatus status() { return status; }
        int riskScore() { return riskScore; }
        Set<String> hostIds() { return hostIds; }
        Set<String> accountIds() { return accountIds; }
        List<String> rationale() { return rationale; }
        List<TimelineEvent> timeline() { return List.copyOf(timeline); }
    }

    // -----------------------------------------------------------------------
    // Incident application service
    // -----------------------------------------------------------------------

    static final class IncidentTriageService {

        private final AssetInventory inventory;
        private final CorrelationService correlationService;
        private final RiskAssessmentService riskService;
        private final TriagePolicy policy;

        private final Map<String, Incident> incidents = new LinkedHashMap<>();

        IncidentTriageService(AssetInventory inventory) {
            this.inventory = inventory;
            this.correlationService = new CorrelationService(
                Duration.ofMinutes(60)
            );
            this.riskService = new RiskAssessmentService();
            this.policy = new TriagePolicy();
        }

        List<Incident> process(List<SecurityAlert> alerts) {
            if (alerts.size() > 100000) {
                throw new ValidationException("Alert batch too large.");
            }

            Set<String> seen = new HashSet<>();
            List<SecurityAlert> valid = new ArrayList<>();

            for (SecurityAlert alert : alerts) {
                if (!seen.add(alert.id())) {
                    throw new ValidationException(
                        "Duplicate alert ID: " + alert.id()
                    );
                }

                if (alert.validate()) {
                    valid.add(alert);
                } else {
                    System.err.println(
                        "[REJECTED] " + alert.id() +
                        ": " + alert.validationErrors()
                    );
                }
            }

            List<List<SecurityAlert>> groups =
                correlationService.correlate(valid);

            List<Incident> result = new ArrayList<>();

            for (List<SecurityAlert> group : groups) {
                Scope scope = inventory.determineScope(group);

                Assessment assessment = riskService.assess(
                    group, scope
                );

                TriageDecision decision = policy.evaluate(
                    assessment, scope
                );

                Incident incident = new Incident(
                    group, assessment
                );

                if (decision == TriageDecision.ESCALATE) {
                    incident.transition(
                        IncidentStatus.INVESTIGATING,
                        "SOC_TIER_1",
                        "Risk assessment requires escalation."
                    );
                }

                incidents.put(incident.id(), incident);
                result.add(incident);

                printReport(incident, decision, scope);
            }

            return List.copyOf(result);
        }

        private void printReport(
            Incident incident,
            TriageDecision decision,
            Scope scope
        ) {
            System.out.println("\n-----------------------------------");
            System.out.println("Incident: " + incident.id());
            System.out.println("Title: " + incident.title());
            System.out.println("Severity: " + incident.severity());
            System.out.println("Risk score: " + incident.riskScore());
            System.out.println("Confidence: " + incident.confidence());
            System.out.println("Decision: " + decision);
            System.out.println("Status: " + incident.status());
            System.out.println("Affected hosts: " + incident.hostIds());
            System.out.println(
                "Affected accounts: " + incident.accountIds()
            );
            System.out.println(
                "Unknown hosts: " + scope.unknownHosts()
            );
            System.out.println(
                "Unknown accounts: " + scope.unknownAccounts()
            );
            System.out.println("Rationale:");

            incident.rationale().forEach(
                item -> System.out.println(" - " + item)
            );
        }

        Incident findIncident(String id) {
            Incident incident = incidents.get(id);

            if (incident == null) {
                throw new TriageException("Incident not found.");
            }

            return incident;
        }
    }

    // -----------------------------------------------------------------------
    // Demonstration
    // -----------------------------------------------------------------------

    private static SecurityAlert createAlert(
        String id,
        String ruleId,
        String title,
        String source,
        Instant observedAt,
        Instant receivedAt,
        Set<String> hosts,
        Set<String> accounts,
        Set<String> indicators,
        Severity severity,
        Confidence confidence
    ) {
        return new SecurityAlert(
            id,
            ruleId,
            title,
            source,
            observedAt,
            receivedAt,
            hosts,
            accounts,
            indicators,
            severity,
            confidence,
            List.of()
        );
    }

    public static void main(String[] args) {
        try {
            AssetInventory inventory = new AssetInventory();

            inventory.registerHost(new Host(
                "HOST-001",
                "finance-db-01",
                Criticality.CRITICAL,
                "PRODUCTION",
                "FINANCE",
                true
            ));

            inventory.registerHost(new Host(
                "HOST-002",
                "web-server-01",
                Criticality.HIGH,
                "PRODUCTION",
                "APPLICATIONS",
                true
            ));

            inventory.registerHost(new Host(
                "HOST-003",
                "workstation-01",
                Criticality.MEDIUM,
                "CORPORATE",
                "OPERATIONS",
                false
            ));

            inventory.registerAccount(new Account(
                "ACC-001",
                "HUMAN",
                10,
                "FINANCE",
                true,
                false
            ));

            inventory.registerAccount(new Account(
                "ACC-002",
                "SERVICE",
                8,
                "APPLICATIONS",
                true,
                true
            ));

            inventory.registerAccount(new Account(
                "ACC-003",
                "HUMAN",
                2,
                "OPERATIONS",
                false,
                false
            ));

            Instant now = Instant.now();

            List<SecurityAlert> alerts = List.of(
                createAlert(
                    "ALT-001",
                    "DET-AUTH-001",
                    "Privileged account anomalous login",
                    "IDENTITY_MONITOR",
                    now.minus(Duration.ofMinutes(8)),
                    now,
                    Set.of("HOST-001"),
                    Set.of("ACC-001"),
                    Set.of("IP:198.51.100.20"),
                    Severity.HIGH,
                    Confidence.HIGH
                ),
                createAlert(
                    "ALT-002",
                    "DET-ENDPOINT-002",
                    "Suspicious process execution",
                    "ENDPOINT_DETECTION",
                    now.minus(Duration.ofMinutes(5)),
                    now,
                    Set.of("HOST-001", "HOST-002"),
                    Set.of("ACC-002"),
                    Set.of("IP:198.51.100.20", "HASH:abc123"),
                    Severity.HIGH,
                    Confidence.HIGH
                ),
                createAlert(
                    "ALT-003",
                    "DET-NETWORK-003",
                    "Suspicious outbound connection",
                    "NETWORK_MONITOR",
                    now.minus(Duration.ofMinutes(3)),
                    now,
                    Set.of("HOST-002"),
                    Set.of("ACC-002"),
                    Set.of("IP:198.51.100.20"),
                    Severity.MEDIUM,
                    Confidence.MEDIUM
                ),
                createAlert(
                    "ALT-004",
                    "DET-INVALID-004",
                    "Unattributed security event",
                    "UNKNOWN_SENSOR",
                    now,
                    now,
                    Set.of(),
                    Set.of(),
                    Set.of(),
                    Severity.LOW,
                    Confidence.LOW
                )
            );

            IncidentTriageService service =
                new IncidentTriageService(inventory);

            List<Incident> incidents = service.process(alerts);

            if (incidents.isEmpty()) {
                throw new TriageException(
                    "No valid incidents were generated."
                );
            }

            System.out.println(
                "\nTotal incidents processed: " + incidents.size()
            );

            Incident first = service.findIncident(
                incidents.get(0).id()
            );

            System.out.println(
                "Audit events: " + first.timeline().size()
            );

        } catch (TriageException exception) {
            System.err.println(
                "[TRIAGE ERROR] " + exception.getMessage()
            );
            System.exit(1);
        } catch (Exception exception) {
            System.err.println(
                "[SYSTEM ERROR] " + exception.getMessage()
            );
            System.exit(1);
        }
    }
}
