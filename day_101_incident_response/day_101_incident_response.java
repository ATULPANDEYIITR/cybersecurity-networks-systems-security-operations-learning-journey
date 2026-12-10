import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/*
 * Enterprise Incident Response Management System
 *
 * Java 17
 * Standard library only.
 *
 * Models incident ownership, lifecycle governance,
 * evidence management, response actions, policy evaluation,
 * and auditable state transitions.
 */

public class IncidentResponseSystem {

    // -----------------------------------------------------
    // Enumerations
    // -----------------------------------------------------

    enum Phase {
        PREPARATION,
        IDENTIFICATION,
        CONTAINMENT,
        ERADICATION,
        RECOVERY,
        LESSONS_LEARNED,
        CLOSED
    }

    enum Severity {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    enum Category {
        MALWARE,
        PHISHING,
        UNAUTHORIZED_ACCESS,
        DATA_BREACH,
        DENIAL_OF_SERVICE,
        INSIDER_THREAT,
        NETWORK_INTRUSION,
        OTHER
    }

    enum EvidenceType {
        LOG,
        NETWORK,
        FILE,
        MEMORY,
        EMAIL,
        SCREENSHOT,
        OTHER
    }

    enum ActionStatus {
        OPEN,
        IN_PROGRESS,
        COMPLETED,
        CANCELLED
    }

    enum Role {
        SOC_ANALYST,
        INCIDENT_RESPONDER,
        FORENSICS_ANALYST,
        SECURITY_LEAD,
        INCIDENT_COMMANDER,
        OPERATIONS_LEAD,
        SECURITY_MANAGER
    }

    // -----------------------------------------------------
    // Exceptions
    // -----------------------------------------------------

    static class IncidentException extends RuntimeException {
        IncidentException(String message) {
            super(message);
        }
    }

    static class ValidationException extends IncidentException {
        ValidationException(String message) {
            super(message);
        }
    }

    static class PolicyViolationException extends IncidentException {
        PolicyViolationException(String message) {
            super(message);
        }
    }

    static class AuthorizationException extends IncidentException {
        AuthorizationException(String message) {
            super(message);
        }
    }

    // -----------------------------------------------------
    // Validation
    // -----------------------------------------------------

    static final Pattern IDENTIFIER_PATTERN =
        Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.:-]{1,99}");

    static String validateText(
        String value,
        String field,
        int minimum,
        int maximum
    ) {
        Objects.requireNonNull(value, field + " cannot be null.");

        String normalized = value.strip();

        if (normalized.length() < minimum ||
            normalized.length() > maximum) {
            throw new ValidationException(
                field + " must contain " +
                minimum + "-" + maximum + " characters."
            );
        }

        if (normalized.chars().anyMatch(
            character -> Character.isISOControl(character) &&
                         character != '\n' &&
                         character != '\r' &&
                         character != '\t'
        )) {
            throw new ValidationException(
                field + " contains invalid control characters."
            );
        }

        return normalized;
    }

    static String validateIdentifier(String value) {
        if (value == null ||
            !IDENTIFIER_PATTERN.matcher(value).matches()) {
            throw new ValidationException("Invalid identifier.");
        }

        return value;
    }

    // -----------------------------------------------------
    // Immutable domain records
    // -----------------------------------------------------

    record Actor(
        String username,
        Role role
    ) {
        Actor {
            username = validateText(username, "Username", 2, 100);
            Objects.requireNonNull(role, "Role is required.");
        }
    }

    record Evidence(
        String id,
        EvidenceType type,
        String description,
        String source,
        String collectedBy,
        Instant collectedAt,
        String sha256
    ) {
        Evidence {
            id = validateText(id, "Evidence ID", 2, 100);
            Objects.requireNonNull(type);
            description = validateText(
                description, "Evidence description", 5, 1000
            );
            source = validateText(source, "Evidence source", 2, 150);
            collectedBy = validateText(
                collectedBy, "Collector", 2, 100
            );
            Objects.requireNonNull(collectedAt);

            if (sha256 != null &&
                !sha256.matches("[a-fA-F0-9]{64}")) {
                throw new ValidationException("Invalid SHA-256 hash.");
            }
        }
    }

    record AuditEvent(
        UUID id,
        Instant timestamp,
        String eventType,
        String details,
        String actor
    ) {
        AuditEvent {
            Objects.requireNonNull(id);
            Objects.requireNonNull(timestamp);
            eventType = validateText(eventType, "Event type", 2, 100);
            details = validateText(details, "Event details", 2, 1000);
            actor = validateText(actor, "Actor", 2, 100);
        }
    }

    record ResponseAction(
        UUID id,
        String description,
        String owner,
        ActionStatus status,
        Instant createdAt,
        Instant completedAt
    ) {
        ResponseAction {
            Objects.requireNonNull(id);
            description = validateText(
                description, "Action description", 5, 500
            );
            owner = validateText(owner, "Action owner", 2, 100);
            Objects.requireNonNull(status);
            Objects.requireNonNull(createdAt);

            if (status == ActionStatus.COMPLETED &&
                completedAt == null) {
                throw new ValidationException(
                    "Completed action requires completion timestamp."
                );
            }
        }

        ResponseAction complete() {
            if (status == ActionStatus.CANCELLED) {
                throw new PolicyViolationException(
                    "Cancelled actions cannot be completed."
                );
            }

            return new ResponseAction(
                id,
                description,
                owner,
                ActionStatus.COMPLETED,
                createdAt,
                Instant.now()
            );
        }
    }

    // -----------------------------------------------------
    // Incident aggregate
    // -----------------------------------------------------

    static final class Incident {

        private final UUID id;
        private final String title;
        private final String description;
        private final Category category;
        private final Severity severity;
        private final String reportedBy;
        private final Instant createdAt;

        private Phase phase = Phase.IDENTIFICATION;

        private final Set<String> affectedAssets = new HashSet<>();
        private final List<Evidence> evidence = new ArrayList<>();
        private final List<ResponseAction> actions = new ArrayList<>();
        private final List<AuditEvent> auditTrail = new ArrayList<>();
        private final List<String> lessons = new ArrayList<>();

        private boolean containmentVerified;
        private boolean eradicationVerified;
        private boolean recoveryVerified;

        private String rootCause;

        Incident(
            String title,
            String description,
            Category category,
            Severity severity,
            String reportedBy
        ) {
            this.id = UUID.randomUUID();

            this.title = validateText(
                title, "Title", 5, 200
            );

            this.description = validateText(
                description, "Description", 10, 3000
            );

            this.category = Objects.requireNonNull(category);
            this.severity = Objects.requireNonNull(severity);

            this.reportedBy = validateText(
                reportedBy, "Reporter", 2, 100
            );

            this.createdAt = Instant.now();

            record(
                "INCIDENT_CREATED",
                "Incident registered with severity " + severity,
                reportedBy
            );
        }

        private void record(
            String type,
            String details,
            String actor
        ) {
            auditTrail.add(new AuditEvent(
                UUID.randomUUID(),
                Instant.now(),
                type,
                details,
                actor
            ));
        }

        void addAsset(String asset, Actor actor) {
            String validated = validateIdentifier(asset);

            if (affectedAssets.add(validated)) {
                record(
                    "ASSET_IDENTIFIED",
                    validated,
                    actor.username()
                );
            }
        }

        void addEvidence(Evidence item, Actor actor) {
            Objects.requireNonNull(item);

            boolean duplicate = evidence.stream().anyMatch(
                existing -> existing.id().equals(item.id())
            );

            if (duplicate) {
                throw new ValidationException(
                    "Duplicate evidence identifier."
                );
            }

            evidence.add(item);

            record(
                "EVIDENCE_COLLECTED",
                item.id(),
                actor.username()
            );
        }

        void addAction(
            String description,
            String owner,
            Actor actor
        ) {
            ResponseAction action = new ResponseAction(
                UUID.randomUUID(),
                description,
                owner,
                ActionStatus.OPEN,
                Instant.now(),
                null
            );

            actions.add(action);

            record(
                "ACTION_CREATED",
                action.id().toString(),
                actor.username()
            );
        }

        void completeAction(UUID actionId, Actor actor) {
            for (int i = 0; i < actions.size(); i++) {
                ResponseAction action = actions.get(i);

                if (action.id().equals(actionId)) {
                    actions.set(i, action.complete());

                    record(
                        "ACTION_COMPLETED",
                        actionId.toString(),
                        actor.username()
                    );

                    return;
                }
            }

            throw new ValidationException("Action not found.");
        }

        void setPhase(Phase newPhase, Actor actor) {
            Phase previous = phase;
            phase = newPhase;

            record(
                "PHASE_TRANSITION",
                previous + " -> " + newPhase,
                actor.username()
            );
        }

        void verifyContainment(Actor actor) {
            containmentVerified = true;

            record(
                "CONTAINMENT_VERIFIED",
                "Containment controls verified.",
                actor.username()
            );
        }

        void verifyEradication(Actor actor) {
            eradicationVerified = true;

            record(
                "ERADICATION_VERIFIED",
                "Threat persistence addressed.",
                actor.username()
            );
        }

        void verifyRecovery(Actor actor) {
            recoveryVerified = true;

            record(
                "RECOVERY_VERIFIED",
                "Operational integrity verified.",
                actor.username()
            );
        }

        void documentLessons(
            String cause,
            List<String> findings,
            Actor actor
        ) {
            rootCause = validateText(
                cause, "Root cause", 10, 2000
            );

            if (findings == null || findings.isEmpty()) {
                throw new ValidationException(
                    "At least one lesson is required."
                );
            }

            List<String> validated = findings.stream()
                .map(item -> validateText(
                    item, "Lesson", 5, 500
                ))
                .toList();

            lessons.addAll(validated);

            record(
                "LESSONS_DOCUMENTED",
                findings.size() + " lessons recorded.",
                actor.username()
            );
        }

        // Package-level accessors return immutable snapshots.

        UUID id() {
            return id;
        }

        String title() {
            return title;
        }

        String description() {
            return description;
        }

        Category category() {
            return category;
        }

        Severity severity() {
            return severity;
        }

        String reportedBy() {
            return reportedBy;
        }

        Instant createdAt() {
            return createdAt;
        }

        Phase phase() {
            return phase;
        }

        boolean containmentVerified() {
            return containmentVerified;
        }

        boolean eradicationVerified() {
            return eradicationVerified;
        }

        boolean recoveryVerified() {
            return recoveryVerified;
        }

        String rootCause() {
            return rootCause;
        }

        Set<String> affectedAssets() {
            return Collections.unmodifiableSet(
                new HashSet<>(affectedAssets)
            );
        }

        List<Evidence> evidence() {
            return List.copyOf(evidence);
        }

        List<ResponseAction> actions() {
            return List.copyOf(actions);
        }

        List<AuditEvent> auditTrail() {
            return List.copyOf(auditTrail);
        }

        List<String> lessons() {
            return List.copyOf(lessons);
        }
    }

    // -----------------------------------------------------
    // Role-based authorization
    // -----------------------------------------------------

    static final class AuthorizationPolicy {

        private final Map<Phase, Set<Role>> permissions =
            new EnumMap<>(Phase.class);

        AuthorizationPolicy() {
            permissions.put(
                Phase.IDENTIFICATION,
                Set.of(
                    Role.SOC_ANALYST,
                    Role.INCIDENT_RESPONDER,
                    Role.FORENSICS_ANALYST
                )
            );

            permissions.put(
                Phase.CONTAINMENT,
                Set.of(
                    Role.INCIDENT_RESPONDER,
                    Role.SECURITY_LEAD,
                    Role.INCIDENT_COMMANDER
                )
            );

            permissions.put(
                Phase.ERADICATION,
                Set.of(
                    Role.INCIDENT_RESPONDER,
                    Role.SECURITY_LEAD,
                    Role.INCIDENT_COMMANDER
                )
            );

            permissions.put(
                Phase.RECOVERY,
                Set.of(
                    Role.OPERATIONS_LEAD,
                    Role.INCIDENT_COMMANDER
                )
            );

            permissions.put(
                Phase.LESSONS_LEARNED,
                Set.of(
                    Role.SECURITY_LEAD,
                    Role.INCIDENT_COMMANDER
                )
            );

            permissions.put(
                Phase.CLOSED,
                Set.of(Role.SECURITY_MANAGER)
            );
        }

        void authorize(Phase target, Actor actor) {
            Set<Role> allowed = permissions.getOrDefault(
                target, Set.of()
            );

            if (!allowed.contains(actor.role())) {
                throw new AuthorizationException(
                    actor.role() + " cannot perform " + target
                );
            }
        }
    }

    // -----------------------------------------------------
    // Lifecycle policy
    // -----------------------------------------------------

    static final class LifecyclePolicy {

        private final Map<Phase, Set<Phase>> transitions =
            new EnumMap<>(Phase.class);

        LifecyclePolicy() {
            transitions.put(
                Phase.PREPARATION,
                Set.of(Phase.IDENTIFICATION)
            );

            transitions.put(
                Phase.IDENTIFICATION,
                Set.of(Phase.CONTAINMENT)
            );

            transitions.put(
                Phase.CONTAINMENT,
                Set.of(Phase.ERADICATION)
            );

            transitions.put(
                Phase.ERADICATION,
                Set.of(Phase.RECOVERY)
            );

            transitions.put(
                Phase.RECOVERY,
                Set.of(Phase.LESSONS_LEARNED)
            );

            transitions.put(
                Phase.LESSONS_LEARNED,
                Set.of(Phase.CLOSED)
            );

            transitions.put(Phase.CLOSED, Set.of());
        }

        void evaluate(Incident incident, Phase target) {
            if (!transitions.getOrDefault(
                incident.phase(), Set.of()
            ).contains(target)) {
                throw new PolicyViolationException(
                    "Invalid transition from " +
                    incident.phase() + " to " + target
                );
            }

            switch (target) {
                case ERADICATION -> {
                    if (!incident.containmentVerified()) {
                        throw new PolicyViolationException(
                            "Containment verification required."
                        );
                    }
                }

                case RECOVERY -> {
                    if (!incident.eradicationVerified()) {
                        throw new PolicyViolationException(
                            "Eradication verification required."
                        );
                    }
                }

                case LESSONS_LEARNED -> {
                    if (!incident.recoveryVerified()) {
                        throw new PolicyViolationException(
                            "Recovery verification required."
                        );
                    }
                }

                case CLOSED -> {
                    if (incident.rootCause() == null ||
                        incident.lessons().isEmpty()) {
                        throw new PolicyViolationException(
                            "Root cause and lessons are required."
                        );
                    }

                    boolean unfinished = incident.actions().stream()
                        .anyMatch(action ->
                            action.status() == ActionStatus.IN_PROGRESS
                        );

                    if (unfinished) {
                        throw new PolicyViolationException(
                            "In-progress actions prevent closure."
                        );
                    }
                }

                default -> {
                    // No additional gate is required for this transition.
                }
            }
        }
    }

    // -----------------------------------------------------
    // Enterprise service layer
    // -----------------------------------------------------

    static final class IncidentService {

        private final Map<UUID, Incident> incidents =
            new ConcurrentHashMap<>();

        private final Map<UUID, ReentrantLock> locks =
            new ConcurrentHashMap<>();

        private final LifecyclePolicy lifecycle =
            new LifecyclePolicy();

        private final AuthorizationPolicy authorization =
            new AuthorizationPolicy();

        Incident create(
            String title,
            String description,
            Category category,
            Severity severity,
            String reporter
        ) {
            Incident incident = new Incident(
                title,
                description,
                category,
                severity,
                reporter
            );

            incidents.put(incident.id(), incident);
            locks.put(incident.id(), new ReentrantLock());

            return incident;
        }

        Incident get(UUID id) {
            Incident incident = incidents.get(id);

            if (incident == null) {
                throw new ValidationException(
                    "Incident does not exist."
                );
            }

            return incident;
        }

        private void execute(
            UUID id,
            Runnable operation
        ) {
            Incident incident = get(id);
            ReentrantLock lock = locks.get(id);

            lock.lock();

            try {
                operation.run();
            } finally {
                lock.unlock();
            }
        }

        void identify(
            UUID id,
            List<String> assets,
            List<Evidence> evidence,
            Actor actor
        ) {
            execute(id, () -> {
                Incident incident = get(id);

                authorization.authorize(
                    Phase.IDENTIFICATION, actor
                );

                if (incident.phase() != Phase.IDENTIFICATION) {
                    throw new PolicyViolationException(
                        "Identification is not active."
                    );
                }

                if (assets == null || evidence == null) {
                    throw new ValidationException(
                        "Assets and evidence are required."
                    );
                }

                // Validate before mutating the aggregate.
                assets.forEach(IncidentResponseSystem::validateIdentifier);

                Set<String> identifiers = new HashSet<>();

                for (Evidence item : evidence) {
                    if (!identifiers.add(item.id())) {
                        throw new ValidationException(
                            "Duplicate evidence in request."
                        );
                    }

                    if (incident.evidence().stream().anyMatch(
                        existing -> existing.id().equals(item.id())
                    )) {
                        throw new ValidationException(
                            "Evidence already exists."
                        );
                    }
                }

                for (String asset : assets) {
                    incident.addAsset(asset, actor);
                }

                for (Evidence item : evidence) {
                    incident.addEvidence(item, actor);
                }
            });
        }

        void contain(UUID id, Actor actor) {
            execute(id, () -> {
                Incident incident = get(id);

                authorization.authorize(
                    Phase.CONTAINMENT, actor
                );

                if (incident.affectedAssets().isEmpty()) {
                    throw new PolicyViolationException(
                        "Affected assets must be identified."
                    );
                }

                lifecycle.evaluate(
                    incident, Phase.CONTAINMENT
                );

                incident.verifyContainment(actor);

                incident.setPhase(
                    Phase.CONTAINMENT, actor
                );
            });
        }

        void eradicate(UUID id, Actor actor) {
            execute(id, () -> {
                Incident incident = get(id);

                authorization.authorize(
                    Phase.ERADICATION, actor
                );

                lifecycle.evaluate(
                    incident, Phase.ERADICATION
                );

                incident.verifyEradication(actor);

                incident.setPhase(
                    Phase.ERADICATION, actor
                );
            });
        }

        void recover(UUID id, Actor actor) {
            execute(id, () -> {
                Incident incident = get(id);

                authorization.authorize(
                    Phase.RECOVERY, actor
                );

                lifecycle.evaluate(
                    incident, Phase.RECOVERY
                );

                incident.verifyRecovery(actor);

                incident.setPhase(
                    Phase.RECOVERY, actor
                );
            });
        }

        void recordLessons(
            UUID id,
            String rootCause,
            List<String> lessons,
            Actor actor
        ) {
            execute(id, () -> {
                Incident incident = get(id);

                authorization.authorize(
                    Phase.LESSONS_LEARNED, actor
                );

                lifecycle.evaluate(
                    incident, Phase.LESSONS_LEARNED
                );

                incident.documentLessons(
                    rootCause, lessons, actor
                );

                incident.setPhase(
                    Phase.LESSONS_LEARNED, actor
                );
            });
        }

        void close(UUID id, Actor actor) {
            execute(id, () -> {
                Incident incident = get(id);

                authorization.authorize(
                    Phase.CLOSED, actor
                );

                lifecycle.evaluate(
                    incident, Phase.CLOSED
                );

                incident.setPhase(
                    Phase.CLOSED, actor
                );
            });
        }

        Map<String, Long> phaseReport() {
            Map<String, Long> report = new HashMap<>();

            for (Incident incident : incidents.values()) {
                report.merge(
                    incident.phase().name(),
                    1L,
                    Long::sum
                );
            }

            return Map.copyOf(report);
        }

        Map<String, Long> severityReport() {
            Map<String, Long> report = new HashMap<>();

            for (Incident incident : incidents.values()) {
                report.merge(
                    incident.severity().name(),
                    1L,
                    Long::sum
                );
            }

            return Map.copyOf(report);
        }

        List<Incident> findBySeverity(Severity severity) {
            return incidents.values().stream()
                .filter(item -> item.severity() == severity)
                .sorted((first, second) ->
                    first.createdAt().compareTo(second.createdAt())
                )
                .toList();
        }

        void printReport(UUID id) {
            Incident incident = get(id);

            System.out.println("\nINCIDENT REPORT");
            System.out.println("ID: " + incident.id());
            System.out.println("Title: " + incident.title());
            System.out.println("Category: " + incident.category());
            System.out.println("Severity: " + incident.severity());
            System.out.println("Phase: " + incident.phase());

            System.out.println("\nAffected assets:");
            incident.affectedAssets().forEach(
                asset -> System.out.println(" - " + asset)
            );

            System.out.println("\nEvidence:");
            incident.evidence().forEach(
                item -> System.out.println(
                    " - " + item.id() + " | " + item.type()
                )
            );

            System.out.println("\nAudit trail:");

            incident.auditTrail().forEach(event ->
                System.out.println(
                    event.timestamp() + " | " +
                    event.eventType() + " | " +
                    event.details() + " | " +
                    event.actor()
                )
            );

            System.out.println("\nRoot cause: " + incident.rootCause());

            System.out.println("Lessons:");
            incident.lessons().forEach(
                lesson -> System.out.println(" - " + lesson)
            );
        }
    }

    // -----------------------------------------------------
    // Executable demonstration
    // -----------------------------------------------------

    public static void main(String[] args) {

        IncidentService service = new IncidentService();

        Actor analyst = new Actor(
            "soc.analyst",
            Role.SOC_ANALYST
        );

        Actor responder = new Actor(
            "incident.responder",
            Role.INCIDENT_RESPONDER
        );

        Actor securityLead = new Actor(
            "security.lead",
            Role.SECURITY_LEAD
        );

        Actor operationsLead = new Actor(
            "operations.lead",
            Role.OPERATIONS_LEAD
        );

        Actor commander = new Actor(
            "incident.commander",
            Role.INCIDENT_COMMANDER
        );

        Actor manager = new Actor(
            "security.manager",
            Role.SECURITY_MANAGER
        );

        try {
            Incident incident = service.create(
                "Unauthorized production server access",
                "Suspicious authentication activity detected in production.",
                Category.UNAUTHORIZED_ACCESS,
                Severity.CRITICAL,
                analyst.username()
            );

            service.identify(
                incident.id(),
                List.of(
                    "PROD-SERVER-01",
                    "IDENTITY-SERVICE-01"
                ),
                List.of(
                    new Evidence(
                        "EV-001",
                        EvidenceType.LOG,
                        "Authentication anomaly records.",
                        "IDENTITY-SERVICE-01",
                        analyst.username(),
                        Instant.now(),
                        null
                    ),
                    new Evidence(
                        "EV-002",
                        EvidenceType.NETWORK,
                        "Suspicious network connection metadata.",
                        "NETWORK-SENSOR-01",
                        analyst.username(),
                        Instant.now(),
                        null
                    )
                ),
                analyst
            );

            service.contain(incident.id(), responder);

            service.eradicate(
                incident.id(), securityLead
            );

            service.recover(
                incident.id(), operationsLead
            );

            service.recordLessons(
                incident.id(),
                "Insufficient identity monitoring and privileged access controls.",
                List.of(
                    "Improve identity anomaly detection.",
                    "Strengthen privileged access controls.",
                    "Test incident escalation procedures."
                ),
                commander
            );

            service.close(incident.id(), manager);

            service.printReport(incident.id());

            System.out.println("\nPHASE REPORT");
            service.phaseReport().forEach(
                (phase, count) ->
                    System.out.println(phase + ": " + count)
            );

            System.out.println("\nSEVERITY REPORT");
            service.severityReport().forEach(
                (severity, count) ->
                    System.out.println(severity + ": " + count)
            );

            System.out.println("\nCRITICAL INCIDENTS: " +
                service.findBySeverity(Severity.CRITICAL).size()
            );

            // Authorization test.
            try {
                service.close(
                    incident.id(),
                    analyst
                );
            } catch (AuthorizationException exception) {
                System.out.println(
                    "\nEXPECTED AUTHORIZATION FAILURE: " +
                    exception.getMessage()
                );
            }

        } catch (IncidentException exception) {
            System.err.println(
                "INCIDENT MANAGEMENT ERROR: " +
                exception.getMessage()
            );

            System.exit(1);
        }
    }
}
