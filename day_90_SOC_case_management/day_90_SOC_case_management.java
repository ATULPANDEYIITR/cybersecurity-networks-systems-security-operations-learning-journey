import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Enterprise SOC Case Management System.
 *
 * Java 17
 *
 * Domain coverage:
 * Incident tickets, workflow transitions, evidence custody,
 * immutable analyst notes, incident timelines, SLA management,
 * escalation policies, communications and role-based authorization.
 */
public class SOCCaseManagement {

    enum Severity {
        CRITICAL(1),
        HIGH(4),
        MEDIUM(24),
        LOW(72);

        private final int slaHours;

        Severity(int slaHours) {
            this.slaHours = slaHours;
        }

        public Duration slaDuration() {
            return Duration.ofHours(slaHours);
        }
    }

    enum CaseStatus {
        NEW,
        TRIAGED,
        INVESTIGATING,
        CONTAINED,
        ERADICATED,
        RECOVERED,
        RESOLVED,
        CLOSED,
        REOPENED
    }

    enum Role {
        ANALYST,
        SENIOR_ANALYST,
        INCIDENT_MANAGER,
        ADMIN,
        AUDITOR
    }

    enum EvidenceType {
        LOG,
        NETWORK_CAPTURE,
        MEMORY_DUMP,
        DISK_IMAGE,
        SCREENSHOT,
        EMAIL,
        MALWARE_SAMPLE
    }

    enum CommunicationChannel {
        INTERNAL,
        EMAIL,
        SECURE_MESSAGE,
        PHONE
    }

    enum EscalationLevel {
        L1(1),
        L2(2),
        L3(3),
        MANAGEMENT(4);

        final int rank;

        EscalationLevel(int rank) {
            this.rank = rank;
        }
    }

    enum TimelineType {
        CASE_CREATED,
        STATUS_CHANGED,
        ASSIGNED,
        NOTE_ADDED,
        EVIDENCE_ADDED,
        EVIDENCE_TRANSFERRED,
        ESCALATED,
        COMMUNICATION_RECORDED
    }

    record User(
        String id,
        String name,
        String email,
        Role role
    ) {
        User {
            Objects.requireNonNull(id);
            Objects.requireNonNull(name);
            Objects.requireNonNull(email);
            Objects.requireNonNull(role);

            if (id.isBlank() || name.isBlank()) {
                throw new ValidationException("Invalid user");
            }

            if (!Pattern.matches(
                "^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$",
                email
            )) {
                throw new ValidationException("Invalid email");
            }
        }
    }

    record TimelineEvent(
        String id,
        TimelineType type,
        String description,
        String actorId,
        Instant timestamp,
        Map<String, String> metadata
    ) {
        TimelineEvent {
            metadata = Map.copyOf(metadata);
        }
    }

    record CustodyRecord(
        String action,
        String actorId,
        String recipientId,
        Instant timestamp,
        String sha256
    ) {}

    record Evidence(
        String id,
        String filename,
        EvidenceType type,
        String sha256,
        String storageReference,
        String collectedBy,
        Instant collectedAt,
        List<CustodyRecord> custody
    ) {
        Evidence {
            custody = List.copyOf(custody);
        }
    }

    record AnalystNote(
        String id,
        String authorId,
        String content,
        String classification,
        Instant createdAt
    ) {}

    record Communication(
        String id,
        String senderId,
        String recipient,
        CommunicationChannel channel,
        String message,
        String deliveryStatus,
        Instant createdAt
    ) {}

    record Escalation(
        String id,
        EscalationLevel previousLevel,
        EscalationLevel newLevel,
        String reason,
        String assignedTo,
        Instant escalatedAt
    ) {}

    record CaseSnapshot(
        String id,
        String title,
        String description,
        Severity severity,
        CaseStatus status,
        String source,
        String createdBy,
        String assignedTo,
        Instant createdAt,
        Instant updatedAt,
        Instant slaDeadline,
        EscalationLevel escalationLevel,
        Set<String> affectedAssets,
        Set<String> tags,
        long version,
        List<Evidence> evidence,
        List<AnalystNote> notes,
        List<Communication> communications,
        List<TimelineEvent> timeline,
        List<Escalation> escalations
    ) {
        CaseSnapshot {
            affectedAssets = Set.copyOf(affectedAssets);
            tags = Set.copyOf(tags);
            evidence = List.copyOf(evidence);
            notes = List.copyOf(notes);
            communications = List.copyOf(communications);
            timeline = List.copyOf(timeline);
            escalations = List.copyOf(escalations);
        }
    }

    record SLAAssessment(
        boolean completed,
        boolean breached,
        Duration remaining,
        Instant deadline
    ) {}

    record CaseFilters(
        Severity severity,
        CaseStatus status,
        String assignedTo
    ) {}

    static class SOCException extends RuntimeException {
        SOCException(String message) {
            super(message);
        }
    }

    static class ValidationException extends SOCException {
        ValidationException(String message) {
            super(message);
        }
    }

    static class AuthorizationException extends SOCException {
        AuthorizationException(String message) {
            super(message);
        }
    }

    static class NotFoundException extends SOCException {
        NotFoundException(String message) {
            super(message);
        }
    }

    static class ConcurrentUpdateException extends SOCException {
        ConcurrentUpdateException(String message) {
            super(message);
        }
    }

    static class IntegrityException extends SOCException {
        IntegrityException(String message) {
            super(message);
        }
    }

    interface AuditListener {
        void onEvent(TimelineEvent event);
    }

    static class CaseAggregate {
        private final String id;
        private final String title;
        private final String description;
        private final Severity severity;
        private final String source;
        private final String createdBy;
        private final Instant createdAt;
        private final Instant slaDeadline;

        private CaseStatus status = CaseStatus.NEW;
        private String assignedTo;
        private Instant updatedAt;
        private EscalationLevel escalationLevel = EscalationLevel.L1;

        private long version = 1;

        private final Set<String> affectedAssets;
        private final Set<String> tags;

        private final List<Evidence> evidence = new ArrayList<>();
        private final List<AnalystNote> notes = new ArrayList<>();
        private final List<Communication> communications = new ArrayList<>();
        private final List<TimelineEvent> timeline = new ArrayList<>();
        private final List<Escalation> escalations = new ArrayList<>();

        CaseAggregate(
            String id,
            String title,
            String description,
            Severity severity,
            String source,
            String actorId,
            Set<String> assets,
            Set<String> tags
        ) {
            this.id = id;
            this.title = title;
            this.description = description;
            this.severity = severity;
            this.source = source;
            this.createdBy = actorId;
            this.assignedTo = actorId;
            this.createdAt = Instant.now();
            this.updatedAt = createdAt;
            this.slaDeadline = createdAt.plus(severity.slaDuration());
            this.affectedAssets = new HashSet<>(assets);
            this.tags = new HashSet<>(tags);
        }

        private void event(
            TimelineType type,
            String description,
            String actorId,
            Map<String, String> metadata
        ) {
            TimelineEvent event = new TimelineEvent(
                UUID.randomUUID().toString(),
                type,
                description,
                actorId,
                Instant.now(),
                metadata
            );

            timeline.add(event);
            updatedAt = event.timestamp();
            version++;
        }

        CaseSnapshot snapshot() {
            return new CaseSnapshot(
                id,
                title,
                description,
                severity,
                status,
                source,
                createdBy,
                assignedTo,
                createdAt,
                updatedAt,
                slaDeadline,
                escalationLevel,
                affectedAssets,
                tags,
                version,
                evidence,
                notes,
                communications,
                timeline,
                escalations
            );
        }
    }

    static class AuthorizationService {

        private final Map<String, User> users =
            new ConcurrentHashMap<>();

        void register(User user) {
            if (users.putIfAbsent(user.id(), user) != null) {
                throw new ValidationException("Duplicate user");
            }
        }

        User getUser(String id) {
            User user = users.get(id);

            if (user == null) {
                throw new AuthorizationException("Unknown user");
            }

            return user;
        }

        User require(String userId, Role... allowed) {
            User user = getUser(userId);

            Set<Role> roles = EnumSet.noneOf(Role.class);
            Collections.addAll(roles, allowed);

            if (!roles.contains(user.role())) {
                throw new AuthorizationException(
                    "Insufficient permissions: " + user.role()
                );
            }

            return user;
        }
    }

    static class WorkflowPolicy {

        private final Map<CaseStatus, Set<CaseStatus>> transitions =
            new EnumMap<>(CaseStatus.class);

        WorkflowPolicy() {
            transitions.put(
                CaseStatus.NEW,
                EnumSet.of(CaseStatus.TRIAGED, CaseStatus.CLOSED)
            );

            transitions.put(
                CaseStatus.TRIAGED,
                EnumSet.of(CaseStatus.INVESTIGATING, CaseStatus.CLOSED)
            );

            transitions.put(
                CaseStatus.INVESTIGATING,
                EnumSet.of(
                    CaseStatus.CONTAINED,
                    CaseStatus.ERADICATED,
                    CaseStatus.RESOLVED
                )
            );

            transitions.put(
                CaseStatus.CONTAINED,
                EnumSet.of(
                    CaseStatus.INVESTIGATING,
                    CaseStatus.ERADICATED
                )
            );

            transitions.put(
                CaseStatus.ERADICATED,
                EnumSet.of(CaseStatus.RECOVERED)
            );

            transitions.put(
                CaseStatus.RECOVERED,
                EnumSet.of(CaseStatus.RESOLVED)
            );

            transitions.put(
                CaseStatus.RESOLVED,
                EnumSet.of(CaseStatus.CLOSED, CaseStatus.REOPENED)
            );

            transitions.put(
                CaseStatus.CLOSED,
                EnumSet.of(CaseStatus.REOPENED)
            );

            transitions.put(
                CaseStatus.REOPENED,
                EnumSet.of(
                    CaseStatus.TRIAGED,
                    CaseStatus.INVESTIGATING
                )
            );
        }

        void validate(CaseStatus current, CaseStatus target) {
            if (!transitions
                .getOrDefault(current, Set.of())
                .contains(target)) {
                throw new ValidationException(
                    "Invalid transition: " + current + " -> " + target
                );
            }
        }
    }

    static class SOCRepository {

        private final Map<String, CaseAggregate> cases =
            new ConcurrentHashMap<>();

        void save(CaseAggregate record) {
            cases.put(record.id, record);
        }

        CaseAggregate get(String id) {
            CaseAggregate record = cases.get(id);

            if (record == null) {
                throw new NotFoundException("Case not found: " + id);
            }

            return record;
        }

        List<CaseSnapshot> search(CaseFilters filters) {
            return cases.values()
                .stream()
                .filter(record ->
                    filters.severity() == null ||
                    record.severity == filters.severity()
                )
                .filter(record ->
                    filters.status() == null ||
                    record.status == filters.status()
                )
                .filter(record ->
                    filters.assignedTo() == null ||
                    record.assignedTo.equals(filters.assignedTo())
                )
                .map(CaseAggregate::snapshot)
                .collect(Collectors.toList());
        }
    }

    static class EvidenceService {

        private static final Pattern SHA256 =
            Pattern.compile("^[a-fA-F0-9]{64}$");

        Evidence create(
            String actorId,
            String filename,
            EvidenceType type,
            String sha256,
            String storageReference
        ) {
            if (filename == null || filename.isBlank()) {
                throw new ValidationException("Filename required");
            }

            if (!SHA256.matcher(sha256).matches()) {
                throw new ValidationException("Invalid SHA-256");
            }

            if (!storageReference.startsWith("evidence://")) {
                throw new ValidationException("Uncontrolled storage");
            }

            Instant now = Instant.now();

            return new Evidence(
                UUID.randomUUID().toString(),
                filename.replace('\\', '/')
                    .substring(filename.replace('\\', '/').lastIndexOf('/') + 1),
                type,
                sha256.toLowerCase(),
                storageReference,
                actorId,
                now,
                List.of(
                    new CustodyRecord(
                        "COLLECTED",
                        actorId,
                        null,
                        now,
                        sha256.toLowerCase()
                    )
                )
            );
        }

        Evidence transfer(
            Evidence evidence,
            String actorId,
            String recipientId
        ) {
            List<CustodyRecord> custody =
                new ArrayList<>(evidence.custody());

            custody.add(new CustodyRecord(
                "TRANSFERRED",
                actorId,
                recipientId,
                Instant.now(),
                evidence.sha256()
            ));

            return new Evidence(
                evidence.id(),
                evidence.filename(),
                evidence.type(),
                evidence.sha256(),
                evidence.storageReference(),
                evidence.collectedBy(),
                evidence.collectedAt(),
                custody
            );
        }
    }

    static class SLAService {

        SLAAssessment evaluate(CaseSnapshot record) {
            boolean completed = EnumSet.of(
                CaseStatus.RESOLVED,
                CaseStatus.CLOSED
            ).contains(record.status());

            Duration remaining = Duration.between(
                Instant.now(),
                record.slaDeadline()
            );

            boolean breached = !completed && remaining.isNegative();

            return new SLAAssessment(
                completed,
                breached,
                remaining.isNegative() ? Duration.ZERO : remaining,
                record.slaDeadline()
            );
        }
    }

    static class SOCService {

        private final AuthorizationService authorization;
        private final SOCRepository repository;
        private final WorkflowPolicy workflow;
        private final EvidenceService evidenceService;
        private final SLAService slaService;

        private final AtomicLong auditCounter = new AtomicLong();

        SOCService(
            AuthorizationService authorization,
            SOCRepository repository
        ) {
            this.authorization = authorization;
            this.repository = repository;
            this.workflow = new WorkflowPolicy();
            this.evidenceService = new EvidenceService();
            this.slaService = new SLAService();
        }

        CaseSnapshot createCase(
            String actorId,
            String title,
            String description,
            Severity severity,
            String source,
            Set<String> assets,
            Set<String> tags
        ) {
            authorization.require(
                actorId,
                Role.ANALYST,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            if (title == null || title.isBlank() ||
                description == null || description.isBlank() ||
                source == null || source.isBlank()) {
                throw new ValidationException("Missing case information");
            }

            if (assets.stream().anyMatch(String::isBlank)) {
                throw new ValidationException("Invalid asset");
            }

            CaseAggregate record = new CaseAggregate(
                "SOC-" + UUID.randomUUID().toString().substring(0, 12),
                title,
                description,
                severity,
                source,
                actorId,
                assets,
                tags
            );

            record.event(
                TimelineType.CASE_CREATED,
                "Security incident created",
                actorId,
                Map.of()
            );

            repository.save(record);
            auditCounter.incrementAndGet();

            return record.snapshot();
        }

        CaseSnapshot transition(
            String caseId,
            String actorId,
            CaseStatus target,
            long expectedVersion
        ) {
            authorization.require(
                actorId,
                Role.ANALYST,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            CaseAggregate record = repository.get(caseId);

            synchronized (record) {
                if (record.version != expectedVersion) {
                    throw new ConcurrentUpdateException(
                        "Case version changed"
                    );
                }

                workflow.validate(record.status, target);

                if (target == CaseStatus.REOPENED) {
                    authorization.require(
                        actorId,
                        Role.SENIOR_ANALYST,
                        Role.INCIDENT_MANAGER,
                        Role.ADMIN
                    );
                }

                CaseStatus previous = record.status;
                record.status = target;

                record.event(
                    TimelineType.STATUS_CHANGED,
                    previous + " -> " + target,
                    actorId,
                    Map.of()
                );

                return record.snapshot();
            }
        }

        CaseSnapshot assign(
            String caseId,
            String actorId,
            String assigneeId
        ) {
            authorization.require(
                actorId,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            authorization.require(
                assigneeId,
                Role.ANALYST,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            CaseAggregate record = repository.get(caseId);

            synchronized (record) {
                String previous = record.assignedTo;
                record.assignedTo = assigneeId;

                record.event(
                    TimelineType.ASSIGNED,
                    previous + " -> " + assigneeId,
                    actorId,
                    Map.of()
                );

                return record.snapshot();
            }
        }

        AnalystNote addNote(
            String caseId,
            String actorId,
            String content,
            String classification
        ) {
            authorization.require(
                actorId,
                Role.ANALYST,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            if (content == null || content.isBlank()) {
                throw new ValidationException("Empty note");
            }

            if (!Set.of("internal", "restricted").contains(classification)) {
                throw new ValidationException("Invalid classification");
            }

            CaseAggregate record = repository.get(caseId);

            synchronized (record) {
                AnalystNote note = new AnalystNote(
                    UUID.randomUUID().toString(),
                    actorId,
                    content,
                    classification,
                    Instant.now()
                );

                record.notes.add(note);

                record.event(
                    TimelineType.NOTE_ADDED,
                    "Analyst note recorded",
                    actorId,
                    Map.of("classification", classification)
                );

                return note;
            }
        }

        Evidence addEvidence(
            String caseId,
            String actorId,
            String filename,
            EvidenceType type,
            String sha256,
            String storageReference
        ) {
            authorization.require(
                actorId,
                Role.ANALYST,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            CaseAggregate record = repository.get(caseId);

            synchronized (record) {
                Evidence evidence = evidenceService.create(
                    actorId,
                    filename,
                    type,
                    sha256,
                    storageReference
                );

                record.evidence.add(evidence);

                record.event(
                    TimelineType.EVIDENCE_ADDED,
                    "Evidence registered: " + evidence.filename(),
                    actorId,
                    Map.of(
                        "evidenceId", evidence.id(),
                        "sha256", evidence.sha256()
                    )
                );

                return evidence;
            }
        }

        void transferEvidence(
            String caseId,
            String evidenceId,
            String actorId,
            String recipientId
        ) {
            authorization.require(
                actorId,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            authorization.require(
                recipientId,
                Role.ANALYST,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            CaseAggregate record = repository.get(caseId);

            synchronized (record) {
                int index = -1;

                for (int i = 0; i < record.evidence.size(); i++) {
                    if (record.evidence.get(i).id().equals(evidenceId)) {
                        index = i;
                        break;
                    }
                }

                if (index < 0) {
                    throw new NotFoundException("Evidence not found");
                }

                Evidence updated = evidenceService.transfer(
                    record.evidence.get(index),
                    actorId,
                    recipientId
                );

                record.evidence.set(index, updated);

                record.event(
                    TimelineType.EVIDENCE_TRANSFERRED,
                    "Evidence custody transferred",
                    actorId,
                    Map.of("evidenceId", evidenceId)
                );
            }
        }

        Escalation escalate(
            String caseId,
            String actorId,
            EscalationLevel target,
            String reason,
            String assigneeId
        ) {
            authorization.require(
                actorId,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            authorization.require(
                assigneeId,
                Role.ANALYST,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            if (reason == null || reason.isBlank()) {
                throw new ValidationException("Escalation reason required");
            }

            CaseAggregate record = repository.get(caseId);

            synchronized (record) {
                if (target.rank <= record.escalationLevel.rank) {
                    throw new ValidationException(
                        "Escalation must move upward"
                    );
                }

                Escalation escalation = new Escalation(
                    UUID.randomUUID().toString(),
                    record.escalationLevel,
                    target,
                    reason,
                    assigneeId,
                    Instant.now()
                );

                record.escalations.add(escalation);
                record.escalationLevel = target;
                record.assignedTo = assigneeId;

                record.event(
                    TimelineType.ESCALATED,
                    record.escalationLevel + ": " + reason,
                    actorId,
                    Map.of("assignedTo", assigneeId)
                );

                return escalation;
            }
        }

        Communication communicate(
            String caseId,
            String actorId,
            String recipient,
            CommunicationChannel channel,
            String message
        ) {
            authorization.require(
                actorId,
                Role.ANALYST,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            );

            if (recipient == null || recipient.isBlank() ||
                message == null || message.isBlank()) {
                throw new ValidationException("Invalid communication");
            }

            CaseAggregate record = repository.get(caseId);

            synchronized (record) {
                Communication communication = new Communication(
                    UUID.randomUUID().toString(),
                    actorId,
                    recipient,
                    channel,
                    message,
                    "RECORDED",
                    Instant.now()
                );

                record.communications.add(communication);

                record.event(
                    TimelineType.COMMUNICATION_RECORDED,
                    "Communication through " + channel,
                    actorId,
                    Map.of()
                );

                return communication;
            }
        }

        SLAAssessment evaluateSLA(String caseId) {
            return slaService.evaluate(
                repository.get(caseId).snapshot()
            );
        }

        List<CaseSnapshot> search(CaseFilters filters) {
            return repository.search(filters);
        }

        CaseSnapshot getCase(String caseId) {
            return repository.get(caseId).snapshot();
        }

        long getAuditEventCount() {
            return auditCounter.get();
        }
    }

    public static void main(String[] args) {

        AuthorizationService authorization =
            new AuthorizationService();

        SOCRepository repository = new SOCRepository();

        SOCService service = new SOCService(
            authorization,
            repository
        );

        authorization.register(new User(
            "U001",
            "SOC Analyst",
            "analyst@example.org",
            Role.ANALYST
        ));

        authorization.register(new User(
            "U002",
            "Senior Analyst",
            "senior@example.org",
            Role.SENIOR_ANALYST
        ));

        authorization.register(new User(
            "U003",
            "Incident Manager",
            "manager@example.org",
            Role.INCIDENT_MANAGER
        ));

        authorization.register(new User(
            "U004",
            "Security Auditor",
            "auditor@example.org",
            Role.AUDITOR
        ));

        try {
            CaseSnapshot created = service.createCase(
                "U001",
                "Suspicious lateral movement",
                "Multiple internal authentication events from an unusual endpoint.",
                Severity.HIGH,
                "SIEM",
                Set.of("AD-001", "SRV-002"),
                Set.of("lateral-movement", "authentication")
            );

            String caseId = created.id();

            service.addNote(
                caseId,
                "U001",
                "Correlated authentication events indicate possible credential misuse.",
                "internal"
            );

            CaseSnapshot triaged = service.transition(
                caseId,
                "U001",
                CaseStatus.TRIAGED,
                service.getCase(caseId).version()
            );

            service.transition(
                caseId,
                "U001",
                CaseStatus.INVESTIGATING,
                triaged.version()
            );

            Evidence evidence = service.addEvidence(
                caseId,
                "U001",
                "authentication-events.log",
                EvidenceType.LOG,
                "a".repeat(64),
                "evidence://soc/authentication-events-001"
            );

            service.transferEvidence(
                caseId,
                evidence.id(),
                "U002",
                "U001"
            );

            service.assign(
                caseId,
                "U002",
                "U002"
            );

            service.escalate(
                caseId,
                "U002",
                EscalationLevel.L2,
                "Lateral movement affects multiple critical assets.",
                "U003"
            );

            service.communicate(
                caseId,
                "U003",
                "security-team@example.org",
                CommunicationChannel.SECURE_MESSAGE,
                "Preserve endpoint telemetry and investigate affected accounts."
            );

            CaseSnapshot report = service.getCase(caseId);
            SLAAssessment sla = service.evaluateSLA(caseId);

            System.out.println("\n========== SOC CASE REPORT ==========");
            System.out.println("Case: " + report.id());
            System.out.println("Title: " + report.title());
            System.out.println("Severity: " + report.severity());
            System.out.println("Status: " + report.status());
            System.out.println("Assignee: " + report.assignedTo());
            System.out.println("Escalation: " + report.escalationLevel());
            System.out.println("Version: " + report.version());
            System.out.println("Evidence: " + report.evidence().size());
            System.out.println("Notes: " + report.notes().size());
            System.out.println("Communications: " +
                report.communications().size());
            System.out.println("Timeline events: " +
                report.timeline().size());
            System.out.println("SLA breached: " + sla.breached());
            System.out.println("SLA deadline: " + sla.deadline());

            System.out.println("\nTimeline:");

            report.timeline().forEach(event ->
                System.out.println(
                    event.timestamp() + " | " +
                    event.type() + " | " +
                    event.description()
                )
            );

            System.out.println("\nCritical cases:");

            service.search(new CaseFilters(
                Severity.CRITICAL,
                null,
                null
            )).forEach(item ->
                System.out.println(item.id() + " " + item.title())
            );

            try {
                service.transition(
                    caseId,
                    "U001",
                    CaseStatus.CLOSED,
                    service.getCase(caseId).version()
                );
            } catch (SOCException exception) {
                System.out.println(
                    "[EXPECTED WORKFLOW FAILURE] " +
                    exception.getMessage()
                );
            }

            try {
                service.assign(
                    caseId,
                    "U004",
                    "U004"
                );
            } catch (SOCException exception) {
                System.out.println(
                    "[EXPECTED AUTHORIZATION FAILURE] " +
                    exception.getMessage()
                );
            }

            System.out.println(
                "\nSOC service completed. Audit events: " +
                service.getAuditEventCount()
            );

        } catch (SOCException exception) {
            System.err.println(
                "[SOC ERROR] " + exception.getMessage()
            );
            System.exitCode = 1;
        }
    }
}
