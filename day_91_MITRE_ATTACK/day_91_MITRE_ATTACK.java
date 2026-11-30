import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/*
 * MITRE ATT&CK Enterprise Threat Intelligence Governance System
 *
 * Java 17
 * No third-party dependencies.
 */

public class Main {

    enum Tactic {
        RECONNAISSANCE("TA0043"),
        RESOURCE_DEVELOPMENT("TA0042"),
        INITIAL_ACCESS("TA0001"),
        EXECUTION("TA0002"),
        PERSISTENCE("TA0003"),
        PRIVILEGE_ESCALATION("TA0004"),
        DEFENSE_EVASION("TA0005"),
        CREDENTIAL_ACCESS("TA0006"),
        DISCOVERY("TA0007"),
        LATERAL_MOVEMENT("TA0008"),
        COLLECTION("TA0009"),
        COMMAND_AND_CONTROL("TA0011"),
        EXFILTRATION("TA0010"),
        IMPACT("TA0040");

        private final String id;

        Tactic(String id) {
            this.id = id;
        }

        public String id() {
            return id;
        }
    }

    enum MappingStatus {
        PROPOSED,
        VALIDATED,
        REJECTED,
        NEEDS_REVIEW
    }

    enum ReviewDecision {
        APPROVED,
        CHANGES_REQUESTED,
        COMMENTED,
        DISMISSED
    }

    enum CheckStatus {
        PENDING,
        PASSED,
        FAILED
    }

    static class DomainException extends RuntimeException {
        DomainException(String message) {
            super(message);
        }
    }

    record Technique(
        String id,
        String name,
        Set<Tactic> tactics,
        String description
    ) {
        Technique {
            Objects.requireNonNull(id);
            Objects.requireNonNull(name);
            Objects.requireNonNull(tactics);
            Objects.requireNonNull(description);

            if (!id.matches("T\\d{4}(\\.\\d{3})?")) {
                throw new DomainException("Invalid ATT&CK technique ID");
            }

            if (name.isBlank() || tactics.isEmpty()) {
                throw new DomainException("Incomplete technique definition");
            }

            tactics = Collections.unmodifiableSet(
                new HashSet<>(tactics)
            );
        }
    }

    record Evidence(
        String id,
        String eventType,
        String description,
        String source,
        Instant timestamp,
        Set<String> indicators
    ) {
        Evidence {
            Objects.requireNonNull(id);
            Objects.requireNonNull(eventType);
            Objects.requireNonNull(description);
            Objects.requireNonNull(source);
            Objects.requireNonNull(timestamp);
            Objects.requireNonNull(indicators);

            if (id.isBlank() || source.isBlank() || eventType.isBlank()) {
                throw new DomainException("Invalid evidence");
            }

            indicators = Collections.unmodifiableSet(
                new HashSet<>(indicators)
            );
        }
    }

    record Procedure(
        String id,
        String techniqueId,
        String description,
        String observedBehavior,
        String reference
    ) {
        Procedure {
            if (id == null || id.isBlank() ||
                description == null || description.isBlank()) {
                throw new DomainException("Invalid procedure");
            }
        }
    }

    record MappingCandidate(
        String techniqueId,
        double confidence,
        String rationale
    ) {
        MappingCandidate {
            if (confidence < 0 || confidence > 1) {
                throw new DomainException("Invalid confidence");
            }

            if (rationale == null || rationale.isBlank()) {
                throw new DomainException("Rationale is mandatory");
            }
        }
    }

    static class AttackMapping {
        private final String id;
        private final Evidence evidence;
        private final Technique technique;
        private final double confidence;
        private final String rationale;
        private MappingStatus status;

        AttackMapping(
            Evidence evidence,
            Technique technique,
            MappingCandidate candidate
        ) {
            this.id = UUID.randomUUID().toString();
            this.evidence = evidence;
            this.technique = technique;
            this.confidence = candidate.confidence();
            this.rationale = candidate.rationale();
            this.status = MappingStatus.PROPOSED;
        }

        void transition(MappingStatus target) {
            Map<MappingStatus, Set<MappingStatus>> transitions =
                Map.of(
                    MappingStatus.PROPOSED,
                    Set.of(
                        MappingStatus.VALIDATED,
                        MappingStatus.REJECTED,
                        MappingStatus.NEEDS_REVIEW
                    ),
                    MappingStatus.NEEDS_REVIEW,
                    Set.of(
                        MappingStatus.VALIDATED,
                        MappingStatus.REJECTED
                    ),
                    MappingStatus.VALIDATED,
                    Set.of(
                        MappingStatus.NEEDS_REVIEW,
                        MappingStatus.REJECTED
                    ),
                    MappingStatus.REJECTED,
                    Set.of()
                );

            if (!transitions.get(status).contains(target)) {
                throw new DomainException(
                    "Invalid mapping state transition"
                );
            }

            status = target;
        }

        String id() {
            return id;
        }

        Technique technique() {
            return technique;
        }

        MappingStatus status() {
            return status;
        }

        double confidence() {
            return confidence;
        }

        Evidence evidence() {
            return evidence;
        }
    }

    static class TechniqueRegistry {
        private final Map<String, Technique> techniques =
            new HashMap<>();

        TechniqueRegistry() {
            register(new Technique(
                "T1059.001",
                "PowerShell",
                Set.of(Tactic.EXECUTION),
                "Execution through PowerShell."
            ));

            register(new Technique(
                "T1003.001",
                "LSASS Memory",
                Set.of(Tactic.CREDENTIAL_ACCESS),
                "Credential acquisition through LSASS memory."
            ));

            register(new Technique(
                "T1021.001",
                "Remote Desktop Protocol",
                Set.of(Tactic.LATERAL_MOVEMENT),
                "Remote system access using RDP."
            ));

            register(new Technique(
                "T1566.001",
                "Spearphishing Attachment",
                Set.of(Tactic.INITIAL_ACCESS),
                "Initial access through phishing attachments."
            ));

            register(new Technique(
                "T1071.001",
                "Web Protocols",
                Set.of(Tactic.COMMAND_AND_CONTROL),
                "Command and control using web protocols."
            ));

            register(new Technique(
                "T1041",
                "Exfiltration Over C2 Channel",
                Set.of(Tactic.EXFILTRATION),
                "Data exfiltration through an existing C2 channel."
            ));

            register(new Technique(
                "T1486",
                "Data Encrypted for Impact",
                Set.of(Tactic.IMPACT),
                "Encryption of data to disrupt availability."
            ));
        }

        void register(Technique technique) {
            if (techniques.putIfAbsent(
                technique.id(),
                technique
            ) != null) {
                throw new DomainException("Duplicate technique ID");
            }
        }

        Technique get(String id) {
            Technique technique = techniques.get(id);

            if (technique == null) {
                throw new DomainException(
                    "Unknown ATT&CK technique: " + id
                );
            }

            return technique;
        }

        List<Technique> search(String keyword) {
            String query = keyword.toLowerCase();

            return techniques.values().stream()
                .filter(t -> t.name().toLowerCase().contains(query))
                .sorted((a, b) -> a.id().compareTo(b.id()))
                .toList();
        }
    }

    static class EvidenceService {
        private final Map<String, Evidence> evidence = new HashMap<>();

        void register(Evidence item) {
            if (evidence.putIfAbsent(item.id(), item) != null) {
                throw new DomainException("Duplicate evidence ID");
            }
        }

        Evidence get(String id) {
            Evidence item = evidence.get(id);

            if (item == null) {
                throw new DomainException("Evidence not found");
            }

            return item;
        }
    }

    static class ReviewPolicy {
        private final double minimumConfidence;
        private final boolean requireRationale;

        ReviewPolicy(double minimumConfidence, boolean requireRationale) {
            if (minimumConfidence < 0 || minimumConfidence > 1) {
                throw new DomainException("Invalid confidence threshold");
            }

            this.minimumConfidence = minimumConfidence;
            this.requireRationale = requireRationale;
        }

        boolean eligible(MappingCandidate candidate) {
            return candidate.confidence() >= minimumConfidence &&
                (!requireRationale || !candidate.rationale().isBlank());
        }
    }

    static class MappingService {
        private final TechniqueRegistry registry;
        private final EvidenceService evidenceService;
        private final ReviewPolicy policy;

        private final Map<String, AttackMapping> mappings =
            new HashMap<>();

        MappingService(
            TechniqueRegistry registry,
            EvidenceService evidenceService,
            ReviewPolicy policy
        ) {
            this.registry = registry;
            this.evidenceService = evidenceService;
            this.policy = policy;
        }

        AttackMapping propose(
            String evidenceId,
            MappingCandidate candidate
        ) {
            Evidence evidence = evidenceService.get(evidenceId);
            Technique technique = registry.get(candidate.techniqueId());

            AttackMapping mapping = new AttackMapping(
                evidence,
                technique,
                candidate
            );

            if (!policy.eligible(candidate)) {
                mapping.transition(MappingStatus.NEEDS_REVIEW);
            }

            mappings.put(mapping.id(), mapping);
            return mapping;
        }

        void validate(String id) {
            AttackMapping mapping = mappings.get(id);

            if (mapping == null) {
                throw new DomainException("Mapping not found");
            }

            mapping.transition(MappingStatus.VALIDATED);
        }

        List<AttackMapping> all() {
            return List.copyOf(mappings.values());
        }

        Map<Tactic, Set<String>> coverage() {
            Map<Tactic, Set<String>> result = new HashMap<>();

            for (AttackMapping mapping : mappings.values()) {
                if (mapping.status() != MappingStatus.VALIDATED) {
                    continue;
                }

                for (Tactic tactic : mapping.technique().tactics()) {
                    result.computeIfAbsent(
                        tactic,
                        key -> new HashSet<>()
                    ).add(mapping.technique().id());
                }
            }

            Map<Tactic, Set<String>> immutable = new HashMap<>();

            result.forEach((tactic, ids) ->
                immutable.put(tactic, Set.copyOf(ids))
            );

            return Collections.unmodifiableMap(immutable);
        }
    }

    record Review(
        String reviewer,
        boolean eligible,
        ReviewDecision decision,
        String comment
    ) {}

    record StatusCheck(
        String name,
        CheckStatus status
    ) {}

    record BranchProtection(
        int requiredApprovals,
        boolean requireChecks,
        boolean requireResolvedConversations,
        boolean requireLinearHistory,
        boolean restrictDirectPush,
        boolean restrictForcePush,
        boolean restrictDeletion
    ) {
        BranchProtection {
            if (requiredApprovals < 0) {
                throw new DomainException(
                    "Approval requirement cannot be negative"
                );
            }
        }
    }

    record PullRequest(
        String id,
        String sourceBranch,
        String targetBranch,
        boolean open,
        boolean draft,
        boolean conflicts,
        boolean conversationsResolved,
        boolean linearHistory,
        List<Review> reviews,
        List<StatusCheck> checks
    ) {
        PullRequest {
            reviews = List.copyOf(reviews);
            checks = List.copyOf(checks);

            if (sourceBranch.equals(targetBranch)) {
                throw new DomainException(
                    "Source and target branches must differ"
                );
            }
        }
    }

    static class MergeEligibilityService {
        private final BranchProtection policy;

        MergeEligibilityService(BranchProtection policy) {
            this.policy = policy;
        }

        List<String> evaluate(PullRequest pr) {
            List<String> failures = new ArrayList<>();

            if (!pr.open()) {
                failures.add("Pull Request is closed");
            }

            if (pr.draft()) {
                failures.add("Draft Pull Request cannot merge");
            }

            if (pr.conflicts()) {
                failures.add("Merge conflicts exist");
            }

            if (
                policy.requireResolvedConversations() &&
                !pr.conversationsResolved()
            ) {
                failures.add("Unresolved review conversations");
            }

            if (
                policy.requireLinearHistory() &&
                !pr.linearHistory()
            ) {
                failures.add("Linear history required");
            }

            long approvals = pr.reviews().stream()
                .filter(r -> r.eligible())
                .filter(r -> r.decision() == ReviewDecision.APPROVED)
                .count();

            if (approvals < policy.requiredApprovals()) {
                failures.add("Insufficient eligible approvals");
            }

            if (policy.requireChecks()) {
                if (pr.checks().isEmpty()) {
                    failures.add("No required status checks submitted");
                }

                pr.checks().stream()
                    .filter(c -> c.status() != CheckStatus.PASSED)
                    .forEach(c ->
                        failures.add(
                            "Check failed or pending: " + c.name()
                        )
                    );
            }

            return List.copyOf(failures);
        }

        boolean canMerge(PullRequest pr) {
            return evaluate(pr).isEmpty();
        }
    }

    public static void main(String[] args) {
        TechniqueRegistry registry = new TechniqueRegistry();
        EvidenceService evidenceService = new EvidenceService();

        ReviewPolicy policy = new ReviewPolicy(0.70, true);

        MappingService mappingService = new MappingService(
            registry,
            evidenceService,
            policy
        );

        List<Evidence> events = List.of(
            new Evidence(
                "EV-001",
                "powershell_execution",
                "Suspicious PowerShell execution",
                "EDR",
                Instant.parse("2026-11-30T08:00:00Z"),
                Set.of("powershell.exe")
            ),
            new Evidence(
                "EV-002",
                "lsass_access",
                "Unexpected LSASS memory access",
                "EDR",
                Instant.parse("2026-11-30T08:10:00Z"),
                Set.of("lsass.exe")
            ),
            new Evidence(
                "EV-003",
                "rdp_login",
                "Unusual RDP authentication",
                "Windows Event Log",
                Instant.parse("2026-11-30T08:20:00Z"),
                Set.of("remote_login")
            ),
            new Evidence(
                "EV-004",
                "https_beacon",
                "Periodic HTTPS communication",
                "Network IDS",
                Instant.parse("2026-11-30T08:30:00Z"),
                Set.of("periodic_connection")
            )
        );

        events.forEach(evidenceService::register);

        List<MappingCandidate> candidates = List.of(
            new MappingCandidate(
                "T1059.001", 0.95,
                "PowerShell process execution observed"
            ),
            new MappingCandidate(
                "T1003.001", 0.90,
                "Potential LSASS memory access"
            ),
            new MappingCandidate(
                "T1021.001", 0.88,
                "RDP remote authentication observed"
            ),
            new MappingCandidate(
                "T1071.001", 0.65,
                "Periodic HTTPS traffic observed"
            )
        );

        for (int i = 0; i < candidates.size(); i++) {
            AttackMapping mapping = mappingService.propose(
                events.get(i).id(),
                candidates.get(i)
            );

            if (mapping.status() == MappingStatus.PROPOSED) {
                mappingService.validate(mapping.id());
            }
        }

        System.out.println("MITRE ATT&CK MAPPINGS");

        mappingService.all().stream()
            .sorted((a, b) ->
                a.technique().id().compareTo(b.technique().id())
            )
            .forEach(mapping ->
                System.out.printf(
                    "%s | %s | %.0f%% | %s%n",
                    mapping.technique().id(),
                    mapping.technique().name(),
                    mapping.confidence() * 100,
                    mapping.status()
                )
            );

        System.out.println("\nTACTIC COVERAGE");

        mappingService.coverage().forEach((tactic, ids) ->
            System.out.println(
                tactic.id() + " | " + tactic + " | " + ids
            )
        );

        BranchProtection branchPolicy = new BranchProtection(
            2,
            true,
            true,
            true,
            true,
            true,
            true
        );

        MergeEligibilityService mergeService =
            new MergeEligibilityService(branchPolicy);

        PullRequest pr = new PullRequest(
            "PR-105",
            "feature/attack-mapping",
            "main",
            true,
            false,
            false,
            true,
            true,
            List.of(
                new Review(
                    "reviewer-a",
                    true,
                    ReviewDecision.APPROVED,
                    "Approved"
                ),
                new Review(
                    "reviewer-b",
                    true,
                    ReviewDecision.APPROVED,
                    "Approved"
                ),
                new Review(
                    "external-user",
                    false,
                    ReviewDecision.APPROVED,
                    "Ineligible reviewer"
                )
            ),
            List.of(
                new StatusCheck("unit-tests", CheckStatus.PASSED),
                new StatusCheck("security-scan", CheckStatus.PASSED),
                new StatusCheck("static-analysis", CheckStatus.PASSED)
            )
        );

        System.out.println("\nMERGE ELIGIBILITY");

        List<String> failures = mergeService.evaluate(pr);

        if (failures.isEmpty()) {
            System.out.println("PR-105 is eligible for merging.");
        } else {
            failures.forEach(System.out::println);
        }

        System.out.println("\nAnalysis completed.");
    }
}
