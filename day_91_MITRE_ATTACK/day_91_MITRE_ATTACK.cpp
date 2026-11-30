#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

enum class Tactic {
    InitialAccess,
    Execution,
    CredentialAccess,
    Discovery,
    LateralMovement,
    CommandAndControl,
    Exfiltration,
    Impact
};

enum class MappingState {
    Proposed,
    Validated,
    Rejected,
    NeedsReview
};

enum class CheckState {
    NotRun,
    Passed,
    Failed
};

string tacticName(Tactic tactic) {
    switch (tactic) {
        case Tactic::InitialAccess: return "Initial Access";
        case Tactic::Execution: return "Execution";
        case Tactic::CredentialAccess: return "Credential Access";
        case Tactic::Discovery: return "Discovery";
        case Tactic::LateralMovement: return "Lateral Movement";
        case Tactic::CommandAndControl: return "Command and Control";
        case Tactic::Exfiltration: return "Exfiltration";
        case Tactic::Impact: return "Impact";
    }
    throw logic_error("Unknown tactic");
}

string stateName(MappingState state) {
    switch (state) {
        case MappingState::Proposed: return "PROPOSED";
        case MappingState::Validated: return "VALIDATED";
        case MappingState::Rejected: return "REJECTED";
        case MappingState::NeedsReview: return "NEEDS_REVIEW";
    }
    throw logic_error("Unknown state");
}

struct Technique {
    string id;
    string name;
    vector<Tactic> tactics;
    string description;
};

struct SecurityEvent {
    string id;
    string eventType;
    string source;
    string description;
};

struct Mapping {
    string id;
    string eventId;
    string techniqueId;
    double confidence;
    string rationale;
    MappingState state = MappingState::Proposed;
};

struct StatusCheck {
    string name;
    CheckState state;
    string details;
};

struct Review {
    string reviewer;
    bool eligible;
    bool approved;
    bool dismissed;
    string comment;
};

struct BranchProtection {
    int requiredApprovals = 2;
    bool requireChecks = true;
    bool requireResolvedConversations = true;
    bool requireLinearHistory = false;
    bool restrictDirectPush = true;
    bool restrictForcePush = true;
    bool restrictDeletion = true;
    bool requireCodeOwnerReview = false;
    bool allowAdministratorBypass = false;
};

struct PullRequest {
    string id;
    string sourceBranch;
    string targetBranch;
    string headCommit;
    string baseCommit;
    bool draft = false;
    bool open = true;
    bool conflicts = false;
    bool conversationsResolved = true;
    bool linearHistory = true;
    vector<Review> reviews;
    vector<StatusCheck> checks;
};

class TechniqueCatalog {
private:
    map<string, Technique> techniques;

public:
    TechniqueCatalog() {
        add({
            "T1059.001",
            "PowerShell",
            {Tactic::Execution},
            "Execution through PowerShell."
        });

        add({
            "T1003.001",
            "LSASS Memory",
            {Tactic::CredentialAccess},
            "Credential acquisition through LSASS memory."
        });

        add({
            "T1021.001",
            "Remote Desktop Protocol",
            {Tactic::LateralMovement},
            "Remote access using RDP."
        });

        add({
            "T1566.001",
            "Spearphishing Attachment",
            {Tactic::InitialAccess},
            "Phishing through a malicious attachment."
        });

        add({
            "T1071.001",
            "Web Protocols",
            {Tactic::CommandAndControl},
            "Command and control through web protocols."
        });

        add({
            "T1041",
            "Exfiltration Over C2 Channel",
            {Tactic::Exfiltration},
            "Data exfiltration through a C2 channel."
        });

        add({
            "T1486",
            "Data Encrypted for Impact",
            {Tactic::Impact},
            "Data encryption to disrupt availability."
        });
    }

    void add(const Technique& technique) {
        if (technique.id.empty() || technique.name.empty()) {
            throw invalid_argument("Invalid technique");
        }

        if (!techniques.emplace(technique.id, technique).second) {
            throw invalid_argument("Duplicate technique ID");
        }
    }

    const Technique& get(const string& id) const {
        auto it = techniques.find(id);

        if (it == techniques.end()) {
            throw invalid_argument("Unknown ATT&CK technique: " + id);
        }

        return it->second;
    }

    vector<Technique> search(const string& keyword) const {
        vector<Technique> result;

        for (const auto& entry : techniques) {
            if (entry.second.name.find(keyword) != string::npos ||
                entry.second.description.find(keyword) != string::npos) {
                result.push_back(entry.second);
            }
        }

        return result;
    }
};

class MappingEngine {
private:
    const TechniqueCatalog& catalog;
    map<string, SecurityEvent> events;
    map<string, Mapping> mappings;

public:
    explicit MappingEngine(const TechniqueCatalog& c)
        : catalog(c) {}

    void addEvent(const SecurityEvent& event) {
        if (event.id.empty() || event.source.empty() ||
            event.eventType.empty()) {
            throw invalid_argument("Incomplete security event");
        }

        if (!events.emplace(event.id, event).second) {
            throw invalid_argument("Duplicate event ID");
        }
    }

    void createMapping(const Mapping& mapping) {
        if (events.find(mapping.eventId) == events.end()) {
            throw invalid_argument("Unknown evidence event");
        }

        catalog.get(mapping.techniqueId);

        if (mapping.confidence < 0.0 || mapping.confidence > 1.0) {
            throw invalid_argument("Invalid confidence");
        }

        if (mapping.rationale.empty()) {
            throw invalid_argument("Mapping rationale is mandatory");
        }

        if (!mappings.emplace(mapping.id, mapping).second) {
            throw invalid_argument("Duplicate mapping ID");
        }
    }

    void validate(const string& id) {
        auto it = mappings.find(id);

        if (it == mappings.end()) {
            throw invalid_argument("Mapping not found");
        }

        if (it->second.state != MappingState::Proposed &&
            it->second.state != MappingState::NeedsReview) {
            throw logic_error("Mapping cannot be validated from this state");
        }

        it->second.state = MappingState::Validated;
    }

    map<Tactic, set<string>> coverage() const {
        map<Tactic, set<string>> result;

        for (const auto& entry : mappings) {
            const Mapping& mapping = entry.second;

            if (mapping.state != MappingState::Validated) {
                continue;
            }

            const Technique& technique =
                catalog.get(mapping.techniqueId);

            for (Tactic tactic : technique.tactics) {
                result[tactic].insert(technique.id);
            }
        }

        return result;
    }

    void printMappings() const {
        cout << "\nATT&CK TECHNIQUE MAPPINGS\n";

        for (const auto& entry : mappings) {
            const Mapping& mapping = entry.second;
            const Technique& technique =
                catalog.get(mapping.techniqueId);

            cout << mapping.id << " | "
                 << technique.id << " | "
                 << technique.name << " | "
                 << fixed << setprecision(0)
                 << mapping.confidence * 100 << "% | "
                 << stateName(mapping.state) << "\n";
        }
    }

    const map<string, Mapping>& getMappings() const {
        return mappings;
    }
};

class GovernanceEngine {
private:
    BranchProtection policy;

    int effectiveApprovals(const PullRequest& pr) const {
        set<string> approvedReviewers;

        for (const Review& review : pr.reviews) {
            if (review.eligible && review.approved && !review.dismissed) {
                approvedReviewers.insert(review.reviewer);
            }
        }

        return static_cast<int>(approvedReviewers.size());
    }

public:
    explicit GovernanceEngine(BranchProtection p)
        : policy(p) {}

    vector<string> evaluate(const PullRequest& pr) const {
        vector<string> failures;

        if (!pr.open) {
            failures.push_back("Pull Request is closed");
        }

        if (pr.draft) {
            failures.push_back("Draft Pull Request cannot be merged");
        }

        if (pr.sourceBranch.empty() || pr.targetBranch.empty()) {
            failures.push_back("Source or target branch is missing");
        }

        if (pr.sourceBranch == pr.targetBranch) {
            failures.push_back("Source and target branches must differ");
        }

        if (pr.conflicts) {
            failures.push_back("Merge conflicts exist");
        }

        if (policy.requireResolvedConversations &&
            !pr.conversationsResolved) {
            failures.push_back("Review conversations remain unresolved");
        }

        if (policy.requireLinearHistory && !pr.linearHistory) {
            failures.push_back("Linear history is required");
        }

        if (effectiveApprovals(pr) < policy.requiredApprovals) {
            failures.push_back("Insufficient eligible approvals");
        }

        if (policy.requireChecks) {
            if (pr.checks.empty()) {
                failures.push_back("Required status checks are missing");
            }

            for (const StatusCheck& check : pr.checks) {
                if (check.state != CheckState::Passed) {
                    failures.push_back(
                        "Status check not passed: " + check.name
                    );
                }
            }
        }

        return failures;
    }

    bool canMerge(const PullRequest& pr) const {
        return evaluate(pr).empty();
    }
};

int main() {
    try {
        TechniqueCatalog catalog;
        MappingEngine mapper(catalog);

        vector<SecurityEvent> events = {
            {
                "EV-001",
                "powershell_execution",
                "EDR",
                "Suspicious PowerShell execution"
            },
            {
                "EV-002",
                "lsass_access",
                "EDR",
                "Unexpected LSASS memory access"
            },
            {
                "EV-003",
                "rdp_login",
                "Windows Event Log",
                "Unusual remote desktop login"
            },
            {
                "EV-004",
                "https_beacon",
                "Network IDS",
                "Periodic HTTPS communication"
            }
        };

        vector<Mapping> proposed = {
            {
                "MAP-001", "EV-001", "T1059.001",
                0.95, "PowerShell execution indicator"
            },
            {
                "MAP-002", "EV-002", "T1003.001",
                0.90, "Suspicious LSASS process access"
            },
            {
                "MAP-003", "EV-003", "T1021.001",
                0.88, "RDP activity observed"
            },
            {
                "MAP-004", "EV-004", "T1071.001",
                0.72, "Periodic web-protocol communication"
            }
        };

        for (const auto& event : events) {
            mapper.addEvent(event);
        }

        for (const auto& mapping : proposed) {
            mapper.createMapping(mapping);

            if (mapping.confidence >= 0.85) {
                mapper.validate(mapping.id);
            }
        }

        mapper.printMappings();

        cout << "\nTACTIC COVERAGE\n";

        for (const auto& entry : mapper.coverage()) {
            cout << tacticName(entry.first) << ": ";

            for (const auto& id : entry.second) {
                cout << id << " ";
            }

            cout << "\n";
        }

        BranchProtection protection;
        protection.requiredApprovals = 2;
        protection.requireChecks = true;
        protection.requireResolvedConversations = true;
        protection.requireLinearHistory = true;

        GovernanceEngine governance(protection);

        PullRequest pr;
        pr.id = "PR-105";
        pr.sourceBranch = "feature/attack-mapping";
        pr.targetBranch = "main";
        pr.headCommit = "abc123";
        pr.baseCommit = "def456";
        pr.open = true;
        pr.draft = false;
        pr.conflicts = false;
        pr.conversationsResolved = true;
        pr.linearHistory = true;

        pr.reviews = {
            {"reviewer-a", true, true, false, "Approved"},
            {"reviewer-b", true, true, false, "Approved"},
            {"external-user", false, true, false, "Ineligible"}
        };

        pr.checks = {
            {"unit-tests", CheckState::Passed, "Tests passed"},
            {"static-analysis", CheckState::Passed, "Analysis passed"},
            {"security-scan", CheckState::Passed, "No blocking findings"}
        };

        cout << "\nMERGE ELIGIBILITY\n";

        vector<string> failures = governance.evaluate(pr);

        if (failures.empty()) {
            cout << "PR " << pr.id << " is eligible for merging.\n";
        } else {
            cout << "PR " << pr.id << " is blocked:\n";

            for (const string& failure : failures) {
                cout << "- " << failure << "\n";
            }
        }

        cout << "\nATT&CK mapping and governance validation completed.\n";

    } catch (const exception& error) {
        cerr << "Application error: " << error.what() << "\n";
        return 1;
    }

    return 0;
}
