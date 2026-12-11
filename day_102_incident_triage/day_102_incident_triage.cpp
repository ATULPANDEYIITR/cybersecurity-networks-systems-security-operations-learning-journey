#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

using namespace std;

// ---------------------------------------------------------------------------
// Domain enumerations
// ---------------------------------------------------------------------------

enum class Severity {
    Informational = 1,
    Low = 2,
    Medium = 3,
    High = 4,
    Critical = 5
};

enum class Confidence {
    Low,
    Medium,
    High
};

enum class AlertStatus {
    New,
    Validated,
    Invalid,
    Correlated
};

enum class IncidentStatus {
    Open,
    Investigating,
    Contained,
    Resolved,
    FalsePositive
};

enum class Criticality {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
};

enum class Decision {
    Escalate,
    Investigate,
    Monitor,
    Close
};

// ---------------------------------------------------------------------------
// Conversion utilities
// ---------------------------------------------------------------------------

string toString(Severity value) {
    switch (value) {
        case Severity::Informational: return "INFORMATIONAL";
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
        case Severity::Critical: return "CRITICAL";
    }
    throw logic_error("Unknown severity.");
}

string toString(Confidence value) {
    switch (value) {
        case Confidence::Low: return "LOW";
        case Confidence::Medium: return "MEDIUM";
        case Confidence::High: return "HIGH";
    }
    throw logic_error("Unknown confidence.");
}

string toString(IncidentStatus value) {
    switch (value) {
        case IncidentStatus::Open: return "OPEN";
        case IncidentStatus::Investigating: return "INVESTIGATING";
        case IncidentStatus::Contained: return "CONTAINED";
        case IncidentStatus::Resolved: return "RESOLVED";
        case IncidentStatus::FalsePositive: return "FALSE_POSITIVE";
    }
    throw logic_error("Unknown incident status.");
}

string toString(Decision value) {
    switch (value) {
        case Decision::Escalate: return "ESCALATE";
        case Decision::Investigate: return "INVESTIGATE";
        case Decision::Monitor: return "MONITOR";
        case Decision::Close: return "CLOSE";
    }
    throw logic_error("Unknown decision.");
}

void requireNonEmpty(const string& value, const string& field) {
    if (value.empty() || value.size() > 500) {
        throw invalid_argument("Invalid " + field);
    }
}

// ---------------------------------------------------------------------------
// Domain models
// ---------------------------------------------------------------------------

struct Host {
    string id;
    string hostname;
    Criticality criticality;
    string environment;
    string businessUnit;
    bool internetExposed;
};

struct Account {
    string id;
    string type;
    int privilegeLevel;
    string businessUnit;
    bool privileged;
    bool serviceAccount;
};

struct Alert {
    string id;
    string ruleId;
    string title;
    string source;
    int64_t observedAt;
    int64_t receivedAt;

    set<string> hostIds;
    set<string> accountIds;
    set<string> indicators;

    Severity severity;
    Confidence confidence;
    AlertStatus status = AlertStatus::New;

    vector<string> evidence;
    vector<string> validationErrors;

    void validate() {
        validationErrors.clear();

        if (id.empty()) validationErrors.push_back("Missing alert ID.");
        if (ruleId.empty()) validationErrors.push_back("Missing rule ID.");
        if (title.empty()) validationErrors.push_back("Missing title.");
        if (source.empty()) validationErrors.push_back("Missing source.");

        if (observedAt > receivedAt + 300) {
            validationErrors.push_back(
                "Observation time is too far in the future."
            );
        }

        if (hostIds.empty() && accountIds.empty()) {
            validationErrors.push_back(
                "No affected host or account."
            );
        }

        if (evidence.size() > 100) {
            validationErrors.push_back("Evidence limit exceeded.");
        }

        for (const auto& idValue : hostIds) {
            if (idValue.empty() || idValue.size() > 500) {
                validationErrors.push_back("Invalid host identifier.");
                break;
            }
        }

        for (const auto& idValue : accountIds) {
            if (idValue.empty() || idValue.size() > 500) {
                validationErrors.push_back("Invalid account identifier.");
                break;
            }
        }

        status = validationErrors.empty()
            ? AlertStatus::Validated
            : AlertStatus::Invalid;
    }
};

struct Scope {
    set<string> hostIds;
    set<string> accountIds;
    set<string> unknownHosts;
    set<string> unknownAccounts;
    set<string> criticalHosts;
    set<string> internetExposedHosts;
    set<string> privilegedAccounts;
    set<string> serviceAccounts;
};

// ---------------------------------------------------------------------------
// Asset inventory
// ---------------------------------------------------------------------------

class AssetInventory {
private:
    unordered_map<string, Host> hosts;
    unordered_map<string, Account> accounts;

public:
    void addHost(const Host& host) {
        requireNonEmpty(host.id, "host ID");
        requireNonEmpty(host.hostname, "hostname");

        if (!hosts.emplace(host.id, host).second) {
            throw invalid_argument("Duplicate host: " + host.id);
        }
    }

    void addAccount(const Account& account) {
        requireNonEmpty(account.id, "account ID");

        if (account.privilegeLevel < 0 ||
            account.privilegeLevel > 10) {
            throw invalid_argument("Privilege level must be 0-10.");
        }

        if (!accounts.emplace(account.id, account).second) {
            throw invalid_argument("Duplicate account: " + account.id);
        }
    }

    Scope determineScope(const vector<Alert>& alerts) const {
        Scope result;

        for (const auto& alert : alerts) {
            result.hostIds.insert(
                alert.hostIds.begin(), alert.hostIds.end()
            );

            result.accountIds.insert(
                alert.accountIds.begin(), alert.accountIds.end()
            );
        }

        for (const auto& id : result.hostIds) {
            auto it = hosts.find(id);

            if (it == hosts.end()) {
                result.unknownHosts.insert(id);
                continue;
            }

            const Host& host = it->second;

            if (host.criticality == Criticality::Critical) {
                result.criticalHosts.insert(id);
            }

            if (host.internetExposed) {
                result.internetExposedHosts.insert(id);
            }
        }

        for (const auto& id : result.accountIds) {
            auto it = accounts.find(id);

            if (it == accounts.end()) {
                result.unknownAccounts.insert(id);
                continue;
            }

            if (it->second.privileged) {
                result.privilegedAccounts.insert(id);
            }

            if (it->second.serviceAccount) {
                result.serviceAccounts.insert(id);
            }
        }

        return result;
    }
};

// ---------------------------------------------------------------------------
// Correlation engine using a disjoint-set data structure
// ---------------------------------------------------------------------------

class DisjointSet {
private:
    vector<size_t> parent;
    vector<size_t> rank;

public:
    explicit DisjointSet(size_t n)
        : parent(n), rank(n, 0) {
        for (size_t i = 0; i < n; ++i) {
            parent[i] = i;
        }
    }

    size_t find(size_t x) {
        if (parent[x] != x) {
            parent[x] = find(parent[x]);
        }
        return parent[x];
    }

    void unite(size_t a, size_t b) {
        a = find(a);
        b = find(b);

        if (a == b) return;

        if (rank[a] < rank[b]) swap(a, b);

        parent[b] = a;

        if (rank[a] == rank[b]) {
            ++rank[a];
        }
    }
};

class CorrelationEngine {
private:
    int64_t windowSeconds;

    static vector<string> entities(const Alert& alert) {
        vector<string> result;

        for (const auto& id : alert.hostIds) {
            result.push_back("H:" + id);
        }

        for (const auto& id : alert.accountIds) {
            result.push_back("A:" + id);
        }

        for (const auto& id : alert.indicators) {
            result.push_back("I:" + id);
        }

        return result;
    }

public:
    explicit CorrelationEngine(int64_t minutes = 60)
        : windowSeconds(minutes * 60) {
        if (minutes <= 0) {
            throw invalid_argument("Correlation window must be positive.");
        }
    }

    vector<vector<Alert>> correlate(
        const vector<Alert>& alerts
    ) const {
        vector<Alert> valid;

        for (const auto& alert : alerts) {
            if (alert.status == AlertStatus::Validated) {
                valid.push_back(alert);
            }
        }

        sort(
            valid.begin(),
            valid.end(),
            [](const Alert& a, const Alert& b) {
                return a.observedAt < b.observedAt;
            }
        );

        const size_t n = valid.size();
        DisjointSet dsu(n);

        // Entity index identifies alerts that may belong together.
        unordered_map<string, vector<size_t>> index;

        for (size_t i = 0; i < n; ++i) {
            for (const auto& entity : entities(valid[i])) {
                index[entity].push_back(i);
            }
        }

        for (const auto& entry : index) {
            const auto& members = entry.second;

            for (size_t i = 0; i < members.size(); ++i) {
                for (size_t j = i + 1; j < members.size(); ++j) {
                    size_t left = members[i];
                    size_t right = members[j];

                    // Sorted timestamps allow early termination.
                    if (
                        valid[right].observedAt -
                        valid[left].observedAt > windowSeconds
                    ) {
                        break;
                    }

                    dsu.unite(left, right);
                }
            }
        }

        map<size_t, vector<Alert>> grouped;

        for (size_t i = 0; i < n; ++i) {
            grouped[dsu.find(i)].push_back(valid[i]);
        }

        vector<vector<Alert>> result;

        for (auto& entry : grouped) {
            result.push_back(move(entry.second));
        }

        return result;
    }
};

// ---------------------------------------------------------------------------
// Risk assessment
// ---------------------------------------------------------------------------

struct Assessment {
    int score = 0;
    Severity severity = Severity::Informational;
    Confidence confidence = Confidence::Low;
    vector<string> rationale;
};

class RiskEngine {
public:
    Assessment evaluate(
        const vector<Alert>& alerts,
        const Scope& scope
    ) const {
        if (alerts.empty()) {
            throw invalid_argument("Empty alert group.");
        }

        Assessment result;

        int maxSeverity = 0;
        bool highConfidence = false;
        bool mediumConfidence = false;

        for (const auto& alert : alerts) {
            maxSeverity = max(
                maxSeverity,
                static_cast<int>(alert.severity)
            );

            highConfidence |= alert.confidence == Confidence::High;
            mediumConfidence |= alert.confidence == Confidence::Medium;
        }

        result.score = maxSeverity * 12;
        result.rationale.push_back(
            "Maximum detection severity: " +
            to_string(result.score)
        );

        if (highConfidence) {
            result.score += 15;
            result.confidence = Confidence::High;
            result.rationale.push_back("High confidence: +15");
        } else if (mediumConfidence) {
            result.score += 8;
            result.confidence = Confidence::Medium;
            result.rationale.push_back("Medium confidence: +8");
        }

        if (!scope.criticalHosts.empty()) {
            result.score += 20;
            result.rationale.push_back("Critical hosts: +20");
        }

        if (!scope.internetExposedHosts.empty()) {
            result.score += 10;
            result.rationale.push_back("Internet exposure: +10");
        }

        if (!scope.privilegedAccounts.empty()) {
            result.score += 20;
            result.rationale.push_back("Privileged accounts: +20");
        }

        if (
            !scope.unknownHosts.empty() ||
            !scope.unknownAccounts.empty()
        ) {
            result.score += 10;
            result.rationale.push_back("Unknown entities: +10");
        }

        if (alerts.size() >= 5) {
            result.score += 10;
            result.rationale.push_back("Alert volume: +10");
        }

        if (scope.hostIds.size() >= 5) {
            result.score += 5;
            result.rationale.push_back("Broad host scope: +5");
        }

        result.score = min(result.score, 100);

        if (result.score >= 100) {
            result.severity = Severity::Critical;
        } else if (result.score >= 80) {
            result.severity = Severity::High;
        } else if (result.score >= 55) {
            result.severity = Severity::Medium;
        } else if (result.score >= 30) {
            result.severity = Severity::Low;
        } else {
            result.severity = Severity::Informational;
        }

        return result;
    }
};

// ---------------------------------------------------------------------------
// Triage policy
// ---------------------------------------------------------------------------

class TriagePolicy {
public:
    Decision decide(
        const Assessment& assessment,
        const Scope& scope
    ) const {
        if (assessment.severity == Severity::Critical) {
            return Decision::Escalate;
        }

        if (
            assessment.severity == Severity::High &&
            assessment.confidence != Confidence::Low
        ) {
            return Decision::Escalate;
        }

        if (
            !scope.criticalHosts.empty() ||
            !scope.privilegedAccounts.empty()
        ) {
            return Decision::Escalate;
        }

        if (
            assessment.severity == Severity::High ||
            assessment.severity == Severity::Medium
        ) {
            return Decision::Investigate;
        }

        if (assessment.confidence == Confidence::Low) {
            return Decision::Monitor;
        }

        return assessment.severity == Severity::Low
            ? Decision::Monitor
            : Decision::Close;
    }
};

// ---------------------------------------------------------------------------
// Incident state machine
// ---------------------------------------------------------------------------

struct Incident {
    string id;
    string title;
    set<string> alertIds;
    set<string> hostIds;
    set<string> accountIds;
    set<string> indicators;

    Severity severity;
    Confidence confidence;
    IncidentStatus status;

    int riskScore;
    vector<string> rationale;
    vector<string> timeline;
};

class IncidentManager {
private:
    unordered_map<string, Incident> incidents;
    uint64_t nextId = 1;

    static bool transitionAllowed(
        IncidentStatus current,
        IncidentStatus next
    ) {
        switch (current) {
            case IncidentStatus::Open:
                return next == IncidentStatus::Investigating ||
                       next == IncidentStatus::Contained ||
                       next == IncidentStatus::FalsePositive;

            case IncidentStatus::Investigating:
                return next == IncidentStatus::Contained ||
                       next == IncidentStatus::Resolved ||
                       next == IncidentStatus::FalsePositive;

            case IncidentStatus::Contained:
                return next == IncidentStatus::Investigating ||
                       next == IncidentStatus::Resolved;

            case IncidentStatus::Resolved:
                return next == IncidentStatus::Investigating;

            case IncidentStatus::FalsePositive:
                return false;
        }

        return false;
    }

public:
    Incident create(
        const vector<Alert>& alerts,
        const Assessment& assessment,
        const Scope& scope
    ) {
        if (alerts.empty()) {
            throw invalid_argument("Cannot create empty incident.");
        }

        Incident incident;

        incident.id = "INC-" + to_string(nextId++);
        incident.title = "Security incident: " + alerts.front().title;

        incident.severity = assessment.severity;
        incident.confidence = assessment.confidence;
        incident.status = IncidentStatus::Open;
        incident.riskScore = assessment.score;
        incident.rationale = assessment.rationale;

        for (const auto& alert : alerts) {
            incident.alertIds.insert(alert.id);
            incident.hostIds.insert(
                alert.hostIds.begin(), alert.hostIds.end()
            );
            incident.accountIds.insert(
                alert.accountIds.begin(), alert.accountIds.end()
            );
            incident.indicators.insert(
                alert.indicators.begin(), alert.indicators.end()
            );
        }

        incident.timeline.push_back("INCIDENT_CREATED");

        incidents.emplace(incident.id, incident);

        return incident;
    }

    void transition(
        const string& incidentId,
        IncidentStatus next,
        const string& actor,
        const string& reason
    ) {
        requireNonEmpty(actor, "actor");
        requireNonEmpty(reason, "reason");

        auto it = incidents.find(incidentId);

        if (it == incidents.end()) {
            throw invalid_argument("Incident not found.");
        }

        Incident& incident = it->second;

        if (!transitionAllowed(incident.status, next)) {
            throw logic_error(
                "Prohibited transition: " +
                toString(incident.status) + " -> " +
                toString(next)
            );
        }

        incident.status = next;

        incident.timeline.push_back(
            "STATUS_CHANGED:" + toString(next) +
            ":ACTOR:" + actor +
            ":REASON:" + reason
        );
    }
};

// ---------------------------------------------------------------------------
// Governance engine
// ---------------------------------------------------------------------------

class RepositoryGovernanceEngine {
private:
    AssetInventory inventory;
    CorrelationEngine correlator;
    RiskEngine riskEngine;
    TriagePolicy policy;
    IncidentManager incidentManager;

public:
    explicit RepositoryGovernanceEngine(int64_t window = 60)
        : correlator(window) {}

    AssetInventory& assets() {
        return inventory;
    }

    vector<Incident> process(const vector<Alert>& alerts) {
        vector<Alert> validated;
        unordered_set<string> seenIds;

        if (alerts.size() > 100000) {
            throw invalid_argument("Alert batch too large.");
        }

        for (auto alert : alerts) {
            if (!seenIds.insert(alert.id).second) {
                throw invalid_argument("Duplicate alert ID.");
            }

            alert.validate();

            if (alert.status == AlertStatus::Invalid) {
                cerr << "[REJECTED] " << alert.id << ": ";

                for (const auto& error : alert.validationErrors) {
                    cerr << error << " ";
                }

                cerr << "\n";
                continue;
            }

            validated.push_back(move(alert));
        }

        auto groups = correlator.correlate(validated);

        vector<Incident> result;

        for (const auto& group : groups) {
            Scope scope = inventory.determineScope(group);

            Assessment assessment = riskEngine.evaluate(
                group, scope
            );

            Decision decision = policy.decide(
                assessment, scope
            );

            Incident incident = incidentManager.create(
                group, assessment, scope
            );

            if (decision == Decision::Escalate) {
                incidentManager.transition(
                    incident.id,
                    IncidentStatus::Investigating,
                    "SOC_TIER_1",
                    "Automated risk threshold exceeded."
                );

                incident.status = IncidentStatus::Investigating;
                incident.timeline.push_back(
                    "STATUS_CHANGED:INVESTIGATING"
                );
            }

            cout << "\n----------------------------------------\n";
            cout << "Incident: " << incident.id << "\n";
            cout << "Title: " << incident.title << "\n";
            cout << "Severity: " << toString(incident.severity) << "\n";
            cout << "Risk score: " << incident.riskScore << "/100\n";
            cout << "Confidence: " << toString(incident.confidence) << "\n";
            cout << "Decision: " << toString(decision) << "\n";
            cout << "Status: " << toString(incident.status) << "\n";

            cout << "Affected hosts: ";
            for (const auto& id : incident.hostIds) {
                cout << id << " ";
            }

            cout << "\nAffected accounts: ";
            for (const auto& id : incident.accountIds) {
                cout << id << " ";
            }

            cout << "\nUnknown hosts: "
                 << scope.unknownHosts.size();

            cout << "\nUnknown accounts: "
                 << scope.unknownAccounts.size();

            cout << "\nRationale:\n";

            for (const auto& item : incident.rationale) {
                cout << " - " << item << "\n";
            }

            result.push_back(move(incident));
        }

        return result;
    }
};

// ---------------------------------------------------------------------------
// Demonstration
// ---------------------------------------------------------------------------

int main() {
    try {
        RepositoryGovernanceEngine engine(60);

        engine.assets().addHost({
            "HOST-001",
            "finance-db-01",
            Criticality::Critical,
            "PRODUCTION",
            "FINANCE",
            true
        });

        engine.assets().addHost({
            "HOST-002",
            "web-server-01",
            Criticality::High,
            "PRODUCTION",
            "APPLICATIONS",
            true
        });

        engine.assets().addHost({
            "HOST-003",
            "workstation-01",
            Criticality::Medium,
            "CORPORATE",
            "OPERATIONS",
            false
        });

        engine.assets().addAccount({
            "ACC-001",
            "HUMAN",
            10,
            "FINANCE",
            true,
            false
        });

        engine.assets().addAccount({
            "ACC-002",
            "SERVICE",
            8,
            "APPLICATIONS",
            true,
            true
        });

        engine.assets().addAccount({
            "ACC-003",
            "HUMAN",
            2,
            "OPERATIONS",
            false,
            false
        });

        const int64_t now = chrono::duration_cast<
            chrono::seconds
        >(
            chrono::system_clock::now().time_since_epoch()
        ).count();

        vector<Alert> alerts;

        Alert first;
        first.id = "ALT-001";
        first.ruleId = "DET-AUTH-001";
        first.title = "Privileged account anomalous login";
        first.source = "IDENTITY_MONITOR";
        first.observedAt = now - 480;
        first.receivedAt = now;
        first.hostIds = {"HOST-001"};
        first.accountIds = {"ACC-001"};
        first.indicators = {"IP:198.51.100.20"};
        first.severity = Severity::High;
        first.confidence = Confidence::High;
        first.evidence = {"Unusual login location"};
        alerts.push_back(first);

        Alert second;
        second.id = "ALT-002";
        second.ruleId = "DET-ENDPOINT-002";
        second.title = "Suspicious process execution";
        second.source = "ENDPOINT_DETECTION";
        second.observedAt = now - 300;
        second.receivedAt = now;
        second.hostIds = {"HOST-001", "HOST-002"};
        second.accountIds = {"ACC-002"};
        second.indicators = {
            "IP:198.51.100.20",
            "HASH:abc123"
        };
        second.severity = Severity::High;
        second.confidence = Confidence::High;
        alerts.push_back(second);

        Alert third;
        third.id = "ALT-003";
        third.ruleId = "DET-NETWORK-003";
        third.title = "Suspicious outbound connection";
        third.source = "NETWORK_MONITOR";
        third.observedAt = now - 180;
        third.receivedAt = now;
        third.hostIds = {"HOST-002"};
        third.accountIds = {"ACC-002"};
        third.indicators = {"IP:198.51.100.20"};
        third.severity = Severity::Medium;
        third.confidence = Confidence::Medium;
        alerts.push_back(third);

        Alert invalid;
        invalid.id = "ALT-004";
        invalid.ruleId = "DET-INVALID-004";
        invalid.title = "Unattributed event";
        invalid.source = "UNKNOWN_SENSOR";
        invalid.observedAt = now;
        invalid.receivedAt = now;
        invalid.severity = Severity::Low;
        invalid.confidence = Confidence::Low;
        alerts.push_back(invalid);

        vector<Incident> incidents = engine.process(alerts);

        if (incidents.empty()) {
            cerr << "No valid incidents were generated.\n";
            return 1;
        }

        cout << "\nTotal incidents: " << incidents.size() << "\n";

        return 0;

    } catch (const exception& error) {
        cerr << "[FATAL] " << error.what() << "\n";
        return 1;
    }
}
