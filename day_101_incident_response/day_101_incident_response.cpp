#include <algorithm>
#include <chrono>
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
#include <vector>

using namespace std;

// ---------------------------------------------------------
// Incident response domain
// ---------------------------------------------------------

enum class Phase {
    Preparation,
    Identification,
    Containment,
    Eradication,
    Recovery,
    LessonsLearned,
    Closed
};

enum class Severity {
    Low,
    Medium,
    High,
    Critical
};

enum class Category {
    Malware,
    Phishing,
    UnauthorizedAccess,
    DataBreach,
    DenialOfService,
    InsiderThreat,
    NetworkIntrusion,
    Other
};

enum class ReviewStatus {
    Pending,
    Verified,
    Rejected
};

enum class ActionStatus {
    Open,
    InProgress,
    Completed,
    Cancelled
};

string toString(Phase phase) {
    static const map<Phase, string> values = {
        {Phase::Preparation, "PREPARATION"},
        {Phase::Identification, "IDENTIFICATION"},
        {Phase::Containment, "CONTAINMENT"},
        {Phase::Eradication, "ERADICATION"},
        {Phase::Recovery, "RECOVERY"},
        {Phase::LessonsLearned, "LESSONS_LEARNED"},
        {Phase::Closed, "CLOSED"}
    };

    return values.at(phase);
}

string toString(Severity severity) {
    static const map<Severity, string> values = {
        {Severity::Low, "LOW"},
        {Severity::Medium, "MEDIUM"},
        {Severity::High, "HIGH"},
        {Severity::Critical, "CRITICAL"}
    };

    return values.at(severity);
}

string toString(Category category) {
    static const map<Category, string> values = {
        {Category::Malware, "MALWARE"},
        {Category::Phishing, "PHISHING"},
        {Category::UnauthorizedAccess, "UNAUTHORIZED_ACCESS"},
        {Category::DataBreach, "DATA_BREACH"},
        {Category::DenialOfService, "DENIAL_OF_SERVICE"},
        {Category::InsiderThreat, "INSIDER_THREAT"},
        {Category::NetworkIntrusion, "NETWORK_INTRUSION"},
        {Category::Other, "OTHER"}
    };

    return values.at(category);
}


// ---------------------------------------------------------
// Utilities
// ---------------------------------------------------------

string timestamp() {
    auto current = chrono::system_clock::now();
    time_t time = chrono::system_clock::to_time_t(current);

    tm utc{};

#ifdef _WIN32
    gmtime_s(&utc, &time);
#else
    gmtime_r(&time, &utc);
#endif

    stringstream output;
    output << put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");

    return output.str();
}

void validateText(
    const string& value,
    const string& field,
    size_t minimum = 2,
    size_t maximum = 500
) {
    if (value.size() < minimum || value.size() > maximum) {
        throw invalid_argument(
            field + " length must be between " +
            to_string(minimum) + " and " +
            to_string(maximum)
        );
    }

    for (unsigned char ch : value) {
        if (ch < 32 && ch != '\n' && ch != '\t' && ch != '\r') {
            throw invalid_argument(field + " contains control characters.");
        }
    }
}

void validateIdentifier(const string& value) {
    if (value.empty() || value.size() > 100) {
        throw invalid_argument("Invalid asset identifier.");
    }

    for (unsigned char ch : value) {
        if (!isalnum(ch) && ch != '_' && ch != '-' &&
            ch != '.' && ch != ':') {
            throw invalid_argument("Invalid asset identifier.");
        }
    }
}


// ---------------------------------------------------------
// Domain structures
// ---------------------------------------------------------

struct Evidence {
    string id;
    string type;
    string description;
    string collectedBy;
    string source;
    string collectedAt;

    Evidence(
        string evidenceId,
        string evidenceType,
        string evidenceDescription,
        string collector,
        string evidenceSource
    ) :
        id(move(evidenceId)),
        type(move(evidenceType)),
        description(move(evidenceDescription)),
        collectedBy(move(collector)),
        source(move(evidenceSource)),
        collectedAt(timestamp())
    {
        validateText(id, "Evidence ID");
        validateText(type, "Evidence type");
        validateText(description, "Evidence description");
        validateText(collectedBy, "Collector");
        validateText(source, "Evidence source");
    }
};

struct ResponseAction {
    string id;
    string description;
    string owner;
    ActionStatus status = ActionStatus::Open;
};

struct TimelineEvent {
    string time;
    string event;
    string details;
};

struct Incident {
    string id;
    string title;
    string description;
    string reporter;
    Category category;
    Severity severity;
    Phase phase = Phase::Identification;

    set<string> affectedAssets;
    vector<Evidence> evidence;
    vector<ResponseAction> actions;
    vector<TimelineEvent> timeline;

    bool containmentVerified = false;
    bool eradicationVerified = false;
    bool recoveryVerified = false;

    optional<string> rootCause;
    vector<string> lessons;

    Incident(
        string incidentId,
        string incidentTitle,
        string incidentDescription,
        string incidentReporter,
        Category incidentCategory,
        Severity incidentSeverity
    ) :
        id(move(incidentId)),
        title(move(incidentTitle)),
        description(move(incidentDescription)),
        reporter(move(incidentReporter)),
        category(incidentCategory),
        severity(incidentSeverity)
    {
        validateText(id, "Incident ID");
        validateText(title, "Incident title", 5, 200);
        validateText(description, "Incident description", 10, 3000);
        validateText(reporter, "Reporter");

        record("INCIDENT_CREATED", toString(severity));
    }

    void record(const string& event, const string& details) {
        timeline.push_back({
            timestamp(),
            event,
            details
        });
    }

    void addAsset(const string& asset) {
        validateIdentifier(asset);

        if (affectedAssets.insert(asset).second) {
            record("ASSET_IDENTIFIED", asset);
        }
    }

    void addEvidence(const Evidence& item) {
        auto found = find_if(
            evidence.begin(),
            evidence.end(),
            [&](const Evidence& existing) {
                return existing.id == item.id;
            }
        );

        if (found != evidence.end()) {
            throw invalid_argument("Duplicate evidence identifier.");
        }

        evidence.push_back(item);
        record("EVIDENCE_COLLECTED", item.id);
    }

    void addAction(
        const string& actionId,
        const string& description,
        const string& owner
    ) {
        validateText(actionId, "Action ID");
        validateText(description, "Action description");
        validateText(owner, "Action owner");

        actions.push_back({
            actionId,
            description,
            owner,
            ActionStatus::Open
        });

        record("ACTION_CREATED", actionId);
    }
};


// ---------------------------------------------------------
// Governance and transition policy
// ---------------------------------------------------------

class ResponsePolicy {
private:
    const map<Phase, set<Phase>> allowed = {
        {Phase::Preparation, {Phase::Identification}},
        {Phase::Identification, {Phase::Containment}},
        {Phase::Containment, {Phase::Eradication}},
        {Phase::Eradication, {Phase::Recovery}},
        {Phase::Recovery, {Phase::LessonsLearned}},
        {Phase::LessonsLearned, {Phase::Closed}},
        {Phase::Closed, {}}
    };

public:
    void validateTransition(
        const Incident& incident,
        Phase target
    ) const {
        auto iterator = allowed.find(incident.phase);

        if (
            iterator == allowed.end() ||
            iterator->second.count(target) == 0
        ) {
            throw logic_error(
                "Invalid transition: " +
                toString(incident.phase) + " -> " +
                toString(target)
            );
        }

        if (
            target == Phase::Eradication &&
            !incident.containmentVerified
        ) {
            throw logic_error("Containment verification required.");
        }

        if (
            target == Phase::Recovery &&
            !incident.eradicationVerified
        ) {
            throw logic_error("Eradication verification required.");
        }

        if (
            target == Phase::LessonsLearned &&
            !incident.recoveryVerified
        ) {
            throw logic_error("Recovery verification required.");
        }

        if (target == Phase::Closed) {
            if (!incident.rootCause || incident.lessons.empty()) {
                throw logic_error(
                    "Root cause and lessons are required for closure."
                );
            }

            for (const auto& action : incident.actions) {
                if (action.status == ActionStatus::InProgress) {
                    throw logic_error(
                        "In-progress actions prevent closure."
                    );
                }
            }
        }
    }
};


// ---------------------------------------------------------
// Merge-free incident lifecycle engine
// ---------------------------------------------------------

class IncidentResponseEngine {
private:
    unordered_map<string, Incident> incidents;
    ResponsePolicy policy;
    size_t sequence = 1;

    Incident& get(const string& id) {
        auto iterator = incidents.find(id);

        if (iterator == incidents.end()) {
            throw out_of_range("Incident not found: " + id);
        }

        return iterator->second;
    }

    void transition(
        Incident& incident,
        Phase target,
        const string& actor
    ) {
        validateText(actor, "Actor");

        policy.validateTransition(incident, target);

        Phase previous = incident.phase;
        incident.phase = target;

        incident.record(
            "PHASE_TRANSITION",
            toString(previous) + " -> " +
            toString(target) + "; actor=" + actor
        );
    }

public:
    string createIncident(
        const string& title,
        const string& description,
        Category category,
        Severity severity,
        const string& reporter
    ) {
        string id = "IR-" + to_string(sequence++);

        incidents.emplace(
            piecewise_construct,
            forward_as_tuple(id),
            forward_as_tuple(
                id,
                title,
                description,
                reporter,
                category,
                severity
            )
        );

        return id;
    }

    void identify(
        const string& id,
        const vector<string>& assets,
        const vector<Evidence>& evidence
    ) {
        Incident& incident = get(id);

        if (incident.phase != Phase::Identification) {
            throw logic_error("Identification phase is not active.");
        }

        // Validate all assets before applying the batch.
        for (const auto& asset : assets) {
            validateIdentifier(asset);
        }

        for (const auto& item : evidence) {
            auto duplicate = find_if(
                incident.evidence.begin(),
                incident.evidence.end(),
                [&](const Evidence& existing) {
                    return existing.id == item.id;
                }
            );

            if (duplicate != incident.evidence.end()) {
                throw invalid_argument("Duplicate evidence in batch.");
            }
        }

        set<string> uniqueAssets = incident.affectedAssets;

        for (const auto& asset : assets) {
            uniqueAssets.insert(asset);
        }

        if (uniqueAssets.empty()) {
            throw invalid_argument("At least one affected asset is required.");
        }

        for (const auto& asset : assets) {
            incident.addAsset(asset);
        }

        for (const auto& item : evidence) {
            incident.addEvidence(item);
        }

        incident.record(
            "IDENTIFICATION_COMPLETED",
            "Asset and evidence assessment completed."
        );
    }

    void contain(const string& id, const string& actor) {
        Incident& incident = get(id);

        if (incident.phase != Phase::Identification) {
            throw logic_error("Incident is not ready for containment.");
        }

        if (incident.affectedAssets.empty()) {
            throw logic_error("Affected assets have not been identified.");
        }

        incident.record(
            "CONTAINMENT_STARTED",
            "Isolation and access restrictions initiated."
        );

        incident.containmentVerified = true;

        transition(incident, Phase::Containment, actor);

        incident.record(
            "CONTAINMENT_VERIFIED",
            "Containment controls independently verified."
        );
    }

    void eradicate(const string& id, const string& actor) {
        Incident& incident = get(id);

        policy.validateTransition(incident, Phase::Eradication);

        incident.eradicationVerified = true;

        transition(incident, Phase::Eradication, actor);

        incident.record(
            "ERADICATION_VERIFIED",
            "Threat persistence and malicious artifacts addressed."
        );
    }

    void recover(const string& id, const string& actor) {
        Incident& incident = get(id);

        policy.validateTransition(incident, Phase::Recovery);

        incident.recoveryVerified = true;

        transition(incident, Phase::Recovery, actor);

        incident.record(
            "RECOVERY_VERIFIED",
            "Service integrity and monitoring validated."
        );
    }

    void documentLessons(
        const string& id,
        const string& rootCause,
        const vector<string>& lessons,
        const string& actor
    ) {
        Incident& incident = get(id);

        if (lessons.empty()) {
            throw invalid_argument("Lessons cannot be empty.");
        }

        validateText(rootCause, "Root cause", 10, 2000);

        for (const auto& lesson : lessons) {
            validateText(lesson, "Lesson", 5, 500);
        }

        policy.validateTransition(incident, Phase::LessonsLearned);

        incident.rootCause = rootCause;
        incident.lessons = lessons;

        transition(incident, Phase::LessonsLearned, actor);

        incident.record(
            "LESSONS_DOCUMENTED",
            to_string(lessons.size()) + " lessons recorded."
        );
    }

    void close(const string& id, const string& actor) {
        Incident& incident = get(id);

        transition(incident, Phase::Closed, actor);

        incident.record(
            "INCIDENT_CLOSED",
            "Incident closure approved."
        );
    }

    void printReport(const string& id) {
        const Incident& incident = incidents.at(id);

        cout << "\n====================================\n";
        cout << "INCIDENT RESPONSE REPORT\n";
        cout << "====================================\n";

        cout << "ID: " << incident.id << '\n';
        cout << "Title: " << incident.title << '\n';
        cout << "Category: " << toString(incident.category) << '\n';
        cout << "Severity: " << toString(incident.severity) << '\n';
        cout << "Phase: " << toString(incident.phase) << '\n';

        cout << "\nAFFECTED ASSETS\n";

        for (const auto& asset : incident.affectedAssets) {
            cout << " - " << asset << '\n';
        }

        cout << "\nEVIDENCE\n";

        for (const auto& item : incident.evidence) {
            cout << " - " << item.id
                 << " | " << item.type
                 << " | " << item.source << '\n';
        }

        cout << "\nROOT CAUSE\n";
        cout << incident.rootCause.value_or("Not documented") << '\n';

        cout << "\nLESSONS LEARNED\n";

        for (const auto& lesson : incident.lessons) {
            cout << " - " << lesson << '\n';
        }

        cout << "\nTIMELINE\n";

        for (const auto& event : incident.timeline) {
            cout << event.time << " | "
                 << event.event << " | "
                 << event.details << '\n';
        }
    }

    void dashboard() const {
        map<Phase, size_t> phaseCounts{};
        map<Severity, size_t> severityCounts{};

        for (const auto& [id, incident] : incidents) {
            phaseCounts[incident.phase]++;
            severityCounts[incident.severity]++;
        }

        cout << "\nINCIDENT DASHBOARD\n";
        cout << "Total incidents: " << incidents.size() << '\n';

        for (const auto& [phase, count] : phaseCounts) {
            cout << toString(phase) << ": " << count << '\n';
        }

        cout << "\nSEVERITY DISTRIBUTION\n";

        for (const auto& [severity, count] : severityCounts) {
            cout << toString(severity) << ": " << count << '\n';
        }
    }
};


// ---------------------------------------------------------
// Demonstration and validation
// ---------------------------------------------------------

int main() {
    try {
        IncidentResponseEngine engine;

        string incidentId = engine.createIncident(
            "Unauthorized production server access",
            "Security monitoring identified suspicious authentication activity.",
            Category::UnauthorizedAccess,
            Severity::Critical,
            "SOC Analyst"
        );

        engine.identify(
            incidentId,
            {
                "PROD-SERVER-01",
                "IDENTITY-SERVICE-01"
            },
            {
                Evidence(
                    "EV-001",
                    "LOG",
                    "Suspicious authentication records.",
                    "SOC Analyst",
                    "IDENTITY-SERVICE-01"
                ),
                Evidence(
                    "EV-002",
                    "NETWORK",
                    "Unusual network connection metadata.",
                    "Network Team",
                    "NETWORK-SENSOR-01"
                )
            }
        );

        engine.contain(incidentId, "Incident Commander");
        engine.eradicate(incidentId, "Security Lead");
        engine.recover(incidentId, "Operations Lead");

        engine.documentLessons(
            incidentId,
            "Insufficient identity monitoring and privileged access controls.",
            {
                "Improve identity anomaly detection.",
                "Enforce privileged access restrictions.",
                "Test incident escalation procedures."
            },
            "Incident Commander"
        );

        engine.close(incidentId, "Security Manager");

        engine.printReport(incidentId);
        engine.dashboard();

        // Negative test: a closed incident cannot be reopened
        // through an ordinary forward lifecycle transition.
        try {
            engine.contain(incidentId, "SOC Analyst");
        } catch (const exception& error) {
            cout << "\nEXPECTED WORKFLOW REJECTION: "
                 << error.what() << '\n';
        }

    } catch (const exception& error) {
        cerr << "FATAL ERROR: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
