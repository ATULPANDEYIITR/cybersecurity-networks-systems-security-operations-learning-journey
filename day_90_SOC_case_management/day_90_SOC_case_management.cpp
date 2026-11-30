#include <algorithm>
#include <chrono>
#include <cstdint>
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
#include <vector>

using namespace std;

using Clock = chrono::system_clock;
using TimePoint = Clock::time_point;

enum class Severity {
    Critical,
    High,
    Medium,
    Low
};

enum class Status {
    New,
    Triaged,
    Investigating,
    Contained,
    Eradicated,
    Recovered,
    Resolved,
    Closed,
    Reopened
};

enum class Role {
    Analyst,
    SeniorAnalyst,
    IncidentManager,
    Admin,
    Auditor
};

enum class EscalationLevel {
    L1 = 1,
    L2 = 2,
    L3 = 3,
    Management = 4
};

enum class EvidenceType {
    Log,
    NetworkCapture,
    MemoryDump,
    DiskImage,
    Screenshot,
    Email,
    MalwareSample
};

enum class CommunicationChannel {
    Internal,
    Email,
    SecureMessage,
    Phone
};

string toString(Severity value) {
    switch (value) {
        case Severity::Critical: return "CRITICAL";
        case Severity::High: return "HIGH";
        case Severity::Medium: return "MEDIUM";
        case Severity::Low: return "LOW";
    }
    throw invalid_argument("Unknown severity");
}

string toString(Status value) {
    switch (value) {
        case Status::New: return "NEW";
        case Status::Triaged: return "TRIAGED";
        case Status::Investigating: return "INVESTIGATING";
        case Status::Contained: return "CONTAINED";
        case Status::Eradicated: return "ERADICATED";
        case Status::Recovered: return "RECOVERED";
        case Status::Resolved: return "RESOLVED";
        case Status::Closed: return "CLOSED";
        case Status::Reopened: return "REOPENED";
    }
    throw invalid_argument("Unknown status");
}

string toString(EscalationLevel value) {
    switch (value) {
        case EscalationLevel::L1: return "L1";
        case EscalationLevel::L2: return "L2";
        case EscalationLevel::L3: return "L3";
        case EscalationLevel::Management: return "MANAGEMENT";
    }
    throw invalid_argument("Unknown escalation");
}

string timeString(TimePoint time) {
    time_t raw = Clock::to_time_t(time);
    tm utc{};

#ifdef _WIN32
    gmtime_s(&utc, &raw);
#else
    gmtime_r(&raw, &utc);
#endif

    ostringstream output;
    output << put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    return output.str();
}

struct User {
    string id;
    string name;
    string email;
    Role role;
};

struct TimelineEvent {
    string id;
    string type;
    string description;
    string actorId;
    TimePoint timestamp;
};

struct CustodyRecord {
    string action;
    string actorId;
    string recipientId;
    TimePoint timestamp;
    string integrityHash;
};

struct Evidence {
    string id;
    string filename;
    EvidenceType type;
    string integrityHash;
    string storageReference;
    string collectedBy;
    TimePoint collectedAt;
    vector<CustodyRecord> custody;
};

struct AnalystNote {
    string id;
    string authorId;
    string content;
    string classification;
    TimePoint createdAt;
};

struct Communication {
    string id;
    string senderId;
    string recipient;
    CommunicationChannel channel;
    string message;
    TimePoint createdAt;
    string deliveryStatus;
};

struct Escalation {
    string id;
    EscalationLevel previousLevel;
    EscalationLevel newLevel;
    string reason;
    string assignedTo;
    TimePoint escalatedAt;
};

struct SecurityCase {
    string id;
    string title;
    string description;
    string source;
    Severity severity;
    Status status;

    string createdBy;
    string assignedTo;

    TimePoint createdAt;
    TimePoint updatedAt;
    TimePoint slaDeadline;

    EscalationLevel escalationLevel;
    vector<string> affectedAssets;
    set<string> tags;

    uint64_t version = 1;

    vector<Evidence> evidence;
    vector<AnalystNote> notes;
    vector<Communication> communications;
    vector<TimelineEvent> timeline;
    vector<Escalation> escalations;
};

class SOCException : public runtime_error {
public:
    using runtime_error::runtime_error;
};

class AuthorizationException : public SOCException {
public:
    using SOCException::SOCException;
};

class ValidationException : public SOCException {
public:
    using SOCException::SOCException;
};

class NotFoundException : public SOCException {
public:
    using SOCException::SOCException;
};

class IntegrityException : public SOCException {
public:
    using SOCException::SOCException;
};

class SOCGovernanceEngine {
private:
    unordered_map<string, User> users;
    unordered_map<string, SecurityCase> cases;
    uint64_t nextId = 1;

    string generateId(const string& prefix) {
        return prefix + "-" + to_string(nextId++);
    }

    static bool allowedTransition(Status current, Status target) {
        static const map<Status, set<Status>> transitions = {
            {Status::New, {Status::Triaged, Status::Closed}},
            {Status::Triaged, {Status::Investigating, Status::Closed}},
            {Status::Investigating,
                {Status::Contained, Status::Eradicated, Status::Resolved}},
            {Status::Contained,
                {Status::Investigating, Status::Eradicated}},
            {Status::Eradicated, {Status::Recovered}},
            {Status::Recovered, {Status::Resolved}},
            {Status::Resolved, {Status::Closed, Status::Reopened}},
            {Status::Closed, {Status::Reopened}},
            {Status::Reopened, {Status::Triaged, Status::Investigating}}
        };

        auto iterator = transitions.find(current);

        return iterator != transitions.end() &&
               iterator->second.count(target) > 0;
    }

    const User& authorize(
        const string& userId,
        const set<Role>& allowedRoles
    ) const {
        auto iterator = users.find(userId);

        if (iterator == users.end()) {
            throw AuthorizationException("Unknown user");
        }

        if (!allowedRoles.count(iterator->second.role)) {
            throw AuthorizationException("Operation not permitted");
        }

        return iterator->second;
    }

    SecurityCase& findCase(const string& caseId) {
        auto iterator = cases.find(caseId);

        if (iterator == cases.end()) {
            throw NotFoundException("Case not found: " + caseId);
        }

        return iterator->second;
    }

    const SecurityCase& findCase(const string& caseId) const {
        auto iterator = cases.find(caseId);

        if (iterator == cases.end()) {
            throw NotFoundException("Case not found: " + caseId);
        }

        return iterator->second;
    }

    void recordEvent(
        SecurityCase& record,
        const string& type,
        const string& description,
        const string& actorId
    ) {
        record.timeline.push_back({
            generateId("EVT"),
            type,
            description,
            actorId,
            Clock::now()
        });

        record.updatedAt = Clock::now();
        ++record.version;
    }

    static int slaHours(Severity severity) {
        switch (severity) {
            case Severity::Critical: return 1;
            case Severity::High: return 4;
            case Severity::Medium: return 24;
            case Severity::Low: return 72;
        }

        throw ValidationException("Invalid severity");
    }

public:
    void registerUser(const User& user) {
        if (user.id.empty() || user.name.empty() || user.email.empty()) {
            throw ValidationException("Invalid user information");
        }

        if (users.count(user.id)) {
            throw ValidationException("Duplicate user");
        }

        users.emplace(user.id, user);
    }

    string createCase(
        const string& actorId,
        const string& title,
        const string& description,
        Severity severity,
        const string& source,
        vector<string> assets
    ) {
        authorize(actorId, {
            Role::Analyst,
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        if (title.empty() || description.empty() || source.empty()) {
            throw ValidationException("Required case fields are missing");
        }

        unordered_set<string> uniqueAssets;

        for (const auto& asset : assets) {
            if (asset.empty() || !uniqueAssets.insert(asset).second) {
                throw ValidationException("Invalid or duplicate asset");
            }
        }

        TimePoint current = Clock::now();

        SecurityCase record{
            generateId("SOC"),
            title,
            description,
            source,
            severity,
            Status::New,
            actorId,
            actorId,
            current,
            current,
            current + chrono::hours(slaHours(severity)),
            EscalationLevel::L1,
            move(assets),
            {},
            1,
            {},
            {},
            {},
            {},
            {}
        };

        string caseId = record.id;

        record.timeline.push_back({
            generateId("EVT"),
            "CASE_CREATED",
            "Security incident registered",
            actorId,
            current
        });

        cases.emplace(caseId, move(record));

        cout << "[CASE CREATED] " << caseId << '\n';
        return caseId;
    }

    void assignCase(
        const string& caseId,
        const string& actorId,
        const string& assigneeId
    ) {
        authorize(actorId, {
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        const User& assignee = authorize(assigneeId, {
            Role::Analyst,
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        SecurityCase& record = findCase(caseId);

        string previous = record.assignedTo;
        record.assignedTo = assignee.id;

        recordEvent(
            record,
            "ASSIGNED",
            previous + " -> " + assigneeId,
            actorId
        );
    }

    void transition(
        const string& caseId,
        const string& actorId,
        Status target,
        uint64_t expectedVersion
    ) {
        authorize(actorId, {
            Role::Analyst,
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        SecurityCase& record = findCase(caseId);

        if (record.version != expectedVersion) {
            throw ValidationException("Concurrent update detected");
        }

        if (!allowedTransition(record.status, target)) {
            throw ValidationException(
                "Invalid status transition: " +
                toString(record.status) + " -> " + toString(target)
            );
        }

        if (target == Status::Reopened) {
            authorize(actorId, {
                Role::SeniorAnalyst,
                Role::IncidentManager,
                Role::Admin
            });
        }

        Status previous = record.status;
        record.status = target;

        recordEvent(
            record,
            "STATUS_CHANGED",
            toString(previous) + " -> " + toString(target),
            actorId
        );
    }

    void addNote(
        const string& caseId,
        const string& actorId,
        const string& content,
        const string& classification
    ) {
        authorize(actorId, {
            Role::Analyst,
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        if (content.empty() ||
            (classification != "internal" &&
             classification != "restricted")) {
            throw ValidationException("Invalid analyst note");
        }

        SecurityCase& record = findCase(caseId);

        AnalystNote note{
            generateId("NOTE"),
            actorId,
            content,
            classification,
            Clock::now()
        };

        record.notes.push_back(note);

        recordEvent(
            record,
            "NOTE_ADDED",
            "Analyst note recorded",
            actorId
        );
    }

    void addEvidence(
        const string& caseId,
        const string& actorId,
        const string& filename,
        EvidenceType type,
        const string& integrityHash,
        const string& storageReference
    ) {
        authorize(actorId, {
            Role::Analyst,
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        if (filename.empty() || integrityHash.size() != 64 ||
            storageReference.rfind("evidence://", 0) != 0) {
            throw ValidationException("Invalid evidence metadata");
        }

        SecurityCase& record = findCase(caseId);

        TimePoint current = Clock::now();

        Evidence evidence{
            generateId("EVD"),
            filename,
            type,
            integrityHash,
            storageReference,
            actorId,
            current,
            {}
        };

        evidence.custody.push_back({
            "COLLECTED",
            actorId,
            "",
            current,
            integrityHash
        });

        record.evidence.push_back(move(evidence));

        recordEvent(
            record,
            "EVIDENCE_ADDED",
            "Evidence metadata registered: " + filename,
            actorId
        );
    }

    void transferEvidence(
        const string& caseId,
        const string& evidenceId,
        const string& actorId,
        const string& recipientId
    ) {
        authorize(actorId, {
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        authorize(recipientId, {
            Role::Analyst,
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        SecurityCase& record = findCase(caseId);

        auto iterator = find_if(
            record.evidence.begin(),
            record.evidence.end(),
            [&](const Evidence& evidence) {
                return evidence.id == evidenceId;
            }
        );

        if (iterator == record.evidence.end()) {
            throw NotFoundException("Evidence not found");
        }

        iterator->custody.push_back({
            "TRANSFERRED",
            actorId,
            recipientId,
            Clock::now(),
            iterator->integrityHash
        });

        recordEvent(
            record,
            "EVIDENCE_TRANSFERRED",
            "Evidence transferred to " + recipientId,
            actorId
        );
    }

    void escalate(
        const string& caseId,
        const string& actorId,
        EscalationLevel target,
        const string& reason,
        const string& assigneeId
    ) {
        authorize(actorId, {
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        authorize(assigneeId, {
            Role::Analyst,
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        if (reason.empty()) {
            throw ValidationException("Escalation reason is required");
        }

        SecurityCase& record = findCase(caseId);

        if (static_cast<int>(target) <=
            static_cast<int>(record.escalationLevel)) {
            throw ValidationException("Escalation must increase");
        }

        Escalation escalation{
            generateId("ESC"),
            record.escalationLevel,
            target,
            reason,
            assigneeId,
            Clock::now()
        };

        record.escalations.push_back(escalation);

        record.escalationLevel = target;
        record.assignedTo = assigneeId;

        recordEvent(
            record,
            "ESCALATED",
            toString(target) + ": " + reason,
            actorId
        );
    }

    void communicate(
        const string& caseId,
        const string& actorId,
        const string& recipient,
        CommunicationChannel channel,
        const string& message
    ) {
        authorize(actorId, {
            Role::Analyst,
            Role::SeniorAnalyst,
            Role::IncidentManager,
            Role::Admin
        });

        if (recipient.empty() || message.empty()) {
            throw ValidationException("Communication is incomplete");
        }

        SecurityCase& record = findCase(caseId);

        record.communications.push_back({
            generateId("COM"),
            actorId,
            recipient,
            channel,
            message,
            Clock::now(),
            "RECORDED"
        });

        recordEvent(
            record,
            "COMMUNICATION_RECORDED",
            "Stakeholder communication recorded",
            actorId
        );
    }

    bool isSLABreached(const string& caseId) const {
        const SecurityCase& record = findCase(caseId);

        bool completed =
            record.status == Status::Resolved ||
            record.status == Status::Closed;

        return !completed && Clock::now() > record.slaDeadline;
    }

    vector<reference_wrapper<const SecurityCase>> search(
        optional<Severity> severity = nullopt,
        optional<Status> status = nullopt
    ) const {
        vector<reference_wrapper<const SecurityCase>> results;

        for (const auto& [id, record] : cases) {
            if (severity && record.severity != *severity) {
                continue;
            }

            if (status && record.status != *status) {
                continue;
            }

            results.push_back(cref(record));
        }

        return results;
    }

    void printReport(const string& caseId) const {
        const SecurityCase& record = findCase(caseId);

        cout << "\n========== SOC CASE REPORT ==========\n";
        cout << "Case ID: " << record.id << '\n';
        cout << "Title: " << record.title << '\n';
        cout << "Severity: " << toString(record.severity) << '\n';
        cout << "Status: " << toString(record.status) << '\n';
        cout << "Assigned: " << record.assignedTo << '\n';
        cout << "Escalation: "
             << toString(record.escalationLevel) << '\n';

        cout << "SLA deadline: "
             << timeString(record.slaDeadline) << '\n';

        cout << "SLA breached: "
             << (isSLABreached(caseId) ? "YES" : "NO") << '\n';

        cout << "Evidence: " << record.evidence.size() << '\n';
        cout << "Notes: " << record.notes.size() << '\n';
        cout << "Communications: "
             << record.communications.size() << '\n';

        cout << "\nTimeline:\n";

        for (const auto& event : record.timeline) {
            cout << event.type << " | "
                 << event.description << " | "
                 << timeString(event.timestamp) << '\n';
        }

        cout << "=====================================\n";
    }
};

int main() {
    try {
        SOCGovernanceEngine engine;

        engine.registerUser({
            "U001",
            "SOC Analyst",
            "analyst@example.org",
            Role::Analyst
        });

        engine.registerUser({
            "U002",
            "Senior Analyst",
            "senior@example.org",
            Role::SeniorAnalyst
        });

        engine.registerUser({
            "U003",
            "Incident Manager",
            "manager@example.org",
            Role::IncidentManager
        });

        engine.registerUser({
            "U004",
            "Security Auditor",
            "auditor@example.org",
            Role::Auditor
        });

        string caseId = engine.createCase(
            "U001",
            "Suspected ransomware activity",
            "Unusual file encryption and suspicious endpoint behavior.",
            Severity::Critical,
            "EDR",
            {"ENDPOINT-001", "FILE-SERVER-001"}
        );

        engine.addNote(
            caseId,
            "U001",
            "EDR detected unusual file modification patterns.",
            "internal"
        );

        SecurityCase initial = {
            engine.search().front().get()
        };

        uint64_t version = initial.version;

        engine.transition(
            caseId,
            "U001",
            Status::Triaged,
            version
        );

        const SecurityCase& current =
            engine.search().front().get();

        engine.transition(
            caseId,
            "U001",
            Status::Investigating,
            current.version
        );

        engine.addEvidence(
            caseId,
            "U001",
            "endpoint-events.log",
            EvidenceType::Log,
            string(64, 'a'),
            "evidence://soc/endpoint-events-001"
        );

        engine.assignCase(
            caseId,
            "U002",
            "U002"
        );

        engine.escalate(
            caseId,
            "U002",
            EscalationLevel::L2,
            "Potential ransomware requires senior containment.",
            "U003"
        );

        engine.communicate(
            caseId,
            "U003",
            "security-team@example.org",
            CommunicationChannel::SecureMessage,
            "Isolate affected endpoints and preserve forensic data."
        );

        engine.printReport(caseId);

        try {
            engine.transition(
                caseId,
                "U001",
                Status::Closed,
                engine.search().front().get().version
            );
        } catch (const ValidationException& error) {
            cout << "[EXPECTED INVALID TRANSITION] "
                 << error.what() << '\n';
        }

        try {
            engine.assignCase(
                caseId,
                "U004",
                "U004"
            );
        } catch (const SOCException& error) {
            cout << "[EXPECTED AUTHORIZATION FAILURE] "
                 << error.what() << '\n';
        }

        cout << "\nSOC governance engine completed.\n";

    } catch (const exception& error) {
        cerr << "[FATAL] " << error.what() << '\n';
        return 1;
    }

    return 0;
}
