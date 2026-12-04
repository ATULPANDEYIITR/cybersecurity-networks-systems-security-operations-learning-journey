#include <algorithm>
#include <chrono>
#include <cctype>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

using namespace std;

enum class Severity {
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

enum class Category {
    PROCESS,
    SSH,
    PRIVILEGE,
    PERSISTENCE
};

enum class ReviewState {
    NOT_REVIEWED,
    UNDER_INVESTIGATION,
    CONFIRMED,
    FALSE_POSITIVE,
    RESOLVED
};

struct SecurityEvent {
    int id;
    long long timestamp;
    Category category;
    Severity severity;
    string username;
    string sourceIp;
    string description;
    map<string, string> attributes;
};

struct Detection {
    string ruleId;
    string title;
    string description;
    Severity severity;
    vector<string> evidence;
    ReviewState state = ReviewState::NOT_REVIEWED;
};

struct ProtectionPolicy {
    bool requireStatusChecks = true;
    bool requireApprovals = true;
    bool prohibitDirectRootLogin = true;
    bool detectWritableExecutables = true;
    bool detectDeletedExecutables = true;
    int failedSSHThreshold = 5;
    int sshWindowSeconds = 600;
    int minimumApprovals = 1;
};

class SecurityException : public runtime_error {
public:
    explicit SecurityException(const string& message)
        : runtime_error(message) {}
};

class Validator {

public:
    static bool validUsername(const string& username) {

        if (username.empty() || username.size() > 64) {
            return false;
        }

        return all_of(
            username.begin(),
            username.end(),
            [](unsigned char c) {
                return isalnum(c) || c == '_' || c == '.' || c == '-';
            }
        );
    }

    static bool validIPv4(const string& ip) {

        stringstream stream(ip);
        string part;
        int count = 0;

        while (getline(stream, part, '.')) {

            if (part.empty() || part.size() > 3) {
                return false;
            }

            if (!all_of(
                part.begin(),
                part.end(),
                [](unsigned char c) { return isdigit(c); }
            )) {
                return false;
            }

            int value = stoi(part);

            if (value > 255) {
                return false;
            }

            count++;
        }

        return count == 4;
    }

    static void validate(const SecurityEvent& event) {

        if (event.id <= 0) {
            throw SecurityException("Event ID must be positive");
        }

        if (!validUsername(event.username)) {
            throw SecurityException("Invalid username");
        }

        if (
            !event.sourceIp.empty() &&
            !validIPv4(event.sourceIp)
        ) {
            throw SecurityException("Invalid IPv4 address");
        }

        if (event.timestamp <= 0) {
            throw SecurityException("Invalid event timestamp");
        }
    }
};

class DetectionEngine {

private:

    ProtectionPolicy policy;

    vector<SecurityEvent> events;
    vector<Detection> detections;

    set<int> processedIds;

    static string lower(string value) {

        transform(
            value.begin(),
            value.end(),
            value.begin(),
            [](unsigned char c) {
                return static_cast<char>(tolower(c));
            }
        );

        return value;
    }

    static bool contains(
        const string& text,
        const string& pattern
    ) {
        return lower(text).find(lower(pattern)) != string::npos;
    }

    static string severityName(Severity severity) {

        switch (severity) {
            case Severity::LOW: return "LOW";
            case Severity::MEDIUM: return "MEDIUM";
            case Severity::HIGH: return "HIGH";
            case Severity::CRITICAL: return "CRITICAL";
        }

        return "UNKNOWN";
    }

    void addDetection(
        const string& rule,
        const string& title,
        const string& description,
        Severity severity,
        vector<string> evidence
    ) {

        detections.push_back({
            rule,
            title,
            description,
            severity,
            move(evidence)
        });
    }

    void inspectProcess(const SecurityEvent& event) {

        const string name = event.attributes.count("name")
            ? event.attributes.at("name")
            : "";

        const string command = event.attributes.count("command")
            ? event.attributes.at("command")
            : "";

        const set<string> suspiciousNames = {
            "xmrig",
            "kinsing",
            "kdevtmpfsi",
            "cryptominer",
            "reverse-shell",
            "reverse_shell"
        };

        vector<string> evidence;

        if (suspiciousNames.count(lower(name))) {
            evidence.push_back("Known suspicious process: " + name);
        }

        const vector<string> patterns = {
            "/tmp/",
            "/dev/shm/",
            "curl ",
            "wget ",
            "nc -e",
            "ncat --exec"
        };

        for (const auto& pattern : patterns) {

            if (contains(command, pattern)) {
                evidence.push_back(
                    "Suspicious command indicator: " + pattern
                );
            }
        }

        if (!evidence.empty()) {

            addDetection(
                "PROC-001",
                "Suspicious process execution",
                "Process command or identity matches known indicators",
                Severity::HIGH,
                evidence
            );
        }

        auto writable = event.attributes.find("writable_location");

        if (
            policy.detectWritableExecutables &&
            writable != event.attributes.end() &&
            writable->second == "true"
        ) {

            addDetection(
                "PROC-002",
                "Writable-directory execution",
                "Process executable originates from a writable location",
                Severity::MEDIUM,
                {"PID: " + to_string(event.id)}
            );
        }

        auto deleted = event.attributes.find("deleted_executable");

        if (
            policy.detectDeletedExecutables &&
            deleted != event.attributes.end() &&
            deleted->second == "true"
        ) {

            addDetection(
                "PROC-003",
                "Deleted executable remains active",
                "Process references a deleted executable",
                Severity::HIGH,
                {"PID: " + to_string(event.id)}
            );
        }
    }

    void inspectSSH() {

        map<string, vector<const SecurityEvent*>> failedBySource;

        for (const auto& event : events) {

            if (event.category != Category::SSH) {
                continue;
            }

            auto result = event.attributes.find("result");

            if (
                result != event.attributes.end() &&
                result->second == "failed"
            ) {
                failedBySource[event.sourceIp].push_back(&event);
            }
        }

        for (const auto& [source, attempts] : failedBySource) {

            if (attempts.empty()) {
                continue;
            }

            long long latest = 0;

            for (const auto* event : attempts) {
                latest = max(latest, event->timestamp);
            }

            int recent = 0;

            for (const auto* event : attempts) {

                if (
                    latest - event->timestamp <=
                    policy.sshWindowSeconds
                ) {
                    recent++;
                }
            }

            if (recent >= policy.failedSSHThreshold) {

                addDetection(
                    "SSH-001",
                    "Possible SSH brute-force activity",
                    "Repeated failed SSH authentication from " + source,
                    Severity::HIGH,
                    {
                        "Source IP: " + source,
                        "Failed attempts: " + to_string(recent),
                        "Window: " + to_string(policy.sshWindowSeconds)
                    }
                );
            }
        }
    }

    void inspectPrivilege(const SecurityEvent& event) {

        const string command = event.attributes.count("command")
            ? event.attributes.at("command")
            : "";

        vector<string> indicators = {
            "chmod u+s",
            "chmod 4755",
            "setcap",
            "usermod -aG sudo",
            "usermod -aG wheel",
            "visudo"
        };

        vector<string> evidence;

        for (const auto& indicator : indicators) {

            if (contains(command, indicator)) {
                evidence.push_back(
                    "Sensitive operation: " + indicator
                );
            }
        }

        auto original = event.attributes.find("original_uid");
        auto effective = event.attributes.find("effective_uid");

        if (
            original != event.attributes.end() &&
            effective != event.attributes.end()
        ) {

            if (
                stoi(original->second) != 0 &&
                stoi(effective->second) == 0
            ) {
                evidence.push_back(
                    "Unexpected transition to effective UID 0"
                );
            }
        }

        if (!evidence.empty()) {

            addDetection(
                "PRIV-001",
                "Suspicious privilege modification",
                "Sensitive privilege operation detected",
                Severity::CRITICAL,
                evidence
            );
        }
    }

    void inspectPersistence(const SecurityEvent& event) {

        auto file = event.attributes.find("file_path");
        auto modified = event.attributes.find("modified");

        if (
            file == event.attributes.end() ||
            modified == event.attributes.end() ||
            modified->second != "true"
        ) {
            return;
        }

        const string& path = file->second;

        if (path.empty() || path.front() != '/') {
            throw SecurityException("Invalid persistence file path");
        }

        if (path.find("/../") != string::npos) {
            throw SecurityException("Path traversal detected");
        }

        const vector<string> monitored = {
            "/etc/systemd/system/",
            "/etc/cron.d/",
            "/etc/cron.daily/",
            "/etc/cron.hourly/",
            "/etc/cron.weekly/"
        };

        bool matched = false;

        for (const auto& directory : monitored) {

            if (path.compare(0, directory.size(), directory) == 0) {
                matched = true;
                break;
            }
        }

        if (!matched) {
            return;
        }

        auto owner = event.attributes.find("unexpected_owner");

        Severity severity = Severity::MEDIUM;

        if (
            owner != event.attributes.end() &&
            owner->second == "true"
        ) {
            severity = Severity::HIGH;
        }

        addDetection(
            "PERSIST-001",
            "Persistence configuration modified",
            "Monitored startup configuration was changed",
            severity,
            {"Modified file: " + path}
        );
    }

public:

    explicit DetectionEngine(ProtectionPolicy configuration)
        : policy(configuration) {

        if (policy.failedSSHThreshold < 1) {
            throw SecurityException("Invalid SSH threshold");
        }

        if (policy.sshWindowSeconds <= 0) {
            throw SecurityException("Invalid SSH time window");
        }
    }

    void ingest(SecurityEvent event) {

        Validator::validate(event);

        if (!processedIds.insert(event.id).second) {
            throw SecurityException("Duplicate event ID");
        }

        if (events.size() >= 100000) {
            throw SecurityException("Event capacity exceeded");
        }

        events.push_back(move(event));
    }

    void evaluate() {

        detections.clear();

        for (const auto& event : events) {

            switch (event.category) {

                case Category::PROCESS:
                    inspectProcess(event);
                    break;

                case Category::PRIVILEGE:
                    inspectPrivilege(event);
                    break;

                case Category::PERSISTENCE:
                    inspectPersistence(event);
                    break;

                case Category::SSH:
                    break;
            }
        }

        inspectSSH();
    }

    bool authorizeInvestigation(size_t index) {

        if (index >= detections.size()) {
            return false;
        }

        if (
            detections[index].state !=
            ReviewState::NOT_REVIEWED
        ) {
            return false;
        }

        detections[index].state =
            ReviewState::UNDER_INVESTIGATION;

        return true;
    }

    bool resolveDetection(
        size_t index,
        ReviewState state
    ) {

        if (index >= detections.size()) {
            return false;
        }

        if (
            state != ReviewState::CONFIRMED &&
            state != ReviewState::FALSE_POSITIVE &&
            state != ReviewState::RESOLVED
        ) {
            return false;
        }

        if (
            detections[index].state !=
            ReviewState::UNDER_INVESTIGATION
        ) {
            return false;
        }

        detections[index].state = state;

        return true;
    }

    const vector<Detection>& getDetections() const {
        return detections;
    }

    void printReport() const {

        map<string, int> counts;

        cout << "\n====================================\n";
        cout << " LINUX SECURITY DETECTION REPORT\n";
        cout << "====================================\n";

        cout << "Events processed: " << events.size() << "\n";
        cout << "Detections: " << detections.size() << "\n\n";

        for (size_t index = 0; index < detections.size(); index++) {

            const auto& detection = detections[index];

            counts[severityName(detection.severity)]++;

            cout << "Detection " << index + 1 << "\n";
            cout << "Rule: " << detection.ruleId << "\n";
            cout << "Title: " << detection.title << "\n";
            cout << "Severity: "
                 << severityName(detection.severity) << "\n";

            cout << "Description: "
                 << detection.description << "\n";

            cout << "Evidence:\n";

            for (const auto& evidence : detection.evidence) {
                cout << "  - " << evidence << "\n";
            }

            cout << "\n";
        }

        cout << "Severity distribution:\n";

        for (const auto& [severity, count] : counts) {
            cout << severity << ": " << count << "\n";
        }
    }
};


// ---------------------------------------------------------
// Sample event construction
// ---------------------------------------------------------

long long currentTimestamp() {

    return chrono::duration_cast<chrono::seconds>(
        chrono::system_clock::now().time_since_epoch()
    ).count();
}

SecurityEvent makeEvent(
    int id,
    Category category,
    string username,
    string sourceIp,
    map<string, string> attributes,
    string description
) {

    return {
        id,
        currentTimestamp(),
        category,
        Severity::LOW,
        move(username),
        move(sourceIp),
        move(description),
        move(attributes)
    };
}


// ---------------------------------------------------------
// Tests
// ---------------------------------------------------------

void runTests() {

    ProtectionPolicy policy;

    DetectionEngine engine(policy);

    engine.ingest(makeEvent(
        1,
        Category::PROCESS,
        "root",
        "",
        {
            {"name", "xmrig"},
            {"command", "/tmp/xmrig --config config.json"},
            {"writable_location", "true"}
        },
        "Suspicious process"
    ));

    for (int index = 0; index < 7; index++) {

        auto event = makeEvent(
            index + 2,
            Category::SSH,
            "admin",
            "203.0.113.45",
            {{"result", "failed"}},
            "SSH authentication failure"
        );

        event.timestamp -= index * 30;

        engine.ingest(move(event));
    }

    engine.ingest(makeEvent(
        9,
        Category::PRIVILEGE,
        "developer",
        "",
        {
            {"command", "chmod u+s /usr/local/bin/application"},
            {"original_uid", "1000"},
            {"effective_uid", "0"}
        },
        "Privilege modification"
    ));

    engine.ingest(makeEvent(
        10,
        Category::PERSISTENCE,
        "root",
        "",
        {
            {"file_path", "/etc/cron.d/unknown-job"},
            {"modified", "true"},
            {"unexpected_owner", "true"}
        },
        "Persistence modification"
    ));

    engine.evaluate();

    const auto& detections = engine.getDetections();

    if (detections.size() < 4) {
        throw SecurityException("Expected detections were missing");
    }

    if (!engine.authorizeInvestigation(0)) {
        throw SecurityException("Investigation transition failed");
    }

    if (!engine.resolveDetection(0, ReviewState::CONFIRMED)) {
        throw SecurityException("Resolution transition failed");
    }

    bool duplicateRejected = false;

    try {
        engine.ingest(makeEvent(
            1,
            Category::PROCESS,
            "root",
            "",
            {},
            "Duplicate"
        ));
    } catch (const SecurityException&) {
        duplicateRejected = true;
    }

    if (!duplicateRejected) {
        throw SecurityException("Duplicate event was accepted");
    }

    cout << "All C++17 detection tests passed.\n";
}


// ---------------------------------------------------------
// Main
// ---------------------------------------------------------

int main(int argc, char* argv[]) {

    try {

        if (argc > 1 && string(argv[1]) == "test") {
            runTests();
            return 0;
        }

        ProtectionPolicy policy;

        DetectionEngine engine(policy);

        engine.ingest(makeEvent(
            1,
            Category::PROCESS,
            "root",
            "",
            {
                {"name", "xmrig"},
                {"command", "/tmp/xmrig --config config.json"},
                {"writable_location", "true"},
                {"deleted_executable", "false"}
            },
            "Suspicious process execution"
        ));

        for (int index = 0; index < 7; index++) {

            auto event = makeEvent(
                index + 2,
                Category::SSH,
                "admin",
                "203.0.113.45",
                {{"result", "failed"}},
                "SSH login failure"
            );

            event.timestamp -= index * 30;

            engine.ingest(move(event));
        }

        engine.ingest(makeEvent(
            9,
            Category::PRIVILEGE,
            "developer",
            "",
            {
                {"command", "chmod u+s /usr/local/bin/application"},
                {"original_uid", "1000"},
                {"effective_uid", "0"}
            },
            "Privilege change"
        ));

        engine.ingest(makeEvent(
            10,
            Category::PERSISTENCE,
            "root",
            "",
            {
                {"file_path", "/etc/cron.d/unknown-job"},
                {"modified", "true"},
                {"unexpected_owner", "true"}
            },
            "Persistence modification"
        ));

        engine.evaluate();
        engine.printReport();

    } catch (const exception& error) {

        cerr << "Security engine failure: "
             << error.what() << "\n";

        return 1;
    }

    return 0;
}
