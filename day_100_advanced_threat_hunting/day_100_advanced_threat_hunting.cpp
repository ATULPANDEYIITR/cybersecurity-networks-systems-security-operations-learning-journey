#include <algorithm>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace std;

enum class EventType {
    Process,
    Authentication,
    Network,
    File,
    Service,
    ScheduledTask,
    RemoteAccess
};

enum class Severity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
};

string toString(Severity severity) {
    switch (severity) {
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
        case Severity::Critical: return "CRITICAL";
    }
    return "UNKNOWN";
}

string toString(EventType type) {
    switch (type) {
        case EventType::Process: return "PROCESS";
        case EventType::Authentication: return "AUTHENTICATION";
        case EventType::Network: return "NETWORK";
        case EventType::File: return "FILE";
        case EventType::Service: return "SERVICE";
        case EventType::ScheduledTask: return "SCHEDULED_TASK";
        case EventType::RemoteAccess: return "REMOTE_ACCESS";
    }
    return "UNKNOWN";
}

struct SecurityEvent {
    string id;
    long long timestamp;
    string host;
    string user;
    EventType type;
    string process;
    string parentProcess;
    string command;
    string destination;
    string sourceIp;
    bool success = true;
    bool privileged = false;
};

struct Finding {
    string ruleId;
    string title;
    Severity severity;
    vector<string> eventIds;
    vector<string> hosts;
    string explanation;
    double confidence;
    vector<string> indicators;
};

class EventStore {
private:
    vector<SecurityEvent> events;
    unordered_set<string> identifiers;

public:
    void add(const SecurityEvent& event) {
        if (event.id.empty() || event.host.empty() || event.user.empty()) {
            throw invalid_argument("Required event fields cannot be empty");
        }

        if (!identifiers.insert(event.id).second) {
            throw invalid_argument("Duplicate event identifier: " + event.id);
        }

        events.push_back(event);
    }

    vector<SecurityEvent> snapshot() const {
        auto result = events;

        sort(result.begin(), result.end(),
             [](const SecurityEvent& a, const SecurityEvent& b) {
                 return a.timestamp < b.timestamp;
             });

        return result;
    }

    size_t size() const {
        return events.size();
    }
};

class DetectionRule {
public:
    virtual ~DetectionRule() = default;

    virtual vector<Finding> evaluate(
        const vector<SecurityEvent>& events
    ) const = 0;

protected:
    Finding create(
        string ruleId,
        string title,
        Severity severity,
        const vector<SecurityEvent>& events,
        string explanation,
        double confidence,
        vector<string> indicators
    ) const {
        Finding finding{
            move(ruleId),
            move(title),
            severity,
            {},
            {},
            move(explanation),
            confidence,
            move(indicators)
        };

        set<string> hosts;

        for (const auto& event : events) {
            finding.eventIds.push_back(event.id);
            hosts.insert(event.host);
        }

        finding.hosts.assign(hosts.begin(), hosts.end());
        return finding;
    }
};

class LivingOffTheLandRule : public DetectionRule {
public:
    vector<Finding> evaluate(
        const vector<SecurityEvent>& events
    ) const override {
        const unordered_set<string> tools = {
            "powershell.exe",
            "pwsh.exe",
            "certutil.exe",
            "mshta.exe",
            "rundll32.exe",
            "wmic.exe",
            "regsvr32.exe",
            "bitsadmin.exe"
        };

        const vector<string> patterns = {
            "-encodedcommand",
            "downloadstring",
            "frombase64string",
            "invoke-expression",
            "invoke-webrequest",
            "http://",
            "https://"
        };

        vector<Finding> findings;

        for (const auto& event : events) {
            if (event.type != EventType::Process) continue;
            if (!tools.count(event.process)) continue;

            vector<string> matches;

            for (const auto& pattern : patterns) {
                if (event.command.find(pattern) != string::npos) {
                    matches.push_back(pattern);
                }
            }

            if (!matches.empty()) {
                matches.push_back(event.process);

                findings.push_back(create(
                    "TH-001",
                    "Suspicious native utility execution",
                    Severity::High,
                    {event},
                    "Native administrative utility used with suspicious "
                    "arguments. Validate operational context.",
                    0.85,
                    matches
                ));
            }
        }

        return findings;
    }
};

class PersistenceRule : public DetectionRule {
public:
    vector<Finding> evaluate(
        const vector<SecurityEvent>& events
    ) const override {
        const vector<string> indicators = {
            "currentversion\\run",
            "runonce",
            "startup",
            "schtasks /create",
            "new-service",
            "create service",
            "systemd"
        };

        vector<Finding> findings;

        for (const auto& event : events) {
            if (
                event.type != EventType::Process &&
                event.type != EventType::File &&
                event.type != EventType::Service &&
                event.type != EventType::ScheduledTask
            ) continue;

            for (const auto& indicator : indicators) {
                if (event.command.find(indicator) != string::npos) {
                    findings.push_back(create(
                        "TH-002",
                        "Persistence mechanism indicator",
                        Severity::High,
                        {event},
                        "Possible startup, service, or scheduled task "
                        "modification detected.",
                        0.80,
                        {indicator}
                    ));
                    break;
                }
            }
        }

        return findings;
    }
};

class AuthenticationRule : public DetectionRule {
private:
    size_t threshold;
    long long windowSeconds;

public:
    AuthenticationRule(
        size_t thresholdValue = 5,
        long long windowValue = 600
    ) : threshold(thresholdValue),
        windowSeconds(windowValue) {
        if (threshold < 2 || windowSeconds <= 0) {
            throw invalid_argument("Invalid authentication rule settings");
        }
    }

    vector<Finding> evaluate(
        const vector<SecurityEvent>& events
    ) const override {
        using Key = tuple<string, string, string>;
        map<Key, vector<SecurityEvent>> groups;

        for (const auto& event : events) {
            if (
                event.type == EventType::Authentication &&
                !event.success
            ) {
                groups[{
                    event.host,
                    event.user,
                    event.sourceIp
                }].push_back(event);
            }
        }

        vector<Finding> findings;

        for (const auto& [key, group] : groups) {
            size_t left = 0;

            for (size_t right = 0; right < group.size(); ++right) {
                while (
                    group[right].timestamp -
                    group[left].timestamp > windowSeconds
                ) {
                    ++left;
                }

                if (right - left + 1 >= threshold) {
                    vector<SecurityEvent> selected(
                        group.begin() + static_cast<long>(left),
                        group.begin() + static_cast<long>(right + 1)
                    );

                    findings.push_back(create(
                        "TH-003",
                        "Authentication failure burst",
                        Severity::Medium,
                        selected,
                        "Repeated authentication failures from a common "
                        "source within a configured time window.",
                        0.90,
                        {"authentication_failure_burst"}
                    ));
                    break;
                }
            }
        }

        return findings;
    }
};

class LateralMovementRule : public DetectionRule {
public:
    vector<Finding> evaluate(
        const vector<SecurityEvent>& events
    ) const override {
        const unordered_set<string> tools = {
            "psexec.exe",
            "wmic.exe",
            "winrs.exe",
            "ssh",
            "powershell.exe"
        };

        vector<Finding> findings;

        for (const auto& event : events) {
            if (
                event.type != EventType::RemoteAccess &&
                event.type != EventType::Network &&
                event.type != EventType::Process
            ) continue;

            vector<string> indicators;

            if (tools.count(event.process)) {
                indicators.push_back("remote_tool=" + event.process);
            }

            if (
                event.command.find("invoke-command") != string::npos ||
                event.command.find("enter-pssession") != string::npos ||
                event.command.find("admin$") != string::npos ||
                event.command.find("c$") != string::npos
            ) {
                indicators.push_back("remote_execution_pattern");
            }

            if (!event.destination.empty()) {
                indicators.push_back(
                    "destination=" + event.destination
                );
            }

            if (!indicators.empty()) {
                findings.push_back(create(
                    "TH-004",
                    "Potential lateral movement",
                    Severity::High,
                    {event},
                    "Remote execution or administration requires "
                    "validation against approved access records.",
                    0.78,
                    indicators
                ));
            }
        }

        return findings;
    }
};

class RareProcessRule : public DetectionRule {
private:
    size_t threshold;

public:
    explicit RareProcessRule(size_t value = 3) : threshold(value) {}

    vector<Finding> evaluate(
        const vector<SecurityEvent>& events
    ) const override {
        unordered_map<string, size_t> counts;

        for (const auto& event : events) {
            if (event.type == EventType::Process) {
                ++counts[event.process];
            }
        }

        vector<Finding> findings;

        for (const auto& event : events) {
            if (
                event.type == EventType::Process &&
                counts[event.process] <= threshold
            ) {
                findings.push_back(create(
                    "TH-005",
                    "Rare process execution",
                    Severity::Medium,
                    {event},
                    "Process execution frequency is low in the analyzed "
                    "dataset. Establish a baseline before escalation.",
                    0.55,
                    {
                        "process=" + event.process,
                        "frequency=" + to_string(counts[event.process])
                    }
                ));
            }
        }

        return findings;
    }
};

class GovernanceEngine {
private:
    vector<const DetectionRule*> rules;

public:
    explicit GovernanceEngine(
        const vector<const DetectionRule*>& configuredRules
    ) : rules(configuredRules) {}

    vector<Finding> hunt(const vector<SecurityEvent>& events) const {
        vector<Finding> results;

        for (const DetectionRule* rule : rules) {
            if (rule == nullptr) {
                throw runtime_error("Null detection rule");
            }

            try {
                auto findings = rule->evaluate(events);

                results.insert(
                    results.end(),
                    findings.begin(),
                    findings.end()
                );
            } catch (const exception& error) {
                cerr << "Detection rule failure: "
                     << error.what() << '\n';
            }
        }

        sort(
            results.begin(),
            results.end(),
            [](const Finding& a, const Finding& b) {
                if (a.severity != b.severity) {
                    return a.severity > b.severity;
                }
                return a.confidence > b.confidence;
            }
        );

        return results;
    }
};

void writeReport(
    const vector<Finding>& findings,
    const string& filename
) {
    ofstream output(filename);

    if (!output) {
        throw runtime_error("Unable to create report file");
    }

    output << "ADVANCED THREAT HUNTING REPORT\n";
    output << "================================\n\n";

    for (const auto& finding : findings) {
        output << "[" << toString(finding.severity) << "] "
               << finding.ruleId << " - "
               << finding.title << '\n';

        output << "Confidence: "
               << fixed << setprecision(2)
               << finding.confidence << '\n';

        output << "Explanation: "
               << finding.explanation << '\n';

        output << "Hosts: ";
        for (const auto& host : finding.hosts) {
            output << host << " ";
        }

        output << "\nEvents: ";
        for (const auto& id : finding.eventIds) {
            output << id << " ";
        }

        output << "\nIndicators: ";
        for (const auto& indicator : finding.indicators) {
            output << indicator << " ";
        }

        output << "\n\n";
    }

    if (!output.good()) {
        throw runtime_error("Failed while writing report");
    }
}

vector<SecurityEvent> sampleEvents() {
    const long long now = chrono::duration_cast<
        chrono::seconds
    >(
        chrono::system_clock::now().time_since_epoch()
    ).count();

    vector<SecurityEvent> events = {
        {
            "CPP-001", now, "WS-101", "analyst",
            EventType::Process, "powershell.exe", "winword.exe",
            "powershell.exe -encodedcommand QUJD",
            "", "", true, false
        },
        {
            "CPP-002", now - 60, "SRV-01", "admin",
            EventType::ScheduledTask, "schtasks.exe", "cmd.exe",
            "schtasks /create /tn Maintenance",
            "", "", true, true
        },
        {
            "CPP-003", now - 90, "WS-201", "operator",
            EventType::RemoteAccess, "psexec.exe", "cmd.exe",
            "remote administration",
            "SRV-02", "192.0.2.20", true, true
        }
    };

    for (int i = 0; i < 6; ++i) {
        events.push_back({
            "CPP-AUTH-" + to_string(i),
            now - 100 + i * 10,
            "VPN-01",
            "administrator",
            EventType::Authentication,
            "", "",
            "",
            "",
            "198.51.100.25",
            false,
            false
        });
    }

    return events;
}

void runTests() {
    EventStore store;

    SecurityEvent event{
        "TEST-1", 1000, "HOST-1", "user",
        EventType::Process, "powershell.exe", "",
        "-encodedcommand QUJD", "", "", true, false
    };

    store.add(event);

    bool duplicateRejected = false;

    try {
        store.add(event);
    } catch (const invalid_argument&) {
        duplicateRejected = true;
    }

    if (!duplicateRejected) {
        throw runtime_error("Duplicate event test failed");
    }

    AuthenticationRule rule(3, 60);

    vector<SecurityEvent> failures;

    for (int i = 0; i < 3; ++i) {
        failures.push_back({
            "AUTH-" + to_string(i),
            1000 + i * 10,
            "VPN",
            "admin",
            EventType::Authentication,
            "", "", "", "", "198.51.100.1",
            false, false
        });
    }

    if (rule.evaluate(failures).empty()) {
        throw runtime_error("Authentication detection test failed");
    }

    cout << "All C++ tests passed.\n";
}

int main(int argc, char* argv[]) {
    try {
        if (argc > 1 && string(argv[1]) == "--test") {
            runTests();
            return 0;
        }

        EventStore store;

        for (const auto& event : sampleEvents()) {
            store.add(event);
        }

        LivingOffTheLandRule lotl;
        PersistenceRule persistence;
        AuthenticationRule authentication;
        LateralMovementRule lateral;
        RareProcessRule rare;

        GovernanceEngine engine({
            &lotl,
            &persistence,
            &authentication,
            &lateral,
            &rare
        });

        auto events = store.snapshot();
        auto findings = engine.hunt(events);

        writeReport(findings, "threat_hunt_report.txt");

        cout << "Events analyzed: " << events.size() << '\n';
        cout << "Findings generated: " << findings.size() << '\n';

        for (const auto& finding : findings) {
            cout << "[" << toString(finding.severity) << "] "
                 << finding.ruleId << ": "
                 << finding.title << '\n';
        }

        cout << "Report written successfully.\n";
        return 0;

    } catch (const exception& error) {
        cerr << "Fatal error: " << error.what() << '\n';
        return 1;
    }
}
