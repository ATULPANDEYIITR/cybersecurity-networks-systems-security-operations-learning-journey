#include <algorithm>
#include <cmath>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace std;

enum class Category {
    Authentication,
    Network,
    Process,
    File,
    Privilege
};

enum class Severity {
    Low,
    Medium,
    High,
    Critical
};

enum class InvestigationState {
    Created,
    Investigating,
    Confirmed,
    Benign,
    Inconclusive,
    Closed
};

string toString(Category category) {
    switch (category) {
        case Category::Authentication: return "AUTHENTICATION";
        case Category::Network: return "NETWORK";
        case Category::Process: return "PROCESS";
        case Category::File: return "FILE";
        case Category::Privilege: return "PRIVILEGE";
    }

    throw invalid_argument("Unknown category");
}

string toString(Severity severity) {
    switch (severity) {
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
        case Severity::Critical: return "CRITICAL";
    }

    throw invalid_argument("Unknown severity");
}

string toString(InvestigationState state) {
    switch (state) {
        case InvestigationState::Created: return "CREATED";
        case InvestigationState::Investigating: return "INVESTIGATING";
        case InvestigationState::Confirmed: return "CONFIRMED";
        case InvestigationState::Benign: return "BENIGN";
        case InvestigationState::Inconclusive: return "INCONCLUSIVE";
        case InvestigationState::Closed: return "CLOSED";
    }

    throw invalid_argument("Unknown state");
}

struct Event {
    string id;
    long long timestamp;
    Category category;
    string host;
    string user;
    string action;
    string sourceIp;

    bool success = true;

    map<string, bool> indicators;
    map<string, double> measurements;
};

struct Hypothesis {
    string id;
    string title;
    Category category;
    double threshold;
    long long windowSeconds;
};

struct RiskResult {
    double score = 0;
    vector<string> reasons;
};

struct Detection {
    string id;
    string hypothesisId;
    string user;
    string host;
    vector<string> eventIds;
    double riskScore;
    Severity severity;
    vector<string> reasons;
};

struct Baseline {
    vector<double> observations;

    double mean() const {
        if (observations.empty()) return 0;

        return accumulate(
            observations.begin(),
            observations.end(),
            0.0
        ) / observations.size();
    }

    double standardDeviation() const {
        if (observations.size() < 2) return 0;

        double average = mean();

        double squared = 0;

        for (double value : observations) {
            squared += pow(value - average, 2);
        }

        return sqrt(squared / observations.size());
    }

    bool ready(size_t minimum = 3) const {
        return observations.size() >= minimum;
    }

    double zScore(double observed) const {
        if (!ready()) {
            throw runtime_error("Insufficient baseline observations");
        }

        return (observed - mean()) /
               max(standardDeviation(), 1.0);
    }
};

class EventRepository {
private:
    unordered_map<string, Event> events;
    vector<string> insertionOrder;
    size_t capacity;

public:
    explicit EventRepository(size_t maximum = 100000)
        : capacity(maximum) {

        if (capacity == 0) {
            throw invalid_argument("Capacity must be positive");
        }
    }

    bool insert(const Event& event) {
        if (event.id.empty() ||
            event.host.empty() ||
            event.user.empty() ||
            event.action.empty()) {
            throw invalid_argument("Incomplete event");
        }

        auto existing = events.find(event.id);

        if (existing != events.end()) {
            if (existing->second.timestamp != event.timestamp ||
                existing->second.user != event.user ||
                existing->second.host != event.host) {
                throw runtime_error("Conflicting duplicate event");
            }

            return false;
        }

        if (events.size() >= capacity) {
            string oldest = insertionOrder.front();

            insertionOrder.erase(insertionOrder.begin());
            events.erase(oldest);
        }

        events.emplace(event.id, event);
        insertionOrder.push_back(event.id);

        return true;
    }

    vector<Event> query(
        Category category,
        long long start,
        long long end
    ) const {

        if (start > end) {
            throw invalid_argument("Invalid time range");
        }

        vector<Event> result;

        for (const auto& id : insertionOrder) {
            const Event& event = events.at(id);

            if (
                event.category == category &&
                event.timestamp >= start &&
                event.timestamp <= end
            ) {
                result.push_back(event);
            }
        }

        return result;
    }

    size_t size() const {
        return events.size();
    }
};

class BaselineEngine {
private:
    map<tuple<string, string, string>, Baseline> baselines;

public:
    void train(const vector<Event>& historical) {
        map<
            tuple<string, string, string, long long>,
            double
        > dailyCounts;

        constexpr long long DAY = 86400;

        for (const auto& event : historical) {
            long long day = event.timestamp / DAY;

            auto key = make_tuple(
                event.user,
                event.host,
                event.action,
                day
            );

            dailyCounts[key]++;
        }

        for (const auto& entry : dailyCounts) {
            const auto& key = entry.first;

            auto baselineKey = make_tuple(
                get<0>(key),
                get<1>(key),
                get<2>(key)
            );

            baselines[baselineKey].observations.push_back(
                entry.second
            );
        }
    }

    optional<double> evaluate(
        const string& user,
        const string& host,
        const string& action,
        double observed
    ) const {

        auto key = make_tuple(user, host, action);

        auto it = baselines.find(key);

        if (it == baselines.end() || !it->second.ready()) {
            return nullopt;
        }

        return it->second.zScore(observed);
    }
};

class RiskEngine {
public:
    static RiskResult evaluate(const Event& event) {
        RiskResult result;

        auto add = [&](bool condition,
                       double points,
                       const string& reason) {
            if (condition) {
                result.score += points;
                result.reasons.push_back(reason);
            }
        };

        auto indicator = [&](const string& name) {
            auto it = event.indicators.find(name);

            return it != event.indicators.end() && it->second;
        };

        switch (event.category) {
            case Category::Authentication:
                add(
                    !event.success,
                    20,
                    "Failed authentication"
                );
                add(
                    event.measurements.count("failure_count") &&
                    event.measurements.at("failure_count") >= 5,
                    25,
                    "Repeated authentication failures"
                );
                add(
                    indicator("unusual_location"),
                    20,
                    "Unusual login location"
                );
                add(
                    indicator("privileged_account"),
                    15,
                    "Privileged account activity"
                );
                break;

            case Category::Network:
                add(
                    indicator("rare_destination"),
                    25,
                    "Rare destination"
                );
                add(
                    indicator("unusual_port"),
                    15,
                    "Unusual destination port"
                );
                add(
                    indicator("high_egress"),
                    30,
                    "High outbound traffic"
                );
                break;

            case Category::Process:
                add(
                    indicator("suspicious_parent"),
                    25,
                    "Suspicious parent process"
                );
                add(
                    indicator("encoded_command"),
                    30,
                    "Encoded command execution"
                );
                add(
                    indicator("unsigned_binary"),
                    20,
                    "Unsigned binary"
                );
                break;

            case Category::File:
                add(
                    indicator("sensitive_file"),
                    20,
                    "Sensitive file access"
                );
                add(
                    indicator("mass_modification"),
                    35,
                    "Mass file modification"
                );
                break;

            case Category::Privilege:
                add(
                    true,
                    20,
                    "Privilege-related activity"
                );
                add(
                    indicator("unexpected_elevation"),
                    35,
                    "Unexpected privilege elevation"
                );
                break;
        }

        result.score = min(result.score, 100.0);

        return result;
    }

    static Severity classify(double score) {
        if (score >= 80) return Severity::Critical;
        if (score >= 60) return Severity::High;
        if (score >= 35) return Severity::Medium;

        return Severity::Low;
    }
};

class Investigation {
private:
    static bool allowed(
        InvestigationState current,
        InvestigationState next
    ) {
        switch (current) {
            case InvestigationState::Created:
                return next == InvestigationState::Investigating ||
                       next == InvestigationState::Closed;

            case InvestigationState::Investigating:
                return next == InvestigationState::Confirmed ||
                       next == InvestigationState::Benign ||
                       next == InvestigationState::Inconclusive;

            case InvestigationState::Confirmed:
            case InvestigationState::Benign:
                return next == InvestigationState::Closed;

            case InvestigationState::Inconclusive:
                return next == InvestigationState::Investigating ||
                       next == InvestigationState::Closed;

            case InvestigationState::Closed:
                return false;
        }

        return false;
    }

public:
    string id;
    string detectionId;
    string analyst;

    InvestigationState state = InvestigationState::Created;

    vector<string> evidence;
    vector<string> history;

    explicit Investigation(
        string investigationId,
        string detection,
        string assignedAnalyst
    )
        : id(move(investigationId)),
          detectionId(move(detection)),
          analyst(move(assignedAnalyst)) {

        if (id.empty() || detectionId.empty() || analyst.empty()) {
            throw invalid_argument("Invalid investigation metadata");
        }

        history.push_back("CREATED");
    }

    void transition(
        InvestigationState next,
        const string& evidenceItem = "",
        const string& conclusion = ""
    ) {
        if (!allowed(state, next)) {
            throw runtime_error("Invalid investigation transition");
        }

        if (
            (
                next == InvestigationState::Confirmed ||
                next == InvestigationState::Benign ||
                next == InvestigationState::Inconclusive
            ) && conclusion.empty()
        ) {
            throw invalid_argument("Conclusion required");
        }

        if (!evidenceItem.empty()) {
            evidence.push_back(evidenceItem);
        }

        state = next;
        history.push_back(toString(next));
    }
};

class RepositoryGovernanceEngine {
private:
    EventRepository repository;
    BaselineEngine baseline;

    map<string, Hypothesis> hypotheses;
    map<string, Detection> detections;

    map<string, Investigation> investigations;

    static string fingerprint(
        const string& hypothesis,
        vector<string> eventIds
    ) {
        sort(eventIds.begin(), eventIds.end());

        ostringstream stream;
        stream << hypothesis;

        for (const auto& id : eventIds) {
            stream << "|" << id;
        }

        return stream.str();
    }

public:
    void registerHypothesis(const Hypothesis& hypothesis) {
        if (hypothesis.id.empty() ||
            hypothesis.title.empty() ||
            hypothesis.threshold < 0 ||
            hypothesis.threshold > 100 ||
            hypothesis.windowSeconds <= 0) {
            throw invalid_argument("Invalid hypothesis");
        }

        if (hypotheses.count(hypothesis.id)) {
            throw runtime_error("Duplicate hypothesis");
        }

        hypotheses.emplace(hypothesis.id, hypothesis);
    }

    void ingest(const Event& event) {
        repository.insert(event);
    }

    void trainBaseline(const vector<Event>& historical) {
        baseline.train(historical);
    }

    vector<Detection> hunt(
        const string& hypothesisId,
        long long start,
        long long end
    ) {
        auto hypothesisIt = hypotheses.find(hypothesisId);

        if (hypothesisIt == hypotheses.end()) {
            throw runtime_error("Unknown hypothesis");
        }

        const Hypothesis& hypothesis = hypothesisIt->second;

        if (start > end) {
            throw invalid_argument("Invalid hunt interval");
        }

        auto events = repository.query(
            hypothesis.category,
            start,
            end
        );

        map<pair<string, string>, vector<Event>> groups;

        for (const auto& event : events) {
            groups[{event.user, event.host}].push_back(event);
        }

        vector<Detection> results;

        for (const auto& entry : groups) {
            const auto& group = entry.second;

            double score = 0;
            set<string> reasons;
            vector<string> eventIds;

            for (const auto& event : group) {
                RiskResult result = RiskEngine::evaluate(event);

                score = max(score, result.score);

                for (const auto& reason : result.reasons) {
                    reasons.insert(reason);
                }

                eventIds.push_back(event.id);
            }

            auto zScore = baseline.evaluate(
                group.front().user,
                group.front().host,
                group.front().action,
                static_cast<double>(group.size())
            );

            if (zScore && *zScore >= 3.0) {
                score = min(100.0, score + 20);
                reasons.insert("Behavioral baseline deviation");
            }

            if (score < hypothesis.threshold) {
                continue;
            }

            string id = fingerprint(hypothesis.id, eventIds);

            Detection detection{
                id,
                hypothesis.id,
                group.front().user,
                group.front().host,
                eventIds,
                score,
                RiskEngine::classify(score),
                vector<string>(reasons.begin(), reasons.end())
            };

            detections[id] = detection;
            results.push_back(detection);
        }

        return results;
    }

    Investigation& createInvestigation(
        const string& detectionId,
        const string& analyst
    ) {
        if (!detections.count(detectionId)) {
            throw runtime_error("Detection not found");
        }

        if (analyst.empty()) {
            throw invalid_argument("Analyst required");
        }

        string id = detectionId + "-" + analyst;

        auto existing = investigations.find(id);

        if (existing != investigations.end()) {
            return existing->second;
        }

        auto inserted = investigations.emplace(
            piecewise_construct,
            forward_as_tuple(id),
            forward_as_tuple(id, detectionId, analyst)
        );

        return inserted.first->second;
    }

    void printReport() const {
        map<Severity, int> counts;

        for (const auto& entry : detections) {
            counts[entry.second.severity]++;
        }

        cout << "\nTHREAT HUNTING REPORT\n";
        cout << "=====================\n";

        cout << "Stored events: " << repository.size() << "\n";
        cout << "Hypotheses: " << hypotheses.size() << "\n";
        cout << "Detections: " << detections.size() << "\n";
        cout << "Investigations: " << investigations.size() << "\n";

        for (const auto& entry : counts) {
            cout << toString(entry.first)
                 << ": " << entry.second << "\n";
        }
    }
};

long long currentTimestamp() {
    return static_cast<long long>(time(nullptr));
}

int main() {
    try {
        RepositoryGovernanceEngine engine;

        engine.registerHypothesis({
            "TH-001",
            "Suspicious authentication behavior",
            Category::Authentication,
            50,
            3600
        });

        long long now = currentTimestamp();

        Event event1{
            "EV-001",
            now - 120,
            Category::Authentication,
            "workstation-01",
            "analyst01",
            "login",
            "192.0.2.10",
            false,
            {
                {"unusual_location", true},
                {"privileged_account", true}
            },
            {
                {"failure_count", 8}
            }
        };

        Event event2{
            "EV-002",
            now - 90,
            Category::Authentication,
            "workstation-01",
            "analyst01",
            "login",
            "192.0.2.10",
            true,
            {
                {"unusual_location", true}
            },
            {
                {"failure_count", 8}
            }
        };

        Event event3{
            "EV-003",
            now - 60,
            Category::Process,
            "server-01",
            "service01",
            "process_start",
            "192.0.2.20",
            true,
            {
                {"encoded_command", true},
                {"suspicious_parent", true}
            },
            {}
        };

        engine.ingest(event1);
        engine.ingest(event2);
        engine.ingest(event3);

        vector<Detection> detections = engine.hunt(
            "TH-001",
            now - 3600,
            now
        );

        for (const auto& detection : detections) {
            cout << "\nDetection: " << detection.id << "\n";
            cout << "User: " << detection.user << "\n";
            cout << "Host: " << detection.host << "\n";
            cout << "Risk: " << detection.riskScore << "\n";
            cout << "Severity: "
                 << toString(detection.severity) << "\n";

            for (const auto& reason : detection.reasons) {
                cout << "  - " << reason << "\n";
            }

            Investigation& investigation =
                engine.createInvestigation(
                    detection.id,
                    "security_analyst"
                );

            investigation.transition(
                InvestigationState::Investigating,
                "Authentication events correlated."
            );

            cout << "Investigation: " << investigation.id << "\n";
            cout << "State: " << toString(investigation.state) << "\n";
        }

        engine.printReport();

        // Invalid transitions are rejected.
        Investigation invalid(
            "TEST-001",
            "DETECTION-001",
            "analyst"
        );

        try {
            invalid.transition(
                InvestigationState::Confirmed,
                "",
                "Confirmed malicious"
            );
        } catch (const exception& error) {
            cout << "\nExpected validation: "
                 << error.what() << "\n";
        }

    } catch (const exception& error) {
        cerr << "Threat hunting error: "
             << error.what() << "\n";

        return 1;
    }

    return 0;
}
