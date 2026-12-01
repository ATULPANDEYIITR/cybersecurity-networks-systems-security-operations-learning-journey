#include <algorithm>
#include <cmath>
#include <ctime>
#include <deque>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

using namespace std;

// ============================================================
// 1. DOMAIN MODEL
// ============================================================

enum class Severity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

enum class DetectionType {
    SIGNATURE,
    THRESHOLD,
    BEHAVIORAL
};

string toString(Severity severity) {
    switch (severity) {
        case Severity::LOW: return "LOW";
        case Severity::MEDIUM: return "MEDIUM";
        case Severity::HIGH: return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }

    throw invalid_argument("Unknown severity");
}

struct SecurityEvent {
    string id;
    long long timestamp;
    string user;
    string sourceIP;
    string eventType;

    map<string, double> numericFeatures;
    map<string, bool> booleanFeatures;
};

struct DetectionRule {
    string id;
    string name;
    DetectionType type;
    Severity severity;
    double confidence;
    bool enabled;
};

struct Detection {
    string eventId;
    string ruleId;
    Severity severity;
    DetectionType type;
    double confidence;
    string reason;
};

struct Metrics {
    int tp = 0;
    int fp = 0;
    int fn = 0;
    int tn = 0;

    double precision() const {
        int denominator = tp + fp;
        return denominator ? static_cast<double>(tp) / denominator : 0;
    }

    double recall() const {
        int denominator = tp + fn;
        return denominator ? static_cast<double>(tp) / denominator : 0;
    }

    double f1() const {
        double p = precision();
        double r = recall();

        return p + r == 0 ? 0 : 2 * p * r / (p + r);
    }

    double falsePositiveRate() const {
        int denominator = fp + tn;

        return denominator
            ? static_cast<double>(fp) / denominator
            : 0;
    }
};

// ============================================================
// 2. INPUT VALIDATION
// ============================================================

void validateEvent(const SecurityEvent& event) {
    if (event.id.empty()) {
        throw invalid_argument("Empty event ID");
    }

    if (event.user.empty() || event.sourceIP.empty()) {
        throw invalid_argument("Missing identity or source IP");
    }

    if (event.eventType.empty()) {
        throw invalid_argument("Missing event type");
    }

    for (const auto& feature : event.numericFeatures) {
        if (!isfinite(feature.second) || feature.second < 0) {
            throw invalid_argument(
                "Invalid numeric feature: " + feature.first
            );
        }
    }
}

double getNumeric(
    const SecurityEvent& event,
    const string& key,
    double fallback = 0
) {
    auto it = event.numericFeatures.find(key);

    return it == event.numericFeatures.end()
        ? fallback
        : it->second;
}

bool getBoolean(
    const SecurityEvent& event,
    const string& key
) {
    auto it = event.booleanFeatures.find(key);

    return it != event.booleanFeatures.end() && it->second;
}

// ============================================================
// 3. BEHAVIORAL BASELINE
// ============================================================

class BehavioralBaseline {
private:
    struct Profile {
        double mean;
        double standardDeviation;
        size_t observations;
    };

    map<pair<string, string>, Profile> profiles;

public:
    void train(
        const string& user,
        const string& eventType,
        const vector<double>& observations
    ) {
        if (observations.size() < 2) {
            throw invalid_argument(
                "At least two observations are required"
            );
        }

        for (double value : observations) {
            if (!isfinite(value) || value < 0) {
                throw invalid_argument("Invalid baseline value");
            }
        }

        double mean = 0;

        for (double value : observations) {
            mean += value;
        }

        mean /= observations.size();

        double variance = 0;

        for (double value : observations) {
            variance += pow(value - mean, 2);
        }

        variance /= observations.size() - 1;

        profiles[{user, eventType}] = {
            mean,
            sqrt(variance),
            observations.size()
        };
    }

    pair<bool, double> evaluate(
        const SecurityEvent& event,
        double threshold
    ) const {
        auto it = profiles.find({
            event.user,
            event.eventType
        });

        if (it == profiles.end()) {
            return {false, 0};
        }

        double value = getNumeric(event, "bytes_out");
        const Profile& profile = it->second;

        double score;

        if (profile.standardDeviation == 0) {
            score = value == profile.mean
                ? 0
                : (value > profile.mean ? INFINITY : -INFINITY);
        } else {
            score = (
                value - profile.mean
            ) / profile.standardDeviation;
        }

        return {score >= threshold, score};
    }
};

// ============================================================
// 4. SLIDING-WINDOW DETECTOR
// ============================================================

class AuthenticationDetector {
private:
    int threshold;
    long long windowSeconds;

    unordered_map<string, deque<long long>> failures;

public:
    AuthenticationDetector(
        int threshold = 5,
        long long windowSeconds = 300
    ) : threshold(threshold),
        windowSeconds(windowSeconds) {

        if (threshold < 1 || windowSeconds <= 0) {
            throw invalid_argument("Invalid window configuration");
        }
    }

    pair<bool, size_t> evaluate(const SecurityEvent& event) {
        if (event.eventType != "authentication_failure") {
            return {false, 0};
        }

        auto& queue = failures[event.sourceIP];

        long long cutoff = event.timestamp - windowSeconds;

        while (!queue.empty() && queue.front() < cutoff) {
            queue.pop_front();
        }

        queue.push_back(event.timestamp);

        return {
            static_cast<int>(queue.size()) >= threshold,
            queue.size()
        };
    }
};

// ============================================================
// 5. ALERT DEDUPLICATION
// ============================================================

class AlertDeduplicator {
private:
    long long cooldownSeconds;

    map<pair<string, string>, long long> lastAlert;

public:
    explicit AlertDeduplicator(long long cooldown = 600)
        : cooldownSeconds(cooldown) {

        if (cooldown < 0) {
            throw invalid_argument("Negative cooldown");
        }
    }

    bool allow(
        const SecurityEvent& event,
        const string& ruleId
    ) {
        auto key = make_pair(event.user, ruleId);

        auto it = lastAlert.find(key);

        if (it != lastAlert.end()) {
            if (
                event.timestamp >= it->second &&
                event.timestamp - it->second < cooldownSeconds
            ) {
                return false;
            }
        }

        lastAlert[key] = event.timestamp;
        return true;
    }
};

// ============================================================
// 6. DETECTION ENGINE
// ============================================================

class DetectionEngine {
private:
    map<string, DetectionRule> rules;

    BehavioralBaseline baseline;
    AuthenticationDetector authentication;
    AlertDeduplicator deduplicator;

    vector<Detection> detections;
    set<string> processedEvents;

    void createDetection(
        const SecurityEvent& event,
        const DetectionRule& rule,
        const string& reason,
        double confidence
    ) {
        if (!deduplicator.allow(event, rule.id)) {
            return;
        }

        if (
            confidence < 0 ||
            confidence > 1 ||
            !isfinite(confidence)
        ) {
            throw invalid_argument("Invalid detection confidence");
        }

        detections.push_back({
            event.id,
            rule.id,
            rule.severity,
            rule.type,
            confidence,
            reason
        });
    }

public:
    DetectionEngine() = default;

    void addRule(const DetectionRule& rule) {
        if (
            rule.id.empty() ||
            rule.name.empty() ||
            rule.confidence < 0 ||
            rule.confidence > 1
        ) {
            throw invalid_argument("Invalid detection rule");
        }

        if (rules.count(rule.id)) {
            throw invalid_argument("Duplicate detection rule");
        }

        rules.emplace(rule.id, rule);
    }

    void addBehaviorProfile(
        const string& user,
        const string& eventType,
        const vector<double>& observations
    ) {
        baseline.train(user, eventType, observations);
    }

    void process(const SecurityEvent& event) {
        validateEvent(event);

        if (!processedEvents.insert(event.id).second) {
            throw invalid_argument("Duplicate event ID");
        }

        // Evaluate registered signature and contextual rules.
        for (const auto& entry : rules) {
            const DetectionRule& rule = entry.second;

            if (!rule.enabled) {
                continue;
            }

            bool matched = false;

            if (
                rule.id == "PRIV-001" &&
                event.eventType == "privileged_access"
            ) {
                matched = !getBoolean(event, "managed_device");
            }

            if (
                rule.id == "MALWARE-001" &&
                event.eventType == "file_execution"
            ) {
                matched = getBoolean(event, "malicious_hash");
            }

            if (matched) {
                createDetection(
                    event,
                    rule,
                    "Matched rule: " + rule.name,
                    rule.confidence
                );
            }
        }

        // Evaluate authentication activity in a time window.
        auto burst = authentication.evaluate(event);

        if (burst.first) {
            DetectionRule rule {
                "AUTH-BURST-001",
                "Authentication failure burst",
                DetectionType::THRESHOLD,
                Severity::HIGH,
                0.95,
                true
            };

            createDetection(
                event,
                rule,
                to_string(burst.second) +
                    " failures within five minutes",
                0.95
            );
        }

        // Evaluate deviations from user-specific behavior.
        if (event.eventType == "data_transfer") {
            auto result = baseline.evaluate(event, 2.5);

            if (result.first) {
                double confidence = min(
                    0.99,
                    0.70 + max(0.0, result.second) * 0.05
                );

                DetectionRule rule {
                    "BEHAVIOR-EXFIL-001",
                    "Unusual outbound transfer",
                    DetectionType::BEHAVIORAL,
                    Severity::CRITICAL,
                    confidence,
                    true
                };

                createDetection(
                    event,
                    rule,
                    "Behavioral z-score: " +
                        to_string(result.second),
                    confidence
                );
            }
        }
    }

    const vector<Detection>& getDetections() const {
        return detections;
    }

    size_t getDetectionCount() const {
        return detections.size();
    }
};

// ============================================================
// 7. EVALUATION ENGINE
// ============================================================

Metrics evaluate(
    const vector<SecurityEvent>& events,
    const vector<Detection>& detections,
    const set<string>& maliciousIds
) {
    set<string> eventIds;
    set<string> predicted;

    for (const auto& event : events) {
        eventIds.insert(event.id);
    }

    for (const auto& id : maliciousIds) {
        if (!eventIds.count(id)) {
            throw invalid_argument(
                "Unknown ground-truth event: " + id
            );
        }
    }

    for (const auto& detection : detections) {
        predicted.insert(detection.eventId);
    }

    Metrics metrics;

    for (const auto& id : eventIds) {
        bool actual = maliciousIds.count(id);
        bool detected = predicted.count(id);

        if (actual && detected) {
            ++metrics.tp;
        } else if (!actual && detected) {
            ++metrics.fp;
        } else if (actual && !detected) {
            ++metrics.fn;
        } else {
            ++metrics.tn;
        }
    }

    return metrics;
}

// ============================================================
// 8. THRESHOLD CALIBRATION
// ============================================================

struct CalibrationResult {
    double threshold;
    Metrics metrics;
};

vector<CalibrationResult> calibrate(
    const vector<double>& values,
    const vector<bool>& labels,
    const vector<double>& thresholds
) {
    if (
        values.empty() ||
        values.size() != labels.size() ||
        thresholds.empty()
    ) {
        throw invalid_argument("Invalid calibration dataset");
    }

    for (double value : values) {
        if (!isfinite(value)) {
            throw invalid_argument("Non-finite observation");
        }
    }

    vector<CalibrationResult> results;

    for (double threshold : thresholds) {
        Metrics metrics;

        for (size_t i = 0; i < values.size(); ++i) {
            bool predicted = values[i] >= threshold;
            bool actual = labels[i];

            if (predicted && actual) ++metrics.tp;
            else if (predicted && !actual) ++metrics.fp;
            else if (!predicted && actual) ++metrics.fn;
            else ++metrics.tn;
        }

        results.push_back({threshold, metrics});
    }

    return results;
}

// ============================================================
// 9. SAMPLE DATA
// ============================================================

vector<SecurityEvent> createEvents() {
    vector<SecurityEvent> events;

    const long long base = 1796112000LL;

    auto add = [&](string id,
                   int minute,
                   string user,
                   string ip,
                   string type,
                   map<string, double> numeric,
                   map<string, bool> boolean) {

        events.push_back({
            id,
            base + minute * 60,
            user,
            ip,
            type,
            move(numeric),
            move(boolean)
        });
    };

    add(
        "EVT-001", 0, "admin01", "10.0.0.5",
        "privileged_access", {}, {{"managed_device", true}}
    );

    add(
        "EVT-002", 1, "admin02", "10.0.0.9",
        "privileged_access", {}, {{"managed_device", false}}
    );

    add(
        "EVT-003", 2, "analyst01", "10.0.0.12",
        "data_transfer", {{"bytes_out", 108}}, {}
    );

    add(
        "EVT-004", 3, "analyst01", "10.0.0.12",
        "data_transfer", {{"bytes_out", 500}}, {}
    );

    add(
        "EVT-005", 4, "user01", "192.0.2.10",
        "authentication_success", {}, {}
    );

    add(
        "EVT-006", 5, "user02", "198.51.100.20",
        "file_execution", {}, {{"malicious_hash", true}}
    );

    add(
        "EVT-007", 6, "user03", "203.0.113.10",
        "file_execution", {}, {{"malicious_hash", false}}
    );

    for (int i = 0; i < 8; ++i) {
        add(
            "EVT-" + to_string(i + 8),
            10 + i,
            "unknown_user",
            "203.0.113.55",
            "authentication_failure",
            {},
            {}
        );
    }

    add(
        "EVT-016", 25, "user04", "192.0.2.50",
        "authentication_success", {}, {}
    );

    return events;
}

// ============================================================
// 10. REPORTING AND TESTS
// ============================================================

void runTests() {
    Metrics metrics {8, 2, 2, 18};

    if (abs(metrics.precision() - 0.8) > 0.0001) {
        throw runtime_error("Precision test failed");
    }

    if (abs(metrics.recall() - 0.8) > 0.0001) {
        throw runtime_error("Recall test failed");
    }

    if (abs(metrics.f1() - 0.8) > 0.0001) {
        throw runtime_error("F1 test failed");
    }

    BehavioralBaseline baseline;

    baseline.train(
        "test_user",
        "data_transfer",
        {10, 11, 9, 10, 12, 8}
    );

    SecurityEvent event {
        "TEST-001",
        1000,
        "test_user",
        "10.0.0.1",
        "data_transfer",
        {{"bytes_out", 100}},
        {}
    };

    auto result = baseline.evaluate(event, 2.0);

    if (!result.first) {
        throw runtime_error("Behavioral detection test failed");
    }

    cout << "All C++ detection tests passed.\n";
}

int main() {
    try {
        runTests();

        DetectionEngine engine;

        engine.addRule({
            "PRIV-001",
            "Unmanaged privileged access",
            DetectionType::SIGNATURE,
            Severity::HIGH,
            0.98,
            true
        });

        engine.addRule({
            "MALWARE-001",
            "Known malicious file execution",
            DetectionType::SIGNATURE,
            Severity::CRITICAL,
            0.999,
            true
        });

        engine.addBehaviorProfile(
            "analyst01",
            "data_transfer",
            {100, 110, 95, 105, 115, 100, 108, 98, 102, 112}
        );

        vector<SecurityEvent> events = createEvents();

        for (const auto& event : events) {
            engine.process(event);
        }

        set<string> maliciousIds {
            "EVT-002",
            "EVT-004",
            "EVT-006",
            "EVT-012"
        };

        Metrics metrics = evaluate(
            events,
            engine.getDetections(),
            maliciousIds
        );

        cout << "\nDETECTION ENGINE REPORT\n";
        cout << "====================================\n";

        for (const auto& detection : engine.getDetections()) {
            cout
                << detection.eventId << " | "
                << detection.ruleId << " | "
                << toString(detection.severity) << " | "
                << detection.confidence << " | "
                << detection.reason << "\n";
        }

        cout << fixed << setprecision(4);

        cout << "\nPERFORMANCE METRICS\n";
        cout << "True positives: " << metrics.tp << "\n";
        cout << "False positives: " << metrics.fp << "\n";
        cout << "False negatives: " << metrics.fn << "\n";
        cout << "True negatives: " << metrics.tn << "\n";

        cout << "Precision: " << metrics.precision() << "\n";
        cout << "Recall: " << metrics.recall() << "\n";
        cout << "F1-score: " << metrics.f1() << "\n";
        cout << "False positive rate: "
             << metrics.falsePositiveRate() << "\n";

        auto calibration = calibrate(
            {1, 2, 3, 4, 5, 6, 7, 8},
            {false, false, false, true, false, true, true, true},
            {3, 4, 5, 6}
        );

        cout << "\nTHRESHOLD CALIBRATION\n";

        for (const auto& result : calibration) {
            cout
                << "Threshold: " << result.threshold
                << " | Precision: " << result.metrics.precision()
                << " | Recall: " << result.metrics.recall()
                << " | F1: " << result.metrics.f1()
                << "\n";
        }

        cout << "\nTotal detections: "
             << engine.getDetectionCount() << "\n";

    } catch (const exception& error) {
        cerr << "Detection engine error: "
             << error.what() << "\n";

        return 1;
    }

    return 0;
}
