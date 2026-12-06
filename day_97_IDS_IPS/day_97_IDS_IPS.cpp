#include <algorithm>
#include <cmath>
#include <cstdint>
#include <deque>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

/*
 * C++17 Network IDS/IPS Governance and Detection Engine.
 *
 * Implements:
 * - Network sensor authorization
 * - Signature rule management
 * - Statistical anomaly detection
 * - Alert severity classification
 * - IPS blocking decisions
 * - Rule lifecycle management
 * - Merge-free, deterministic policy evaluation
 *
 * Standard library only.
 */

enum class Severity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
};

enum class Action {
    Log,
    Alert,
    Block
};

enum class Protocol {
    TCP,
    UDP,
    ICMP
};

enum class SensorStatus {
    Active,
    Disabled
};

std::string toString(Severity severity) {
    switch (severity) {
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
        case Severity::Critical: return "CRITICAL";
    }
    throw std::logic_error("Unknown severity");
}

std::string toString(Action action) {
    switch (action) {
        case Action::Log: return "LOG";
        case Action::Alert: return "ALERT";
        case Action::Block: return "BLOCK";
    }
    throw std::logic_error("Unknown action");
}

struct NetworkEvent {
    std::string sourceIP;
    std::string destinationIP;
    int sourcePort{};
    int destinationPort{};
    Protocol protocol{};
    std::string payload;
    std::uint64_t bytes{};
    std::string sensorID;
};

struct Sensor {
    std::string id;
    std::string name;
    std::string networkPrefix;
    SensorStatus status{SensorStatus::Active};
    std::uint64_t processed{};
};

struct DetectionRule {
    std::string id;
    std::string name;
    std::string pattern;
    Severity severity;
    Action action;
    bool enabled{true};
    std::regex compiled;
};

struct Alert {
    std::uint64_t id{};
    std::string sourceIP;
    std::string destinationIP;
    std::string ruleID;
    Severity severity;
    Action action;
    std::string description;
    bool blocked{};
};

bool validIPv4(const std::string& ip) {
    std::stringstream stream(ip);
    std::string part;
    int count = 0;

    while (std::getline(stream, part, '.')) {
        if (part.empty() || part.size() > 3) return false;

        if (!std::all_of(part.begin(), part.end(), ::isdigit)) {
            return false;
        }

        int value = std::stoi(part);

        if (value < 0 || value > 255) return false;
        if (part.size() > 1 && part[0] == '0') return false;

        count++;
    }

    return count == 4;
}

void validateEvent(const NetworkEvent& event) {
    if (!validIPv4(event.sourceIP) ||
        !validIPv4(event.destinationIP)) {
        throw std::invalid_argument("Invalid IPv4 address");
    }

    if (event.sourcePort < 0 || event.sourcePort > 65535 ||
        event.destinationPort < 0 || event.destinationPort > 65535) {
        throw std::invalid_argument("Invalid network port");
    }

    if (event.sensorID.empty()) {
        throw std::invalid_argument("Missing sensor identity");
    }

    if (event.payload.size() > 65536) {
        throw std::invalid_argument("Payload exceeds inspection limit");
    }
}

class SensorRegistry {
private:
    std::unordered_map<std::string, Sensor> sensors;

public:
    void registerSensor(const Sensor& sensor) {
        if (sensor.id.empty() || sensor.name.empty() ||
            sensor.networkPrefix.empty()) {
            throw std::invalid_argument("Incomplete sensor");
        }

        if (sensors.count(sensor.id)) {
            throw std::invalid_argument("Duplicate sensor");
        }

        sensors.emplace(sensor.id, sensor);
    }

    Sensor& authorize(const NetworkEvent& event) {
        auto it = sensors.find(event.sensorID);

        if (it == sensors.end() ||
            it->second.status != SensorStatus::Active) {
            throw std::runtime_error("Sensor unavailable");
        }

        // This demonstration uses an exact three-octet /24 network.
        const std::string& prefix = it->second.networkPrefix;

        if (event.sourceIP.compare(0, prefix.size(), prefix) != 0) {
            throw std::runtime_error("Unauthorized source network");
        }

        return it->second;
    }
};

class RuleManager {
private:
    std::map<std::string, DetectionRule> rules;

public:
    void add(
        const std::string& id,
        const std::string& name,
        const std::string& pattern,
        Severity severity,
        Action action
    ) {
        if (id.empty() || name.empty() || pattern.empty()) {
            throw std::invalid_argument("Rule fields cannot be empty");
        }

        if (pattern.size() > 500) {
            throw std::invalid_argument("Rule pattern too long");
        }

        if (rules.count(id)) {
            throw std::invalid_argument("Duplicate rule ID");
        }

        try {
            DetectionRule rule{
                id, name, pattern, severity, action, true,
                std::regex(pattern, std::regex::icase)
            };

            rules.emplace(id, std::move(rule));
        } catch (const std::regex_error&) {
            throw std::invalid_argument("Invalid detection expression");
        }
    }

    void setEnabled(const std::string& id, bool enabled) {
        auto it = rules.find(id);

        if (it == rules.end()) {
            throw std::out_of_range("Rule not found");
        }

        it->second.enabled = enabled;
    }

    void remove(const std::string& id) {
        if (rules.erase(id) == 0) {
            throw std::out_of_range("Rule not found");
        }
    }

    std::vector<const DetectionRule*> activeRules() const {
        std::vector<const DetectionRule*> result;

        for (const auto& entry : rules) {
            if (entry.second.enabled) {
                result.push_back(&entry.second);
            }
        }

        return result;
    }
};

class AnomalyDetector {
private:
    std::size_t windowSize;
    std::size_t minimumSamples;
    double threshold;

    std::unordered_map<std::string, std::deque<double>> history;

public:
    AnomalyDetector(
        std::size_t window = 50,
        std::size_t minimum = 10,
        double zThreshold = 3.0
    ) : windowSize(window),
        minimumSamples(minimum),
        threshold(zThreshold) {

        if (minimumSamples < 2 ||
            windowSize < minimumSamples ||
            threshold <= 0) {
            throw std::invalid_argument("Invalid anomaly configuration");
        }
    }

    std::optional<double> detect(const NetworkEvent& event) {
        const std::string key =
            event.sensorID + ":" + event.sourceIP;

        auto& samples = history[key];
        std::optional<double> score;

        if (samples.size() >= minimumSamples) {
            double mean = 0;

            for (double value : samples) {
                mean += value;
            }

            mean /= samples.size();

            double variance = 0;

            for (double value : samples) {
                variance += (value - mean) * (value - mean);
            }

            variance /= samples.size();

            const double deviation = std::sqrt(variance);

            if (deviation > 0) {
                score = (event.bytes - mean) / deviation;
            } else if (event.bytes > mean) {
                score = std::numeric_limits<double>::infinity();
            }
        }

        samples.push_back(static_cast<double>(event.bytes));

        if (samples.size() > windowSize) {
            samples.pop_front();
        }

        if (score && *score > threshold) {
            return score;
        }

        return std::nullopt;
    }
};

class IPSController {
private:
    std::set<std::string> blockedIPs;

public:
    bool apply(const Alert& alert) {
        if (alert.action != Action::Block) return false;

        blockedIPs.insert(alert.sourceIP);
        return true;
    }

    bool isBlocked(const std::string& ip) const {
        return blockedIPs.count(ip) > 0;
    }

    const std::set<std::string>& blocked() const {
        return blockedIPs;
    }
};

class NetworkSecurityEngine {
private:
    SensorRegistry sensors;
    RuleManager rules;
    AnomalyDetector anomalyDetector;
    IPSController ips;

    std::vector<Alert> alerts;
    std::uint64_t processedEvents{};
    std::uint64_t nextAlertID{1};

public:
    NetworkSecurityEngine() = default;

    RuleManager& ruleManager() {
        return rules;
    }

    SensorRegistry& sensorRegistry() {
        return sensors;
    }

    std::vector<Alert> process(const NetworkEvent& event) {
        validateEvent(event);

        if (ips.isBlocked(event.sourceIP)) {
            return {};
        }

        Sensor& sensor = sensors.authorize(event);
        sensor.processed++;
        processedEvents++;

        std::vector<Alert> generated;

        auto createAlert = [&](const std::string& ruleID,
                               Severity severity,
                               Action action,
                               const std::string& description) {
            Alert alert{
                nextAlertID++,
                event.sourceIP,
                event.destinationIP,
                ruleID,
                severity,
                action,
                description,
                false
            };

            alert.blocked = ips.apply(alert);
            alerts.push_back(alert);
            generated.push_back(alert);
        };

        for (const DetectionRule* rule : rules.activeRules()) {
            if (std::regex_search(event.payload, rule->compiled)) {
                createAlert(
                    rule->id,
                    rule->severity,
                    rule->action,
                    "Signature matched: " + rule->name
                );
            }
        }

        auto score = anomalyDetector.detect(event);

        if (score) {
            std::ostringstream description;
            description << std::fixed << std::setprecision(2)
                        << "Traffic anomaly, z-score=" << *score;

            createAlert(
                "ANOMALY-001",
                Severity::High,
                Action::Alert,
                description.str()
            );
        }

        return generated;
    }

    void report() const {
        std::map<std::string, int> severityCounts;

        for (const auto& alert : alerts) {
            severityCounts[toString(alert.severity)]++;
        }

        std::cout << "\nNETWORK SECURITY REPORT\n";
        std::cout << "Events processed: " << processedEvents << '\n';
        std::cout << "Total alerts: " << alerts.size() << '\n';

        std::cout << "\nSeverity distribution:\n";

        for (const auto& entry : severityCounts) {
            std::cout << entry.first << ": "
                      << entry.second << '\n';
        }

        std::cout << "\nBlocked addresses:\n";

        for (const auto& ip : ips.blocked()) {
            std::cout << ip << '\n';
        }
    }

    const std::vector<Alert>& getAlerts() const {
        return alerts;
    }
};

int main() {
    try {
        NetworkSecurityEngine engine;

        engine.sensorRegistry().registerSensor({
            "sensor-001",
            "Corporate Network Sensor",
            "10.0.0.",
            SensorStatus::Active,
            0
        });

        engine.ruleManager().add(
            "SIG-001",
            "SQL Injection",
            R"(union\s+select|or\s+1\s*=\s*1)",
            Severity::Critical,
            Action::Block
        );

        engine.ruleManager().add(
            "SIG-002",
            "Directory Traversal",
            R"(\.\./)",
            Severity::High,
            Action::Alert
        );

        engine.ruleManager().add(
            "SIG-003",
            "Command Injection",
            R"(;\s*(cat|wget|curl))",
            Severity::High,
            Action::Alert
        );

        for (std::uint64_t bytes : {
            500, 510, 495, 505, 515,
            490, 520, 500, 510, 505
        }) {
            engine.process({
                "10.0.0.10",
                "10.0.0.20",
                51000,
                443,
                Protocol::TCP,
                "GET /health HTTP/1.1",
                bytes,
                "sensor-001"
            });
        }

        auto findings = engine.process({
            "10.0.0.25",
            "10.0.0.20",
            52000,
            443,
            Protocol::TCP,
            "' OR 1=1 UNION SELECT password",
            800,
            "sensor-001"
        });

        for (const auto& alert : findings) {
            std::cout << "ALERT " << alert.id
                      << " | " << toString(alert.severity)
                      << " | " << alert.description
                      << " | action=" << toString(alert.action)
                      << " | blocked=" << std::boolalpha
                      << alert.blocked << '\n';
        }

        // Rule lifecycle: disable and remove.
        engine.ruleManager().setEnabled("SIG-003", false);

        // A blocked source cannot submit another event.
        try {
            engine.process({
                "10.0.0.25",
                "10.0.0.20",
                52000,
                443,
                Protocol::TCP,
                "normal request",
                100,
                "sensor-001"
            });

            throw std::logic_error("Blocked traffic was accepted");
        } catch (const std::runtime_error&) {
            std::cout << "Blocked-source validation passed.\n";
        }

        // Invalid event validation.
        try {
            engine.process({
                "999.0.0.1",
                "10.0.0.20",
                1000,
                443,
                Protocol::TCP,
                "",
                100,
                "sensor-001"
            });

            throw std::logic_error("Invalid event was accepted");
        } catch (const std::invalid_argument&) {
            std::cout << "Invalid-address validation passed.\n";
        }

        engine.report();

    } catch (const std::exception& error) {
        std::cerr << "Security engine failure: "
                  << error.what() << '\n';
        return 1;
    }

    return 0;
}
