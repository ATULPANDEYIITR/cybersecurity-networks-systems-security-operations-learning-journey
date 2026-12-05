#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace std;

enum class Protocol {
    TCP,
    UDP,
    ICMP,
    DNS,
    HTTP,
    HTTPS,
    SSH,
    OTHER
};

enum class Severity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

enum class DetectionType {
    PORT_SCAN,
    HOST_SCAN,
    BEACONING,
    DNS_ANOMALY,
    UNUSUAL_PROTOCOL,
    SUSPICIOUS_CONNECTION
};

string toString(Protocol value) {
    switch (value) {
        case Protocol::TCP: return "TCP";
        case Protocol::UDP: return "UDP";
        case Protocol::ICMP: return "ICMP";
        case Protocol::DNS: return "DNS";
        case Protocol::HTTP: return "HTTP";
        case Protocol::HTTPS: return "HTTPS";
        case Protocol::SSH: return "SSH";
        default: return "OTHER";
    }
}

string toString(Severity value) {
    switch (value) {
        case Severity::LOW: return "LOW";
        case Severity::MEDIUM: return "MEDIUM";
        case Severity::HIGH: return "HIGH";
        default: return "CRITICAL";
    }
}

string toString(DetectionType value) {
    switch (value) {
        case DetectionType::PORT_SCAN: return "PORT_SCAN";
        case DetectionType::HOST_SCAN: return "HOST_SCAN";
        case DetectionType::BEACONING: return "BEACONING";
        case DetectionType::DNS_ANOMALY: return "DNS_ANOMALY";
        case DetectionType::UNUSUAL_PROTOCOL: return "UNUSUAL_PROTOCOL";
        default: return "SUSPICIOUS_CONNECTION";
    }
}

struct NetworkEvent {
    long long timestamp;
    string sourceIP;
    string destinationIP;
    int sourcePort;
    int destinationPort;
    Protocol protocol;
    uint64_t bytesSent = 0;
    uint64_t bytesReceived = 0;
    string dnsQuery;
    bool allowed = true;

    void validate() const {
        if (sourceIP.empty() || destinationIP.empty()) {
            throw invalid_argument("IP addresses cannot be empty.");
        }

        if (sourcePort < 1 || sourcePort > 65535 ||
            destinationPort < 1 || destinationPort > 65535) {
            throw invalid_argument("Port outside valid range.");
        }

        if (timestamp < 0) {
            throw invalid_argument("Negative timestamp.");
        }

        if (dnsQuery.size() > 253) {
            throw invalid_argument("DNS query exceeds maximum length.");
        }
    }
};

struct DetectionAlert {
    DetectionType type;
    Severity severity;
    string sourceIP;
    string destinationIP;
    string description;
    long long timestamp;
    map<string, string> evidence;
};

struct GovernancePolicy {
    size_t portScanThreshold = 10;
    size_t hostScanThreshold = 10;
    long long scanWindowSeconds = 60;
    size_t beaconMinimum = 5;
    double beaconTolerance = 0.20;
    size_t dnsMaximumLength = 70;
    double dnsEntropyThreshold = 3.5;

    set<int> suspiciousPorts = {
        4444, 5555, 6667, 31337, 12345
    };

    set<Protocol> allowedProtocols = {
        Protocol::TCP,
        Protocol::UDP,
        Protocol::ICMP,
        Protocol::DNS,
        Protocol::HTTP,
        Protocol::HTTPS,
        Protocol::SSH
    };
};

class NetworkDetectionEngine {
private:
    GovernancePolicy policy;
    vector<NetworkEvent> events;
    vector<DetectionAlert> alerts;

    using ConnectionKey = tuple<string, string, int>;

    map<ConnectionKey, vector<long long>> connectionHistory;

    set<string> emittedAlerts;

    string alertKey(
        DetectionType type,
        const string& source,
        const string& description
    ) const {
        return toString(type) + "|" + source + "|" + description;
    }

    void emit(
        DetectionType type,
        Severity severity,
        const NetworkEvent& event,
        const string& description,
        map<string, string> evidence
    ) {
        string key = alertKey(type, event.sourceIP, description);

        if (!emittedAlerts.insert(key).second) {
            return;
        }

        alerts.push_back({
            type,
            severity,
            event.sourceIP,
            event.destinationIP,
            description,
            event.timestamp,
            move(evidence)
        });
    }

    static double entropy(const string& value) {
        if (value.empty()) return 0.0;

        map<char, size_t> frequencies;

        for (char character : value) {
            ++frequencies[static_cast<char>(
                tolower(static_cast<unsigned char>(character))
            )];
        }

        double result = 0.0;

        for (const auto& entry : frequencies) {
            double probability =
                static_cast<double>(entry.second) / value.size();

            result -= probability * log2(probability);
        }

        return result;
    }

    void detectScanning(const NetworkEvent& event) {
        set<int> ports;
        set<string> hosts;

        long long cutoff =
            event.timestamp - policy.scanWindowSeconds;

        for (const auto& previous : events) {
            if (previous.sourceIP != event.sourceIP ||
                previous.timestamp < cutoff) {
                continue;
            }

            ports.insert(previous.destinationPort);
            hosts.insert(previous.destinationIP);
        }

        if (ports.size() >= policy.portScanThreshold) {
            emit(
                DetectionType::PORT_SCAN,
                Severity::HIGH,
                event,
                "Multiple destination ports contacted.",
                {
                    {"unique_ports", to_string(ports.size())}
                }
            );
        }

        if (hosts.size() >= policy.hostScanThreshold) {
            emit(
                DetectionType::HOST_SCAN,
                Severity::HIGH,
                event,
                "Multiple destination hosts contacted.",
                {
                    {"unique_hosts", to_string(hosts.size())}
                }
            );
        }
    }

    void detectBeaconing(const NetworkEvent& event) {
        ConnectionKey key = {
            event.sourceIP,
            event.destinationIP,
            event.destinationPort
        };

        auto& times = connectionHistory[key];
        times.push_back(event.timestamp);

        if (times.size() < policy.beaconMinimum) {
            return;
        }

        vector<double> intervals;

        for (size_t i = 1; i < times.size(); ++i) {
            double interval = static_cast<double>(
                times[i] - times[i - 1]
            );

            if (interval <= 0) return;

            intervals.push_back(interval);
        }

        double average = 0.0;

        for (double value : intervals) {
            average += value;
        }

        average /= intervals.size();

        double variance = 0.0;

        for (double value : intervals) {
            variance += pow(value - average, 2);
        }

        variance /= intervals.size();

        double coefficient = sqrt(variance) / average;

        if (coefficient <= policy.beaconTolerance) {
            emit(
                DetectionType::BEACONING,
                Severity::HIGH,
                event,
                "Regular periodic connection pattern.",
                {
                    {"average_interval_seconds", to_string(average)},
                    {"coefficient_of_variation", to_string(coefficient)}
                }
            );
        }
    }

    void detectDNS(const NetworkEvent& event) {
        if (event.dnsQuery.empty()) return;

        string query = event.dnsQuery;

        transform(
            query.begin(),
            query.end(),
            query.begin(),
            [](unsigned char c) {
                return static_cast<char>(tolower(c));
            }
        );

        if (query.back() == '.') query.pop_back();

        bool malformed = query.empty() || query.size() > 253;

        size_t start = 0;
        vector<string> labels;

        while (!malformed && start <= query.size()) {
            size_t end = query.find('.', start);

            string label = query.substr(
                start,
                end == string::npos
                    ? string::npos
                    : end - start
            );

            if (label.empty() || label.size() > 63 ||
                label.front() == '-' || label.back() == '-') {
                malformed = true;
                break;
            }

            for (unsigned char c : label) {
                if (!isalnum(c) && c != '-') {
                    malformed = true;
                    break;
                }
            }

            labels.push_back(label);

            if (end == string::npos) break;

            start = end + 1;
        }

        if (malformed) {
            emit(
                DetectionType::DNS_ANOMALY,
                Severity::MEDIUM,
                event,
                "Malformed DNS query.",
                {{"query", query}}
            );
            return;
        }

        double score = entropy(labels.front());

        if (query.size() > policy.dnsMaximumLength ||
            labels.front().size() > 45 ||
            score >= policy.dnsEntropyThreshold) {
            emit(
                DetectionType::DNS_ANOMALY,
                Severity::HIGH,
                event,
                "Suspicious DNS query characteristics.",
                {
                    {"query", query},
                    {"entropy", to_string(score)}
                }
            );
        }
    }

    void detectProtocol(const NetworkEvent& event) {
        if (!policy.allowedProtocols.count(event.protocol)) {
            emit(
                DetectionType::UNUSUAL_PROTOCOL,
                Severity::MEDIUM,
                event,
                "Protocol is outside the configured allowlist.",
                {{"protocol", toString(event.protocol)}}
            );
        }
    }

    void detectConnection(const NetworkEvent& event) {
        if (policy.suspiciousPorts.count(event.destinationPort)) {
            emit(
                DetectionType::SUSPICIOUS_CONNECTION,
                Severity::HIGH,
                event,
                "Connection targets a suspicious destination port.",
                {
                    {"destination_port",
                     to_string(event.destinationPort)}
                }
            );
        }

        if (!event.allowed) {
            emit(
                DetectionType::SUSPICIOUS_CONNECTION,
                Severity::MEDIUM,
                event,
                "Connection denied by network policy.",
                {{"destination", event.destinationIP}}
            );
        }
    }

public:
    explicit NetworkDetectionEngine(
        GovernancePolicy configuration = {}
    ) : policy(move(configuration)) {
        if (policy.portScanThreshold < 2 ||
            policy.hostScanThreshold < 2 ||
            policy.beaconMinimum < 3 ||
            policy.scanWindowSeconds <= 0) {
            throw invalid_argument("Invalid governance policy.");
        }
    }

    void process(const NetworkEvent& event) {
        event.validate();

        // Events must be submitted in chronological order.
        if (!events.empty() &&
            event.timestamp < events.back().timestamp) {
            throw invalid_argument(
                "Out-of-order event. Sort input before processing."
            );
        }

        events.push_back(event);

        detectScanning(event);
        detectBeaconing(event);
        detectDNS(event);
        detectProtocol(event);
        detectConnection(event);
    }

    void processBatch(vector<NetworkEvent> batch) {
        stable_sort(
            batch.begin(),
            batch.end(),
            [](const NetworkEvent& a, const NetworkEvent& b) {
                return a.timestamp < b.timestamp;
            }
        );

        for (const auto& event : batch) {
            process(event);
        }
    }

    const vector<DetectionAlert>& getAlerts() const {
        return alerts;
    }

    void printReport() const {
        map<DetectionType, size_t> counts;

        for (const auto& alert : alerts) {
            ++counts[alert.type];
        }

        cout << "\nNETWORK DETECTION REPORT\n";
        cout << "========================\n";
        cout << "Events processed: " << events.size() << '\n';
        cout << "Alerts generated: " << alerts.size() << '\n';

        for (const auto& entry : counts) {
            cout << toString(entry.first)
                 << ": " << entry.second << '\n';
        }

        cout << "\nDETECTION DETAILS\n";

        for (const auto& alert : alerts) {
            cout << "\n[" << toString(alert.severity) << "] "
                 << toString(alert.type) << '\n';

            cout << "Source: " << alert.sourceIP << '\n';
            cout << "Destination: " << alert.destinationIP << '\n';
            cout << "Description: " << alert.description << '\n';

            for (const auto& evidence : alert.evidence) {
                cout << evidence.first << ": "
                     << evidence.second << '\n';
            }
        }
    }
};

vector<NetworkEvent> createDemoEvents() {
    vector<NetworkEvent> events;
    const long long base = 100000;

    for (int i = 0; i < 12; ++i) {
        events.push_back({
            base + i * 2,
            "192.0.2.10",
            "198.51.100.20",
            40000 + i,
            1000 + i,
            Protocol::TCP
        });
    }

    for (int i = 0; i < 7; ++i) {
        events.push_back({
            base + 120 + i * 30,
            "192.0.2.30",
            "203.0.113.50",
            45000,
            443,
            Protocol::HTTPS
        });
    }

    NetworkEvent dns{
        base + 360,
        "192.0.2.40",
        "198.51.100.53",
        53000,
        53,
        Protocol::DNS
    };

    dns.dnsQuery = "a8x9k2m4p7q1v6z3b5n8.example.com";
    events.push_back(dns);

    events.push_back({
        base + 420,
        "192.0.2.50",
        "203.0.113.90",
        42000,
        4444,
        Protocol::OTHER
    });

    events.push_back({
        base + 480,
        "192.0.2.60",
        "203.0.113.10",
        51000,
        443,
        Protocol::HTTPS
    });

    return events;
}

void runTests() {
    GovernancePolicy policy;
    policy.portScanThreshold = 3;
    policy.hostScanThreshold = 3;

    NetworkDetectionEngine engine(policy);

    for (int i = 0; i < 3; ++i) {
        engine.process({
            1000 + i,
            "192.0.2.80",
            "198.51.100.1",
            40000 + i,
            1000 + i,
            Protocol::TCP
        });
    }

    bool detected = false;

    for (const auto& alert : engine.getAlerts()) {
        if (alert.type == DetectionType::PORT_SCAN) {
            detected = true;
        }
    }

    if (!detected) {
        throw runtime_error("Port scan test failed.");
    }

    bool invalidRejected = false;

    try {
        engine.process({
            2000,
            "192.0.2.1",
            "198.51.100.1",
            0,
            443,
            Protocol::TCP
        });
    } catch (const invalid_argument&) {
        invalidRejected = true;
    }

    if (!invalidRejected) {
        throw runtime_error("Validation test failed.");
    }

    cout << "C++ tests passed.\n";
}

int main() {
    try {
        NetworkDetectionEngine engine;
        engine.processBatch(createDemoEvents());
        engine.printReport();

        runTests();

        return 0;
    } catch (const exception& error) {
        cerr << "Execution error: " << error.what() << '\n';
        return 1;
    }
}
