#include <algorithm>
#include <array>
#include <cstdint>
#include <deque>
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

enum class Protocol {
    TCP,
    UDP,
    ICMP
};

enum class EventType {
    CONNECTION,
    DNS,
    HTTP,
    TLS,
    FILE,
    PROTOCOL
};

enum class Severity {
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

string toString(Severity severity) {
    switch (severity) {
        case Severity::INFO: return "INFO";
        case Severity::LOW: return "LOW";
        case Severity::MEDIUM: return "MEDIUM";
        case Severity::HIGH: return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}

string toString(EventType type) {
    switch (type) {
        case EventType::CONNECTION: return "CONNECTION";
        case EventType::DNS: return "DNS";
        case EventType::HTTP: return "HTTP";
        case EventType::TLS: return "TLS";
        case EventType::FILE: return "FILE";
        case EventType::PROTOCOL: return "PROTOCOL";
    }
    return "UNKNOWN";
}

struct Event {
    string id;
    long long timestamp;
    EventType type;
    string sourceIP;
    string destinationIP;
    Protocol protocol;
    int sourcePort;
    int destinationPort;
    uint64_t bytesSent;
    uint64_t bytesReceived;
    map<string, string> metadata;
};

struct Alert {
    int id;
    Severity severity;
    string category;
    string sourceIP;
    string destinationIP;
    string description;
    map<string, string> evidence;
};

struct Statistics {
    uint64_t processed = 0;
    uint64_t duplicates = 0;
    uint64_t invalid = 0;
    uint64_t alerts = 0;
};

class ValidationError : public runtime_error {
public:
    explicit ValidationError(const string& message)
        : runtime_error(message) {}
};

class ThreatIntelligence {
private:
    unordered_set<string> maliciousIPs{
        "198.51.100.66",
        "203.0.113.99"
    };

    unordered_set<string> suspiciousDomains{
        "malware.example",
        "command-control.example"
    };

    unordered_set<string> suspiciousHashes{
        string(64, 'a'),
        string(64, 'b')
    };

public:
    bool checkIP(const string& ip) const {
        return maliciousIPs.count(ip) > 0;
    }

    bool checkDomain(const string& domain) const {
        return suspiciousDomains.count(domain) > 0;
    }

    bool checkHash(const string& hash) const {
        return suspiciousHashes.count(hash) > 0;
    }
};

class NetworkSecurityMonitor {
private:
    int connectionThreshold;
    int dnsThreshold;
    long long windowSeconds;

    ThreatIntelligence intelligence;

    unordered_set<string> seenEvents;

    unordered_map<string, deque<long long>> connections;
    unordered_map<string, deque<long long>> dnsQueries;

    unordered_map<string, uint64_t> protocolCounts;
    unordered_map<string, uint64_t> destinationCounts;

    vector<Alert> alerts;
    Statistics statistics;

    int alertCounter = 0;

    static bool isValidIPv4(const string& ip) {
        istringstream stream(ip);
        string part;
        int count = 0;

        while (getline(stream, part, '.')) {
            if (part.empty() || part.size() > 3) {
                return false;
            }

            if (!all_of(
                part.begin(),
                part.end(),
                [](unsigned char c) {
                    return c >= '0' && c <= '9';
                }
            )) {
                return false;
            }

            if (part.size() > 1 && part[0] == '0') {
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

    static bool isValidDomain(const string& domain) {
        if (domain.empty() || domain.size() > 253) {
            return false;
        }

        string label;

        for (size_t i = 0; i <= domain.size(); i++) {
            if (i == domain.size() || domain[i] == '.') {
                if (
                    label.empty() ||
                    label.size() > 63 ||
                    label.front() == '-' ||
                    label.back() == '-'
                ) {
                    return false;
                }

                for (unsigned char c : label) {
                    if (
                        !isalnum(c) &&
                        c != '-'
                    ) {
                        return false;
                    }
                }

                label.clear();
            } else {
                label.push_back(
                    static_cast<char>(
                        tolower(
                            static_cast<unsigned char>(domain[i])
                        )
                    )
                );
            }
        }

        return true;
    }

    static bool validHash(const string& hash) {
        return hash.size() == 64 &&
            all_of(
                hash.begin(),
                hash.end(),
                [](unsigned char c) {
                    return isxdigit(c);
                }
            );
    }

    void prune(
        deque<long long>& history,
        long long timestamp
    ) {
        while (
            !history.empty() &&
            timestamp >= history.front() &&
            timestamp - history.front() > windowSeconds
        ) {
            history.pop_front();
        }
    }

    void emit(
        const Event& event,
        Severity severity,
        const string& category,
        const string& description,
        map<string, string> evidence = {}
    ) {
        alerts.push_back({
            ++alertCounter,
            severity,
            category,
            event.sourceIP,
            event.destinationIP,
            description,
            move(evidence)
        });

        statistics.alerts++;
    }

    string get(
        const Event& event,
        const string& key,
        const string& fallback = ""
    ) const {
        auto it = event.metadata.find(key);

        return it == event.metadata.end()
            ? fallback
            : it->second;
    }

    void analyzeConnection(const Event& event) {
        auto& history = connections[event.sourceIP];

        prune(history, event.timestamp);
        history.push_back(event.timestamp);

        if (
            static_cast<int>(history.size()) >=
            connectionThreshold
        ) {
            emit(
                event,
                Severity::MEDIUM,
                "CONNECTION_BURST",
                "High connection frequency detected",
                {{"count", to_string(history.size())}}
            );
        }

        if (
            event.destinationPort == 4444 ||
            event.destinationPort == 5555 ||
            event.destinationPort == 6667 ||
            event.destinationPort == 31337
        ) {
            emit(
                event,
                Severity::HIGH,
                "SUSPICIOUS_PORT",
                "Connection to a monitored destination port",
                {{"port", to_string(event.destinationPort)}}
            );
        }

        if (event.bytesSent > 10000000) {
            emit(
                event,
                Severity::MEDIUM,
                "HIGH_OUTBOUND_VOLUME",
                "Large outbound traffic volume"
            );
        }
    }

    void analyzeDNS(const Event& event) {
        string domain = get(event, "query");

        if (!isValidDomain(domain)) {
            throw ValidationError("Invalid DNS domain");
        }

        auto& history = dnsQueries[event.sourceIP];

        prune(history, event.timestamp);
        history.push_back(event.timestamp);

        if (intelligence.checkDomain(domain)) {
            emit(
                event,
                Severity::CRITICAL,
                "SUSPICIOUS_DNS",
                "DNS query matched a local suspicious indicator",
                {{"domain", domain}}
            );
        }

        if (static_cast<int>(history.size()) >= dnsThreshold) {
            emit(
                event,
                Severity::MEDIUM,
                "DNS_BURST",
                "High DNS query frequency"
            );
        }

        size_t labelLength = domain.substr(
            0,
            domain.find('.')
        ).size();

        if (domain.size() > 100 || labelLength >= 45) {
            emit(
                event,
                Severity::HIGH,
                "DNS_TUNNELING_INDICATOR",
                "Long DNS label requires investigation"
            );
        }
    }

    void analyzeHTTP(const Event& event) {
        string method = get(event, "method");
        string host = get(event, "host");
        string statusText = get(event, "status", "200");

        static const set<string> allowed{
            "GET", "POST", "PUT", "DELETE",
            "PATCH", "HEAD", "OPTIONS"
        };

        if (!allowed.count(method)) {
            throw ValidationError("Invalid HTTP method");
        }

        int status;

        try {
            size_t consumed = 0;
            status = stoi(statusText, &consumed);

            if (consumed != statusText.size()) {
                throw invalid_argument("Invalid status");
            }
        } catch (const exception&) {
            throw ValidationError("Invalid HTTP status");
        }

        if (status < 100 || status > 599) {
            throw ValidationError("HTTP status outside valid range");
        }

        if (method == "CONNECT" || method == "TRACE") {
            emit(
                event,
                Severity::MEDIUM,
                "HTTP_METHOD_ANOMALY",
                "HTTP method requires policy verification",
                {{"method", method}}
            );
        }

        if (!host.empty()) {
            if (!isValidDomain(host)) {
                throw ValidationError("Invalid HTTP hostname");
            }

            if (intelligence.checkDomain(host)) {
                emit(
                    event,
                    Severity::CRITICAL,
                    "HTTP_SUSPICIOUS_HOST",
                    "HTTP host matches a suspicious indicator"
                );
            }
        }

        if (status >= 500) {
            emit(
                event,
                Severity::LOW,
                "HTTP_SERVER_ERROR",
                "HTTP server error observed",
                {{"status", to_string(status)}}
            );
        }
    }

    void analyzeTLS(const Event& event) {
        string version = get(event, "version", "UNKNOWN");
        string cipher = get(event, "cipher", "UNKNOWN");

        if (
            version == "SSLv2" ||
            version == "SSLv3" ||
            version == "TLSv1.0" ||
            version == "TLSv1.1"
        ) {
            emit(
                event,
                Severity::HIGH,
                "WEAK_TLS_VERSION",
                "Deprecated TLS version observed",
                {{"version", version}}
            );
        }

        if (version == "UNKNOWN") {
            emit(
                event,
                Severity::LOW,
                "UNKNOWN_TLS_VERSION",
                "TLS version metadata unavailable"
            );
        }

        if (cipher == "UNKNOWN" || cipher.empty()) {
            emit(
                event,
                Severity::LOW,
                "TLS_CIPHER_UNAVAILABLE",
                "TLS cipher metadata unavailable"
            );
        }
    }

    void analyzeFile(const Event& event) {
        string hash = get(event, "sha256");

        if (!validHash(hash)) {
            throw ValidationError("Invalid SHA-256 hash");
        }

        transform(
            hash.begin(),
            hash.end(),
            hash.begin(),
            [](unsigned char c) {
                return static_cast<char>(tolower(c));
            }
        );

        if (intelligence.checkHash(hash)) {
            emit(
                event,
                Severity::CRITICAL,
                "MALICIOUS_FILE_HASH",
                "File hash matches a suspicious indicator"
            );
        }

        string sizeText = get(event, "size", "0");
        uint64_t size;

        try {
            size_t consumed = 0;
            size = stoull(sizeText, &consumed);

            if (consumed != sizeText.size() || sizeText.front() == '-') {
                throw invalid_argument("Invalid size");
            }
        } catch (const exception&) {
            throw ValidationError("Invalid file size");
        }

        if (size > 100000000) {
            emit(
                event,
                Severity::MEDIUM,
                "LARGE_FILE_TRANSFER",
                "Large file transfer requires review"
            );
        }
    }

    void analyzeProtocol(const Event& event) {
        set<string> flags;

        string input = get(event, "flags");

        istringstream stream(input);
        string flag;

        while (getline(stream, flag, ',')) {
            if (!flag.empty()) {
                flags.insert(flag);
            }
        }

        if (flags.count("SYN") && flags.count("FIN")) {
            emit(
                event,
                Severity::HIGH,
                "TCP_FLAG_ANOMALY",
                "SYN and FIN flags observed together"
            );
        }

        if (flags.count("SYN") && flags.count("RST")) {
            emit(
                event,
                Severity::MEDIUM,
                "TCP_RESET_ANOMALY",
                "SYN and RST flags observed together"
            );
        }
    }

    void validate(const Event& event) const {
        if (event.id.empty()) {
            throw ValidationError("Event ID is required");
        }

        if (
            !isValidIPv4(event.sourceIP) ||
            !isValidIPv4(event.destinationIP)
        ) {
            throw ValidationError("Invalid IPv4 address");
        }

        if (
            event.sourcePort < 0 ||
            event.sourcePort > 65535 ||
            event.destinationPort < 0 ||
            event.destinationPort > 65535
        ) {
            throw ValidationError("Invalid port");
        }
    }

    string protocolName(Protocol protocol) const {
        switch (protocol) {
            case Protocol::TCP: return "TCP";
            case Protocol::UDP: return "UDP";
            case Protocol::ICMP: return "ICMP";
        }

        return "UNKNOWN";
    }

public:
    explicit NetworkSecurityMonitor(
        int connectionLimit = 5,
        int dnsLimit = 8,
        long long duration = 60
    )
        : connectionThreshold(connectionLimit),
          dnsThreshold(dnsLimit),
          windowSeconds(duration) {
        if (
            connectionLimit < 1 ||
            dnsLimit < 1 ||
            duration < 1
        ) {
            throw invalid_argument("Invalid monitoring configuration");
        }
    }

    void process(const Event& event) {
        validate(event);

        if (seenEvents.count(event.id)) {
            statistics.duplicates++;
            return;
        }

        seenEvents.insert(event.id);
        statistics.processed++;

        protocolCounts[protocolName(event.protocol)]++;
        destinationCounts[event.destinationIP]++;

        if (intelligence.checkIP(event.destinationIP)) {
            emit(
                event,
                Severity::CRITICAL,
                "THREAT_INTELLIGENCE_IP",
                "Destination IP matched a local suspicious indicator"
            );
        }

        switch (event.type) {
            case EventType::CONNECTION:
                analyzeConnection(event);
                break;

            case EventType::DNS:
                analyzeDNS(event);
                break;

            case EventType::HTTP:
                analyzeHTTP(event);
                break;

            case EventType::TLS:
                analyzeTLS(event);
                break;

            case EventType::FILE:
                analyzeFile(event);
                break;

            case EventType::PROTOCOL:
                analyzeProtocol(event);
                break;
        }
    }

    void printReport() const {
        cout << "\n====================================\n";
        cout << "NETWORK SECURITY MONITORING REPORT\n";
        cout << "====================================\n";

        cout << "Events processed: "
             << statistics.processed << '\n';

        cout << "Duplicates: "
             << statistics.duplicates << '\n';

        cout << "Invalid events: "
             << statistics.invalid << '\n';

        cout << "Alerts: "
             << statistics.alerts << '\n';

        cout << "\nProtocol distribution:\n";

        for (const auto& [protocol, count] : protocolCounts) {
            cout << "  " << protocol << ": " << count << '\n';
        }

        cout << "\nSecurity alerts:\n";

        for (const auto& alert : alerts) {
            cout << "\n[" << alert.id << "] "
                 << toString(alert.severity)
                 << " " << alert.category << '\n';

            cout << "Source: " << alert.sourceIP << '\n';
            cout << "Destination: " << alert.destinationIP << '\n';
            cout << "Description: " << alert.description << '\n';

            for (const auto& [key, value] : alert.evidence) {
                cout << "  " << key << ": " << value << '\n';
            }
        }
    }

    const Statistics& getStatistics() const {
        return statistics;
    }

    const vector<Alert>& getAlerts() const {
        return alerts;
    }
};

vector<Event> sampleEvents() {
    const long long now = 1800000000;

    return {
        {
            "CPP-001", now, EventType::CONNECTION,
            "10.0.0.10", "203.0.113.20",
            Protocol::TCP, 50001, 443, 500, 1000, {}
        },
        {
            "CPP-002", now, EventType::DNS,
            "10.0.0.10", "10.0.0.53",
            Protocol::UDP, 53001, 53, 100, 200,
            {{"query", "example.com"}}
        },
        {
            "CPP-003", now, EventType::HTTP,
            "10.0.0.10", "203.0.113.20",
            Protocol::TCP, 50002, 80, 500, 1000,
            {
                {"method", "GET"},
                {"host", "example.com"},
                {"status", "200"}
            }
        },
        {
            "CPP-004", now, EventType::TLS,
            "10.0.0.10", "203.0.113.20",
            Protocol::TCP, 50003, 443, 100, 200,
            {
                {"version", "TLSv1.3"},
                {"cipher", "TLS_AES_256_GCM_SHA384"}
            }
        },
        {
            "CPP-005", now, EventType::FILE,
            "10.0.0.10", "203.0.113.20",
            Protocol::TCP, 50004, 443, 500, 1000,
            {
                {"sha256", string(64, 'c')},
                {"size", "1024"}
            }
        },
        {
            "CPP-006", now, EventType::CONNECTION,
            "10.0.0.11", "198.51.100.66",
            Protocol::TCP, 50100, 4444, 500, 1000, {}
        },
        {
            "CPP-007", now, EventType::DNS,
            "10.0.0.12", "10.0.0.53",
            Protocol::UDP, 53002, 53, 100, 200,
            {{"query", "malware.example"}}
        },
        {
            "CPP-008", now, EventType::TLS,
            "10.0.0.13", "203.0.113.25",
            Protocol::TCP, 50101, 443, 100, 200,
            {
                {"version", "TLSv1.0"},
                {"cipher", "UNKNOWN"}
            }
        },
        {
            "CPP-009", now, EventType::HTTP,
            "10.0.0.14", "203.0.113.30",
            Protocol::TCP, 50102, 80, 500, 1000,
            {
                {"method", "POST"},
                {"host", "example.com"},
                {"status", "503"}
            }
        },
        {
            "CPP-010", now, EventType::PROTOCOL,
            "10.0.0.15", "203.0.113.40",
            Protocol::TCP, 50103, 443, 100, 200,
            {{"flags", "SYN,FIN"}}
        }
    };
}

void runTests() {
    NetworkSecurityMonitor monitor(3, 3);

    auto events = sampleEvents();

    monitor.process(events[0]);
    monitor.process(events[0]);

    if (monitor.getStatistics().processed != 1) {
        throw runtime_error("Duplicate processing test failed");
    }

    if (monitor.getStatistics().duplicates != 1) {
        throw runtime_error("Duplicate counter test failed");
    }

    monitor.process(events[5]);

    bool found = any_of(
        monitor.getAlerts().begin(),
        monitor.getAlerts().end(),
        [](const Alert& alert) {
            return alert.category == "THREAT_INTELLIGENCE_IP";
        }
    );

    if (!found) {
        throw runtime_error("Threat intelligence test failed");
    }

    Event invalid = events[0];
    invalid.id = "INVALID-IP";
    invalid.sourceIP = "999.1.1.1";

    bool rejected = false;

    try {
        monitor.process(invalid);
    } catch (const ValidationError&) {
        rejected = true;
    }

    if (!rejected) {
        throw runtime_error("Invalid IP test failed");
    }

    cout << "All C++17 tests passed.\n";
}

int main(int argc, char* argv[]) {
    try {
        if (argc > 1 && string(argv[1]) == "--test") {
            runTests();
            return 0;
        }

        NetworkSecurityMonitor monitor;

        for (const Event& event : sampleEvents()) {
            try {
                monitor.process(event);
            } catch (const exception& error) {
                cerr << "Rejected event "
                     << event.id << ": "
                     << error.what() << '\n';
            }
        }

        monitor.printReport();

        return 0;
    } catch (const exception& error) {
        cerr << "Fatal monitoring error: "
             << error.what() << '\n';

        return 1;
    }
}
