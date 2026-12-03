#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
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

enum class Severity {
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

enum class DetectionType {
    SUSPICIOUS_PROCESS,
    ENCODED_POWERSHELL,
    SUSPICIOUS_ARGUMENT,
    PERSISTENCE,
    UNUSUAL_EXECUTION,
    FAILED_VALIDATION
};

enum class ReviewState {
    PENDING,
    CONFIRMED,
    FALSE_POSITIVE
};

struct Process {
    int pid;
    string name;
    string executable;
    string commandLine;
    string parentName;
    string user;
};

struct Persistence {
    string category;
    string name;
    string location;
    string command;
    bool writable;
};

struct Detection {
    DetectionType type;
    Severity severity;
    int pid;
    string description;
    string evidence;
    vector<string> indicators;
    ReviewState state = ReviewState::PENDING;
};

string lowercase(string value) {
    transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) {
            return static_cast<char>(tolower(c));
        });
    return value;
}

bool contains(const string& text, const string& value) {
    return lowercase(text).find(lowercase(value)) != string::npos;
}

string severityName(Severity severity) {
    switch (severity) {
        case Severity::LOW: return "LOW";
        case Severity::MEDIUM: return "MEDIUM";
        case Severity::HIGH: return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}

string detectionName(DetectionType type) {
    switch (type) {
        case DetectionType::SUSPICIOUS_PROCESS:
            return "SUSPICIOUS_PROCESS";
        case DetectionType::ENCODED_POWERSHELL:
            return "ENCODED_POWERSHELL";
        case DetectionType::SUSPICIOUS_ARGUMENT:
            return "SUSPICIOUS_ARGUMENT";
        case DetectionType::PERSISTENCE:
            return "PERSISTENCE";
        case DetectionType::UNUSUAL_EXECUTION:
            return "UNUSUAL_EXECUTION";
        case DetectionType::FAILED_VALIDATION:
            return "FAILED_VALIDATION";
    }
    return "UNKNOWN";
}

class ProcessValidator {
public:
    static void validate(const Process& process) {
        if (process.pid <= 0) {
            throw invalid_argument("PID must be positive.");
        }

        if (process.name.empty()) {
            throw invalid_argument("Process name is required.");
        }

        if (process.commandLine.size() > 32768) {
            throw invalid_argument("Command line exceeds 32 KB.");
        }

        if (process.executable.size() > 4096) {
            throw invalid_argument("Executable path is too long.");
        }
    }

    static void validate(const Persistence& record) {
        if (record.category.empty() ||
            record.name.empty() ||
            record.location.empty()) {
            throw invalid_argument(
                "Persistence record contains empty fields."
            );
        }

        if (record.command.size() > 32768) {
            throw invalid_argument("Persistence command is too long.");
        }
    }
};

class RiskEngine {
private:
    vector<Detection> detections;

    static const unordered_set<string>& suspiciousNames() {
        static const unordered_set<string> names = {
            "mimikatz.exe",
            "procdump.exe",
            "psexec.exe",
            "mshta.exe",
            "regsvr32.exe",
            "rundll32.exe",
            "wscript.exe",
            "cscript.exe"
        };
        return names;
    }

    static const vector<string>& writablePaths() {
        static const vector<string> paths = {
            "\\appdata\\local\\temp\\",
            "\\appdata\\roaming\\",
            "\\users\\public\\",
            "\\downloads\\"
        };
        return paths;
    }

    static const vector<string>& suspiciousTokens() {
        static const vector<string> tokens = {
            "downloadstring",
            "invoke-expression",
            "frombase64string",
            "start-bitstransfer",
            "invoke-webrequest",
            "amsiutils",
            "virtualalloc",
            "reflection.assembly"
        };
        return tokens;
    }

    void add(
        DetectionType type,
        Severity severity,
        int pid,
        const string& description,
        const string& evidence,
        const vector<string>& indicators
    ) {
        detections.push_back({
            type,
            severity,
            pid,
            description,
            evidence,
            indicators,
            ReviewState::PENDING
        });
    }

    void analyzePowerShell(const Process& process) {
        string name = lowercase(process.name);
        string command = lowercase(process.commandLine);

        if (name.find("powershell") == string::npos &&
            name.find("pwsh") == string::npos) {
            return;
        }

        vector<string> encodedFlags = {
            "-encodedcommand", "-enc", "-ec"
        };

        vector<string> encodedIndicators;

        for (const auto& flag : encodedFlags) {
            if (command.find(flag) != string::npos) {
                encodedIndicators.push_back(flag);
            }
        }

        if (!encodedIndicators.empty()) {
            add(
                DetectionType::ENCODED_POWERSHELL,
                Severity::HIGH,
                process.pid,
                "Encoded PowerShell argument detected.",
                process.commandLine,
                encodedIndicators
            );
        }

        vector<string> suspiciousArguments = {
            "-windowstyle hidden",
            "-w hidden",
            "-executionpolicy bypass",
            "-ep bypass",
            "-noprofile",
            "-noninteractive"
        };

        vector<string> matches;

        for (const auto& argument : suspiciousArguments) {
            if (command.find(argument) != string::npos) {
                matches.push_back(argument);
            }
        }

        if (!matches.empty()) {
            add(
                DetectionType::SUSPICIOUS_ARGUMENT,
                Severity::MEDIUM,
                process.pid,
                "Suspicious PowerShell execution options.",
                process.commandLine,
                matches
            );
        }

        matches.clear();

        for (const auto& token : suspiciousTokens()) {
            if (command.find(token) != string::npos) {
                matches.push_back(token);
            }
        }

        if (!matches.empty()) {
            add(
                DetectionType::SUSPICIOUS_PROCESS,
                Severity::HIGH,
                process.pid,
                "Suspicious PowerShell command content.",
                process.commandLine,
                matches
            );
        }
    }

    void analyzeProcess(const Process& process) {
        const string name = lowercase(process.name);
        const string executable = lowercase(process.executable);
        const string parent = lowercase(process.parentName);

        if (suspiciousNames().count(name)) {
            add(
                DetectionType::SUSPICIOUS_PROCESS,
                Severity::MEDIUM,
                process.pid,
                "Monitored executable requires investigation.",
                process.executable,
                {name}
            );
        }

        for (const auto& directory : writablePaths()) {
            if (executable.find(directory) != string::npos) {
                add(
                    DetectionType::UNUSUAL_EXECUTION,
                    Severity::HIGH,
                    process.pid,
                    "Execution from a user-writable directory.",
                    process.executable,
                    {directory}
                );
                break;
            }
        }

        static const unordered_set<string> office = {
            "winword.exe",
            "excel.exe",
            "outlook.exe",
            "powerpnt.exe"
        };

        if (office.count(parent)) {
            add(
                DetectionType::UNUSUAL_EXECUTION,
                Severity::HIGH,
                process.pid,
                "Office application launched a child process.",
                parent + " -> " + name,
                {"Office process ancestry"}
            );
        }

        analyzePowerShell(process);
    }

    void analyzePersistence(const Persistence& record) {
        static const unordered_set<string> categories = {
            "run_key",
            "runonce_key",
            "scheduled_task",
            "startup_folder",
            "service",
            "wmi_subscription",
            "winlogon",
            "appinit_dll"
        };

        vector<string> indicators;
        const string category = lowercase(record.category);
        const string command = lowercase(record.command);

        if (categories.count(category)) {
            indicators.push_back("Persistence mechanism: " + category);
        }

        if (record.writable) {
            indicators.push_back("User-writable persistence location");
        }

        for (const auto& directory : writablePaths()) {
            if (command.find(directory) != string::npos) {
                indicators.push_back("Command uses writable directory");
                break;
            }
        }

        for (const auto& token : suspiciousTokens()) {
            if (command.find(token) != string::npos) {
                indicators.push_back("Suspicious token: " + token);
            }
        }

        if (indicators.empty()) {
            return;
        }

        Severity severity = record.writable
            ? Severity::HIGH
            : Severity::MEDIUM;

        add(
            DetectionType::PERSISTENCE,
            severity,
            0,
            "Potential persistence configuration.",
            record.name + " at " + record.location,
            indicators
        );
    }

public:
    void evaluate(
        const vector<Process>& processes,
        const vector<Persistence>& persistence
    ) {
        detections.clear();

        unordered_set<int> seen;

        for (const auto& process : processes) {
            ProcessValidator::validate(process);

            if (!seen.insert(process.pid).second) {
                continue;
            }

            analyzeProcess(process);
        }

        for (const auto& record : persistence) {
            ProcessValidator::validate(record);
            analyzePersistence(record);
        }
    }

    void review(size_t index, ReviewState state) {
        if (index >= detections.size()) {
            throw out_of_range("Detection index does not exist.");
        }

        detections[index].state = state;
    }

    const vector<Detection>& results() const {
        return detections;
    }

    bool mergeEligible() const {
        // Illustrates a governance decision: unresolved HIGH/CRITICAL
        // findings block approval of the simulated security assessment.
        return none_of(
            detections.begin(),
            detections.end(),
            [](const Detection& detection) {
                return detection.state == ReviewState::PENDING &&
                    static_cast<int>(detection.severity) >=
                    static_cast<int>(Severity::HIGH);
            }
        );
    }

    map<string, int> statistics() const {
        map<string, int> result;

        for (const auto& detection : detections) {
            result[severityName(detection.severity)]++;
        }

        return result;
    }
};

class ReportWriter {
public:
    static void write(
        const vector<Detection>& detections,
        const string& filename
    ) {
        namespace fs = std::filesystem;

        fs::path destination(filename);
        fs::path temporary = destination;
        temporary += ".tmp";

        ofstream output(
            temporary,
            ios::out | ios::trunc
        );

        if (!output) {
            throw runtime_error("Unable to create report.");
        }

        output << "Detection Type,Severity,PID,Description,Evidence,Indicators\n";

        for (const auto& item : detections) {
            output
                << detectionName(item.type) << ','
                << severityName(item.severity) << ','
                << item.pid << ','
                << '"' << item.description << '"' << ','
                << '"' << item.evidence << '"' << ','
                << '"';

            for (size_t i = 0; i < item.indicators.size(); ++i) {
                if (i > 0) output << "; ";
                output << item.indicators[i];
            }

            output << "\"\n";
        }

        output.close();

        if (!output) {
            fs::remove(temporary);
            throw runtime_error("Report writing failed.");
        }

        std::error_code error;
        fs::rename(temporary, destination, error);

        if (error) {
            fs::remove(temporary);
            throw runtime_error(
                "Report replacement failed: " + error.message()
            );
        }
    }
};

vector<Process> sampleProcesses() {
    return {
        {
            100,
            "explorer.exe",
            "C:\\Windows\\explorer.exe",
            "explorer.exe",
            "winlogon.exe",
            "SYSTEM"
        },
        {
            200,
            "powershell.exe",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAA==",
            "winword.exe",
            "user"
        },
        {
            300,
            "unknown.exe",
            "C:\\Users\\Public\\unknown.exe",
            "unknown.exe --background",
            "explorer.exe",
            "user"
        },
        {
            400,
            "notepad.exe",
            "C:\\Windows\\System32\\notepad.exe",
            "notepad.exe",
            "explorer.exe",
            "user"
        }
    };
}

vector<Persistence> samplePersistence() {
    return {
        {
            "run_key",
            "Updater",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "C:\\Users\\Public\\updater.exe",
            true
        },
        {
            "scheduled_task",
            "DailyMaintenance",
            "\\Microsoft\\Windows\\DailyMaintenance",
            "maintenance.exe",
            false
        }
    };
}

void runTests() {
    RiskEngine engine;

    auto processes = sampleProcesses();
    auto persistence = samplePersistence();

    engine.evaluate(processes, persistence);

    if (engine.results().empty()) {
        throw runtime_error("Detection test failed.");
    }

    if (engine.mergeEligible()) {
        throw runtime_error("High-risk findings were not blocking.");
    }

    engine.review(0, ReviewState::FALSE_POSITIVE);

    try {
        Process invalid{
            -1,
            "invalid.exe",
            "",
            "",
            "",
            ""
        };

        ProcessValidator::validate(invalid);
        throw runtime_error("Invalid PID was accepted.");
    } catch (const invalid_argument&) {
        // Expected validation result.
    }

    cout << "All C++17 tests passed.\n";
}

int main(int argc, char* argv[]) {
    try {
        if (argc > 1 && string(argv[1]) == "--test") {
            runTests();
            return 0;
        }

        RiskEngine engine;

        engine.evaluate(
            sampleProcesses(),
            samplePersistence()
        );

        cout << "\nWINDOWS DETECTION REPORT\n";
        cout << "========================\n";

        size_t index = 0;

        for (const auto& item : engine.results()) {
            cout << "\n[" << index++ << "] "
                 << severityName(item.severity)
                 << " | " << detectionName(item.type)
                 << "\nPID: " << item.pid
                 << "\nDescription: " << item.description
                 << "\nEvidence: " << item.evidence
                 << "\nIndicators: ";

            for (const auto& indicator : item.indicators) {
                cout << indicator << "; ";
            }

            cout << '\n';
        }

        cout << "\nSEVERITY STATISTICS\n";

        for (const auto& [severity, count] : engine.statistics()) {
            cout << severity << ": " << count << '\n';
        }

        cout << "\nAssessment eligible: "
             << (engine.mergeEligible() ? "YES" : "NO")
             << '\n';

        ReportWriter::write(
            engine.results(),
            "windows_detection_report.csv"
        );

        cout << "Report written successfully.\n";

        return 0;
    } catch (const exception& error) {
        cerr << "ERROR: " << error.what() << '\n';
        return 1;
    }
}
