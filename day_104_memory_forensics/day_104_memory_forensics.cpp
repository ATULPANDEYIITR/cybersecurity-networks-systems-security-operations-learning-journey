/*
 * Memory Forensics Analyzer
 * C++17
 *
 * Analyzes offline forensic records:
 * Processes, network connections, DLLs, handles and memory regions.
 *
 * Input: tab-separated records.
 *
 * PROCESS      pid  ppid  name  path  signer
 * CONNECTION   pid  local  remote  state
 * DLL          pid  name  path  signer
 * HANDLE       pid  type  target
 * REGION       pid  address  size  protection  type
 *
 * Compile:
 * g++ -std=c++17 -O2 -Wall -Wextra -pedantic memory_forensics.cpp -o memory_forensics
 *
 * Run:
 * ./memory_forensics input.tsv
 */

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

constexpr size_t MAX_RECORDS = 100000;
constexpr size_t MAX_LINE_LENGTH = 16384;
constexpr size_t MAX_TEXT_LENGTH = 4096;

struct Process {
    uint64_t pid;
    uint64_t ppid;
    string name;
    string path;
    string signer;
};

struct Connection {
    uint64_t pid;
    string local;
    string remote;
    string state;
};

struct DLL {
    uint64_t pid;
    string name;
    string path;
    string signer;
};

struct Handle {
    uint64_t pid;
    string type;
    string target;
};

struct Region {
    uint64_t pid;
    string address;
    uint64_t size;
    string protection;
    string type;
};

struct Finding {
    string severity;
    string category;
    uint64_t pid;
    string description;
    string evidence;
};

string trim(const string& value) {
    const auto first = value.find_first_not_of(" \r\n");

    if (first == string::npos) {
        return "";
    }

    const auto last = value.find_last_not_of(" \r\n");
    return value.substr(first, last - first + 1);
}

string upper(string value) {
    transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) {
            return static_cast<char>(toupper(c));
        });
    return value;
}

string lower(string value) {
    transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) {
            return static_cast<char>(tolower(c));
        });
    return value;
}

uint64_t parseInteger(const string& value, const string& field) {
    if (value.empty() || value.size() > 20) {
        throw runtime_error("Invalid " + field);
    }

    if (!all_of(value.begin(), value.end(),
        [](unsigned char c) { return isdigit(c); })) {
        throw runtime_error("Invalid " + field + ": " + value);
    }

    try {
        size_t consumed = 0;
        uint64_t number = stoull(value, &consumed);

        if (consumed != value.size()) {
            throw runtime_error("Invalid " + field);
        }

        return number;
    } catch (const exception&) {
        throw runtime_error("Invalid " + field + ": " + value);
    }
}

string validateText(const string& value, const string& field) {
    string result = trim(value);

    if (result.empty() || result.size() > MAX_TEXT_LENGTH) {
        throw runtime_error("Invalid " + field);
    }

    for (unsigned char c : result) {
        if (c < 32) {
            throw runtime_error("Control character in " + field);
        }
    }

    return result;
}

vector<string> split(const string& line) {
    vector<string> fields;
    string field;
    stringstream stream(line);

    while (getline(stream, field, '\t')) {
        fields.push_back(field);
    }

    if (!line.empty() && line.back() == '\t') {
        fields.emplace_back();
    }

    return fields;
}

class MemoryForensicsAnalyzer {
private:
    map<uint64_t, Process> processes;
    vector<Connection> connections;
    vector<DLL> dlls;
    vector<Handle> handles;
    vector<Region> regions;
    vector<Finding> findings;

    void add(
        const string& severity,
        const string& category,
        uint64_t pid,
        const string& description,
        const string& evidence
    ) {
        findings.push_back({
            severity, category, pid, description, evidence
        });
    }

    static bool suspiciousPath(const string& path) {
        string normalized = "\\" + lower(path);

        replace(normalized.begin(), normalized.end(), '/', '\\');

        const vector<string> markers = {
            "\\temp\\",
            "\\tmp\\",
            "\\downloads\\",
            "\\appdata\\local\\temp\\"
        };

        for (const auto& marker : markers) {
            if (normalized.find(marker) != string::npos) {
                return true;
            }
        }

        return false;
    }

    void validateReferences() const {
        auto check = [this](uint64_t pid) {
            if (processes.find(pid) == processes.end()) {
                throw runtime_error(
                    "Record references unknown PID " + to_string(pid)
                );
            }
        };

        for (const auto& item : connections) check(item.pid);
        for (const auto& item : dlls) check(item.pid);
        for (const auto& item : handles) check(item.pid);
        for (const auto& item : regions) check(item.pid);
    }

public:
    void load(istream& input) {
        string line;
        size_t lineNumber = 0;
        size_t recordCount = 0;

        while (getline(input, line)) {
            ++lineNumber;

            if (line.size() > MAX_LINE_LENGTH) {
                throw runtime_error(
                    "Line " + to_string(lineNumber) + ": record too long"
                );
            }

            string cleaned = trim(line);

            if (cleaned.empty() || cleaned[0] == '#') {
                continue;
            }

            if (++recordCount > MAX_RECORDS) {
                throw runtime_error("Maximum record count exceeded");
            }

            try {
                vector<string> f = split(line);
                string type = upper(f[0]);

                if (type == "PROCESS" && f.size() == 6) {
                    uint64_t pid = parseInteger(f[1], "PID");
                    uint64_t ppid = parseInteger(f[2], "PPID");

                    if (pid == 0 || processes.count(pid)) {
                        throw runtime_error("Invalid or duplicate PID");
                    }

                    processes.emplace(pid, Process{
                        pid, ppid,
                        validateText(f[3], "process name"),
                        validateText(f[4], "process path"),
                        validateText(f[5], "process signer")
                    });

                } else if (type == "CONNECTION" && f.size() == 5) {
                    connections.push_back({
                        parseInteger(f[1], "PID"),
                        validateText(f[2], "local address"),
                        validateText(f[3], "remote address"),
                        upper(validateText(f[4], "state"))
                    });

                } else if (type == "DLL" && f.size() == 5) {
                    dlls.push_back({
                        parseInteger(f[1], "PID"),
                        validateText(f[2], "DLL name"),
                        validateText(f[3], "DLL path"),
                        validateText(f[4], "signer")
                    });

                } else if (type == "HANDLE" && f.size() == 4) {
                    handles.push_back({
                        parseInteger(f[1], "PID"),
                        validateText(f[2], "handle type"),
                        validateText(f[3], "handle target")
                    });

                } else if (type == "REGION" && f.size() == 6) {
                    uint64_t size = parseInteger(f[3], "region size");

                    if (size == 0) {
                        throw runtime_error("Region size must be positive");
                    }

                    regions.push_back({
                        parseInteger(f[1], "PID"),
                        validateText(f[2], "address"),
                        size,
                        upper(validateText(f[4], "protection")),
                        upper(validateText(f[5], "region type"))
                    });

                } else {
                    throw runtime_error(
                        "Unknown record type or incorrect field count"
                    );
                }

            } catch (const exception& error) {
                throw runtime_error(
                    "Line " + to_string(lineNumber) + ": " + error.what()
                );
            }
        }

        validateReferences();
    }

    void analyze() {
        const set<string> suspiciousProcesses = {
            "mimikatz.exe", "procdump.exe", "nanodump.exe"
        };

        for (const auto& entry : processes) {
            const Process& p = entry.second;

            if (suspiciousProcesses.count(lower(p.name))) {
                add(
                    "HIGH", "PROCESS", p.pid,
                    "Known memory-analysis or credential-dumping tool name",
                    p.name
                );
            }

            if (p.ppid != 0 && !processes.count(p.ppid)) {
                add(
                    "MEDIUM", "PROCESS", p.pid,
                    "Parent process absent from supplied snapshot",
                    "PPID=" + to_string(p.ppid)
                );
            }
        }

        for (const auto& dll : dlls) {
            string signer = upper(dll.signer);

            if (
                (signer == "UNSIGNED" ||
                 signer == "UNKNOWN" ||
                 signer == "NONE") &&
                suspiciousPath(dll.path)
            ) {
                add(
                    "HIGH", "DLL", dll.pid,
                    "Unverified DLL loaded from a writable-style path",
                    dll.name + " | " + dll.path + " | " + dll.signer
                );
            }
        }

        for (const auto& region : regions) {
            if (
                region.protection == "RWX" ||
                region.protection == "WX"
            ) {
                add(
                    "HIGH", "INJECTED_CODE", region.pid,
                    "Memory region has simultaneous write and execute permissions",
                    "Address=" + region.address +
                    "; Size=" + to_string(region.size) +
                    "; Protection=" + region.protection +
                    "; Type=" + region.type
                );

            } else if (
                (region.protection == "RX" ||
                 region.protection == "X") &&
                (region.type == "PRIVATE" ||
                 region.type == "MEM_PRIVATE")
            ) {
                add(
                    "MEDIUM", "INJECTED_CODE", region.pid,
                    "Executable private memory region requires investigation",
                    "Address=" + region.address +
                    "; Size=" + to_string(region.size) +
                    "; Protection=" + region.protection
                );
            }
        }

        const regex targetPattern(R"(^PID:([0-9]+)$)", regex::icase);

        for (const auto& handle : handles) {
            string type = lower(handle.type);

            if (type != "process" && type != "thread") {
                continue;
            }

            smatch match;

            if (regex_match(handle.target, match, targetPattern)) {
                uint64_t target = parseInteger(match[1].str(), "target PID");

                if (target != handle.pid) {
                    add(
                        "INFO", "HANDLE", handle.pid,
                        "Cross-process or cross-thread handle observed",
                        "Type=" + handle.type +
                        "; Target PID=" + to_string(target)
                    );
                }
            }
        }

        for (const auto& connection : connections) {
            if (
                connection.state == "ESTABLISHED" ||
                connection.state == "SYN_SENT"
            ) {
                add(
                    "INFO", "NETWORK", connection.pid,
                    "Active or pending network connection observed",
                    connection.local + " -> " + connection.remote +
                    "; State=" + connection.state
                );
            }
        }

        const map<string, int> severity = {
            {"HIGH", 0}, {"MEDIUM", 1}, {"INFO", 2}
        };

        sort(findings.begin(), findings.end(),
            [&severity](const Finding& a, const Finding& b) {
                if (severity.at(a.severity) != severity.at(b.severity)) {
                    return severity.at(a.severity) < severity.at(b.severity);
                }

                if (a.pid != b.pid) {
                    return a.pid < b.pid;
                }

                return a.category < b.category;
            }
        );
    }

    void report() const {
        size_t high = 0, medium = 0, info = 0;

        for (const auto& finding : findings) {
            if (finding.severity == "HIGH") ++high;
            else if (finding.severity == "MEDIUM") ++medium;
            else ++info;
        }

        cout << "{\n";
        cout << "  \"summary\": {\n";
        cout << "    \"processes\": " << processes.size() << ",\n";
        cout << "    \"connections\": " << connections.size() << ",\n";
        cout << "    \"dlls\": " << dlls.size() << ",\n";
        cout << "    \"handles\": " << handles.size() << ",\n";
        cout << "    \"memory_regions\": " << regions.size() << ",\n";
        cout << "    \"findings\": " << findings.size() << ",\n";
        cout << "    \"high\": " << high << ",\n";
        cout << "    \"medium\": " << medium << ",\n";
        cout << "    \"info\": " << info << "\n";
        cout << "  },\n";
        cout << "  \"findings\": [\n";

        for (size_t i = 0; i < findings.size(); ++i) {
            const auto& f = findings[i];

            cout << "    {\n";
            cout << "      \"severity\": \"" << f.severity << "\",\n";
            cout << "      \"category\": \"" << f.category << "\",\n";
            cout << "      \"pid\": " << f.pid << ",\n";
            cout << "      \"description\": \""
                 << f.description << "\",\n";
            cout << "      \"evidence\": \"" << f.evidence << "\"\n";
            cout << "    }";

            if (i + 1 < findings.size()) cout << ",";
            cout << "\n";
        }

        cout << "  ]\n";
        cout << "}\n";
    }
};

int main(int argc, char* argv[]) {
    try {
        if (argc > 2) {
            cerr << "Usage: memory_forensics [input.tsv]\n";
            return 1;
        }

        ifstream file;
        istream* input = &cin;

        if (argc == 2) {
            file.open(argv[1]);

            if (!file) {
                throw runtime_error("Unable to open input file");
            }

            input = &file;
        }

        MemoryForensicsAnalyzer analyzer;
        analyzer.load(*input);
        analyzer.analyze();
        analyzer.report();

        return 0;

    } catch (const exception& error) {
        cerr << "Error: " << error.what() << "\n";
        return 1;
    }
}
