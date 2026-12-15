#include <algorithm>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

/*
 * Windows Forensics Artifact Analyzer
 * C++17 implementation.
 *
 * Input: Normalized forensic CSV.
 * Output: JSON report.
 */

using namespace std;

const set<string> ARTIFACTS = {
    "prefetch", "amcache", "shimcache", "eventlog", "registry"
};

const vector<string> HEADERS = {
    "timestamp", "artifact", "path", "sha256", "event_id", "details"
};

struct Record {
    string timestamp;
    string artifact;
    string path;
    string normalizedPath;
    string sha256;
    string eventId;
    string details;
    string classification;
    string explanation;
};

string trim(const string& value) {
    size_t start = value.find_first_not_of(" \t\r\n");
    if (start == string::npos) return "";

    size_t end = value.find_last_not_of(" \t\r\n");
    return value.substr(start, end - start + 1);
}

string lower(string value) {
    transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return static_cast<char>(tolower(c)); });
    return value;
}

string normalizePath(string value) {
    replace(value.begin(), value.end(), '/', '\\');
    return lower(trim(value));
}

vector<vector<string>> parseCSV(istream& input) {
    vector<vector<string>> rows;
    vector<string> row;
    string field;
    bool quoted = false;
    bool fieldStarted = false;
    char c;

    while (input.get(c)) {
        if (quoted) {
            if (c == '"') {
                if (input.peek() == '"') {
                    input.get(c);
                    field += '"';
                } else {
                    quoted = false;
                }
            } else {
                field += c;
            }
        } else if (c == '"') {
            if (fieldStarted) {
                throw runtime_error("Unexpected CSV quote");
            }
            quoted = true;
            fieldStarted = true;
        } else if (c == ',') {
            row.push_back(field);
            field.clear();
            fieldStarted = false;
        } else if (c == '\n') {
            if (!field.empty() && field.back() == '\r') {
                field.pop_back();
            }

            row.push_back(field);
            rows.push_back(row);
            row.clear();
            field.clear();
            fieldStarted = false;
        } else {
            field += c;
            fieldStarted = true;
        }
    }

    if (quoted) {
        throw runtime_error("Unterminated CSV field");
    }

    if (fieldStarted || !field.empty() || !row.empty()) {
        row.push_back(field);
        rows.push_back(row);
    }

    return rows;
}

bool validTimestamp(const string& value) {
    static const regex pattern(
        R"(^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$)"
    );

    return regex_match(value, pattern);
}

bool validHash(const string& value) {
    return value.empty() ||
        regex_match(value, regex("^[a-fA-F0-9]{64}$"));
}

bool contains(const string& text, const string& term) {
    return text.find(term) != string::npos;
}

pair<string, string> classify(const Record& record) {
    string details = lower(record.details);

    if (record.artifact == "prefetch") {
        return {
            "execution_evidence",
            "Prefetch execution-related artifact"
        };
    }

    if (record.artifact == "eventlog" &&
        (record.eventId == "1" || record.eventId == "4688")) {
        return {
            "execution_evidence",
            "Process creation event"
        };
    }

    if (record.artifact == "amcache") {
        return {
            "inventory_evidence",
            "Application inventory evidence"
        };
    }

    if (record.artifact == "shimcache") {
        return {
            "compatibility_evidence",
            "Application compatibility evidence; not proof of execution"
        };
    }

    if (record.artifact == "registry") {
        vector<string> indicators = {
            "currentversion\\run",
            "currentversion\\runonce",
            "services\\",
            "winlogon",
            "image file execution options"
        };

        for (const auto& indicator : indicators) {
            if (contains(details, indicator)) {
                return {
                    "persistence_indicator",
                    "Potential persistence registry entry"
                };
            }
        }

        return {"registry_evidence", "Registry artifact"};
    }

    return {"informational", "Unclassified evidence"};
}

vector<Record> loadRecords(const string& filename) {
    ifstream file(filename);

    if (!file) {
        throw runtime_error("Cannot open input file");
    }

    auto rows = parseCSV(file);

    if (rows.empty()) {
        throw runtime_error("CSV file is empty");
    }

    vector<string> headers;

    for (const auto& header : rows[0]) {
        headers.push_back(trim(header));
    }

    if (set<string>(headers.begin(), headers.end()).size()
        != headers.size()) {
        throw runtime_error("Duplicate CSV headers");
    }

    map<string, size_t> indexes;

    for (size_t i = 0; i < headers.size(); ++i) {
        indexes[headers[i]] = i;
    }

    for (const auto& header : HEADERS) {
        if (!indexes.count(header)) {
            throw runtime_error("Missing column: " + header);
        }
    }

    vector<Record> records;

    for (size_t i = 1; i < rows.size(); ++i) {
        if (rows[i].size() != headers.size()) {
            throw runtime_error(
                "Invalid column count at line " + to_string(i + 1)
            );
        }

        auto get = [&](const string& name) {
            return trim(rows[i][indexes.at(name)]);
        };

        Record r;

        r.timestamp = get("timestamp");
        r.artifact = lower(get("artifact"));
        r.path = get("path");
        r.normalizedPath = normalizePath(r.path);
        r.sha256 = lower(get("sha256"));
        r.eventId = get("event_id");
        r.details = get("details");

        if (!ARTIFACTS.count(r.artifact)) {
            throw runtime_error("Invalid artifact at line " +
                to_string(i + 1));
        }

        if (!validTimestamp(r.timestamp)) {
            throw runtime_error("Invalid timestamp at line " +
                to_string(i + 1));
        }

        if (r.path.empty()) {
            throw runtime_error("Missing path at line " +
                to_string(i + 1));
        }

        if (!validHash(r.sha256)) {
            throw runtime_error("Invalid SHA-256 at line " +
                to_string(i + 1));
        }

        if (!r.eventId.empty() &&
            !regex_match(r.eventId, regex("^[0-9]+$"))) {
            throw runtime_error("Invalid event ID at line " +
                to_string(i + 1));
        }

        auto result = classify(r);
        r.classification = result.first;
        r.explanation = result.second;

        records.push_back(r);
    }

    return records;
}

string jsonEscape(const string& value) {
    ostringstream out;

    for (unsigned char c : value) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20) {
                    out << "\\u"
                        << hex << setw(4) << setfill('0')
                        << static_cast<int>(c)
                        << dec;
                } else {
                    out << static_cast<char>(c);
                }
        }
    }

    return out.str();
}

void printArray(ostream& out, const set<string>& values) {
    out << "[";

    bool first = true;

    for (const auto& value : values) {
        if (!first) out << ", ";
        first = false;
        out << "\"" << jsonEscape(value) << "\"";
    }

    out << "]";
}

void writeReport(const vector<Record>& records,
                 const string& filename) {
    map<string, vector<Record>> groups;
    map<string, int> counts;

    for (const auto& artifact : ARTIFACTS) {
        counts[artifact] = 0;
    }

    for (const auto& record : records) {
        groups[record.normalizedPath].push_back(record);
        counts[record.artifact]++;
    }

    ofstream out(filename);

    if (!out) {
        throw runtime_error("Cannot create report file");
    }

    out << "{\n";
    out << "  \"report_type\": \"Windows Forensic Artifact Analysis\",\n";
    out << "  \"record_count\": " << records.size() << ",\n";
    out << "  \"unique_paths\": " << groups.size() << ",\n";

    out << "  \"artifact_summary\": {\n";

    bool first = true;

    for (const auto& [artifact, count] : counts) {
        if (!first) out << ",\n";
        first = false;

        out << "    \"" << artifact << "\": " << count;
    }

    out << "\n  },\n";
    out << "  \"findings\": [\n";

    first = true;

    for (const auto& [normalizedPath, entries] : groups) {
        set<string> artifacts;
        set<string> hashes;
        set<string> executionSources;
        set<string> inventorySources;

        bool persistence = false;
        string firstObserved = entries[0].timestamp;
        string lastObserved = entries[0].timestamp;

        for (const auto& e : entries) {
            artifacts.insert(e.artifact);

            if (!e.sha256.empty()) {
                hashes.insert(e.sha256);
            }

            if (e.classification == "execution_evidence") {
                executionSources.insert(e.artifact);
            }

            if (e.artifact == "amcache" ||
                e.artifact == "shimcache") {
                inventorySources.insert(e.artifact);
            }

            if (e.classification == "persistence_indicator") {
                persistence = true;
            }

            firstObserved = min(firstObserved, e.timestamp);
            lastObserved = max(lastObserved, e.timestamp);
        }

        string assessment = persistence
            ? "POTENTIAL_PERSISTENCE"
            : !executionSources.empty()
                ? "EXECUTION_EVIDENCE"
                : !inventorySources.empty()
                    ? "INVENTORY_OR_COMPATIBILITY_ONLY"
                    : "REVIEW_REQUIRED";

        if (!first) out << ",\n";
        first = false;

        out << "    {\n";
        out << "      \"path\": \""
            << jsonEscape(entries[0].path) << "\",\n";

        out << "      \"normalized_path\": \""
            << jsonEscape(normalizedPath) << "\",\n";

        out << "      \"artifact_count\": " << entries.size() << ",\n";

        out << "      \"artifacts\": ";
        printArray(out, artifacts);
        out << ",\n";

        out << "      \"sha256_values\": ";
        printArray(out, hashes);
        out << ",\n";

        out << "      \"execution_corroborated\": "
            << (executionSources.empty() ? "false" : "true") << ",\n";

        out << "      \"execution_sources\": ";
        printArray(out, executionSources);
        out << ",\n";

        out << "      \"inventory_sources\": ";
        printArray(out, inventorySources);
        out << ",\n";

        out << "      \"persistence_indicator\": "
            << (persistence ? "true" : "false") << ",\n";

        out << "      \"first_observed\": \""
            << jsonEscape(firstObserved) << "\",\n";

        out << "      \"last_observed\": \""
            << jsonEscape(lastObserved) << "\",\n";

        out << "      \"assessment\": \"" << assessment << "\"\n";
        out << "    }";
    }

    out << "\n  ],\n";

    out << "  \"limitations\": [\n";
    out << "    \"Prefetch is execution-related evidence, not definitive attribution.\",\n";
    out << "    \"Amcache does not independently prove execution.\",\n";
    out << "    \"Shimcache does not independently prove execution.\",\n";
    out << "    \"Registry indicators require contextual validation.\",\n";
    out << "    \"Missing artifacts do not establish that an event did not occur.\",\n";
    out << "    \"Timestamps must be interpreted using their original time zones.\"\n";
    out << "  ]\n";
    out << "}\n";

    if (!out.good()) {
        throw runtime_error("Failed while writing report");
    }
}

int main(int argc, char* argv[]) {
    try {
        if (argc < 2 || argc > 3) {
            cerr << "Usage: windows_forensics input.csv [output.json]\n";
            return 1;
        }

        string input = argv[1];
        string output = argc == 3
            ? argv[2]
            : "windows_forensics_report.json";

        if (input == output) {
            throw runtime_error(
                "Output cannot overwrite the evidence CSV"
            );
        }

        auto records = loadRecords(input);
        writeReport(records, output);

        cout << "Analysis completed successfully.\n";
        cout << "Records analyzed: " << records.size() << "\n";
        cout << "Report: " << output << "\n";

        return 0;

    } catch (const exception& error) {
        cerr << "Analysis failed: " << error.what() << "\n";
        return 1;
    }
}
