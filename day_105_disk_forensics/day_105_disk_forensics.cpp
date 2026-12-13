#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/evp.h>

namespace fs = std::filesystem;

constexpr std::size_t MAX_FILE_SIZE = 100 * 1024 * 1024;
constexpr std::size_t MAX_ROWS = 1000000;

const std::vector<std::string> FIELDS = {
    "artifact_type", "path", "source",
    "created_utc", "modified_utc", "accessed_utc",
    "size_bytes", "sha256", "url", "title", "deleted"
};

const std::vector<std::string> VALID_TYPES = {
    "filesystem", "browser_history", "deleted_file", "metadata"
};

struct Evidence {
    std::string type;
    std::string path;
    std::string source;
    std::string created;
    std::string modified;
    std::string accessed;
    std::string hash;
    std::string url;
    std::string title;
    std::string verification;
    long long size = -1;
    bool deleted = false;
};

std::string trim(const std::string& value) {
    const auto start = value.find_first_not_of(" \t\r\n");

    if (start == std::string::npos) return "";

    const auto end = value.find_last_not_of(" \t\r\n");

    return value.substr(start, end - start + 1);
}

std::string lower(std::string value) {
    std::transform(
        value.begin(), value.end(), value.begin(),
        [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        }
    );

    return value;
}

std::vector<std::string> parseCSVLine(const std::string& line) {
    std::vector<std::string> fields;
    std::string field;
    bool quoted = false;

    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];

        if (quoted) {
            if (c == '"' && i + 1 < line.size() && line[i + 1] == '"') {
                field += '"';
                ++i;
            } else if (c == '"') {
                quoted = false;
            } else {
                field += c;
            }
        } else if (c == '"') {
            if (!field.empty()) {
                throw std::runtime_error("Invalid CSV quote placement");
            }
            quoted = true;
        } else if (c == ',') {
            fields.push_back(field);
            field.clear();
        } else {
            field += c;
        }
    }

    if (quoted) {
        throw std::runtime_error("Unclosed CSV quoted field");
    }

    fields.push_back(field);

    return fields;
}

bool validTimestamp(const std::string& value) {
    if (value.empty()) return true;

    static const std::regex pattern(
        R"(^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$)"
    );

    return std::regex_match(value, pattern);
}

bool validHash(const std::string& hash) {
    if (hash.empty()) return true;

    static const std::regex pattern("^[a-fA-F0-9]{64}$");

    return std::regex_match(hash, pattern);
}

std::string sha256(const fs::path& filePath) {
    std::ifstream file(filePath, std::ios::binary);

    if (!file) {
        throw std::runtime_error("Unable to open evidence file");
    }

    EVP_MD_CTX* context = EVP_MD_CTX_new();

    if (!context) {
        throw std::runtime_error("Unable to initialize SHA-256");
    }

    if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(context);
        throw std::runtime_error("SHA-256 initialization failed");
    }

    char buffer[1024 * 1024];

    while (file.read(buffer, sizeof(buffer)) || file.gcount() > 0) {
        if (EVP_DigestUpdate(
                context,
                buffer,
                static_cast<std::size_t>(file.gcount())
            ) != 1) {
            EVP_MD_CTX_free(context);
            throw std::runtime_error("Hash calculation failed");
        }
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;

    if (EVP_DigestFinal_ex(context, digest, &length) != 1) {
        EVP_MD_CTX_free(context);
        throw std::runtime_error("Hash finalization failed");
    }

    EVP_MD_CTX_free(context);

    std::ostringstream output;

    for (unsigned int i = 0; i < length; ++i) {
        output << std::hex << std::setfill('0')
               << std::setw(2) << static_cast<int>(digest[i]);
    }

    return output.str();
}

bool insideRoot(const fs::path& root, const fs::path& candidate) {
    auto rootIt = root.begin();
    auto candidateIt = candidate.begin();

    for (; rootIt != root.end(); ++rootIt, ++candidateIt) {
        if (candidateIt == candidate.end() || *rootIt != *candidateIt) {
            return false;
        }
    }

    return true;
}

Evidence analyze(
    const std::map<std::string, std::string>& row,
    const fs::path& root
) {
    Evidence result;

    result.type = lower(trim(row.at("artifact_type")));

    if (std::find(
            VALID_TYPES.begin(),
            VALID_TYPES.end(),
            result.type
        ) == VALID_TYPES.end()) {
        throw std::runtime_error("Unsupported artifact type");
    }

    result.path = trim(row.at("path"));
    result.source = trim(row.at("source"));

    result.created = trim(row.at("created_utc"));
    result.modified = trim(row.at("modified_utc"));
    result.accessed = trim(row.at("accessed_utc"));

    if (!validTimestamp(result.created) ||
        !validTimestamp(result.modified) ||
        !validTimestamp(result.accessed)) {
        throw std::runtime_error("Invalid timestamp");
    }

    std::string sizeValue = trim(row.at("size_bytes"));

    if (!sizeValue.empty()) {
        std::size_t position = 0;

        try {
            result.size = std::stoll(sizeValue, &position);
        } catch (...) {
            throw std::runtime_error("Invalid file size");
        }

        if (position != sizeValue.size() || result.size < 0) {
            throw std::runtime_error("Invalid file size");
        }
    }

    result.hash = lower(trim(row.at("sha256")));

    if (!validHash(result.hash)) {
        throw std::runtime_error("Invalid SHA-256 hash");
    }

    result.url = trim(row.at("url"));
    result.title = trim(row.at("title"));

    const std::string deleted = lower(trim(row.at("deleted")));

    result.deleted =
        deleted == "true" || deleted == "1" || deleted == "yes";

    result.verification = "not_requested";

    if (!result.hash.empty() &&
        !result.path.empty() &&
        result.type == "filesystem") {

        fs::path candidate = fs::weakly_canonical(
            root / result.path
        );

        if (!insideRoot(root, candidate)) {
            throw std::runtime_error("Path escapes evidence directory");
        }

        if (fs::is_regular_file(candidate)) {
            result.verification =
                sha256(candidate) == result.hash ? "match" : "mismatch";
        } else {
            result.verification = "file_unavailable";
        }
    }

    return result;
}

std::string jsonEscape(const std::string& value) {
    std::ostringstream output;

    for (unsigned char c : value) {
        switch (c) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (c < 32) {
                    output << "\\u"
                           << std::hex << std::setw(4)
                           << std::setfill('0') << static_cast<int>(c);
                } else {
                    output << c;
                }
        }
    }

    return output.str();
}

std::string jsonString(const std::string& value) {
    return value.empty() ? "null" : "\"" + jsonEscape(value) + "\"";
}

int main(int argc, char* argv[]) {
    try {
        if (argc != 5 && argc != 7) {
            throw std::runtime_error(
                "Usage: disk_forensics --manifest evidence.csv "
                "--root ./evidence [--output report.json]"
            );
        }

        std::string manifest;
        std::string rootArgument;
        std::string output = "forensic_report.json";

        for (int i = 1; i < argc; i += 2) {
            std::string option = argv[i];

            if (i + 1 >= argc) {
                throw std::runtime_error("Missing argument value");
            }

            if (option == "--manifest") manifest = argv[i + 1];
            else if (option == "--root") rootArgument = argv[i + 1];
            else if (option == "--output") output = argv[i + 1];
            else throw std::runtime_error("Unknown argument: " + option);
        }

        if (manifest.empty() || rootArgument.empty()) {
            throw std::runtime_error("Manifest and root are required");
        }

        fs::path root = fs::canonical(rootArgument);
        fs::path manifestPath = fs::canonical(manifest);
        fs::path outputPath = fs::absolute(output).lexically_normal();

        if (!fs::is_directory(root) || !fs::is_regular_file(manifestPath)) {
            throw std::runtime_error("Invalid input paths");
        }

        if (fs::file_size(manifestPath) > MAX_FILE_SIZE) {
            throw std::runtime_error("Manifest exceeds maximum size");
        }

        if (outputPath == manifestPath ||
            insideRoot(root, outputPath)) {
            throw std::runtime_error("Unsafe output location");
        }

        std::ifstream input(manifestPath);

        if (!input) {
            throw std::runtime_error("Cannot open manifest");
        }

        std::string line;

        if (!std::getline(input, line)) {
            throw std::runtime_error("Missing CSV header");
        }

        auto headers = parseCSVLine(line);

        if (!headers.empty() && headers[0].size() >= 3 &&
            static_cast<unsigned char>(headers[0][0]) == 0xEF) {
            headers[0] = headers[0].substr(3);
        }

        std::map<std::string, std::size_t> indices;

        for (std::size_t i = 0; i < headers.size(); ++i) {
            indices[trim(headers[i])] = i;
        }

        for (const auto& field : FIELDS) {
            if (!indices.count(field)) {
                throw std::runtime_error("Missing CSV column: " + field);
            }
        }

        std::vector<Evidence> evidence;
        std::vector<std::pair<int, std::string>> errors;

        int lineNumber = 1;

        while (std::getline(input, line)) {
            ++lineNumber;

            if (lineNumber > static_cast<int>(MAX_ROWS + 1)) {
                throw std::runtime_error("Maximum record count exceeded");
            }

            try {
                auto values = parseCSVLine(line);

                if (values.size() != headers.size()) {
                    throw std::runtime_error("CSV column count mismatch");
                }

                std::map<std::string, std::string> row;

                for (const auto& field : FIELDS) {
                    row[field] = values[indices.at(field)];
                }

                evidence.push_back(analyze(row, root));

            } catch (const std::exception& error) {
                errors.emplace_back(lineNumber, error.what());
            }
        }

        std::map<std::string, int> types;
        std::map<std::string, int> hashes;
        int deletedCount = 0;

        for (const auto& record : evidence) {
            types[record.type]++;
            hashes[record.verification]++;
            if (record.deleted) deletedCount++;
        }

        std::ofstream report(outputPath);

        if (!report) {
            throw std::runtime_error("Cannot create report");
        }

        report << "{\n\"report_version\":\"1.0\",\n";
        report << "\"summary\":{\n";
        report << "\"total_records\":" << evidence.size() << ",\n";
        report << "\"invalid_records\":" << errors.size() << ",\n";
        report << "\"deleted_file_records\":" << deletedCount << ",\n";
        report << "\"artifact_types\":{";

        bool first = true;

        for (const auto& item : types) {
            if (!first) report << ",";
            first = false;
            report << "\"" << jsonEscape(item.first) << "\":" << item.second;
        }

        report << "},\n\"hash_verification\":{";

        first = true;

        for (const auto& item : hashes) {
            if (!first) report << ",";
            first = false;
            report << "\"" << jsonEscape(item.first) << "\":" << item.second;
        }

        report << "}\n},\n\"evidence\":[\n";

        for (std::size_t i = 0; i < evidence.size(); ++i) {
            const auto& e = evidence[i];

            if (i) report << ",\n";

            report << "{"
                << "\"artifact_type\":\"" << jsonEscape(e.type) << "\","
                << "\"path\":" << jsonString(e.path) << ","
                << "\"source\":" << jsonString(e.source) << ","
                << "\"created_utc\":" << jsonString(e.created) << ","
                << "\"modified_utc\":" << jsonString(e.modified) << ","
                << "\"accessed_utc\":" << jsonString(e.accessed) << ","
                << "\"size_bytes\":"
                << (e.size < 0 ? "null" : std::to_string(e.size)) << ","
                << "\"sha256\":" << jsonString(e.hash) << ","
                << "\"url\":" << jsonString(e.url) << ","
                << "\"title\":" << jsonString(e.title) << ","
                << "\"deleted\":" << (e.deleted ? "true" : "false") << ","
                << "\"hash_verification\":\""
                << e.verification << "\"}";
        }

        report << "\n],\n\"validation_errors\":[\n";

        for (std::size_t i = 0; i < errors.size(); ++i) {
            if (i) report << ",\n";

            report << "{\"line\":" << errors[i].first
                   << ",\"error\":\""
                   << jsonEscape(errors[i].second) << "\"}";
        }

        report << "\n]\n}\n";

        report.close();

        if (!report) {
            throw std::runtime_error("Report writing failed");
        }

        std::cout << "Valid records: " << evidence.size() << "\n";
        std::cout << "Invalid records: " << errors.size() << "\n";
        std::cout << "Deleted-file records: " << deletedCount << "\n";
        std::cout << "Report saved: " << outputPath << "\n";

        return errors.empty() ? 0 : 1;

    } catch (const std::exception& error) {
        std::cerr << "Forensic analysis failed: "
                  << error.what() << "\n";

        return 2;
    }
}
