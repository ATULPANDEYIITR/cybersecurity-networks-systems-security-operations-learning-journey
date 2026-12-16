#include <algorithm>
#include <chrono>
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

#include <sys/stat.h>
#include <unistd.h>

#include <openssl/sha.h>

namespace fs = std::filesystem;

class LinuxForensics {
private:
    std::map<std::string, std::vector<std::regex>> patterns;

    std::string escapeJson(const std::string& value) {
        std::ostringstream out;

        for (unsigned char c : value) {
            switch (c) {
                case '"': out << "\\\""; break;
                case '\\': out << "\\\\"; break;
                case '\n': out << "\\n"; break;
                case '\r': out << "\\r"; break;
                case '\t': out << "\\t"; break;
                default:
                    if (c < 32) {
                        out << "\\u"
                            << std::hex
                            << std::setw(4)
                            << std::setfill('0')
                            << static_cast<int>(c);
                    } else {
                        out << c;
                    }
            }
        }

        return out.str();
    }

    std::string sha256(const fs::path& file) {
        std::ifstream input(file, std::ios::binary);

        if (!input) {
            throw std::runtime_error("Cannot open file for hashing.");
        }

        SHA256_CTX context;
        SHA256_Init(&context);

        char buffer[8192];

        while (input.read(buffer, sizeof(buffer)) || input.gcount()) {
            SHA256_Update(
                &context,
                buffer,
                static_cast<size_t>(input.gcount())
            );
        }

        unsigned char digest[SHA256_DIGEST_LENGTH];
        SHA256_Final(digest, &context);

        std::ostringstream output;

        for (unsigned char byte : digest) {
            output << std::hex
                   << std::setw(2)
                   << std::setfill('0')
                   << static_cast<int>(byte);
        }

        return output.str();
    }

    std::string metadata(const fs::path& file) {
        struct stat info {};

        if (lstat(file.c_str(), &info) != 0) {
            return "{\"error\":\"Metadata unavailable\"}";
        }

        std::ostringstream out;

        out << "{"
            << "\"path\":\"" << escapeJson(file.string()) << "\","
            << "\"uid\":" << info.st_uid << ","
            << "\"gid\":" << info.st_gid << ","
            << "\"size\":" << info.st_size << ","
            << "\"inode\":" << info.st_ino << ","
            << "\"links\":" << info.st_nlink << ","
            << "\"permissions\":\""
            << std::oct << (info.st_mode & 07777) << "\","
            << "\"modified_epoch\":" << info.st_mtime << ","
            << "\"changed_epoch\":" << info.st_ctime << ","
            << "\"accessed_epoch\":" << info.st_atime;

        if (S_ISREG(info.st_mode)) {
            try {
                out << ",\"sha256\":\"" << sha256(file) << "\"";
            } catch (...) {
                out << ",\"sha256\":null";
            }
        }

        out << "}";

        return out.str();
    }

    std::string analyzeFile(
        const fs::path& file,
        const std::string& category
    ) {
        std::ifstream input(file);

        if (!input) {
            return "{\"error\":\"Cannot read artifact\"}";
        }

        std::ostringstream out;
        out << "{\"path\":\"" << escapeJson(file.string())
            << "\",\"findings\":[";

        std::string line;
        int lineNumber = 0;
        bool first = true;

        while (std::getline(input, line)) {
            ++lineNumber;

            std::vector<std::string> matches;

            for (const auto& pattern : patterns.at(category)) {
                if (std::regex_search(line, pattern)) {
                    matches.push_back(pattern.str());
                }
            }

            if (matches.empty()) continue;

            if (!first) out << ",";
            first = false;

            if (line.size() > 1000) {
                line.resize(1000);
            }

            out << "{"
                << "\"line\":" << lineNumber << ","
                << "\"content\":\"" << escapeJson(line) << "\","
                << "\"matched_patterns\":[";

            for (size_t i = 0; i < matches.size(); ++i) {
                if (i) out << ",";
                out << "\"" << escapeJson(matches[i]) << "\"";
            }

            out << "]}";
        }

        out << "],\"metadata\":" << metadata(file) << "}";

        return out.str();
    }

public:
    LinuxForensics() {
        auto add = [&](const std::string& category,
                       std::vector<std::string> expressions) {
            for (const auto& expression : expressions) {
                patterns[category].emplace_back(
                    expression,
                    std::regex::icase
                );
            }
        };

        add("bash_history", {
            R"(\bcurl\b.*\|\s*(sudo\s+)?(ba)?sh)",
            R"(\bwget\b.*\|\s*(sudo\s+)?(ba)?sh)",
            R"(\buseradd\b)",
            R"(\busermod\b)",
            R"(\bchmod\s+[0-7]*777\b)",
            R"(\bbase64\s+-d\b)",
            R"(\brm\s+-rf\b)",
            R"(\bcrontab\b)",
            R"(\bauthorized_keys\b)"
        });

        add("authentication", {
            R"(Failed password)",
            R"(Invalid user)",
            R"(authentication failure)",
            R"(Accepted password)",
            R"(Accepted publickey)",
            R"(session opened)",
            R"(session closed)"
        });

        add("cron", {
            R"(curl|wget)",
            R"(base64)",
            R"(/tmp/)",
            R"(/dev/shm/)",
            R"(\bnc\b)",
            R"(\bchmod\b)",
            R"(\bpython[23]?\b)",
            R"(\bperl\b)"
        });

        add("ssh", {
            R"(ssh-rsa)",
            R"(ssh-ed25519)",
            R"(command=)",
            R"(no-pty)",
            R"(permitopen=)",
            R"(from=)"
        });
    }

    void collect(
        const fs::path& root,
        const fs::path& output,
        size_t limit
    ) {
        if (!fs::is_directory(root)) {
            throw std::runtime_error("Invalid evidence directory.");
        }

        std::map<std::string, std::vector<fs::path>> artifacts = {
            {"bash_history", {
                root / "root/.bash_history"
            }},
            {"authentication", {
                root / "var/log/auth.log",
                root / "var/log/secure"
            }},
            {"cron", {
                root / "etc/crontab"
            }},
            {"ssh", {
                root / "root/.ssh/authorized_keys",
                root / "etc/ssh/sshd_config"
            }}
        };

        for (const auto& entry : fs::directory_iterator(root / "home")) {
            if (entry.is_directory() && !entry.is_symlink()) {
                artifacts["bash_history"].push_back(
                    entry.path() / ".bash_history"
                );
            }
        }

        for (const auto& entry :
             fs::directory_iterator(root / "etc/cron.d")) {
            if (entry.is_regular_file() && !entry.is_symlink()) {
                artifacts["cron"].push_back(entry.path());
            }
        }

        std::ofstream report(output, std::ios::out);

        if (!report) {
            throw std::runtime_error("Cannot create report.");
        }

        report << "{\n\"read_only\":true,\n\"results\":{";

        bool firstCategory = true;

        for (const auto& [category, files] : artifacts) {
            if (!firstCategory) report << ",";
            firstCategory = false;

            report << "\n\"" << category << "\":[";

            bool firstFile = true;

            for (const auto& file : files) {
                std::error_code error;

                if (!fs::is_regular_file(file, error) ||
                    fs::is_symlink(file)) {
                    continue;
                }

                if (!firstFile) report << ",";
                firstFile = false;

                report << analyzeFile(file, category);
            }

            report << "]";
        }

        report << ",\n\"filesystem\":[";

        size_t count = 0;
        bool first = true;

        for (fs::recursive_directory_iterator iterator(
                 root,
                 fs::directory_options::skip_permission_denied),
             end;
             iterator != end && count < limit;
             ++iterator) {

            if (iterator->is_symlink()) {
                iterator.disable_recursion_pending();
            }

            if (!first) report << ",";
            first = false;

            report << metadata(iterator->path());
            ++count;
        }

        report << "]\n}}\n";
    }
};

int main(int argc, char* argv[]) {
    try {
        std::string root = "/";
        std::string output = "linux_forensics_report.json";
        size_t limit = 10000;

        for (int i = 1; i < argc; ++i) {
            std::string argument = argv[i];

            if (i + 1 >= argc) {
                throw std::runtime_error("Missing argument value.");
            }

            if (argument == "--root") {
                root = argv[++i];
            } else if (argument == "--output") {
                output = argv[++i];
            } else if (argument == "--limit") {
                std::string value = argv[++i];
                size_t position = 0;
                unsigned long parsed = std::stoul(value, &position);

                if (position != value.size() || parsed == 0) {
                    throw std::runtime_error("Invalid limit.");
                }

                limit = parsed;
            } else {
                throw std::runtime_error("Unknown argument: " + argument);
            }
        }

        LinuxForensics analyzer;
        analyzer.collect(root, output, limit);

        std::cout << "Forensic analysis completed.\n";
        std::cout << "Report: " << output << "\n";

        return 0;

    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << "\n";
        return 1;
    }
}
