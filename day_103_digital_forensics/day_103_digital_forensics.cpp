/*
 * Digital Forensics Evidence Management System
 * C++17
 *
 * Dependency: OpenSSL development library.
 *
 * Features:
 * - File-level forensic evidence acquisition.
 * - SHA-256 hashing.
 * - Chain-of-custody recording.
 * - Evidence integrity verification.
 * - Hash-linked audit records.
 * - Input validation and error handling.
 */

#include <openssl/sha.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

class ForensicError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

std::string sha256(const fs::path& filePath) {
    std::ifstream input(filePath, std::ios::binary);

    if (!input) {
        throw ForensicError("Cannot open evidence file.");
    }

    EVP_MD_CTX* context = EVP_MD_CTX_new();

    if (!context) {
        throw ForensicError("Cannot allocate hashing context.");
    }

    if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(context);
        throw ForensicError("SHA-256 initialization failed.");
    }

    std::array<char, 1024 * 1024> buffer{};

    while (input) {
        input.read(buffer.data(), buffer.size());
        std::streamsize count = input.gcount();

        if (count > 0 &&
            EVP_DigestUpdate(context, buffer.data(),
                             static_cast<size_t>(count)) != 1) {
            EVP_MD_CTX_free(context);
            throw ForensicError("SHA-256 update failed.");
        }
    }

    if (input.bad()) {
        EVP_MD_CTX_free(context);
        throw ForensicError("Error reading file.");
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestLength = 0;

    if (EVP_DigestFinal_ex(
            context, digest, &digestLength) != 1) {
        EVP_MD_CTX_free(context);
        throw ForensicError("SHA-256 finalization failed.");
    }

    EVP_MD_CTX_free(context);

    std::ostringstream output;

    for (unsigned int i = 0; i < digestLength; ++i) {
        output << std::hex << std::setw(2)
               << std::setfill('0')
               << static_cast<unsigned int>(digest[i]);
    }

    return output.str();
}

std::string utcNow() {
    auto now = std::chrono::system_clock::now();
    auto time = std::chrono::system_clock::to_time_t(now);

    std::tm utc{};

#ifdef _WIN32
    gmtime_s(&utc, &time);
#else
    gmtime_r(&time, &utc);
#endif

    std::ostringstream output;
    output << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    return output.str();
}

std::string hexEncode(const std::string& value) {
    std::ostringstream output;

    for (unsigned char c : value) {
        output << std::hex << std::setw(2)
               << std::setfill('0')
               << static_cast<unsigned int>(c);
    }

    return output.str();
}

std::string hexDecode(const std::string& value) {
    if (value.size() % 2 != 0) {
        throw ForensicError("Invalid encoded ledger field.");
    }

    std::string result;

    for (size_t i = 0; i < value.size(); i += 2) {
        unsigned int byte = 0;
        std::istringstream input(value.substr(i, 2));
        input >> std::hex >> byte;

        if (input.fail() || byte > 255) {
            throw ForensicError("Invalid encoded ledger field.");
        }

        result.push_back(static_cast<char>(byte));
    }

    return result;
}

void validate(const std::string& value, const std::string& field) {
    if (value.empty() || value.size() > 128) {
        throw ForensicError("Invalid " + field + ".");
    }

    for (unsigned char c : value) {
        if (c < 32 || c == 127) {
            throw ForensicError("Invalid characters in " + field + ".");
        }
    }
}

std::vector<std::string> split(
    const std::string& value, char delimiter
) {
    std::vector<std::string> result;
    std::stringstream input(value);
    std::string field;

    while (std::getline(input, field, delimiter)) {
        result.push_back(field);
    }

    return result;
}

std::string eventDigest(
    const std::string& sequence,
    const std::string& timestamp,
    const std::string& action,
    const std::string& actor,
    const std::string& details,
    const std::string& previous
) {
    std::string canonical =
        sequence + "|" + timestamp + "|" + action + "|" +
        actor + "|" + details + "|" + previous;

    EVP_MD_CTX* context = EVP_MD_CTX_new();

    if (!context) {
        throw ForensicError("Cannot allocate digest context.");
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;

    bool success =
        EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
        EVP_DigestUpdate(
            context, canonical.data(), canonical.size()
        ) == 1 &&
        EVP_DigestFinal_ex(context, digest, &length) == 1;

    EVP_MD_CTX_free(context);

    if (!success) {
        throw ForensicError("Event hashing failed.");
    }

    std::ostringstream output;

    for (unsigned int i = 0; i < length; ++i) {
        output << std::hex << std::setw(2)
               << std::setfill('0')
               << static_cast<unsigned int>(digest[i]);
    }

    return output.str();
}

std::vector<std::vector<std::string>> readLedger(
    const fs::path& vault
) {
    fs::path ledger = vault / "custody.tsv";
    std::vector<std::vector<std::string>> events;

    if (!fs::exists(ledger)) return events;

    std::ifstream input(ledger);

    if (!input) {
        throw ForensicError("Cannot read custody ledger.");
    }

    std::string line;

    while (std::getline(input, line)) {
        auto fields = split(line, '\t');

        if (fields.size() != 7) {
            throw ForensicError("Malformed custody ledger.");
        }

        events.push_back(fields);
    }

    return events;
}

void verifyCustody(const fs::path& vault) {
    auto events = readLedger(vault);
    std::string previous(64, '0');
    size_t expected = 1;

    for (const auto& event : events) {
        if (std::stoull(event[0]) != expected++) {
            throw ForensicError("Custody sequence mismatch.");
        }

        if (event[5] != previous) {
            throw ForensicError("Custody linkage failure.");
        }

        std::string calculated = eventDigest(
            event[0], event[1], event[2],
            event[3], event[4], event[5]
        );

        if (calculated != event[6]) {
            throw ForensicError("Custody integrity failure.");
        }

        previous = calculated;
    }
}

void appendEvent(
    const fs::path& vault,
    const std::string& action,
    const std::string& actor,
    const std::string& details
) {
    verifyCustody(vault);

    auto events = readLedger(vault);
    std::string previous = events.empty()
        ? std::string(64, '0')
        : events.back()[6];

    std::string sequence = std::to_string(events.size() + 1);
    std::string timestamp = utcNow();
    std::string encodedActor = hexEncode(actor);
    std::string encodedDetails = hexEncode(details);

    std::string digest = eventDigest(
        sequence, timestamp, action,
        encodedActor, encodedDetails, previous
    );

    fs::path ledger = vault / "custody.tsv";

    std::ofstream output(
        ledger, std::ios::app | std::ios::binary
    );

    if (!output) {
        throw ForensicError("Cannot append custody record.");
    }

    output << sequence << '\t'
           << timestamp << '\t'
           << action << '\t'
           << encodedActor << '\t'
           << encodedDetails << '\t'
           << previous << '\t'
           << digest << '\n';

    output.flush();

    if (!output) {
        throw ForensicError("Custody record write failed.");
    }
}

void acquire(
    const fs::path& source,
    const fs::path& vault,
    const std::string& caseId,
    const std::string& evidenceId,
    const std::string& collector
) {
    validate(caseId, "case ID");
    validate(evidenceId, "evidence ID");
    validate(collector, "collector");

    if (!fs::is_regular_file(source) || fs::is_symlink(source)) {
        throw ForensicError("Source must be a regular file.");
    }

    fs::create_directories(vault);

    fs::path evidence = vault / (evidenceId + ".evidence");
    fs::path manifest = vault / (evidenceId + ".manifest");

    if (fs::exists(evidence) || fs::exists(manifest)) {
        throw ForensicError("Evidence ID already exists.");
    }

    const auto originalSize = fs::file_size(source);
    const std::string originalHash = sha256(source);

    fs::path temporary = vault / (evidenceId + ".temporary");

    try {
        fs::copy_file(
            source, temporary,
            fs::copy_options::none
        );

        if (
            fs::file_size(temporary) != originalSize ||
            sha256(temporary) != originalHash
        ) {
            throw ForensicError("Acquisition verification failed.");
        }

        fs::rename(temporary, evidence);
    } catch (...) {
        std::error_code ignored;
        fs::remove(temporary, ignored);
        throw;
    }

    std::ofstream output(manifest);

    if (!output) {
        throw ForensicError("Cannot create evidence manifest.");
    }

    output << "case_id=" << hexEncode(caseId) << '\n'
           << "evidence_id=" << hexEncode(evidenceId) << '\n'
           << "source_name=" << hexEncode(source.filename().string()) << '\n'
           << "evidence_file=" << hexEncode(evidence.filename().string()) << '\n'
           << "collector=" << hexEncode(collector) << '\n'
           << "acquisition_time=" << utcNow() << '\n'
           << "file_size=" << originalSize << '\n'
           << "hash_algorithm=SHA-256\n"
           << "source_sha256=" << originalHash << '\n'
           << "evidence_sha256=" << originalHash << '\n'
           << "method=Verified file-level copy\n";

    output.flush();

    if (!output) {
        throw ForensicError("Manifest write failed.");
    }

    appendEvent(
        vault, "ACQUISITION", collector,
        caseId + "|" + evidenceId + "|" + originalHash
    );

    std::cout << "Evidence acquired and verified.\n"
              << "SHA-256: " << originalHash << '\n'
              << "Size: " << originalSize << " bytes\n";
}

void transfer(
    const fs::path& vault,
    const std::string& evidenceId,
    const std::string& actor,
    const std::string& recipient,
    const std::string& location,
    const std::string& reason
) {
    validate(evidenceId, "evidence ID");
    validate(actor, "actor");
    validate(recipient, "recipient");
    validate(location, "location");
    validate(reason, "reason");

    fs::path manifest = vault / (evidenceId + ".manifest");

    if (!fs::is_regular_file(manifest)) {
        throw ForensicError("Evidence manifest not found.");
    }

    verifyCustody(vault);

    appendEvent(
        vault, "TRANSFER", actor,
        evidenceId + "|" + recipient + "|" +
        location + "|" + reason
    );

    std::cout << "Custody transfer recorded.\n";
}

void verifyEvidence(
    const fs::path& vault,
    const std::string& evidenceId
) {
    validate(evidenceId, "evidence ID");

    fs::path manifest = vault / (evidenceId + ".manifest");
    fs::path evidence = vault / (evidenceId + ".evidence");

    if (!fs::is_regular_file(manifest) ||
        !fs::is_regular_file(evidence)) {
        throw ForensicError("Evidence or manifest missing.");
    }

    std::ifstream input(manifest);
    std::string line;
    std::string expectedHash;
    uintmax_t expectedSize = 0;

    while (std::getline(input, line)) {
        if (line.rfind("evidence_sha256=", 0) == 0) {
            expectedHash = line.substr(16);
        }

        if (line.rfind("file_size=", 0) == 0) {
            expectedSize = std::stoull(line.substr(10));
        }
    }

    verifyCustody(vault);

    const std::string actualHash = sha256(evidence);
    const uintmax_t actualSize = fs::file_size(evidence);

    bool valid =
        !expectedHash.empty() &&
        actualHash == expectedHash &&
        actualSize == expectedSize;

    std::cout << "Evidence ID: " << evidenceId << '\n'
              << "SHA-256: " << actualHash << '\n'
              << "Size: " << actualSize << " bytes\n"
              << "Integrity: " << (valid ? "VERIFIED" : "FAILED")
              << '\n';

    if (!valid) {
        throw ForensicError("Evidence integrity verification failed.");
    }
}

int main(int argc, char* argv[]) {
    try {
        if (argc < 2) {
            throw ForensicError(
                "Usage: forensic acquire|transfer|verify ..."
            );
        }

        std::string command = argv[1];

        if (command == "acquire" && argc == 7) {
            acquire(argv[2], argv[3], argv[4], argv[5], argv[6]);
        } else if (command == "transfer" && argc == 8) {
            transfer(
                argv[2], argv[3], argv[4],
                argv[5], argv[6], argv[7]
            );
        } else if (command == "verify" && argc == 4) {
            verifyEvidence(argv[2], argv[3]);
        } else {
            throw ForensicError(
                "Invalid arguments. Check README usage instructions."
            );
        }
    } catch (const std::exception& error) {
        std::cerr << "ERROR: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
