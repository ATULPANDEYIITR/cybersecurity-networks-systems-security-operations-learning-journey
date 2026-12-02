#include <algorithm>
#include <cctype>
#include <exception>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

/*
 * Sigma Detection and Repository Governance Engine
 *
 * C++17
 *
 * Implements:
 * - Sigma rule domain modeling
 * - Log source identification
 * - Field normalization
 * - Selection evaluation
 * - Boolean condition evaluation
 * - Detection execution
 * - Rule validation
 * - Conversion to Splunk SPL
 * - Conversion to Elasticsearch DSL
 * - Detection statistics
 *
 * Standard library only.
 */

namespace sigma {

// ============================================================
// 1. DOMAIN ENUMERATIONS
// ============================================================

enum class Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical
};

enum class RuleStatus {
    Experimental,
    Test,
    Stable,
    Deprecated
};

enum class LogCategory {
    ProcessCreation,
    NetworkConnection,
    Authentication,
    FileAccess,
    DNSQuery
};

std::string toString(Severity severity) {
    switch (severity) {
        case Severity::Informational: return "informational";
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    throw std::invalid_argument("Unknown severity.");
}

std::string toString(LogCategory category) {
    switch (category) {
        case LogCategory::ProcessCreation: return "process_creation";
        case LogCategory::NetworkConnection: return "network_connection";
        case LogCategory::Authentication: return "authentication";
        case LogCategory::FileAccess: return "file_access";
        case LogCategory::DNSQuery: return "dns_query";
    }
    throw std::invalid_argument("Unknown log category.");
}

// ============================================================
// 2. DOMAIN STRUCTURES
// ============================================================

struct LogSource {
    LogCategory category;
    std::string product;
    std::string service;

    bool matches(
        const std::unordered_map<std::string, std::string>& event
    ) const {

        auto categoryIt = event.find("category");
        auto productIt = event.find("product");

        if (categoryIt == event.end() ||
            productIt == event.end()) {
            return false;
        }

        if (categoryIt->second != toString(category) ||
            productIt->second != product) {
            return false;
        }

        if (!service.empty()) {
            auto serviceIt = event.find("service");

            if (serviceIt == event.end() ||
                serviceIt->second != service) {
                return false;
            }
        }

        return true;
    }
};

struct Selection {
    std::string name;
    std::unordered_map<std::string, std::vector<std::string>> fields;
};

struct SigmaRule {
    std::string id;
    std::string title;
    std::string description;
    LogSource logsource;
    std::vector<Selection> selections;
    std::string condition;
    Severity level;
    RuleStatus status;
    std::vector<std::string> tags;
    std::vector<std::string> falsepositives;
};

struct DetectionResult {
    std::string ruleId;
    std::string title;
    bool matched;
    Severity severity;
    std::vector<std::string> matchedSelections;
};

// ============================================================
// 3. FIELD NORMALIZATION
// ============================================================

class EventNormalizer {
private:
    const std::unordered_map<std::string, std::string> aliases = {
        {"Image", "process.executable"},
        {"CommandLine", "process.command_line"},
        {"ParentImage", "process.parent.executable"},
        {"User", "user.name"},
        {"DestinationIp", "destination.ip"},
        {"DestinationPort", "destination.port"},
        {"SourceIp", "source.ip"},
        {"TargetFilename", "file.path"},
        {"QueryName", "dns.question.name"}
    };

public:
    std::unordered_map<std::string, std::string> normalize(
        const std::unordered_map<std::string, std::string>& raw
    ) const {

        std::unordered_map<std::string, std::string> normalized;

        for (const auto& [key, value] : raw) {
            auto it = aliases.find(key);

            const std::string& target =
                it == aliases.end() ? key : it->second;

            if (!normalized.emplace(target, value).second) {
                throw std::runtime_error(
                    "Conflicting normalized event fields: " + target
                );
            }
        }

        return normalized;
    }
};

// ============================================================
// 4. STRING UTILITIES
// ============================================================

std::string lowercase(std::string value) {
    std::transform(
        value.begin(),
        value.end(),
        value.begin(),
        [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        }
    );
    return value;
}

std::string escapeJson(const std::string& input) {
    std::ostringstream output;

    for (unsigned char c : input) {
        switch (c) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (c < 0x20) {
                    output << "?";
                } else {
                    output << c;
                }
        }
    }

    return output.str();
}

// ============================================================
// 5. RULE VALIDATION
// ============================================================

class RuleValidator {
public:
    static void validate(const SigmaRule& rule) {

        if (rule.id.empty()) {
            throw std::invalid_argument(
                "Rule identifier is required."
            );
        }

        if (rule.title.empty()) {
            throw std::invalid_argument(
                "Rule title is required."
            );
        }

        if (rule.description.empty()) {
            throw std::invalid_argument(
                "Rule description is required."
            );
        }

        if (rule.selections.empty()) {
            throw std::invalid_argument(
                "At least one selection is required."
            );
        }

        if (rule.condition.empty()) {
            throw std::invalid_argument(
                "Detection condition is required."
            );
        }

        std::set<std::string> names;

        for (const auto& selection : rule.selections) {

            if (selection.name.empty()) {
                throw std::invalid_argument(
                    "Selection name cannot be empty."
                );
            }

            if (!names.insert(selection.name).second) {
                throw std::invalid_argument(
                    "Duplicate selection name."
                );
            }

            if (selection.fields.empty()) {
                throw std::invalid_argument(
                    "Selection cannot be empty."
                );
            }

            for (const auto& [field, values] : selection.fields) {
                if (field.empty() || values.empty()) {
                    throw std::invalid_argument(
                        "Invalid selection field or value."
                    );
                }
            }
        }

        for (const auto& selection : rule.selections) {
            if (rule.condition.find(selection.name) ==
                std::string::npos) {
                continue;
            }
        }
    }
};

// ============================================================
// 6. VALUE MATCHING
// ============================================================

bool matchValue(
    const std::string& actual,
    const std::vector<std::string>& expected,
    const std::string& modifier
) {

    const std::string value = lowercase(actual);

    for (const auto& candidate : expected) {

        const std::string target = lowercase(candidate);

        if (modifier.empty()) {
            if (value == target) return true;
        }

        else if (modifier == "contains") {
            if (value.find(target) != std::string::npos) {
                return true;
            }
        }

        else if (modifier == "startswith") {
            if (value.rfind(target, 0) == 0) {
                return true;
            }
        }

        else if (modifier == "endswith") {
            if (
                value.size() >= target.size() &&
                value.compare(
                    value.size() - target.size(),
                    target.size(),
                    target
                ) == 0
            ) {
                return true;
            }
        }

        else if (modifier == "re") {
            try {
                if (std::regex_search(
                    actual,
                    std::regex(candidate, std::regex::icase)
                )) {
                    return true;
                }
            } catch (const std::regex_error&) {
                throw std::invalid_argument(
                    "Invalid regular expression."
                );
            }
        }

        else {
            throw std::invalid_argument(
                "Unsupported Sigma modifier: " + modifier
            );
        }
    }

    return false;
}

// ============================================================
// 7. SELECTION EVALUATION
// ============================================================

bool evaluateSelection(
    const Selection& selection,
    const std::unordered_map<std::string, std::string>& event
) {

    for (const auto& [rawField, expected] : selection.fields) {

        const std::size_t separator = rawField.find('|');

        const std::string field = rawField.substr(0, separator);

        const std::string modifier =
            separator == std::string::npos
                ? ""
                : rawField.substr(separator + 1);

        auto it = event.find(field);

        if (it == event.end()) {
            return false;
        }

        if (!matchValue(it->second, expected, modifier)) {
            return false;
        }
    }

    return true;
}

// ============================================================
// 8. BOOLEAN CONDITION PARSER
// ============================================================

class ConditionParser {
private:
    std::vector<std::string> tokens;
    std::unordered_map<std::string, bool> selections;
    std::size_t position = 0;

    bool parsePrimary() {

        if (position >= tokens.size()) {
            throw std::invalid_argument(
                "Unexpected end of condition."
            );
        }

        const std::string token = tokens[position++];

        if (token == "(") {
            bool value = parseOr();

            if (position >= tokens.size() ||
                tokens[position++] != ")") {
                throw std::invalid_argument(
                    "Unbalanced parentheses."
                );
            }

            return value;
        }

        auto it = selections.find(token);

        if (it == selections.end()) {
            throw std::invalid_argument(
                "Unknown selection: " + token
            );
        }

        return it->second;
    }

    bool parseNot() {
        if (position < tokens.size() &&
            tokens[position] == "not") {
            position++;
            return !parseNot();
        }

        return parsePrimary();
    }

    bool parseAnd() {
        bool result = parseNot();

        while (position < tokens.size() &&
               tokens[position] == "and") {
            position++;
            bool right = parseNot();
            result = result && right;
        }

        return result;
    }

    bool parseOr() {
        bool result = parseAnd();

        while (position < tokens.size() &&
               tokens[position] == "or") {
            position++;
            bool right = parseAnd();
            result = result || right;
        }

        return result;
    }

public:
    ConditionParser(
        const std::string& expression,
        std::unordered_map<std::string, bool> values
    ) : selections(std::move(values)) {

        static const std::regex tokenPattern(
            R"([A-Za-z_][A-Za-z0-9_]*|\(|\))"
        );

        for (
            std::sregex_iterator it(
                expression.begin(),
                expression.end(),
                tokenPattern
            ), end;
            it != end;
            ++it
        ) {
            tokens.push_back(it->str());
        }

        if (tokens.empty()) {
            throw std::invalid_argument(
                "Empty detection condition."
            );
        }
    }

    bool evaluate() {
        bool result = parseOr();

        if (position != tokens.size()) {
            throw std::invalid_argument(
                "Unexpected condition tokens."
            );
        }

        return result;
    }
};

// ============================================================
// 9. DETECTION ENGINE
// ============================================================

class DetectionEngine {
private:
    EventNormalizer normalizer;

    std::size_t processed = 0;
    std::size_t matched = 0;
    std::size_t rejected = 0;

public:
    DetectionResult evaluate(
        const SigmaRule& rule,
        const std::unordered_map<std::string, std::string>& rawEvent
    ) {

        RuleValidator::validate(rule);
        processed++;

        auto event = normalizer.normalize(rawEvent);

        if (!rule.logsource.matches(event)) {
            rejected++;

            return {
                rule.id,
                rule.title,
                false,
                rule.level,
                {}
            };
        }

        std::unordered_map<std::string, bool> results;

        for (const auto& selection : rule.selections) {
            results[selection.name] = evaluateSelection(
                selection,
                event
            );
        }

        ConditionParser parser(rule.condition, results);

        const bool detection = parser.evaluate();

        std::vector<std::string> matchedSelections;

        for (const auto& [name, value] : results) {
            if (value) {
                matchedSelections.push_back(name);
            }
        }

        std::sort(
            matchedSelections.begin(),
            matchedSelections.end()
        );

        if (detection) {
            matched++;
        }

        return {
            rule.id,
            rule.title,
            detection,
            rule.level,
            matchedSelections
        };
    }

    void printStatistics() const {
        std::cout
            << "\nENGINE STATISTICS\n"
            << "Processed: " << processed << '\n'
            << "Matched: " << matched << '\n'
            << "Source rejected: " << rejected << '\n';
    }
};

// ============================================================
// 10. RULE CONVERSION
// ============================================================

class SigmaConverter {
public:

    static std::string toSpl(const SigmaRule& rule) {

        std::vector<std::string> selections;

        for (const auto& selection : rule.selections) {

            std::vector<std::string> fields;

            for (const auto& [rawField, values] : selection.fields) {

                if (rawField.find('|') != std::string::npos) {
                    throw std::invalid_argument(
                        "SPL conversion supports exact fields only."
                    );
                }

                std::vector<std::string> alternatives;

                for (const auto& value : values) {
                    alternatives.push_back(
                        rawField + "=\"" +
                        escapeJson(value) + "\""
                    );
                }

                if (alternatives.size() == 1) {
                    fields.push_back(alternatives.front());
                } else {
                    std::ostringstream joined;

                    joined << "(";

                    for (std::size_t i = 0;
                         i < alternatives.size(); ++i) {
                        if (i) joined << " OR ";
                        joined << alternatives[i];
                    }

                    joined << ")";
                    fields.push_back(joined.str());
                }
            }

            std::ostringstream expression;

            expression << "(";

            for (std::size_t i = 0; i < fields.size(); ++i) {
                if (i) expression << " AND ";
                expression << fields[i];
            }

            expression << ")";
            selections.push_back(expression.str());
        }

        std::ostringstream output;

        output
            << "search category=\""
            << toString(rule.logsource.category)
            << "\" AND product=\""
            << rule.logsource.product
            << "\" AND (";

        for (std::size_t i = 0; i < selections.size(); ++i) {
            if (i) output << " OR ";
            output << selections[i];
        }

        output << ")";

        return output.str();
    }

    static std::string toElasticsearch(const SigmaRule& rule) {

        std::ostringstream output;

        output
            << "{\n"
            << "  \"query\": {\n"
            << "    \"bool\": {\n"
            << "      \"filter\": [\n"
            << "        {\"term\":{\"category\":\""
            << toString(rule.logsource.category)
            << "\"}},\n"
            << "        {\"term\":{\"product\":\""
            << escapeJson(rule.logsource.product)
            << "\"}}\n"
            << "      ],\n"
            << "      \"should\": [\n";

        for (std::size_t i = 0; i < rule.selections.size(); ++i) {

            if (i) output << ",\n";

            output << "        {\"bool\":{\"filter\":[";

            std::size_t fieldIndex = 0;

            for (const auto& [field, values] :
                 rule.selections[i].fields) {

                if (field.find('|') != std::string::npos) {
                    throw std::invalid_argument(
                        "Elasticsearch conversion supports exact fields only."
                    );
                }

                if (fieldIndex++) output << ",";

                if (values.size() == 1) {
                    output
                        << "{\"term\":{\""
                        << escapeJson(field)
                        << "\":\""
                        << escapeJson(values.front())
                        << "\"}}";
                } else {
                    output << "{\"terms\":{\""
                           << escapeJson(field)
                           << "\":[";

                    for (std::size_t j = 0; j < values.size(); ++j) {
                        if (j) output << ",";
                        output << "\""
                               << escapeJson(values[j])
                               << "\"";
                    }

                    output << "]}}";
                }
            }

            output << "]}}";
        }

        output
            << "\n      ],\n"
            << "      \"minimum_should_match\": 1\n"
            << "    }\n"
            << "  }\n"
            << "}";

        return output.str();
    }
};

// ============================================================
// 11. RULE REGISTRY
// ============================================================

class RuleRegistry {
private:
    std::map<std::string, SigmaRule> rules;

public:
    void registerRule(const SigmaRule& rule) {

        RuleValidator::validate(rule);

        if (rules.count(rule.id)) {
            throw std::invalid_argument(
                "Duplicate Sigma rule identifier."
            );
        }

        rules.emplace(rule.id, rule);
    }

    const SigmaRule& get(const std::string& id) const {
        auto it = rules.find(id);

        if (it == rules.end()) {
            throw std::out_of_range(
                "Sigma rule not found."
            );
        }

        return it->second;
    }

    std::vector<std::reference_wrapper<const SigmaRule>>
    findBySeverity(Severity severity) const {

        std::vector<std::reference_wrapper<const SigmaRule>> results;

        for (const auto& [id, rule] : rules) {
            if (rule.level == severity) {
                results.push_back(std::cref(rule));
            }
        }

        return results;
    }
};

// ============================================================
// 12. APPLICATION
// ============================================================

int main() {
    try {

        using namespace sigma;

        SigmaRule rule{
            "a1b2c3d4-e5f6-4789-8123-abcdef123456",
            "Suspicious PowerShell Download Activity",
            "Detects suspicious PowerShell download commands.",
            {
                LogCategory::ProcessCreation,
                "windows",
                ""
            },
            {
                {
                    "selection_process",
                    {
                        {
                            "process.executable|endswith",
                            {"powershell.exe"}
                        }
                    }
                },
                {
                    "selection_download",
                    {
                        {
                            "process.command_line|contains",
                            {
                                "DownloadString",
                                "Invoke-WebRequest"
                            }
                        }
                    }
                }
            },
            "selection_process and selection_download",
            Severity::High,
            RuleStatus::Stable,
            {"attack.execution", "attack.t1059.001"},
            {"Authorized administrative download scripts."}
        };

        RuleRegistry registry;
        registry.registerRule(rule);

        DetectionEngine engine;

        std::vector<
            std::unordered_map<std::string, std::string>
        > events = {
            {
                {"category", "process_creation"},
                {"product", "windows"},
                {"Image", "C:\\Windows\\System32\\powershell.exe"},
                {
                    "CommandLine",
                    "powershell.exe Invoke-WebRequest https://example.invalid"
                }
            },
            {
                {"category", "process_creation"},
                {"product", "windows"},
                {"Image", "C:\\Windows\\System32\\notepad.exe"},
                {"CommandLine", "notepad.exe"}
            },
            {
                {"category", "authentication"},
                {"product", "windows"},
                {"User", "administrator"}
            }
        };

        std::cout << "SIGMA DETECTION ENGINE\n";
        std::cout << "========================================\n";

        for (const auto& event : events) {

            DetectionResult result = engine.evaluate(
                registry.get(rule.id),
                event
            );

            std::cout
                << "\nRule: " << result.title
                << "\nMatched: "
                << (result.matched ? "YES" : "NO")
                << "\nSeverity: "
                << toString(result.severity)
                << "\nMatched selections: ";

            for (const auto& name : result.matchedSelections) {
                std::cout << name << " ";
            }

            std::cout << '\n';
        }

        std::cout << "\nSPL CONVERSION\n";
        std::cout << SigmaConverter::toSpl(rule) << '\n';

        std::cout << "\nELASTICSEARCH CONVERSION\n";
        std::cout
            << SigmaConverter::toElasticsearch(rule)
            << '\n';

        std::cout << "\nHIGH-SEVERITY RULES: "
                  << registry.findBySeverity(
                         Severity::High
                     ).size()
                  << '\n';

        engine.printStatistics();

        return 0;

    } catch (const std::exception& error) {

        std::cerr
            << "Execution failed: "
            << error.what()
            << '\n';

        return 1;
    }
}
