import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/*
 * Sigma Enterprise Detection and Rule Management System
 *
 * Java 17
 *
 * Capabilities:
 * - Immutable domain records
 * - Rule validation
 * - Log source matching
 * - Event normalization
 * - Detection selections
 * - Boolean condition parsing
 * - Detection execution
 * - Enterprise rule registry
 * - Conversion to SPL
 * - Conversion to Elasticsearch DSL
 * - Detection reporting
 *
 * No third-party dependencies.
 */

public class SigmaEnterprise {

    // ========================================================
    // 1. ENUMERATIONS
    // ========================================================

    enum Severity {
        INFORMATIONAL,
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    enum RuleStatus {
        EXPERIMENTAL,
        TEST,
        STABLE,
        DEPRECATED
    }

    enum LogCategory {
        PROCESS_CREATION,
        NETWORK_CONNECTION,
        AUTHENTICATION,
        FILE_ACCESS,
        DNS_QUERY
    }

    // ========================================================
    // 2. EXCEPTIONS
    // ========================================================

    static class SigmaException extends RuntimeException {
        SigmaException(String message) {
            super(message);
        }
    }

    static class RuleValidationException extends SigmaException {
        RuleValidationException(String message) {
            super(message);
        }
    }

    static class DetectionException extends SigmaException {
        DetectionException(String message) {
            super(message);
        }
    }

    // ========================================================
    // 3. DOMAIN RECORDS
    // ========================================================

    record LogSource(
        LogCategory category,
        String product,
        String service
    ) {
        LogSource {
            Objects.requireNonNull(category);
            Objects.requireNonNull(product);

            if (product.isBlank()) {
                throw new RuleValidationException(
                    "Log source product is required."
                );
            }

            service = service == null ? "" : service;
        }

        boolean matches(Map<String, String> event) {
            return category.name().toLowerCase().equals(
                event.get("category")
            )
            && product.equals(event.get("product"))
            && (
                service.isEmpty() ||
                service.equals(event.get("service"))
            );
        }
    }

    record Selection(
        String name,
        Map<String, List<String>> fields
    ) {
        Selection {
            if (name == null || name.isBlank()) {
                throw new RuleValidationException(
                    "Selection name is required."
                );
            }

            Map<String, List<String>> copy = new LinkedHashMap<>();

            fields.forEach((field, values) -> {
                if (field == null || field.isBlank()) {
                    throw new RuleValidationException(
                        "Selection field cannot be empty."
                    );
                }

                if (values == null || values.isEmpty()) {
                    throw new RuleValidationException(
                        "Selection values cannot be empty."
                    );
                }

                copy.put(field, List.copyOf(values));
            });

            fields = Collections.unmodifiableMap(copy);
        }
    }

    record SigmaRule(
        UUID id,
        String title,
        String description,
        LogSource logsource,
        List<Selection> selections,
        String condition,
        Severity level,
        RuleStatus status,
        List<String> tags,
        List<String> falsepositives
    ) {
        SigmaRule {
            Objects.requireNonNull(id);
            Objects.requireNonNull(logsource);
            Objects.requireNonNull(level);
            Objects.requireNonNull(status);

            if (title == null || title.isBlank()) {
                throw new RuleValidationException(
                    "Rule title is required."
                );
            }

            if (description == null || description.isBlank()) {
                throw new RuleValidationException(
                    "Rule description is required."
                );
            }

            if (condition == null || condition.isBlank()) {
                throw new RuleValidationException(
                    "Detection condition is required."
                );
            }

            if (selections == null || selections.isEmpty()) {
                throw new RuleValidationException(
                    "At least one selection is required."
                );
            }

            selections = List.copyOf(selections);
            tags = List.copyOf(tags);
            falsepositives = List.copyOf(falsepositives);

            Set<String> names = new HashSet<>();

            for (Selection selection : selections) {
                if (!names.add(selection.name())) {
                    throw new RuleValidationException(
                        "Duplicate selection name."
                    );
                }
            }
        }
    }

    record DetectionResult(
        UUID ruleId,
        String title,
        boolean matched,
        Severity severity,
        List<String> matchedSelections,
        long timestamp
    ) {
        DetectionResult {
            matchedSelections = List.copyOf(matchedSelections);
        }
    }

    // ========================================================
    // 4. FIELD NORMALIZATION
    // ========================================================

    static class EventNormalizer {

        private static final Map<String, String> ALIASES = Map.of(
            "Image", "process.executable",
            "CommandLine", "process.command_line",
            "ParentImage", "process.parent.executable",
            "User", "user.name",
            "DestinationIp", "destination.ip",
            "DestinationPort", "destination.port",
            "SourceIp", "source.ip",
            "TargetFilename", "file.path",
            "QueryName", "dns.question.name"
        );

        Map<String, String> normalize(
            Map<String, String> raw
        ) {
            Map<String, String> normalized = new HashMap<>();

            raw.forEach((key, value) -> {
                String target = ALIASES.getOrDefault(key, key);

                if (normalized.putIfAbsent(target, value) != null) {
                    throw new DetectionException(
                        "Conflicting normalized field: " + target
                    );
                }
            });

            return normalized;
        }
    }

    // ========================================================
    // 5. VALUE MATCHING
    // ========================================================

    static boolean matchValue(
        String actual,
        List<String> expected,
        List<String> modifiers
    ) {

        if (actual == null) {
            return false;
        }

        String normalized = actual.toLowerCase();

        for (String modifier : modifiers) {

            switch (modifier) {

                case "contains":
                    return expected.stream().anyMatch(
                        value -> normalized.contains(
                            value.toLowerCase()
                        )
                    );

                case "startswith":
                    return expected.stream().anyMatch(
                        value -> normalized.startsWith(
                            value.toLowerCase()
                        )
                    );

                case "endswith":
                    return expected.stream().anyMatch(
                        value -> normalized.endsWith(
                            value.toLowerCase()
                        )
                    );

                case "re":
                    return expected.stream().anyMatch(
                        value -> Pattern.compile(
                            value,
                            Pattern.CASE_INSENSITIVE
                        ).matcher(actual).find()
                    );

                case "all":
                    return expected.stream().allMatch(
                        value -> normalized.equals(
                            value.toLowerCase()
                        )
                    );

                default:
                    throw new DetectionException(
                        "Unsupported modifier: " + modifier
                    );
            }
        }

        return expected.stream().anyMatch(
            value -> normalized.equals(value.toLowerCase())
        );
    }

    // ========================================================
    // 6. SELECTION EVALUATION
    // ========================================================

    static boolean evaluateSelection(
        Selection selection,
        Map<String, String> event
    ) {

        for (var entry : selection.fields().entrySet()) {

            String rawField = entry.getKey();
            String[] parts = rawField.split("\\|", -1);

            String field = parts[0];

            List<String> modifiers = new ArrayList<>();

            for (int i = 1; i < parts.length; i++) {
                modifiers.add(parts[i]);
            }

            if (!matchValue(
                event.get(field),
                entry.getValue(),
                modifiers
            )) {
                return false;
            }
        }

        return true;
    }

    // ========================================================
    // 7. CONDITION PARSER
    // ========================================================

    static class ConditionParser {

        private final List<String> tokens;
        private final Map<String, Boolean> selections;
        private int position = 0;

        ConditionParser(
            String expression,
            Map<String, Boolean> selections
        ) {
            Matcher matcher = Pattern.compile(
                "[A-Za-z_][A-Za-z0-9_]*|\\(|\\)"
            ).matcher(expression);

            tokens = new ArrayList<>();

            while (matcher.find()) {
                tokens.add(matcher.group());
            }

            if (tokens.isEmpty()) {
                throw new DetectionException(
                    "Empty detection condition."
                );
            }

            this.selections = selections;
        }

        private boolean parsePrimary() {

            if (position >= tokens.size()) {
                throw new DetectionException(
                    "Unexpected end of condition."
                );
            }

            String token = tokens.get(position++);

            if (token.equals("(")) {
                boolean result = parseOr();

                if (position >= tokens.size() ||
                    !tokens.get(position++).equals(")")) {
                    throw new DetectionException(
                        "Unbalanced parentheses."
                    );
                }

                return result;
            }

            if (!selections.containsKey(token)) {
                throw new DetectionException(
                    "Unknown selection: " + token
                );
            }

            return selections.get(token);
        }

        private boolean parseNot() {
            if (position < tokens.size() &&
                tokens.get(position).equalsIgnoreCase("not")) {
                position++;
                return !parseNot();
            }

            return parsePrimary();
        }

        private boolean parseAnd() {
            boolean result = parseNot();

            while (position < tokens.size() &&
                tokens.get(position).equalsIgnoreCase("and")) {

                position++;
                boolean right = parseNot();
                result = result && right;
            }

            return result;
        }

        private boolean parseOr() {
            boolean result = parseAnd();

            while (position < tokens.size() &&
                tokens.get(position).equalsIgnoreCase("or")) {

                position++;
                boolean right = parseAnd();
                result = result || right;
            }

            return result;
        }

        boolean evaluate() {
            boolean result = parseOr();

            if (position != tokens.size()) {
                throw new DetectionException(
                    "Unexpected trailing condition tokens."
                );
            }

            return result;
        }
    }

    // ========================================================
    // 8. DETECTION SERVICE
    // ========================================================

    static class DetectionService {

        private final EventNormalizer normalizer =
            new EventNormalizer();

        private long processed;
        private long matched;
        private long rejected;

        DetectionResult evaluate(
            SigmaRule rule,
            Map<String, String> rawEvent
        ) {
            processed++;

            Map<String, String> event =
                normalizer.normalize(rawEvent);

            if (!rule.logsource().matches(event)) {
                rejected++;

                return new DetectionResult(
                    rule.id(),
                    rule.title(),
                    false,
                    rule.level(),
                    List.of(),
                    System.currentTimeMillis()
                );
            }

            Map<String, Boolean> selectionResults =
                new LinkedHashMap<>();

            for (Selection selection : rule.selections()) {
                selectionResults.put(
                    selection.name(),
                    evaluateSelection(selection, event)
                );
            }

            boolean detection = new ConditionParser(
                rule.condition(),
                selectionResults
            ).evaluate();

            List<String> matchedNames =
                selectionResults.entrySet()
                    .stream()
                    .filter(Map.Entry::getValue)
                    .map(Map.Entry::getKey)
                    .sorted()
                    .collect(Collectors.toList());

            if (detection) {
                matched++;
            }

            return new DetectionResult(
                rule.id(),
                rule.title(),
                detection,
                rule.level(),
                matchedNames,
                System.currentTimeMillis()
            );
        }

        void printStatistics() {
            System.out.println("\nENGINE STATISTICS");
            System.out.println("Processed: " + processed);
            System.out.println("Matched: " + matched);
            System.out.println("Source rejected: " + rejected);
        }
    }

    // ========================================================
    // 9. RULE REGISTRY
    // ========================================================

    static class RuleRegistry {

        private final Map<UUID, SigmaRule> rules =
            new LinkedHashMap<>();

        void register(SigmaRule rule) {
            if (rules.containsKey(rule.id())) {
                throw new RuleValidationException(
                    "Duplicate rule identifier."
                );
            }

            rules.put(rule.id(), rule);
        }

        SigmaRule get(UUID id) {
            SigmaRule rule = rules.get(id);

            if (rule == null) {
                throw new SigmaException(
                    "Sigma rule not found."
                );
            }

            return rule;
        }

        List<SigmaRule> bySeverity(Severity severity) {
            return rules.values()
                .stream()
                .filter(rule -> rule.level() == severity)
                .toList();
        }
    }

    // ========================================================
    // 10. CONVERSION SERVICE
    // ========================================================

    static class SigmaConverter {

        static String escape(String value) {
            return value
                .replace("\\", "\\\\")
                .replace("\"", "\\\"");
        }

        static String toSpl(SigmaRule rule) {

            List<String> selections = new ArrayList<>();

            for (Selection selection : rule.selections()) {

                List<String> conditions = new ArrayList<>();

                for (var field : selection.fields().entrySet()) {

                    String[] parts = field.getKey().split("\\|");

                    if (parts.length > 1) {
                        throw new DetectionException(
                            "SPL conversion supports exact matching only."
                        );
                    }

                    List<String> alternatives =
                        field.getValue().stream()
                            .map(value ->
                                parts[0] + "=\"" +
                                escape(value) + "\""
                            )
                            .toList();

                    conditions.add(
                        alternatives.size() == 1
                            ? alternatives.get(0)
                            : "(" + String.join(
                                " OR ",
                                alternatives
                            ) + ")"
                    );
                }

                selections.add(
                    "(" + String.join(" AND ", conditions) + ")"
                );
            }

            return "search category=\"" +
                rule.logsource().category().name().toLowerCase() +
                "\" AND product=\"" +
                escape(rule.logsource().product()) +
                "\" AND (" +
                String.join(" OR ", selections) +
                ")";
        }

        static String toElasticsearch(SigmaRule rule) {

            StringBuilder json = new StringBuilder();

            json.append("""
                {
                  "query": {
                    "bool": {
                      "filter": [
                """);

            json.append(
                "{\"term\":{\"category\":\"" +
                rule.logsource().category().name().toLowerCase() +
                "\"}},"
            );

            json.append(
                "{\"term\":{\"product\":\"" +
                escape(rule.logsource().product()) +
                "\"}}"
            );

            json.append("],\"should\":[");

            for (int i = 0; i < rule.selections().size(); i++) {

                if (i > 0) json.append(",");

                Selection selection = rule.selections().get(i);

                json.append("{\"bool\":{\"filter\":[");

                int index = 0;

                for (var field : selection.fields().entrySet()) {

                    if (index++ > 0) json.append(",");

                    String[] parts = field.getKey().split("\\|");

                    if (parts.length > 1) {
                        throw new DetectionException(
                            "Elasticsearch conversion supports exact matching only."
                        );
                    }

                    List<String> values = field.getValue();

                    if (values.size() == 1) {
                        json.append(
                            "{\"term\":{\"" + escape(parts[0]) +
                            "\":\"" + escape(values.get(0)) + "\"}}"
                        );
                    } else {
                        json.append(
                            "{\"terms\":{\"" + escape(parts[0]) + "\":["
                        );

                        json.append(
                            values.stream()
                                .map(value -> "\"" + escape(value) + "\"")
                                .collect(Collectors.joining(","))
                        );

                        json.append("]}}");
                    }
                }

                json.append("]}}");
            }

            json.append("""
                      ],
                      "minimum_should_match": 1
                    }
                  }
                }
                """);

            return json.toString();
        }
    }

    // ========================================================
    // 11. APPLICATION
    // ========================================================

    public static void main(String[] args) {

        try {

            UUID ruleId = UUID.fromString(
                "a1b2c3d4-e5f6-4789-8123-abcdef123456"
            );

            SigmaRule rule = new SigmaRule(
                ruleId,
                "Suspicious PowerShell Download Activity",
                "Detects suspicious PowerShell download commands.",
                new LogSource(
                    LogCategory.PROCESS_CREATION,
                    "windows",
                    ""
                ),
                List.of(
                    new Selection(
                        "selection_process",
                        Map.of(
                            "process.executable|endswith",
                            List.of("powershell.exe")
                        )
                    ),
                    new Selection(
                        "selection_download",
                        Map.of(
                            "process.command_line|contains",
                            List.of(
                                "DownloadString",
                                "Invoke-WebRequest"
                            )
                        )
                    )
                ),
                "selection_process and selection_download",
                Severity.HIGH,
                RuleStatus.STABLE,
                List.of(
                    "attack.execution",
                    "attack.t1059.001"
                ),
                List.of(
                    "Authorized administration scripts."
                )
            );

            RuleRegistry registry = new RuleRegistry();
            registry.register(rule);

            DetectionService service = new DetectionService();

            List<Map<String, String>> events = List.of(
                Map.of(
                    "category", "process_creation",
                    "product", "windows",
                    "Image", "C:\\Windows\\System32\\powershell.exe",
                    "CommandLine",
                    "powershell.exe Invoke-WebRequest https://example.invalid"
                ),
                Map.of(
                    "category", "process_creation",
                    "product", "windows",
                    "Image", "C:\\Windows\\System32\\notepad.exe",
                    "CommandLine", "notepad.exe"
                ),
                Map.of(
                    "category", "authentication",
                    "product", "windows",
                    "User", "administrator"
                )
            );

            System.out.println("SIGMA ENTERPRISE DETECTION");
            System.out.println("==========================");

            for (Map<String, String> event : events) {

                DetectionResult result = service.evaluate(
                    registry.get(ruleId),
                    event
                );

                System.out.println(
                    "\nRule: " + result.title()
                );

                System.out.println(
                    "Matched: " + result.matched()
                );

                System.out.println(
                    "Severity: " + result.severity()
                );

                System.out.println(
                    "Selections: " +
                    result.matchedSelections()
                );
            }

            System.out.println("\nSPL CONVERSION");
            System.out.println(
                SigmaConverter.toSpl(rule)
            );

            System.out.println("\nELASTICSEARCH CONVERSION");
            System.out.println(
                SigmaConverter.toElasticsearch(rule)
            );

            System.out.println(
                "\nHIGH-SEVERITY RULE COUNT: " +
                registry.bySeverity(Severity.HIGH).size()
            );

            service.printStatistics();

        } catch (Exception exception) {

            System.err.println(
                "Application error: " + exception.getMessage()
            );

            System.exit(1);
        }
    }
}
