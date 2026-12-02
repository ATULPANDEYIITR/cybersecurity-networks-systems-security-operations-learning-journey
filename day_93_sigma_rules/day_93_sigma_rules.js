"use strict";

/*
 * Sigma Detection and Conversion Engine
 *
 * Node.js 18+
 *
 * Demonstrates:
 * - Sigma rule objects and structured metadata
 * - Event normalization
 * - Log source filtering
 * - Selection evaluation
 * - Boolean detection conditions
 * - Asynchronous event processing
 * - Rule lifecycle management
 * - Detection result aggregation
 * - Splunk and Elasticsearch conversion
 * - Validation and failure handling
 *
 * No external npm dependencies.
 */

const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const EventEmitter = require("node:events");

// ============================================================
// 1. DOMAIN ENUMERATIONS
// ============================================================

const Severity = Object.freeze({
    INFORMATIONAL: "informational",
    LOW: "low",
    MEDIUM: "medium",
    HIGH: "high",
    CRITICAL: "critical"
});

const RuleStatus = Object.freeze({
    EXPERIMENTAL: "experimental",
    TEST: "test",
    STABLE: "stable",
    DEPRECATED: "deprecated"
});

const Categories = Object.freeze({
    PROCESS_CREATION: "process_creation",
    NETWORK_CONNECTION: "network_connection",
    AUTHENTICATION: "authentication",
    FILE_ACCESS: "file_access",
    DNS_QUERY: "dns_query"
});

const FIELD_ALIASES = Object.freeze({
    Image: "process.executable",
    CommandLine: "process.command_line",
    ParentImage: "process.parent.executable",
    User: "user.name",
    DestinationIp: "destination.ip",
    DestinationPort: "destination.port",
    SourceIp: "source.ip",
    TargetFilename: "file.path",
    QueryName: "dns.question.name"
});

// ============================================================
// 2. VALIDATION
// ============================================================

class SigmaValidationError extends Error {
    constructor(message) {
        super(message);
        this.name = "SigmaValidationError";
    }
}

class SigmaProcessingError extends Error {
    constructor(message) {
        super(message);
        this.name = "SigmaProcessingError";
    }
}

function validateRule(rule) {
    const errors = [];

    if (!rule.title || !rule.title.trim()) {
        errors.push("Rule title is required.");
    }

    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(rule.id)) {
        errors.push("Rule identifier must be a UUID.");
    }

    if (!Object.values(Severity).includes(rule.level)) {
        errors.push("Unsupported severity.");
    }

    if (!Object.values(RuleStatus).includes(rule.status)) {
        errors.push("Unsupported rule status.");
    }

    if (!rule.logsource || !rule.logsource.category || !rule.logsource.product) {
        errors.push("Incomplete logsource definition.");
    }

    if (!rule.detection || typeof rule.detection !== "object") {
        errors.push("Detection definition is required.");
        return errors;
    }

    if (typeof rule.detection.condition !== "string") {
        errors.push("Detection condition must be a string.");
    }

    const selections = Object.entries(rule.detection)
        .filter(([name]) => name !== "condition");

    if (selections.length === 0) {
        errors.push("At least one selection is required.");
    }

    for (const [name, selection] of selections) {
        if (!selection || typeof selection !== "object" || Array.isArray(selection)) {
            errors.push(`Invalid selection: ${name}`);
            continue;
        }

        if (Object.keys(selection).length === 0) {
            errors.push(`Empty selection: ${name}`);
        }

        for (const [field, value] of Object.entries(selection)) {
            if (!field.trim()) {
                errors.push("Empty field name.");
            }

            if (
                Array.isArray(value) &&
                value.length === 0
            ) {
                errors.push(`Empty value list: ${field}`);
            }
        }
    }

    return errors;
}

// ============================================================
// 3. RULE MODEL
// ============================================================

class SigmaRule {
    constructor({
        id,
        title,
        description,
        logsource,
        detection,
        level,
        status = RuleStatus.TEST,
        author = "Security Detection Engineering",
        tags = [],
        falsepositives = []
    }) {
        this.id = id;
        this.title = title;
        this.description = description;
        this.logsource = Object.freeze({ ...logsource });
        this.detection = structuredClone(detection);
        this.level = level;
        this.status = status;
        this.author = author;
        this.tags = Object.freeze([...tags]);
        this.falsepositives = Object.freeze([...falsepositives]);

        const errors = validateRule(this);

        if (errors.length) {
            throw new SigmaValidationError(errors.join("; "));
        }

        Object.freeze(this.detection);
    }
}

// ============================================================
// 4. LOG NORMALIZATION
// ============================================================

function normalizeEvent(event) {
    const normalized = {};

    for (const [key, value] of Object.entries(event)) {
        normalized[FIELD_ALIASES[key] || key] = value;
    }

    return normalized;
}

function sourceMatches(logsource, event) {
    return (
        event.category === logsource.category &&
        event.product === logsource.product &&
        (
            !logsource.service ||
            event.service === logsource.service
        )
    );
}

// ============================================================
// 5. VALUE MATCHING
// ============================================================

function matchValue(actual, expected, modifiers = []) {
    if (actual === undefined || actual === null) {
        return false;
    }

    if (Array.isArray(actual)) {
        return actual.some(item =>
            matchValue(item, expected, modifiers)
        );
    }

    const actualString = String(actual);
    const values = Array.isArray(expected) ? expected : [expected];

    for (const modifier of modifiers) {
        switch (modifier) {
            case "contains":
                return values.some(value =>
                    actualString.toLowerCase().includes(
                        String(value).toLowerCase()
                    )
                );

            case "startswith":
                return values.some(value =>
                    actualString.toLowerCase().startsWith(
                        String(value).toLowerCase()
                    )
                );

            case "endswith":
                return values.some(value =>
                    actualString.toLowerCase().endsWith(
                        String(value).toLowerCase()
                    )
                );

            case "re":
                return values.some(value => {
                    const expression = new RegExp(
                        String(value),
                        "i"
                    );
                    return expression.test(actualString);
                });

            case "all":
                return values.every(value =>
                    matchValue(actual, value)
                );

            default:
                throw new SigmaProcessingError(
                    `Unsupported modifier: ${modifier}`
                );
        }
    }

    return values.some(value => {
        if (typeof actual === "boolean") {
            return String(actual).toLowerCase() ===
                String(value).toLowerCase();
        }

        return actualString.toLowerCase() ===
            String(value).toLowerCase();
    });
}

// ============================================================
// 6. SELECTION EVALUATION
// ============================================================

function evaluateSelection(event, selection) {
    return Object.entries(selection).every(
        ([rawField, expected]) => {

            const parts = rawField.split("|");
            const field = parts[0];
            const modifiers = parts.slice(1);

            return matchValue(
                event[field],
                expected,
                modifiers
            );
        }
    );
}

// ============================================================
// 7. BOOLEAN CONDITION PARSER
// ============================================================

function tokenizeCondition(expression) {
    const tokens = expression.match(
        /[A-Za-z_][A-Za-z0-9_]*|\(|\)|\*/g
    );

    if (!tokens || tokens.join("").length === 0) {
        throw new SigmaProcessingError(
            "Invalid condition."
        );
    }

    return tokens;
}

function evaluateCondition(condition, results) {
    const tokens = tokenizeCondition(condition);
    const expanded = [];

    for (let i = 0; i < tokens.length; i++) {
        const token = tokens[i].toLowerCase();

        if (
            (token === "1" || token === "all") &&
            tokens[i + 1]?.toLowerCase() === "of"
        ) {
            const pattern = tokens[i + 2];

            if (!pattern) {
                throw new SigmaProcessingError(
                    "Missing selection pattern."
                );
            }

            const names = Object.keys(results).filter(name =>
                pattern === "*" ||
                name.startsWith(pattern.replace(/\*$/, ""))
            );

            if (!names.length) {
                throw new SigmaProcessingError(
                    "Condition references no selections."
                );
            }

            expanded.push("(");

            names.forEach((name, index) => {
                if (index > 0) {
                    expanded.push(token === "1" ? "or" : "and");
                }

                expanded.push(String(results[name]));
            });

            expanded.push(")");
            i += 2;
            continue;
        }

        if (token === "and" || token === "or" || token === "not") {
            expanded.push(token);
        } else if (token === "(" || token === ")") {
            expanded.push(token);
        } else if (Object.hasOwn(results, tokens[i])) {
            expanded.push(String(results[tokens[i]]));
        } else {
            throw new SigmaProcessingError(
                `Unknown selection: ${tokens[i]}`
            );
        }
    }

    // Recursive-descent parser prevents arbitrary code execution.
    let position = 0;

    function parsePrimary() {
        const token = expanded[position++];

        if (token === "(") {
            const value = parseOr();

            if (expanded[position++] !== ")") {
                throw new SigmaProcessingError(
                    "Unbalanced parentheses."
                );
            }

            return value;
        }

        if (token === "true") return true;
        if (token === "false") return false;

        throw new SigmaProcessingError(
            `Unexpected condition token: ${token}`
        );
    }

    function parseNot() {
        if (expanded[position] === "not") {
            position++;
            return !parseNot();
        }

        return parsePrimary();
    }

    function parseAnd() {
        let value = parseNot();

        while (expanded[position] === "and") {
            position++;
            const right = parseNot();
            value = value && right;
        }

        return value;
    }

    function parseOr() {
        let value = parseAnd();

        while (expanded[position] === "or") {
            position++;
            const right = parseAnd();
            value = value || right;
        }

        return value;
    }

    const result = parseOr();

    if (position !== expanded.length) {
        throw new SigmaProcessingError(
            "Unexpected trailing condition tokens."
        );
    }

    return result;
}

// ============================================================
// 8. ASYNCHRONOUS DETECTION ENGINE
// ============================================================

class DetectionEngine extends EventEmitter {
    constructor() {
        super();
        this.statistics = {
            processed: 0,
            matched: 0,
            rejected: 0,
            errors: 0
        };
    }

    async evaluate(rule, rawEvent) {
        this.statistics.processed++;

        try {
            const errors = validateRule(rule);

            if (errors.length) {
                throw new SigmaValidationError(
                    errors.join("; ")
                );
            }

            const event = normalizeEvent(rawEvent);

            if (!sourceMatches(rule.logsource, event)) {
                this.statistics.rejected++;

                return {
                    ruleId: rule.id,
                    matched: false,
                    reason: "Log source mismatch"
                };
            }

            const selections = {};

            for (const [name, definition] of Object.entries(rule.detection)) {
                if (name === "condition") continue;

                selections[name] = evaluateSelection(
                    event,
                    definition
                );
            }

            const matched = evaluateCondition(
                rule.detection.condition,
                selections
            );

            const result = Object.freeze({
                ruleId: rule.id,
                title: rule.title,
                matched,
                severity: rule.level,
                selections: Object.keys(selections).filter(
                    name => selections[name]
                ),
                timestamp: new Date().toISOString()
            });

            if (matched) {
                this.statistics.matched++;
                this.emit("detection", result);
            } else {
                this.emit("no-match", result);
            }

            return result;

        } catch (error) {
            this.statistics.errors++;

            this.emit("processing-error", {
                message: error.message,
                ruleId: rule.id
            });

            throw error;
        }
    }

    async processBatch(rule, events, concurrency = 4) {
        if (!Number.isInteger(concurrency) || concurrency < 1) {
            throw new RangeError(
                "Concurrency must be a positive integer."
            );
        }

        const results = new Array(events.length);
        let nextIndex = 0;

        async function worker() {
            while (true) {
                const index = nextIndex++;

                if (index >= events.length) {
                    return;
                }

                results[index] = await this.evaluate(
                    rule,
                    events[index]
                );
            }
        }

        await Promise.all(
            Array.from(
                { length: Math.min(concurrency, events.length) },
                () => worker.call(this)
            )
        );

        return results;
    }
}

// ============================================================
// 9. CONVERSION ENGINE
// ============================================================

class SigmaConverter {
    static toSpl(rule) {
        const clauses = [];

        for (const [name, selection] of Object.entries(rule.detection)) {
            if (name === "condition") continue;

            const conditions = [];

            for (const [rawField, expected] of Object.entries(selection)) {
                const [field, ...modifiers] = rawField.split("|");

                if (modifiers.length) {
                    throw new SigmaProcessingError(
                        "Only exact-match SPL conversion is supported."
                    );
                }

                const values = Array.isArray(expected)
                    ? expected
                    : [expected];

                const alternatives = values.map(value => {
                    const escaped = String(value).replace(
                        /\\/g,
                        "\\\\"
                    ).replace(/"/g, '\\"');

                    return `${field}="${escaped}"`;
                });

                conditions.push(
                    alternatives.length === 1
                        ? alternatives[0]
                        : `(${alternatives.join(" OR ")})`
                );
            }

            clauses.push(`(${conditions.join(" AND ")})`);
        }

        return `search category="${rule.logsource.category}" AND product="${rule.logsource.product}" AND (${clauses.join(" OR ")})`;
    }

    static toElasticsearch(rule) {
        const should = [];

        for (const [name, selection] of Object.entries(rule.detection)) {
            if (name === "condition") continue;

            const filters = [];

            for (const [rawField, expected] of Object.entries(selection)) {
                const [field, ...modifiers] = rawField.split("|");

                if (modifiers.length) {
                    throw new SigmaProcessingError(
                        "Only exact-match Elasticsearch conversion is supported."
                    );
                }

                filters.push(
                    Array.isArray(expected)
                        ? { terms: { [field]: expected } }
                        : { term: { [field]: expected } }
                );
            }

            should.push({
                bool: { filter: filters }
            });
        }

        return {
            query: {
                bool: {
                    filter: [
                        { term: { category: rule.logsource.category } },
                        { term: { product: rule.logsource.product } }
                    ],
                    should,
                    minimum_should_match: 1
                }
            }
        };
    }
}

// ============================================================
// 10. RULE REGISTRY
// ============================================================

class RuleRegistry {
    #rules = new Map();

    register(rule) {
        if (this.#rules.has(rule.id)) {
            throw new SigmaValidationError(
                "Duplicate rule identifier."
            );
        }

        this.#rules.set(rule.id, rule);
    }

    get(id) {
        const rule = this.#rules.get(id);

        if (!rule) {
            throw new Error("Rule not found.");
        }

        return rule;
    }

    listBySeverity(severity) {
        return [...this.#rules.values()].filter(
            rule => rule.level === severity
        );
    }

    async save(filePath) {
        const content = JSON.stringify(
            [...this.#rules.values()],
            null,
            2
        );

        await fs.writeFile(filePath, content, {
            encoding: "utf8",
            mode: 0o600,
            flag: "wx"
        });
    }
}

// ============================================================
// 11. SAMPLE RULE
// ============================================================

const suspiciousPowerShell = new SigmaRule({
    id: "a1b2c3d4-e5f6-4789-8123-abcdef123456",
    title: "Suspicious PowerShell Download Activity",
    description: "Detects suspicious PowerShell download commands.",
    logsource: {
        category: Categories.PROCESS_CREATION,
        product: "windows"
    },
    detection: {
        selection_process: {
            "process.executable|endswith": "powershell.exe"
        },
        selection_download: {
            "process.command_line|contains": [
                "DownloadString",
                "Invoke-WebRequest"
            ]
        },
        condition: "selection_process and selection_download"
    },
    level: Severity.HIGH,
    status: RuleStatus.STABLE,
    tags: [
        "attack.execution",
        "attack.t1059.001"
    ],
    falsepositives: [
        "Authorized administration scripts."
    ]
});

// ============================================================
// 12. APPLICATION EXECUTION
// ============================================================

async function main() {
    const registry = new RuleRegistry();
    registry.register(suspiciousPowerShell);

    const engine = new DetectionEngine();

    engine.on("detection", result => {
        console.log("[ALERT]", result.title, result.severity);
    });

    engine.on("processing-error", error => {
        console.error("[PROCESSING ERROR]", error.message);
    });

    const events = [
        {
            category: "process_creation",
            product: "windows",
            Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            CommandLine: "powershell.exe Invoke-WebRequest https://example.invalid/file"
        },
        {
            category: "process_creation",
            product: "windows",
            Image: "C:\\Windows\\System32\\notepad.exe",
            CommandLine: "notepad.exe"
        },
        {
            category: "authentication",
            product: "windows",
            User: "administrator"
        }
    ];

    const results = await engine.processBatch(
        suspiciousPowerShell,
        events,
        2
    );

    console.log("\nDETECTION RESULTS");

    for (const result of results) {
        console.log(JSON.stringify(result, null, 2));
    }

    console.log("\nSPL QUERY");
    console.log(SigmaConverter.toSpl(suspiciousPowerShell));

    console.log("\nELASTICSEARCH QUERY");
    console.log(
        JSON.stringify(
            SigmaConverter.toElasticsearch(suspiciousPowerShell),
            null,
            2
        )
    );

    console.log("\nENGINE STATISTICS");
    console.log(engine.statistics);

    console.log("\nHIGH-SEVERITY RULES");
    console.log(
        registry.listBySeverity(Severity.HIGH).map(
            rule => rule.title
        )
    );
}

main().catch(error => {
    console.error("Application failed:", error.message);
    process.exitCode = 1;
});
