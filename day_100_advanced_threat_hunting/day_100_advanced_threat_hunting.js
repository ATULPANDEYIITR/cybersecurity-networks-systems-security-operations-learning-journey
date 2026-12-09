"use strict";

/*
 * Advanced Threat Hunting
 * Event-driven detection and correlation using Node.js.
 */

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const readline = require("node:readline");
const EventEmitter = require("node:events");

const Severity = Object.freeze({
    LOW: 1,
    MEDIUM: 2,
    HIGH: 3,
    CRITICAL: 4
});

const EventType = Object.freeze({
    PROCESS: "PROCESS",
    AUTHENTICATION: "AUTHENTICATION",
    NETWORK: "NETWORK",
    FILE: "FILE",
    SERVICE: "SERVICE",
    SCHEDULED_TASK: "SCHEDULED_TASK",
    REMOTE_ACCESS: "REMOTE_ACCESS"
});

class ValidationError extends Error {
    constructor(message) {
        super(message);
        this.name = "ValidationError";
    }
}

class SecurityEvent {
    constructor(data) {
        const required = [
            "eventId",
            "timestamp",
            "host",
            "user",
            "eventType"
        ];

        for (const field of required) {
            if (data[field] === undefined || data[field] === null ||
                String(data[field]).trim() === "") {
                throw new ValidationError(`Missing field: ${field}`);
            }
        }

        const timestamp = new Date(data.timestamp);

        if (!Number.isFinite(timestamp.getTime())) {
            throw new ValidationError("Invalid timestamp");
        }

        if (!Object.values(EventType).includes(data.eventType)) {
            throw new ValidationError("Unsupported event type");
        }

        this.eventId = String(data.eventId);
        this.timestamp = timestamp;
        this.host = String(data.host);
        this.user = String(data.user);
        this.eventType = data.eventType;
        this.process = String(data.process || "");
        this.parentProcess = String(data.parentProcess || "");
        this.commandLine = String(data.commandLine || "");
        this.destination = String(data.destination || "");
        this.sourceIp = String(data.sourceIp || "");
        this.success = data.success !== false;
        this.privileged = data.privileged === true;
        this.metadata = Object.freeze({ ...(data.metadata || {}) });
        Object.freeze(this);
    }
}

class Finding {
    constructor({
        ruleId,
        title,
        severity,
        events,
        explanation,
        confidence,
        indicators
    }) {
        this.findingId = crypto.randomUUID();
        this.ruleId = ruleId;
        this.title = title;
        this.severity = severity;
        this.eventIds = [...new Set(events.map(e => e.eventId))];
        this.hosts = [...new Set(events.map(e => e.host))];
        this.explanation = explanation;
        this.confidence = confidence;
        this.indicators = indicators;
        this.createdAt = new Date().toISOString();
    }
}

class DetectionRule {
    constructor(id, title, severity) {
        this.id = id;
        this.title = title;
        this.severity = severity;
    }

    create(events, explanation, confidence, indicators) {
        return new Finding({
            ruleId: this.id,
            title: this.title,
            severity: this.severity,
            events,
            explanation,
            confidence,
            indicators
        });
    }

    evaluate() {
        throw new Error("evaluate must be implemented");
    }
}

class LivingOffTheLandRule extends DetectionRule {
    constructor() {
        super("TH-001", "Suspicious native utility execution", "HIGH");

        this.tools = new Set([
            "powershell.exe",
            "pwsh.exe",
            "certutil.exe",
            "mshta.exe",
            "rundll32.exe",
            "wmic.exe",
            "regsvr32.exe",
            "bitsadmin.exe"
        ]);

        this.arguments = [
            "-encodedcommand",
            "downloadstring",
            "frombase64string",
            "invoke-expression",
            "invoke-webrequest",
            "http://",
            "https://"
        ];
    }

    evaluate(events) {
        const findings = [];

        for (const event of events) {
            if (event.eventType !== EventType.PROCESS) continue;

            const executable = path.win32.basename(
                event.process.toLowerCase()
            );

            const command = event.commandLine.toLowerCase();

            if (!this.tools.has(executable)) continue;

            const matches = this.arguments.filter(
                value => command.includes(value)
            );

            if (matches.length > 0) {
                findings.push(this.create(
                    [event],
                    "Native utility execution contains suspicious "
                    + "arguments. Confirm whether this is approved activity.",
                    0.85,
                    [executable, ...matches]
                ));
            }
        }

        return findings;
    }
}

class PersistenceRule extends DetectionRule {
    constructor() {
        super("TH-002", "Persistence mechanism indicator", "HIGH");

        this.patterns = [
            /currentversion\\run/i,
            /runonce/i,
            /startup/i,
            /schtasks\s+\/create/i,
            /new-service/i,
            /create\s+service/i,
            /systemd/i
        ];
    }

    evaluate(events) {
        return events
            .filter(event => {
                const allowed = [
                    EventType.FILE,
                    EventType.SERVICE,
                    EventType.SCHEDULED_TASK,
                    EventType.PROCESS
                ];

                const content =
                    `${event.commandLine} ${JSON.stringify(event.metadata)}`;

                return allowed.includes(event.eventType) &&
                    this.patterns.some(pattern => pattern.test(content));
            })
            .map(event => this.create(
                [event],
                "Event contains a persistence-related indicator.",
                0.80,
                ["startup", "service or scheduled execution"]
            ));
    }
}

class AuthenticationRule extends DetectionRule {
    constructor(threshold = 5, windowMs = 600000) {
        super("TH-003", "Authentication failure burst", "MEDIUM");
        this.threshold = threshold;
        this.windowMs = windowMs;
    }

    evaluate(events) {
        const groups = new Map();

        for (const event of events) {
            if (
                event.eventType !== EventType.AUTHENTICATION ||
                event.success
            ) continue;

            const key = [
                event.host,
                event.user,
                event.sourceIp
            ].join("|");

            if (!groups.has(key)) groups.set(key, []);
            groups.get(key).push(event);
        }

        const findings = [];

        for (const [key, group] of groups) {
            group.sort((a, b) => a.timestamp - b.timestamp);

            let left = 0;

            for (let right = 0; right < group.length; right++) {
                while (
                    group[right].timestamp - group[left].timestamp >
                    this.windowMs
                ) {
                    left++;
                }

                const window = group.slice(left, right + 1);

                if (window.length >= this.threshold) {
                    findings.push(this.create(
                        window,
                        `Repeated authentication failures: ${key}`,
                        0.90,
                        [`failure_count=${window.length}`]
                    ));
                    break;
                }
            }
        }

        return findings;
    }
}

class LateralMovementRule extends DetectionRule {
    constructor() {
        super("TH-004", "Potential lateral movement", "HIGH");

        this.remoteTools = new Set([
            "psexec.exe",
            "wmic.exe",
            "winrs.exe",
            "ssh",
            "powershell.exe"
        ]);
    }

    evaluate(events) {
        const findings = [];

        for (const event of events) {
            const command = event.commandLine.toLowerCase();
            const process = path.win32.basename(
                event.process.toLowerCase()
            );

            const indicators = [];

            if (this.remoteTools.has(process)) {
                indicators.push(`remote_tool=${process}`);
            }

            if (
                /invoke-command|enter-pssession|admin\$|c\$/.test(command)
            ) {
                indicators.push("remote_execution_pattern");
            }

            if (event.destination) {
                indicators.push(`destination=${event.destination}`);
            }

            if (
                indicators.length > 0 &&
                (
                    event.eventType === EventType.REMOTE_ACCESS ||
                    event.eventType === EventType.PROCESS ||
                    event.eventType === EventType.NETWORK
                )
            ) {
                findings.push(this.create(
                    [event],
                    "Remote execution or administration requires "
                    + "validation against authorized network activity.",
                    0.78,
                    indicators
                ));
            }
        }

        return findings;
    }
}

class RareEventRule extends DetectionRule {
    constructor(maximumCommonCount = 3) {
        super("TH-005", "Rare process execution", "MEDIUM");
        this.maximumCommonCount = maximumCommonCount;
    }

    evaluate(events) {
        const counts = new Map();

        for (const event of events) {
            if (event.eventType !== EventType.PROCESS || !event.process) {
                continue;
            }

            const key = event.process.toLowerCase();
            counts.set(key, (counts.get(key) || 0) + 1);
        }

        return events
            .filter(event =>
                event.eventType === EventType.PROCESS &&
                event.process &&
                counts.get(event.process.toLowerCase()) <=
                    this.maximumCommonCount
            )
            .map(event => this.create(
                [event],
                "Process execution is uncommon in the current dataset. "
                + "Rarity alone does not establish malicious intent.",
                0.55,
                [`frequency=${counts.get(event.process.toLowerCase())}`]
            ));
    }
}

class HuntingEngine extends EventEmitter {
    constructor(rules = [
        new LivingOffTheLandRule(),
        new PersistenceRule(),
        new AuthenticationRule(),
        new LateralMovementRule(),
        new RareEventRule()
    ]) {
        super();
        this.rules = rules;
        this.eventIds = new Set();
        this.events = [];
        this.findings = [];
    }

    ingest(data) {
        const event = data instanceof SecurityEvent
            ? data
            : new SecurityEvent(data);

        if (this.eventIds.has(event.eventId)) {
            throw new ValidationError(
                `Duplicate event: ${event.eventId}`
            );
        }

        this.eventIds.add(event.eventId);
        this.events.push(event);
        this.emit("event", event);

        return event;
    }

    async hunt() {
        const snapshot = [...this.events].sort(
            (a, b) => a.timestamp - b.timestamp
        );

        const generated = [];

        for (const rule of this.rules) {
            try {
                const results = await Promise.resolve(
                    rule.evaluate(snapshot)
                );

                generated.push(...results);

                for (const finding of results) {
                    this.emit("finding", finding);
                }
            } catch (error) {
                this.emit("ruleError", {
                    ruleId: rule.id,
                    message: error.message
                });
            }
        }

        const unique = new Map();

        for (const finding of generated) {
            const key = `${finding.ruleId}:${finding.eventIds.join(",")}`;
            unique.set(key, finding);
        }

        this.findings = [...unique.values()].sort(
            (a, b) => Severity[b.severity] - Severity[a.severity]
        );

        return this.findings;
    }

    report() {
        const counts = {};

        for (const finding of this.findings) {
            counts[finding.severity] =
                (counts[finding.severity] || 0) + 1;
        }

        return {
            generatedAt: new Date().toISOString(),
            eventCount: this.events.length,
            findingCount: this.findings.length,
            severityCounts: counts,
            findings: this.findings
        };
    }
}

async function loadJsonLines(file) {
    const stats = await fs.promises.stat(file);

    if (stats.size > 50 * 1024 * 1024) {
        throw new Error("Input file exceeds 50 MB");
    }

    const input = fs.createReadStream(file, {
        encoding: "utf8"
    });

    const reader = readline.createInterface({
        input,
        crlfDelay: Infinity
    });

    const records = [];
    let lineNumber = 0;

    for await (const line of reader) {
        lineNumber++;

        if (!line.trim()) continue;

        try {
            records.push(JSON.parse(line));
        } catch {
            console.error(`Invalid JSON at line ${lineNumber}`);
        }
    }

    return records;
}

function sampleEvents() {
    const now = Date.now();

    const events = [
        {
            eventId: "JS-001",
            timestamp: new Date(now).toISOString(),
            host: "WS-101",
            user: "analyst",
            eventType: EventType.PROCESS,
            process: "powershell.exe",
            parentProcess: "winword.exe",
            commandLine: "powershell.exe -EncodedCommand QUJD"
        },
        {
            eventId: "JS-002",
            timestamp: new Date(now - 1000).toISOString(),
            host: "SRV-01",
            user: "admin",
            eventType: EventType.SCHEDULED_TASK,
            process: "schtasks.exe",
            commandLine: "schtasks /create /tn Maintenance"
        },
        {
            eventId: "JS-003",
            timestamp: new Date(now - 2000).toISOString(),
            host: "WS-201",
            user: "operator",
            eventType: EventType.REMOTE_ACCESS,
            process: "psexec.exe",
            destination: "SRV-02",
            commandLine: "remote administration"
        }
    ];

    for (let i = 0; i < 6; i++) {
        events.push({
            eventId: `JS-AUTH-${i}`,
            timestamp: new Date(now - i * 20000).toISOString(),
            host: "VPN-01",
            user: "administrator",
            eventType: EventType.AUTHENTICATION,
            sourceIp: "198.51.100.25",
            success: false
        });
    }

    return events;
}

async function main() {
    const args = process.argv.slice(2);
    const inputIndex = args.indexOf("--input");
    const outputIndex = args.indexOf("--output");

    const inputFile = inputIndex >= 0 ? args[inputIndex + 1] : null;
    const outputFile = outputIndex >= 0
        ? args[outputIndex + 1]
        : "threat_hunt_report.json";

    const engine = new HuntingEngine();

    engine.on("ruleError", error => {
        console.error("Detection error:", error);
    });

    try {
        const records = inputFile
            ? await loadJsonLines(inputFile)
            : sampleEvents();

        for (const record of records) {
            try {
                engine.ingest(record);
            } catch (error) {
                console.error("Event rejected:", error.message);
            }
        }

        await engine.hunt();

        const report = engine.report();
        const destination = path.resolve(outputFile);
        const temporary = `${destination}.tmp`;

        await fs.promises.writeFile(
            temporary,
            JSON.stringify(report, null, 2),
            { encoding: "utf8", mode: 0o600 }
        );

        await fs.promises.rename(temporary, destination);

        console.log(`Events: ${report.eventCount}`);
        console.log(`Findings: ${report.findingCount}`);
        console.log(`Report: ${destination}`);

        for (const finding of report.findings) {
            console.log(
                `[${finding.severity}] ${finding.ruleId}: ${finding.title}`
            );
        }
    } catch (error) {
        console.error("Hunting failed:", error.message);
        process.exitCode = 1;
    }
}

if (require.main === module) {
    main();
}

module.exports = {
    SecurityEvent,
    HuntingEngine,
    LivingOffTheLandRule,
    PersistenceRule,
    AuthenticationRule,
    LateralMovementRule,
    RareEventRule
};
