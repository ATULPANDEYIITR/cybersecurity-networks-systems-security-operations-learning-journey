"use strict";

/*
 * Linux Security Event Detection Engine
 *
 * Event-driven implementation using Node.js standard libraries.
 *
 * Detection areas:
 * - Suspicious process execution
 * - SSH authentication anomalies
 * - Privilege changes
 * - Persistence modifications
 * - Event correlation
 */

const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const readline = require("node:readline");
const { EventEmitter } = require("node:events");
const { randomUUID } = require("node:crypto");


const SEVERITY = Object.freeze({
    LOW: 1,
    MEDIUM: 2,
    HIGH: 3,
    CRITICAL: 4
});

const CATEGORY = Object.freeze({
    PROCESS: "PROCESS",
    SSH: "SSH",
    PRIVILEGE: "PRIVILEGE",
    PERSISTENCE: "PERSISTENCE"
});

const CONFIG = Object.freeze({
    sshThreshold: 5,
    sshWindowMs: 10 * 60 * 1000,
    maximumEvents: 100000,
    maximumCommandLength: 4096,

    suspiciousNames: new Set([
        "xmrig",
        "kinsing",
        "kdevtmpfsi",
        "cryptominer",
        "reverse-shell",
        "reverse_shell"
    ]),

    suspiciousPatterns: [
        /\/tmp\/[^\s]+/i,
        /\/dev\/shm\/[^\s]+/i,
        /curl\s+[^|]+\|\s*(sh|bash)/i,
        /wget\s+[^|]+\|\s*(sh|bash)/i,
        /\bnc\s+-[el]/i,
        /\bncat\s+--exec/i
    ],

    sensitiveCommands: [
        "chmod u+s",
        "chmod 4755",
        "setcap",
        "usermod -aG sudo",
        "usermod -aG wheel",
        "visudo"
    ],

    persistencePaths: [
        "/etc/systemd/system",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/rc.local"
    ]
});


class SecurityError extends Error {
    constructor(message) {
        super(message);
        this.name = "SecurityError";
    }
}


function validateEvent(event) {

    if (!event || typeof event !== "object") {
        throw new SecurityError("Event must be an object");
    }

    if (!Object.values(CATEGORY).includes(event.category)) {
        throw new SecurityError("Invalid event category");
    }

    if (!Number.isFinite(event.timestamp)) {
        throw new SecurityError("Invalid event timestamp");
    }

    if (event.timestamp > Date.now() + 60000) {
        throw new SecurityError("Event timestamp is in the future");
    }

    if (
        typeof event.username !== "string" ||
        !/^[a-zA-Z0-9_.-]{1,64}$/.test(event.username)
    ) {
        throw new SecurityError("Invalid username");
    }

    if (event.sourceIp) {

        const net = require("node:net");

        if (net.isIP(event.sourceIp) === 0) {
            throw new SecurityError("Invalid IP address");
        }
    }

    if (
        event.processId !== undefined &&
        (!Number.isSafeInteger(event.processId) || event.processId <= 0)
    ) {
        throw new SecurityError("Invalid process ID");
    }

    return true;
}


// ---------------------------------------------------------
// Detection result
// ---------------------------------------------------------

class Detection {

    constructor({
        ruleId,
        severity,
        title,
        description,
        evidence,
        timestamp = Date.now()
    }) {

        this.id = randomUUID();
        this.ruleId = ruleId;
        this.severity = severity;
        this.title = title;
        this.description = description;
        this.evidence = Object.freeze([...evidence]);
        this.timestamp = timestamp;
    }
}


// ---------------------------------------------------------
// Process detection
// ---------------------------------------------------------

class ProcessRuleEngine {

    evaluate(process) {

        if (!Number.isSafeInteger(process.pid) || process.pid <= 0) {
            throw new SecurityError("Invalid process identifier");
        }

        if (
            typeof process.name !== "string" ||
            process.name.length === 0
        ) {
            throw new SecurityError("Invalid process name");
        }

        const command = String(process.command || "").slice(
            0,
            CONFIG.maximumCommandLength
        );

        const detections = [];

        const evidence = [];

        if (CONFIG.suspiciousNames.has(process.name.toLowerCase())) {
            evidence.push(`Known suspicious process: ${process.name}`);
        }

        for (const pattern of CONFIG.suspiciousPatterns) {

            if (pattern.test(command)) {
                evidence.push(`Command pattern matched: ${pattern}`);
            }
        }

        if (evidence.length > 0) {

            detections.push(new Detection({
                ruleId: "PROC-001",
                severity: "HIGH",
                title: "Suspicious process execution",
                description: `Suspicious execution detected for PID ${process.pid}`,
                evidence
            }));
        }

        if (process.writableLocation) {

            detections.push(new Detection({
                ruleId: "PROC-002",
                severity: "MEDIUM",
                title: "Process from writable directory",
                description: "Executable originates from a writable location",
                evidence: [
                    `Executable: ${process.executable || "unknown"}`
                ]
            }));
        }

        if (process.deletedExecutable) {

            detections.push(new Detection({
                ruleId: "PROC-003",
                severity: "HIGH",
                title: "Deleted executable remains active",
                description: "Process references a deleted executable",
                evidence: [`PID: ${process.pid}`]
            }));
        }

        return detections;
    }
}


// ---------------------------------------------------------
// SSH detection with time-window correlation
// ---------------------------------------------------------

class SSHRuleEngine {

    constructor() {
        this.attempts = new Map();
    }

    evaluate(event) {

        if (event.category !== CATEGORY.SSH) {
            return [];
        }

        const key = event.sourceIp || event.username;

        if (!this.attempts.has(key)) {
            this.attempts.set(key, []);
        }

        const attempts = this.attempts.get(key);

        const now = event.timestamp;

        const cutoff = now - CONFIG.sshWindowMs;

        while (attempts.length && attempts[0].timestamp < cutoff) {
            attempts.shift();
        }

        attempts.push(event);

        if (attempts.length > 1000) {
            attempts.splice(0, attempts.length - 1000);
        }

        const detections = [];

        const failures = attempts.filter(
            item => item.result === "failed"
        );

        if (failures.length >= CONFIG.sshThreshold) {

            detections.push(new Detection({
                ruleId: "SSH-001",
                severity: "HIGH",
                title: "Possible SSH brute-force activity",
                description: `${failures.length} failed attempts from ${key}`,
                evidence: [
                    `Source: ${key}`,
                    `Window: ${CONFIG.sshWindowMs / 60000} minutes`,
                    `Failed attempts: ${failures.length}`
                ]
            }));
        }

        const successes = attempts.filter(
            item => item.result === "success"
        );

        if (successes.length >= 3) {

            detections.push(new Detection({
                ruleId: "SSH-002",
                severity: "MEDIUM",
                title: "Repeated successful SSH authentication",
                description: `Repeated successful SSH sessions from ${key}`,
                evidence: [`Successful sessions: ${successes.length}`]
            }));
        }

        return detections;
    }

    cleanup(now = Date.now()) {

        for (const [key, attempts] of this.attempts) {

            const recent = attempts.filter(
                item => item.timestamp >= now - CONFIG.sshWindowMs
            );

            if (recent.length === 0) {
                this.attempts.delete(key);
            } else {
                this.attempts.set(key, recent);
            }
        }
    }
}


// ---------------------------------------------------------
// Privilege detection
// ---------------------------------------------------------

class PrivilegeRuleEngine {

    evaluate(event) {

        if (event.category !== CATEGORY.PRIVILEGE) {
            return [];
        }

        const command = String(event.command || "").toLowerCase();

        const evidence = CONFIG.sensitiveCommands
            .filter(item => command.includes(item))
            .map(item => `Sensitive operation: ${item}`);

        if (
            Number.isInteger(event.originalUid) &&
            Number.isInteger(event.effectiveUid) &&
            event.originalUid !== 0 &&
            event.effectiveUid === 0
        ) {
            evidence.push("Unexpected transition to effective UID 0");
        }

        if (evidence.length === 0) {
            return [];
        }

        return [
            new Detection({
                ruleId: "PRIV-001",
                severity: "CRITICAL",
                title: "Suspicious privilege modification",
                description: "Sensitive privilege operation detected",
                evidence
            })
        ];
    }
}


// ---------------------------------------------------------
// Persistence detection
// ---------------------------------------------------------

class PersistenceRuleEngine {

    evaluate(event) {

        if (event.category !== CATEGORY.PERSISTENCE) {
            return [];
        }

        if (typeof event.filePath !== "string") {
            throw new SecurityError("Persistence path is required");
        }

        if (!path.isAbsolute(event.filePath)) {
            throw new SecurityError("Persistence path must be absolute");
        }

        const normalized = path.posix.normalize(
            event.filePath.replaceAll("\\", "/")
        );

        if (normalized.split("/").includes("..")) {
            throw new SecurityError("Path traversal rejected");
        }

        const monitored = CONFIG.persistencePaths.find(
            directory =>
                normalized === directory ||
                normalized.startsWith(directory + "/")
        );

        if (!monitored || event.modified !== true) {
            return [];
        }

        return [
            new Detection({
                ruleId: "PERSIST-001",
                severity: event.unexpectedOwner ? "HIGH" : "MEDIUM",
                title: "Persistence configuration modified",
                description: "Monitored startup configuration changed",
                evidence: [
                    `File: ${normalized}`,
                    `Directory: ${monitored}`,
                    `Unexpected owner: ${Boolean(event.unexpectedOwner)}`
                ]
            })
        ];
    }
}


// ---------------------------------------------------------
// Event-driven monitoring service
// ---------------------------------------------------------

class LinuxSecurityMonitor extends EventEmitter {

    constructor() {

        super();

        this.setMaxListeners(100);

        this.processEngine = new ProcessRuleEngine();
        this.sshEngine = new SSHRuleEngine();
        this.privilegeEngine = new PrivilegeRuleEngine();
        this.persistenceEngine = new PersistenceRuleEngine();

        this.events = [];
        this.detections = [];

        this.on("security-event", event => {
            this.handleEvent(event);
        });

        this.on("detection", detection => {
            this.detections.push(detection);

            console.log(
                `[ALERT] ${detection.severity} ${detection.ruleId}: ` +
                detection.title
            );
        });
    }

    ingest(event) {

        validateEvent(event);

        if (this.events.length >= CONFIG.maximumEvents) {
            throw new SecurityError("Event capacity exceeded");
        }

        this.events.push(Object.freeze({
            ...event,
            details: event.details
                ? Object.freeze({ ...event.details })
                : undefined
        }));

        this.emit("security-event", event);
    }

    handleEvent(event) {

        let results = [];

        switch (event.category) {

            case CATEGORY.PROCESS:
                results = this.processEngine.evaluate(event);
                break;

            case CATEGORY.SSH:
                results = this.sshEngine.evaluate(event);
                break;

            case CATEGORY.PRIVILEGE:
                results = this.privilegeEngine.evaluate(event);
                break;

            case CATEGORY.PERSISTENCE:
                results = this.persistenceEngine.evaluate(event);
                break;

            default:
                throw new SecurityError("Unsupported event category");
        }

        for (const detection of results) {
            this.emit("detection", detection);
        }
    }

    report() {

        const counts = {};

        for (const detection of this.detections) {
            counts[detection.severity] =
                (counts[detection.severity] || 0) + 1;
        }

        return {
            hostname: os.hostname(),
            generatedAt: new Date().toISOString(),
            eventCount: this.events.length,
            detectionCount: this.detections.length,
            severityDistribution: counts,
            detections: this.detections
        };
    }

    async saveReport(destination) {

        const resolved = path.resolve(destination);

        const temporary = resolved + ".tmp";

        try {

            await fs.promises.mkdir(
                path.dirname(resolved),
                { recursive: true }
            );

            await fs.promises.writeFile(
                temporary,
                JSON.stringify(this.report(), null, 2),
                { encoding: "utf8", mode: 0o600, flag: "w" }
            );

            await fs.promises.rename(temporary, resolved);

        } catch (error) {

            await fs.promises.rm(temporary, { force: true });

            throw error;
        }
    }
}


// ---------------------------------------------------------
// SSH authentication log processing
// ---------------------------------------------------------

async function processSSHLog(filename, monitor) {

    const input = fs.createReadStream(filename, {
        encoding: "utf8"
    });

    const reader = readline.createInterface({
        input,
        crlfDelay: Infinity
    });

    const failedPattern =
        /Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)/;

    const acceptedPattern =
        /Accepted \S+ for (\S+) from ([0-9a-fA-F:.]+)/;

    const net = require("node:net");

    try {

        for await (const line of reader) {

            if (line.length > 8192) {
                continue;
            }

            const failed = line.match(failedPattern);
            const accepted = line.match(acceptedPattern);

            const match = failed || accepted;

            if (!match) {
                continue;
            }

            const [, username, sourceIp] = match;

            if (
                !/^[a-zA-Z0-9_.-]{1,64}$/.test(username) ||
                net.isIP(sourceIp) === 0
            ) {
                continue;
            }

            monitor.ingest({
                category: CATEGORY.SSH,
                timestamp: Date.now(),
                username,
                sourceIp,
                result: failed ? "failed" : "success"
            });
        }

    } finally {
        reader.close();
    }
}


// ---------------------------------------------------------
// Demonstration
// ---------------------------------------------------------

function createDemo() {

    const monitor = new LinuxSecurityMonitor();

    const now = Date.now();

    monitor.ingest({
        category: CATEGORY.PROCESS,
        timestamp: now,
        username: "root",
        pid: 4100,
        name: "xmrig",
        command: "/tmp/xmrig --config config.json",
        executable: "/tmp/xmrig",
        writableLocation: true
    });

    for (let index = 0; index < 7; index++) {

        monitor.ingest({
            category: CATEGORY.SSH,
            timestamp: now - index * 60000,
            username: "admin",
            sourceIp: "203.0.113.45",
            result: "failed"
        });
    }

    monitor.ingest({
        category: CATEGORY.PRIVILEGE,
        timestamp: now,
        username: "developer",
        command: "chmod u+s /usr/local/bin/application",
        originalUid: 1000,
        effectiveUid: 0
    });

    monitor.ingest({
        category: CATEGORY.PERSISTENCE,
        timestamp: now,
        username: "root",
        filePath: "/etc/cron.d/unknown-job",
        modified: true,
        unexpectedOwner: true
    });

    return monitor;
}


// ---------------------------------------------------------
// Tests
// ---------------------------------------------------------

function runTests() {

    const monitor = createDemo();

    const rules = monitor.report();

    if (rules.detectionCount < 4) {
        throw new Error("Expected security detections were not produced");
    }

    const ids = new Set(
        rules.detections.map(item => item.ruleId)
    );

    for (const expected of [
        "PROC-001",
        "SSH-001",
        "PRIV-001",
        "PERSIST-001"
    ]) {
        if (!ids.has(expected)) {
            throw new Error(`Missing detection: ${expected}`);
        }
    }

    let rejected = false;

    try {
        monitor.ingest({
            category: "UNKNOWN",
            timestamp: Date.now(),
            username: "admin"
        });
    } catch (error) {
        rejected = error instanceof SecurityError;
    }

    if (!rejected) {
        throw new Error("Invalid event was not rejected");
    }

    console.log("All JavaScript detection tests passed.");
}


// ---------------------------------------------------------
// Main
// ---------------------------------------------------------

async function main() {

    const mode = process.argv[2] || "demo";
    const output = process.argv[3] || "linux_security_report.json";

    if (mode === "test") {
        runTests();
        return;
    }

    const monitor = createDemo();

    if (mode === "live") {

        if (process.platform !== "linux") {
            throw new Error("Live mode requires Linux");
        }

        const candidates = [
            "/var/log/auth.log",
            "/var/log/secure"
        ];

        const authLog = candidates.find(
            filename => fs.existsSync(filename)
        );

        if (authLog) {
            await processSSHLog(authLog, monitor);
        } else {
            console.error("No readable SSH authentication log found.");
        }
    } else if (mode !== "demo") {
        throw new Error("Mode must be demo, live, or test");
    }

    await monitor.saveReport(output);

    console.log(JSON.stringify(monitor.report(), null, 2));
    console.log(`Report saved to ${output}`);
}


main().catch(error => {
    console.error("Monitoring failure:", error.message);
    process.exitCode = 1;
});
