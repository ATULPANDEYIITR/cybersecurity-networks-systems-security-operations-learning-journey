"use strict";

/*
 * Network IDS/IPS Event Processing and Rule Management Engine.
 *
 * Runtime: Node.js 18+
 * Dependencies: Node.js standard library only.
 *
 * Engineering perspective:
 * - Asynchronous event ingestion
 * - Event-driven sensor processing
 * - Immutable rule definitions
 * - Signature matching
 * - Adaptive anomaly detection
 * - Rule version management
 * - Alert correlation
 * - Prevention decisions
 * - JSON audit persistence
 */

const fs = require("node:fs/promises");
const crypto = require("node:crypto");
const EventEmitter = require("node:events");

const Severity = Object.freeze({
    LOW: 1,
    MEDIUM: 2,
    HIGH: 3,
    CRITICAL: 4
});

const Action = Object.freeze({
    LOG: "LOG",
    ALERT: "ALERT",
    BLOCK: "BLOCK"
});

function validateIP(ip) {
    if (typeof ip !== "string") {
        throw new TypeError("IP address must be a string");
    }

    const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

    if (ipv4.test(ip)) {
        const parts = ip.split(".").map(Number);

        if (parts.every(n => n >= 0 && n <= 255)) {
            return true;
        }
    }

    // IPv6 validation without accepting arbitrary hostname strings.
    if (ip.includes(":")) {
        const groups = ip.split("::");

        if (groups.length > 2) return false;

        const validGroup = group =>
            group === "" || group.split(":").every(
                part => /^[0-9a-fA-F]{1,4}$/.test(part)
            );

        if (!groups.every(validGroup)) return false;

        const count = groups.reduce(
            (sum, group) =>
                sum + (group === "" ? 0 : group.split(":").length),
            0
        );

        return groups.length === 2 ? count < 8 : count === 8;
    }

    return false;
}

function validateEvent(event) {
    if (!validateIP(event.sourceIP) ||
        !validateIP(event.destinationIP)) {
        throw new TypeError("Invalid network IP address");
    }

    for (const port of [event.sourcePort, event.destinationPort]) {
        if (!Number.isInteger(port) || port < 0 || port > 65535) {
            throw new RangeError("Invalid network port");
        }
    }

    if (!["TCP", "UDP", "ICMP"].includes(event.protocol)) {
        throw new TypeError("Unsupported protocol");
    }

    if (!Number.isFinite(event.bytes) || event.bytes < 0) {
        throw new RangeError("Invalid traffic volume");
    }

    if (!Number.isFinite(event.timestamp) || event.timestamp <= 0) {
        throw new RangeError("Invalid timestamp");
    }

    if (typeof event.payload !== "string" ||
        event.payload.length > 65536) {
        throw new RangeError("Invalid or oversized payload");
    }
}

class RuleManager {
    #rules = new Map();
    #version = 0;

    add(rule) {
        if (!rule.id || !rule.name || !rule.pattern) {
            throw new TypeError("Rule fields are required");
        }

        if (this.#rules.has(rule.id)) {
            throw new Error("Duplicate detection rule");
        }

        if (!Object.values(Severity).includes(rule.severity)) {
            throw new TypeError("Invalid severity");
        }

        if (!Object.values(Action).includes(rule.action)) {
            throw new TypeError("Invalid response action");
        }

        if (rule.pattern.length > 500) {
            throw new RangeError("Pattern too long");
        }

        const compiled = new RegExp(rule.pattern, "i");

        this.#rules.set(rule.id, Object.freeze({
            ...rule,
            compiled,
            enabled: rule.enabled ?? true,
            version: ++this.#version
        }));

        return this.#version;
    }

    disable(id) {
        const existing = this.#rules.get(id);

        if (!existing) throw new Error("Rule not found");

        this.#rules.set(id, Object.freeze({
            ...existing,
            enabled: false,
            version: ++this.#version
        }));
    }

    enable(id) {
        const existing = this.#rules.get(id);

        if (!existing) throw new Error("Rule not found");

        this.#rules.set(id, Object.freeze({
            ...existing,
            enabled: true,
            version: ++this.#version
        }));
    }

    remove(id) {
        if (!this.#rules.delete(id)) {
            throw new Error("Rule not found");
        }

        this.#version++;
    }

    getActive() {
        return [...this.#rules.values()].filter(r => r.enabled);
    }

    get version() {
        return this.#version;
    }
}

class SensorRegistry {
    #sensors = new Map();

    register(sensor) {
        if (!sensor.id || !sensor.name || !sensor.networkPrefix) {
            throw new TypeError("Incomplete sensor configuration");
        }

        if (this.#sensors.has(sensor.id)) {
            throw new Error("Sensor already registered");
        }

        this.#sensors.set(sensor.id, {
            ...sensor,
            active: sensor.active ?? true,
            processed: 0
        });
    }

    authorize(event) {
        const sensor = this.#sensors.get(event.sensorID);

        if (!sensor || !sensor.active) {
            throw new Error("Sensor is not active");
        }

        // Production deployments should use a complete CIDR library
        // or a tested network-prefix implementation.
        const prefix = sensor.networkPrefix;

        if (prefix.includes(".")) {
            const networkParts = prefix.split(".");
            const sourceParts = event.sourceIP.split(".");

            if (networkParts.some(
                (part, i) => part !== "0" && part !== sourceParts[i]
            )) {
                throw new Error("Event is outside sensor network");
            }
        }

        sensor.processed++;
        return sensor;
    }
}

class SignatureDetector {
    detect(event, rules) {
        const results = [];

        for (const rule of rules) {
            // Avoid stateful RegExp lastIndex behavior.
            rule.compiled.lastIndex = 0;

            if (rule.compiled.test(event.payload)) {
                results.push({
                    ruleID: rule.id,
                    name: rule.name,
                    severity: rule.severity,
                    action: rule.action,
                    reason: "Signature matched"
                });
            }
        }

        return results;
    }
}

class AnomalyDetector {
    constructor({ windowSize = 50, minimumSamples = 10, threshold = 3 } = {}) {
        if (windowSize < minimumSamples ||
            minimumSamples < 2 ||
            threshold <= 0) {
            throw new RangeError("Invalid anomaly detector configuration");
        }

        this.windowSize = windowSize;
        this.minimumSamples = minimumSamples;
        this.threshold = threshold;
        this.samples = new Map();
    }

    detect(event) {
        const key = `${event.sensorID}:${event.sourceIP}`;

        if (!this.samples.has(key)) {
            this.samples.set(key, []);
        }

        const values = this.samples.get(key);
        let score = null;

        if (values.length >= this.minimumSamples) {
            const mean = values.reduce((a, b) => a + b, 0) /
                values.length;

            const variance = values.reduce(
                (sum, value) => sum + (value - mean) ** 2,
                0
            ) / values.length;

            const deviation = Math.sqrt(variance);

            if (deviation > 0) {
                score = (event.bytes - mean) / deviation;
            } else if (event.bytes > mean) {
                score = Infinity;
            }
        }

        values.push(event.bytes);

        if (values.length > this.windowSize) {
            values.shift();
        }

        return score !== null && score > this.threshold ? score : null;
    }
}

class AlertCorrelator {
    constructor(windowMilliseconds = 60000) {
        this.windowMilliseconds = windowMilliseconds;
        this.recent = new Map();
    }

    correlate(alert) {
        const key = `${alert.sourceIP}:${alert.ruleID}`;
        const now = alert.timestamp;
        const previous = this.recent.get(key);

        if (previous &&
            now - previous.timestamp <= this.windowMilliseconds) {
            previous.count++;
            previous.timestamp = now;
            return {
                ...alert,
                correlationCount: previous.count
            };
        }

        this.recent.set(key, { timestamp: now, count: 1 });

        return {
            ...alert,
            correlationCount: 1
        };
    }
}

class IPSController {
    constructor() {
        this.blocked = new Set();
    }

    apply(alert) {
        if (alert.action === Action.BLOCK) {
            this.blocked.add(alert.sourceIP);
            return true;
        }

        return false;
    }

    isBlocked(ip) {
        return this.blocked.has(ip);
    }
}

class NetworkSecurityEngine extends EventEmitter {
    constructor() {
        super();

        this.rules = new RuleManager();
        this.sensors = new SensorRegistry();
        this.signatures = new SignatureDetector();
        this.anomalies = new AnomalyDetector();
        this.correlator = new AlertCorrelator();
        this.ips = new IPSController();

        this.queue = Promise.resolve();
        this.alerts = [];
        this.eventCount = 0;
    }

    async submit(event) {
        // Serializes state-changing operations while preserving
        // asynchronous ingestion for concurrent callers.
        const operation = this.queue.then(
            () => this.process(event)
        );

        this.queue = operation.catch(error => {
            this.emit("processingError", error);
        });

        return operation;
    }

    process(event) {
        validateEvent(event);

        if (this.ips.isBlocked(event.sourceIP)) {
            return [];
        }

        const sensor = this.sensors.authorize(event);
        this.eventCount++;

        const findings = this.signatures.detect(
            event,
            this.rules.getActive()
        );

        const anomalyScore = this.anomalies.detect(event);

        if (anomalyScore !== null) {
            findings.push({
                ruleID: "ANOMALY-001",
                name: "Traffic volume anomaly",
                severity: Severity.HIGH,
                action: Action.ALERT,
                reason: `Anomaly score: ${anomalyScore.toFixed(2)}`
            });
        }

        const generated = findings.map(finding => {
            const alert = {
                id: crypto.randomUUID(),
                eventID: crypto.randomUUID(),
                sensorID: sensor.id,
                sourceIP: event.sourceIP,
                destinationIP: event.destinationIP,
                ruleID: finding.ruleID,
                name: finding.name,
                severity: finding.severity,
                action: finding.action,
                reason: finding.reason,
                timestamp: Date.now()
            };

            const correlated = this.correlator.correlate(alert);

            correlated.blocked = this.ips.apply(correlated);

            this.alerts.push(correlated);
            this.emit("alert", correlated);

            return correlated;
        });

        return generated;
    }

    report() {
        const distribution = {};

        for (const alert of this.alerts) {
            const name = Object.keys(Severity).find(
                key => Severity[key] === alert.severity
            );

            distribution[name] = (distribution[name] || 0) + 1;
        }

        return {
            events: this.eventCount,
            alerts: this.alerts.length,
            blockedIPs: [...this.ips.blocked],
            severityDistribution: distribution,
            ruleVersion: this.rules.version
        };
    }

    async saveAudit(filename) {
        const data = JSON.stringify(this.alerts, null, 2);
        const temporary = `${filename}.tmp`;

        try {
            await fs.writeFile(temporary, data, {
                encoding: "utf8",
                flag: "w"
            });

            await fs.rename(temporary, filename);
        } catch (error) {
            await fs.rm(temporary, { force: true });
            throw error;
        }
    }
}

async function main() {
    const engine = new NetworkSecurityEngine();

    engine.rules.add({
        id: "SIG-001",
        name: "SQL Injection",
        pattern: "union\\s+select|or\\s+1\\s*=\\s*1",
        severity: Severity.CRITICAL,
        action: Action.BLOCK
    });

    engine.rules.add({
        id: "SIG-002",
        name: "Directory Traversal",
        pattern: "\\.\\./",
        severity: Severity.HIGH,
        action: Action.ALERT
    });

    engine.sensors.register({
        id: "sensor-001",
        name: "Application Network Sensor",
        networkPrefix: "10.0.0.0",
        active: true
    });

    engine.on("alert", alert => {
        console.log(
            `[${alert.severity}] ${alert.name} | ` +
            `${alert.sourceIP} | blocked=${alert.blocked}`
        );
    });

    engine.on("processingError", error => {
        console.error("Queue processing error:", error.message);
    });

    for (const bytes of [
        500, 510, 490, 505, 515,
        495, 520, 500, 510, 505
    ]) {
        await engine.submit({
            sourceIP: "10.0.0.10",
            destinationIP: "10.0.0.20",
            sourcePort: 50000,
            destinationPort: 443,
            protocol: "TCP",
            payload: "GET /health HTTP/1.1",
            bytes,
            timestamp: Date.now(),
            sensorID: "sensor-001"
        });
    }

    await engine.submit({
        sourceIP: "10.0.0.30",
        destinationIP: "10.0.0.20",
        sourcePort: 51000,
        destinationPort: 443,
        protocol: "TCP",
        payload: "' OR 1=1 UNION SELECT password",
        bytes: 800,
        timestamp: Date.now(),
        sensorID: "sensor-001"
    });

    console.log("\nMonitoring report:");
    console.log(JSON.stringify(engine.report(), null, 2));

    await engine.saveAudit("ids_audit.json");

    // Validation checks.
    try {
        validateEvent({
            sourceIP: "999.1.1.1",
            destinationIP: "10.0.0.20",
            sourcePort: 1000,
            destinationPort: 443,
            protocol: "TCP",
            payload: "",
            bytes: 100,
            timestamp: Date.now()
        });

        throw new Error("Invalid event was accepted");
    } catch (error) {
        if (error.message === "Invalid event was accepted") throw error;
        console.log("Invalid IP validation passed.");
    }

    engine.rules.disable("SIG-002");

    console.log("Rule version:", engine.rules.version);
}

main().catch(error => {
    console.error("Fatal engine error:", error.message);
    process.exitCode = 1;
});
