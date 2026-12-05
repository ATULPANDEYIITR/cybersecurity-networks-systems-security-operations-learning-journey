"use strict";

/*
 * Event-driven Network Detection System.
 * Runtime: Node.js 18+
 *
 * Focus:
 * - EventEmitter-based processing
 * - Sliding-window scanning detection
 * - Periodic connection analysis
 * - DNS entropy analysis
 * - Protocol and connection policies
 * - Asynchronous batch processing
 */

const { EventEmitter } = require("node:events");
const assert = require("node:assert/strict");

const DetectionType = Object.freeze({
    PORT_SCAN: "PORT_SCAN",
    HOST_SCAN: "HOST_SCAN",
    BEACONING: "BEACONING",
    DNS_ANOMALY: "DNS_ANOMALY",
    UNUSUAL_PROTOCOL: "UNUSUAL_PROTOCOL",
    SUSPICIOUS_CONNECTION: "SUSPICIOUS_CONNECTION"
});

const Severity = Object.freeze({
    LOW: "LOW",
    MEDIUM: "MEDIUM",
    HIGH: "HIGH",
    CRITICAL: "CRITICAL"
});

class NetworkValidationError extends Error {
    constructor(message) {
        super(message);
        this.name = "NetworkValidationError";
    }
}

class NetworkEvent {
    constructor(data) {
        Object.assign(this, data);
        this.validate();
        Object.freeze(this);
    }

    validate() {
        const validIP = value =>
            typeof value === "string" &&
            (
                /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(value) ||
                /^[0-9a-fA-F:]+$/.test(value) && value.includes(":")
            );

        if (!validIP(this.sourceIP) || !validIP(this.destinationIP)) {
            throw new NetworkValidationError("Invalid IP address.");
        }

        if (!Number.isFinite(Date.parse(this.timestamp))) {
            throw new NetworkValidationError("Invalid timestamp.");
        }

        for (const port of [this.sourcePort, this.destinationPort]) {
            if (!Number.isInteger(port) || port < 1 || port > 65535) {
                throw new NetworkValidationError("Invalid network port.");
            }
        }

        if (!["TCP", "UDP", "ICMP", "DNS", "HTTP",
              "HTTPS", "SSH", "OTHER"].includes(this.protocol)) {
            throw new NetworkValidationError("Unsupported protocol.");
        }

        for (const value of [this.bytesSent ?? 0, this.bytesReceived ?? 0]) {
            if (!Number.isSafeInteger(value) || value < 0) {
                throw new NetworkValidationError("Invalid byte count.");
            }
        }

        if (this.dnsQuery !== undefined &&
            (typeof this.dnsQuery !== "string" || this.dnsQuery.length > 253)) {
            throw new NetworkValidationError("Invalid DNS query.");
        }
    }
}

class DetectionPolicy {
    constructor({
        scanThreshold = 10,
        hostThreshold = 10,
        scanWindowMs = 60000,
        beaconMinimum = 5,
        beaconTolerance = 0.20,
        dnsLengthThreshold = 70,
        dnsEntropyThreshold = 3.5,
        suspiciousPorts = [4444, 5555, 6667, 31337, 12345],
        allowedProtocols = ["TCP", "UDP", "ICMP", "DNS",
                            "HTTP", "HTTPS", "SSH"]
    } = {}) {
        this.scanThreshold = scanThreshold;
        this.hostThreshold = hostThreshold;
        this.scanWindowMs = scanWindowMs;
        this.beaconMinimum = beaconMinimum;
        this.beaconTolerance = beaconTolerance;
        this.dnsLengthThreshold = dnsLengthThreshold;
        this.dnsEntropyThreshold = dnsEntropyThreshold;
        this.suspiciousPorts = new Set(suspiciousPorts);
        this.allowedProtocols = new Set(allowedProtocols);

        if (scanThreshold < 2 || hostThreshold < 2 ||
            beaconMinimum < 3 || scanWindowMs <= 0) {
            throw new Error("Invalid detection policy configuration.");
        }
    }
}

class NetworkDetectionSystem extends EventEmitter {
    constructor(policy = new DetectionPolicy()) {
        super();

        this.policy = policy;
        this.eventsProcessed = 0;
        this.alerts = [];
        this.alertKeys = new Set();

        this.sourceHistory = new Map();
        this.connectionHistory = new Map();

        this.metrics = {
            processed: 0,
            rejected: 0,
            detected: 0
        };
    }

    makeAlert(type, severity, event, description, evidence) {
        const key = `${type}:${event.sourceIP}:${description}`;

        if (this.alertKeys.has(key)) {
            return null;
        }

        this.alertKeys.add(key);

        const alert = Object.freeze({
            id: this.alerts.length + 1,
            type,
            severity,
            sourceIP: event.sourceIP,
            destinationIP: event.destinationIP,
            timestamp: event.timestamp,
            description,
            evidence
        });

        this.alerts.push(alert);
        this.metrics.detected++;

        // Listeners receive a completed immutable alert.
        this.emit("alert", alert);

        return alert;
    }

    entropy(value) {
        const counts = new Map();

        for (const character of value.toLowerCase()) {
            counts.set(character, (counts.get(character) || 0) + 1);
        }

        let result = 0;

        for (const count of counts.values()) {
            const probability = count / value.length;
            result -= probability * Math.log2(probability);
        }

        return result;
    }

    updateSourceHistory(event) {
        let history = this.sourceHistory.get(event.sourceIP);

        if (!history) {
            history = [];
            this.sourceHistory.set(event.sourceIP, history);
        }

        const now = Date.parse(event.timestamp);
        const cutoff = now - this.policy.scanWindowMs;

        // Remove expired observations before appending the new event.
        let firstValid = 0;

        while (
            firstValid < history.length &&
            Date.parse(history[firstValid].timestamp) < cutoff
        ) {
            firstValid++;
        }

        if (firstValid > 0) {
            history.splice(0, firstValid);
        }

        history.push(event);

        return history;
    }

    detectScanning(event, history) {
        const ports = new Set(history.map(item => item.destinationPort));
        const hosts = new Set(history.map(item => item.destinationIP));
        const alerts = [];

        if (ports.size >= this.policy.scanThreshold) {
            const alert = this.makeAlert(
                DetectionType.PORT_SCAN,
                Severity.HIGH,
                event,
                "Multiple destination ports contacted.",
                { uniquePorts: ports.size }
            );

            if (alert) alerts.push(alert);
        }

        if (hosts.size >= this.policy.hostThreshold) {
            const alert = this.makeAlert(
                DetectionType.HOST_SCAN,
                Severity.HIGH,
                event,
                "Multiple destination hosts contacted.",
                { uniqueHosts: hosts.size }
            );

            if (alert) alerts.push(alert);
        }

        return alerts;
    }

    detectBeaconing(event) {
        const key = [
            event.sourceIP,
            event.destinationIP,
            event.destinationPort
        ].join("|");

        let times = this.connectionHistory.get(key);

        if (!times) {
            times = [];
            this.connectionHistory.set(key, times);
        }

        times.push(Date.parse(event.timestamp));

        if (times.length < this.policy.beaconMinimum) {
            return null;
        }

        const intervals = times.slice(1).map(
            (value, index) => value - times[index]
        );

        if (intervals.some(value => value <= 0)) {
            return null;
        }

        const average = intervals.reduce((a, b) => a + b, 0) /
            intervals.length;

        const variance = intervals.reduce(
            (sum, value) => sum + (value - average) ** 2,
            0
        ) / intervals.length;

        const coefficient = Math.sqrt(variance) / average;

        if (coefficient <= this.policy.beaconTolerance) {
            return this.makeAlert(
                DetectionType.BEACONING,
                Severity.HIGH,
                event,
                "Regular periodic connection pattern detected.",
                {
                    averageIntervalMs: average,
                    coefficientOfVariation: coefficient,
                    observations: times.length
                }
            );
        }

        return null;
    }

    detectDNS(event) {
        if (!event.dnsQuery) return null;

        const query = event.dnsQuery.toLowerCase().replace(/\.$/, "");
        const labels = query.split(".");

        const valid = query.length > 0 &&
            query.length <= 253 &&
            labels.every(label =>
                label.length > 0 &&
                label.length <= 63 &&
                /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
            );

        if (!valid) {
            return this.makeAlert(
                DetectionType.DNS_ANOMALY,
                Severity.MEDIUM,
                event,
                "Malformed DNS query.",
                { query }
            );
        }

        const entropy = this.entropy(labels[0]);

        if (
            query.length > this.policy.dnsLengthThreshold ||
            labels[0].length > 45 ||
            entropy >= this.policy.dnsEntropyThreshold
        ) {
            return this.makeAlert(
                DetectionType.DNS_ANOMALY,
                Severity.HIGH,
                event,
                "DNS query exhibits suspicious characteristics.",
                {
                    query,
                    length: query.length,
                    entropy
                }
            );
        }

        return null;
    }

    detectProtocol(event) {
        if (!this.policy.allowedProtocols.has(event.protocol)) {
            return this.makeAlert(
                DetectionType.UNUSUAL_PROTOCOL,
                Severity.MEDIUM,
                event,
                "Protocol is not included in the configured allowlist.",
                { protocol: event.protocol }
            );
        }

        return null;
    }

    detectConnection(event) {
        if (this.policy.suspiciousPorts.has(event.destinationPort)) {
            return this.makeAlert(
                DetectionType.SUSPICIOUS_CONNECTION,
                Severity.HIGH,
                event,
                "Connection targets a configured suspicious port.",
                { destinationPort: event.destinationPort }
            );
        }

        if (event.connectionAllowed === false) {
            return this.makeAlert(
                DetectionType.SUSPICIOUS_CONNECTION,
                Severity.MEDIUM,
                event,
                "Connection denied by network policy.",
                { destinationIP: event.destinationIP }
            );
        }

        return null;
    }

    process(rawEvent) {
        let event;

        try {
            event = rawEvent instanceof NetworkEvent
                ? rawEvent
                : new NetworkEvent(rawEvent);
        } catch (error) {
            this.metrics.rejected++;
            this.emit("rejected", error);
            throw error;
        }

        this.metrics.processed++;
        this.eventsProcessed++;

        const history = this.updateSourceHistory(event);

        const results = [
            ...this.detectScanning(event, history),
            this.detectBeaconing(event),
            this.detectDNS(event),
            this.detectProtocol(event),
            this.detectConnection(event)
        ].filter(Boolean);

        this.emit("processed", {
            event,
            alertCount: results.length
        });

        return results;
    }

    async processBatch(events) {
        const results = [];

        // Sequential ordering preserves event-time semantics.
        const ordered = [...events].sort(
            (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp)
        );

        for (const event of ordered) {
            results.push(...this.process(event));

            // Yield to the event loop during larger batches.
            if (results.length % 100 === 0) {
                await new Promise(resolve => setImmediate(resolve));
            }
        }

        return results;
    }

    getReport() {
        const byType = {};

        for (const alert of this.alerts) {
            byType[alert.type] = (byType[alert.type] || 0) + 1;
        }

        return {
            metrics: { ...this.metrics },
            alertsByType: byType,
            totalAlerts: this.alerts.length
        };
    }
}

function createDemoEvents() {
    const base = Date.parse("2026-12-05T10:00:00Z");
    const events = [];

    for (let i = 0; i < 12; i++) {
        events.push({
            timestamp: new Date(base + i * 2000).toISOString(),
            sourceIP: "192.0.2.10",
            destinationIP: "198.51.100.20",
            sourcePort: 40000 + i,
            destinationPort: 1000 + i,
            protocol: "TCP"
        });
    }

    for (let i = 0; i < 7; i++) {
        events.push({
            timestamp: new Date(
                base + 120000 + i * 30000
            ).toISOString(),
            sourceIP: "192.0.2.30",
            destinationIP: "203.0.113.50",
            sourcePort: 45000,
            destinationPort: 443,
            protocol: "HTTPS"
        });
    }

    events.push({
        timestamp: new Date(base + 360000).toISOString(),
        sourceIP: "192.0.2.40",
        destinationIP: "198.51.100.53",
        sourcePort: 53000,
        destinationPort: 53,
        protocol: "DNS",
        dnsQuery: "a8x9k2m4p7q1v6z3b5n8.example.com"
    });

    events.push({
        timestamp: new Date(base + 420000).toISOString(),
        sourceIP: "192.0.2.50",
        destinationIP: "203.0.113.90",
        sourcePort: 42000,
        destinationPort: 4444,
        protocol: "OTHER"
    });

    return events;
}

async function runTests() {
    const policy = new DetectionPolicy({
        scanThreshold: 3,
        hostThreshold: 3
    });

    const system = new NetworkDetectionSystem(policy);

    assert.throws(
        () => new NetworkEvent({
            timestamp: "invalid",
            sourceIP: "192.0.2.1",
            destinationIP: "198.51.100.1",
            sourcePort: 40000,
            destinationPort: 443,
            protocol: "TCP"
        }),
        NetworkValidationError
    );

    assert.equal(system.entropy("aaaa"), 0);
    assert.equal(system.entropy("abcd"), 2);

    const base = Date.parse("2026-12-05T10:00:00Z");

    for (let i = 0; i < 3; i++) {
        system.process({
            timestamp: new Date(base + i * 1000).toISOString(),
            sourceIP: "192.0.2.80",
            destinationIP: "198.51.100.1",
            sourcePort: 40000 + i,
            destinationPort: 1000 + i,
            protocol: "TCP"
        });
    }

    assert.ok(
        system.alerts.some(
            alert => alert.type === DetectionType.PORT_SCAN
        )
    );

    console.log("JavaScript tests passed.");
}

async function main() {
    const system = new NetworkDetectionSystem();

    system.on("alert", alert => {
        console.log(
            `[${alert.severity}] ${alert.type}: ${alert.description}`
        );
    });

    system.on("rejected", error => {
        console.error("Rejected event:", error.message);
    });

    await system.processBatch(createDemoEvents());

    console.log("\nNETWORK DETECTION REPORT");
    console.log(JSON.stringify(system.getReport(), null, 2));

    await runTests();
}

if (require.main === module) {
    main().catch(error => {
        console.error("Execution failed:", error);
        process.exitCode = 1;
    });
}

module.exports = {
    NetworkEvent,
    DetectionPolicy,
    NetworkDetectionSystem,
    DetectionType,
    Severity
};
