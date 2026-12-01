"use strict";

/*
 * Detection Engineering
 *
 * Event-driven security monitoring and behavioral detection.
 *
 * Features:
 * - Asynchronous event enrichment
 * - Event normalization
 * - Rule evaluation
 * - Behavioral anomaly scoring
 * - Sliding-window aggregation
 * - Alert correlation and deduplication
 * - Precision, recall and false-positive analysis
 * - Threshold calibration
 * - Operational failure handling
 *
 * Runtime: Node.js 18+
 */

const { EventEmitter } = require("node:events");
const crypto = require("node:crypto");

// ============================================================
// 1. DOMAIN CONSTANTS
// ============================================================

const Severity = Object.freeze({
    LOW: "LOW",
    MEDIUM: "MEDIUM",
    HIGH: "HIGH",
    CRITICAL: "CRITICAL"
});

const DetectionType = Object.freeze({
    SIGNATURE: "SIGNATURE",
    THRESHOLD: "THRESHOLD",
    BEHAVIORAL: "BEHAVIORAL"
});

const VALID_SEVERITIES = new Set(Object.values(Severity));

class ValidationError extends Error {}
class DetectionError extends Error {}

// ============================================================
// 2. EVENT NORMALIZATION
// ============================================================

function normalizeEvent(input) {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
        throw new ValidationError("Event must be an object");
    }

    const required = [
        "eventId",
        "timestamp",
        "user",
        "sourceIp",
        "eventType"
    ];

    for (const key of required) {
        if (
            typeof input[key] !== "string" ||
            input[key].trim() === ""
        ) {
            throw new ValidationError(`Invalid ${key}`);
        }
    }

    const timestamp = Date.parse(input.timestamp);

    if (!Number.isFinite(timestamp)) {
        throw new ValidationError("Invalid event timestamp");
    }

    if (
        !input.features ||
        typeof input.features !== "object" ||
        Array.isArray(input.features)
    ) {
        throw new ValidationError("Features must be an object");
    }

    for (const value of Object.values(input.features)) {
        if (
            typeof value === "number" &&
            !Number.isFinite(value)
        ) {
            throw new ValidationError(
                "Numeric features must be finite"
            );
        }
    }

    return Object.freeze({
        eventId: input.eventId,
        timestamp,
        user: input.user,
        sourceIp: input.sourceIp,
        eventType: input.eventType,
        features: Object.freeze({ ...input.features })
    });
}

// ============================================================
// 3. DETECTION RULE REGISTRY
// ============================================================

class RuleRegistry {
    #rules = new Map();

    register(rule) {
        if (
            !rule ||
            typeof rule.id !== "string" ||
            !rule.id.trim() ||
            typeof rule.condition !== "function"
        ) {
            throw new ValidationError("Invalid detection rule");
        }

        if (this.#rules.has(rule.id)) {
            throw new ValidationError(
                `Duplicate rule: ${rule.id}`
            );
        }

        if (!VALID_SEVERITIES.has(rule.severity)) {
            throw new ValidationError("Invalid severity");
        }

        if (
            !Number.isFinite(rule.confidence) ||
            rule.confidence < 0 ||
            rule.confidence > 1
        ) {
            throw new ValidationError("Invalid confidence");
        }

        this.#rules.set(
            rule.id,
            Object.freeze({
                ...rule,
                enabled: rule.enabled !== false
            })
        );
    }

    get enabledRules() {
        return [...this.#rules.values()].filter(
            rule => rule.enabled
        );
    }

    disable(id) {
        const rule = this.#rules.get(id);

        if (!rule) {
            throw new ValidationError("Unknown rule");
        }

        this.#rules.set(
            id,
            Object.freeze({ ...rule, enabled: false })
        );
    }
}

// ============================================================
// 4. BEHAVIORAL DETECTION
// ============================================================

class BehavioralModel {
    #profiles = new Map();

    addProfile(user, eventType, observations) {
        if (!Array.isArray(observations) || observations.length < 2) {
            throw new ValidationError(
                "At least two baseline observations are required"
            );
        }

        if (
            observations.some(
                value => !Number.isFinite(value) || value < 0
            )
        ) {
            throw new ValidationError(
                "Baseline observations must be non-negative numbers"
            );
        }

        const mean =
            observations.reduce((sum, value) => sum + value, 0) /
            observations.length;

        const variance =
            observations.reduce(
                (sum, value) => sum + (value - mean) ** 2,
                0
            ) / (observations.length - 1);

        this.#profiles.set(
            `${user}:${eventType}`,
            Object.freeze({
                mean,
                deviation: Math.sqrt(variance),
                sampleSize: observations.length
            })
        );
    }

    evaluate(event, threshold = 2.5) {
        const profile = this.#profiles.get(
            `${event.user}:${event.eventType}`
        );

        if (!profile) {
            return {
                detected: false,
                score: 0,
                reason: "Baseline unavailable"
            };
        }

        const value = event.features.bytesOut ?? 0;

        if (!Number.isFinite(value) || value < 0) {
            throw new DetectionError("Invalid bytesOut feature");
        }

        let score;

        if (profile.deviation === 0) {
            score = value === profile.mean ? 0 : Infinity;
        } else {
            score = (value - profile.mean) / profile.deviation;
        }

        return {
            detected: score >= threshold,
            score,
            reason: `Behavioral deviation z=${score.toFixed(2)}`
        };
    }
}

// ============================================================
// 5. SLIDING-WINDOW AGGREGATOR
// ============================================================

class SlidingWindow {
    #buckets = new Map();

    constructor(threshold = 5, windowMs = 300000) {
        if (
            !Number.isInteger(threshold) ||
            threshold < 1 ||
            !Number.isFinite(windowMs) ||
            windowMs <= 0
        ) {
            throw new ValidationError("Invalid window configuration");
        }

        this.threshold = threshold;
        this.windowMs = windowMs;
    }

    add(event) {
        if (event.eventType !== "authentication_failure") {
            return { detected: false, count: 0 };
        }

        const key = event.sourceIp;

        let timestamps = this.#buckets.get(key);

        if (!timestamps) {
            timestamps = [];
            this.#buckets.set(key, timestamps);
        }

        const cutoff = event.timestamp - this.windowMs;

        while (
            timestamps.length &&
            timestamps[0] < cutoff
        ) {
            timestamps.shift();
        }

        timestamps.push(event.timestamp);

        return {
            detected: timestamps.length >= this.threshold,
            count: timestamps.length
        };
    }
}

// ============================================================
// 6. DEDUPLICATION
// ============================================================

class AlertDeduplicator {
    #lastSeen = new Map();

    constructor(cooldownMs = 600000) {
        if (!Number.isFinite(cooldownMs) || cooldownMs < 0) {
            throw new ValidationError("Invalid cooldown");
        }

        this.cooldownMs = cooldownMs;
    }

    allow(event, ruleId) {
        const key = `${event.user}:${ruleId}`;
        const previous = this.#lastSeen.get(key);

        if (
            previous !== undefined &&
            event.timestamp - previous < this.cooldownMs
        ) {
            return false;
        }

        this.#lastSeen.set(key, event.timestamp);
        return true;
    }
}

// ============================================================
// 7. ASYNCHRONOUS ENRICHMENT
// ============================================================

class EventEnricher {
    async enrich(event) {
        // Local enrichment avoids external service dependencies.
        // Production integrations should use bounded timeouts,
        // authentication and explicit failure policies.

        await Promise.resolve();

        return Object.freeze({
            ...event,
            networkContext: Object.freeze({
                sourceIp: event.sourceIp,
                internalAddress: (
                    event.sourceIp.startsWith("10.") ||
                    event.sourceIp.startsWith("192.168.")
                )
            })
        });
    }
}

// ============================================================
// 8. METRIC CALCULATION
// ============================================================

function calculateMetrics(events, detections, maliciousIds) {
    if (!Array.isArray(events) || !Array.isArray(detections)) {
        throw new ValidationError("Invalid evaluation data");
    }

    const eventIds = new Set(events.map(event => event.eventId));

    const actual = new Set(maliciousIds);

    for (const id of actual) {
        if (!eventIds.has(id)) {
            throw new ValidationError(
                `Unknown ground-truth event: ${id}`
            );
        }
    }

    const predicted = new Set(
        detections.map(detection => detection.eventId)
    );

    const tp = [...predicted].filter(id => actual.has(id)).length;
    const fp = [...predicted].filter(id => !actual.has(id)).length;
    const fn = [...actual].filter(id => !predicted.has(id)).length;

    const tn = [...eventIds].filter(
        id => !actual.has(id) && !predicted.has(id)
    ).length;

    const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
    const recall = tp + fn === 0 ? 0 : tp / (tp + fn);

    const f1 =
        precision + recall === 0
            ? 0
            : 2 * precision * recall / (precision + recall);

    const falsePositiveRate =
        fp + tn === 0 ? 0 : fp / (fp + tn);

    return Object.freeze({
        tp,
        fp,
        fn,
        tn,
        precision,
        recall,
        f1,
        falsePositiveRate
    });
}

// ============================================================
// 9. THRESHOLD CALIBRATION
// ============================================================

function calibrateThreshold(values, labels, thresholds) {
    if (
        values.length !== labels.length ||
        !values.length ||
        !thresholds.length
    ) {
        throw new ValidationError("Invalid calibration dataset");
    }

    if (
        values.some(value => !Number.isFinite(value)) ||
        labels.some(label => typeof label !== "boolean")
    ) {
        throw new ValidationError("Invalid calibration values");
    }

    return thresholds.map(threshold => {
        if (!Number.isFinite(threshold)) {
            throw new ValidationError("Invalid threshold");
        }

        const detections = values.map(
            value => value >= threshold
        );

        const tp = detections.filter(
            (prediction, i) => prediction && labels[i]
        ).length;

        const fp = detections.filter(
            (prediction, i) => prediction && !labels[i]
        ).length;

        const fn = detections.filter(
            (prediction, i) => !prediction && labels[i]
        ).length;

        const tn = detections.filter(
            (prediction, i) => !prediction && !labels[i]
        ).length;

        return {
            threshold,
            ...calculateConfusion(tp, fp, fn, tn)
        };
    });
}

function calculateConfusion(tp, fp, fn, tn) {
    const precision = tp + fp ? tp / (tp + fp) : 0;
    const recall = tp + fn ? tp / (tp + fn) : 0;

    return {
        tp,
        fp,
        fn,
        tn,
        precision,
        recall,
        f1: precision + recall
            ? 2 * precision * recall / (precision + recall)
            : 0
    };
}

// ============================================================
// 10. EVENT-DRIVEN DETECTION ENGINE
// ============================================================

class DetectionEngine extends EventEmitter {
    constructor() {
        super();

        this.registry = new RuleRegistry();
        this.behavior = new BehavioralModel();
        this.window = new SlidingWindow(5, 300000);
        this.deduplicator = new AlertDeduplicator(600000);
        this.enricher = new EventEnricher();

        this.detections = [];
        this.processedIds = new Set();
        this.sequence = 0;
    }

    addRule(rule) {
        this.registry.register(rule);
    }

    #emitDetection(event, rule, type, reason, confidence) {
        if (!this.deduplicator.allow(event, rule.id)) {
            return null;
        }

        const detection = Object.freeze({
            id: crypto.randomUUID(),
            sequence: ++this.sequence,
            eventId: event.eventId,
            ruleId: rule.id,
            detectionType: type,
            severity: rule.severity,
            confidence,
            reason,
            detectedAt: new Date(event.timestamp).toISOString()
        });

        this.detections.push(detection);
        this.emit("detection", detection);

        return detection;
    }

    async process(input) {
        const event = normalizeEvent(input);

        if (this.processedIds.has(event.eventId)) {
            throw new DetectionError(
                `Duplicate event: ${event.eventId}`
            );
        }

        // Mark before asynchronous work to prevent concurrent
        // duplicate processing in this single-process engine.
        this.processedIds.add(event.eventId);

        try {
            const enriched = await this.enricher.enrich(event);
            const generated = [];

            for (const rule of this.registry.enabledRules) {
                try {
                    if (rule.condition(enriched)) {
                        const detection = this.#emitDetection(
                            enriched,
                            rule,
                            rule.type,
                            `Matched rule: ${rule.name}`,
                            rule.confidence
                        );

                        if (detection) {
                            generated.push(detection);
                        }
                    }
                } catch (error) {
                    this.emit("ruleError", {
                        ruleId: rule.id,
                        eventId: event.eventId,
                        message: error.message
                    });
                }
            }

            const burst = this.window.add(enriched);

            if (burst.detected) {
                const rule = {
                    id: "AUTH-BURST-001",
                    severity: Severity.HIGH
                };

                const detection = this.#emitDetection(
                    enriched,
                    rule,
                    DetectionType.THRESHOLD,
                    `${burst.count} authentication failures in five minutes`,
                    0.95
                );

                if (detection) {
                    generated.push(detection);
                }
            }

            if (enriched.eventType === "data_transfer") {
                const result = this.behavior.evaluate(enriched);

                if (result.detected) {
                    const rule = {
                        id: "BEHAVIOR-EXFIL-001",
                        severity: Severity.CRITICAL
                    };

                    const detection = this.#emitDetection(
                        enriched,
                        rule,
                        DetectionType.BEHAVIORAL,
                        result.reason,
                        Math.min(
                            0.99,
                            0.70 + Math.max(0, result.score) * 0.05
                        )
                    );

                    if (detection) {
                        generated.push(detection);
                    }
                }
            }

            return generated;
        } catch (error) {
            // Release the id so a failed event can be retried.
            // Persistent deployments should use a durable
            // idempotency record and an explicit retry policy.
            this.processedIds.delete(event.eventId);
            throw error;
        }
    }
}

// ============================================================
// 11. SAMPLE DATA
// ============================================================

function buildSampleEvents() {
    const base = Date.parse("2026-12-01T08:00:00Z");

    const events = [
        {
            eventId: "EVT-001",
            user: "admin01",
            sourceIp: "10.0.0.5",
            eventType: "privileged_access",
            features: { managedDevice: true }
        },
        {
            eventId: "EVT-002",
            user: "admin02",
            sourceIp: "10.0.0.9",
            eventType: "privileged_access",
            features: { managedDevice: false }
        },
        {
            eventId: "EVT-003",
            user: "analyst01",
            sourceIp: "10.0.0.12",
            eventType: "data_transfer",
            features: { bytesOut: 108 }
        },
        {
            eventId: "EVT-004",
            user: "analyst01",
            sourceIp: "10.0.0.12",
            eventType: "data_transfer",
            features: { bytesOut: 500 }
        },
        {
            eventId: "EVT-005",
            user: "user01",
            sourceIp: "192.0.2.10",
            eventType: "authentication_success",
            features: {}
        },
        {
            eventId: "EVT-006",
            user: "user02",
            sourceIp: "198.51.100.20",
            eventType: "file_execution",
            features: { maliciousHash: true }
        }
    ];

    for (let i = 0; i < 8; i++) {
        events.push({
            eventId: `EVT-${String(i + 7).padStart(3, "0")}`,
            user: "unknown",
            sourceIp: "203.0.113.55",
            eventType: "authentication_failure",
            features: {}
        });
    }

    return events.map((event, index) => ({
        ...event,
        timestamp: new Date(base + index * 60000).toISOString()
    }));
}

// ============================================================
// 12. EXECUTION AND REPORTING
// ============================================================

async function main() {
    const engine = new DetectionEngine();

    engine.addRule({
        id: "PRIV-001",
        name: "Unmanaged privileged access",
        type: DetectionType.SIGNATURE,
        severity: Severity.HIGH,
        confidence: 0.98,
        condition: event =>
            event.eventType === "privileged_access" &&
            event.features.managedDevice === false
    });

    engine.addRule({
        id: "MALWARE-001",
        name: "Malicious file execution",
        type: DetectionType.SIGNATURE,
        severity: Severity.CRITICAL,
        confidence: 0.999,
        condition: event =>
            event.eventType === "file_execution" &&
            event.features.maliciousHash === true
    });

    engine.behavior.addProfile(
        "analyst01",
        "data_transfer",
        [100, 110, 95, 105, 115, 100, 108, 98, 102, 112]
    );

    engine.on("detection", detection => {
        console.log(
            `[ALERT] ${detection.severity} | ` +
            `${detection.eventId} | ${detection.ruleId}`
        );
    });

    engine.on("ruleError", error => {
        console.error("[RULE ERROR]", error);
    });

    const events = buildSampleEvents();

    for (const event of events) {
        await engine.process(event);
    }

    const maliciousIds = [
        "EVT-002",
        "EVT-004",
        "EVT-006",
        "EVT-010"
    ];

    const metrics = calculateMetrics(
        events.map(normalizeEvent),
        engine.detections,
        maliciousIds
    );

    console.log("\nDETECTION PERFORMANCE");
    console.log(JSON.stringify(metrics, null, 2));

    const calibration = calibrateThreshold(
        [1, 2, 3, 4, 5, 6, 7, 8],
        [false, false, false, true, false, true, true, true],
        [3, 4, 5, 6]
    );

    console.log("\nTHRESHOLD CALIBRATION");
    console.log(JSON.stringify(calibration, null, 2));

    console.log("\nTOTAL ALERTS:", engine.detections.length);
}

main().catch(error => {
    console.error("Detection engine failed:", error.message);
    process.exitCode = 1;
});
