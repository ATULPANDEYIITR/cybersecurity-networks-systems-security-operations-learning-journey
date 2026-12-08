'use strict';

/**
 * Event-driven Threat Hunting and Behavioral Investigation Engine.
 * Node.js 18+
 *
 * Implements:
 * - Hypothesis registration
 * - Event streaming and correlation
 * - Sliding-window behavioral analysis
 * - Frequency baselines
 * - Anomaly detection
 * - Risk scoring
 * - Investigation state management
 * - Asynchronous event processing
 * - Structured reporting
 */

const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const EventEmitter = require('node:events');

class HuntingError extends Error {}
class ValidationError extends HuntingError {}
class StateTransitionError extends HuntingError {}

const Categories = Object.freeze({
    AUTHENTICATION: 'authentication',
    NETWORK: 'network',
    PROCESS: 'process',
    FILE: 'file',
    PRIVILEGE: 'privilege'
});

const InvestigationStates = Object.freeze({
    CREATED: 'created',
    INVESTIGATING: 'investigating',
    CONFIRMED: 'confirmed',
    BENIGN: 'benign',
    INCONCLUSIVE: 'inconclusive',
    CLOSED: 'closed'
});

const Severity = Object.freeze({
    LOW: 'low',
    MEDIUM: 'medium',
    HIGH: 'high',
    CRITICAL: 'critical'
});

function validateString(value, field, maxLength = 256) {
    if (
        typeof value !== 'string' ||
        value.trim().length === 0 ||
        value.length > maxLength
    ) {
        throw new ValidationError(`Invalid ${field}`);
    }

    return value.trim();
}

function validateEvent(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
        throw new ValidationError('Event must be an object.');
    }

    const event = structuredClone(input);

    validateString(event.eventId, 'eventId');
    validateString(event.host, 'host');
    validateString(event.user, 'user');
    validateString(event.action, 'action');

    if (!Object.values(Categories).includes(event.category)) {
        throw new ValidationError('Unsupported event category.');
    }

    if (!Number.isFinite(Date.parse(event.timestamp))) {
        throw new ValidationError('Invalid event timestamp.');
    }

    if (typeof event.success !== 'boolean' && event.success !== undefined) {
        throw new ValidationError('success must be boolean.');
    }

    if (
        event.attributes !== undefined &&
        (
            typeof event.attributes !== 'object' ||
            event.attributes === null ||
            Array.isArray(event.attributes)
        )
    ) {
        throw new ValidationError('attributes must be an object.');
    }

    event.attributes ??= {};
    event.sourceIp ??= '';
    event.destination ??= '';
    event.process ??= '';
    event.success ??= true;

    if (Object.keys(event.attributes).length > 100) {
        throw new ValidationError('Too many event attributes.');
    }

    return Object.freeze(event);
}

class Hypothesis {
    constructor({
        id,
        title,
        category,
        threshold,
        windowMs = 60 * 60 * 1000,
        conditions = []
    }) {
        this.id = validateString(id, 'hypothesis id');
        this.title = validateString(title, 'hypothesis title');

        if (!Object.values(Categories).includes(category)) {
            throw new ValidationError('Invalid hypothesis category.');
        }

        if (!Number.isFinite(threshold) || threshold < 0 || threshold > 100) {
            throw new ValidationError('Threshold must be between 0 and 100.');
        }

        if (!Number.isSafeInteger(windowMs) || windowMs <= 0) {
            throw new ValidationError('Invalid investigation window.');
        }

        this.category = category;
        this.threshold = threshold;
        this.windowMs = windowMs;
        this.conditions = Object.freeze([...conditions]);
        Object.freeze(this);
    }
}

class EventStream extends EventEmitter {
    constructor(maxEvents = 100000) {
        super();

        if (!Number.isSafeInteger(maxEvents) || maxEvents < 1) {
            throw new ValidationError('Invalid event capacity.');
        }

        this.maxEvents = maxEvents;
        this.events = new Map();
        this.order = [];
    }

    ingest(input) {
        const event = validateEvent(input);

        const existing = this.events.get(event.eventId);

        if (existing) {
            if (JSON.stringify(existing) !== JSON.stringify(event)) {
                throw new ValidationError('Conflicting duplicate event.');
            }

            return false;
        }

        if (this.events.size >= this.maxEvents) {
            const oldest = this.order.shift();
            this.events.delete(oldest);
        }

        this.events.set(event.eventId, event);
        this.order.push(event.eventId);

        this.emit('event', event);

        return true;
    }

    query({ category, start, end, host }) {
        const startTime = Date.parse(start);
        const endTime = Date.parse(end);

        if (
            !Number.isFinite(startTime) ||
            !Number.isFinite(endTime) ||
            startTime > endTime
        ) {
            throw new ValidationError('Invalid query time range.');
        }

        return this.order
            .map(id => this.events.get(id))
            .filter(event => {
                const time = Date.parse(event.timestamp);

                return (
                    time >= startTime &&
                    time <= endTime &&
                    (!category || event.category === category) &&
                    (!host || event.host === host)
                );
            });
    }
}

class BaselineEngine {
    constructor(minimumSamples = 3) {
        this.minimumSamples = minimumSamples;
        this.samples = new Map();
    }

    key(user, host, action) {
        return JSON.stringify([user, host, action]);
    }

    train(events) {
        const daily = new Map();

        for (const event of events) {
            const day = new Date(event.timestamp).toISOString().slice(0, 10);
            const key = this.key(event.user, event.host, event.action);
            const composite = `${key}:${day}`;

            daily.set(composite, (daily.get(composite) || 0) + 1);
        }

        for (const [composite, count] of daily) {
            const separator = composite.lastIndexOf(':');
            const key = composite.slice(0, separator);

            if (!this.samples.has(key)) {
                this.samples.set(key, []);
            }

            this.samples.get(key).push(count);
        }
    }

    evaluate(user, host, action, observed) {
        const values = this.samples.get(this.key(user, host, action)) || [];

        if (values.length < this.minimumSamples) {
            return {
                available: false,
                anomalous: false,
                mean: null,
                zScore: null
            };
        }

        const mean = values.reduce((a, b) => a + b, 0) / values.length;

        const variance = values.reduce(
            (sum, value) => sum + Math.pow(value - mean, 2),
            0
        ) / values.length;

        const deviation = Math.max(Math.sqrt(variance), 1);
        const zScore = (observed - mean) / deviation;

        return {
            available: true,
            anomalous: zScore >= 3,
            mean,
            zScore: Number(zScore.toFixed(3))
        };
    }
}

class DetectionEngine {
    static evaluateEvent(event) {
        const attributes = event.attributes;
        let score = 0;
        const reasons = [];

        const add = (condition, points, reason) => {
            if (condition) {
                score += points;
                reasons.push(reason);
            }
        };

        switch (event.category) {
            case Categories.AUTHENTICATION:
                add(!event.success, 20, 'Failed authentication');
                add(
                    attributes.failureCount >= 5,
                    25,
                    'Repeated authentication failures'
                );
                add(
                    attributes.unusualLocation === true,
                    20,
                    'Unusual login location'
                );
                add(
                    attributes.privilegedAccount === true,
                    15,
                    'Privileged account activity'
                );
                break;

            case Categories.NETWORK:
                add(
                    attributes.rareDestination === true,
                    25,
                    'Rare network destination'
                );
                add(
                    attributes.unusualPort === true,
                    15,
                    'Unusual destination port'
                );
                add(
                    attributes.highEgress === true,
                    30,
                    'Unusual outbound traffic'
                );
                break;

            case Categories.PROCESS:
                add(
                    attributes.suspiciousParent === true,
                    25,
                    'Unusual parent process'
                );
                add(
                    attributes.encodedCommand === true,
                    30,
                    'Encoded command execution'
                );
                add(
                    attributes.unsignedBinary === true,
                    20,
                    'Unsigned executable'
                );
                break;

            case Categories.FILE:
                add(
                    attributes.sensitiveFile === true,
                    20,
                    'Sensitive file access'
                );
                add(
                    attributes.massModification === true,
                    35,
                    'Unusual mass file modification'
                );
                break;

            case Categories.PRIVILEGE:
                add(true, 20, 'Privilege-related activity');
                add(
                    attributes.unexpectedElevation === true,
                    35,
                    'Unexpected privilege elevation'
                );
                break;

            default:
                throw new ValidationError('Unsupported category.');
        }

        return {
            score: Math.min(score, 100),
            reasons
        };
    }

    static severity(score) {
        if (score >= 80) return Severity.CRITICAL;
        if (score >= 60) return Severity.HIGH;
        if (score >= 35) return Severity.MEDIUM;
        return Severity.LOW;
    }
}

class InvestigationService {
    constructor() {
        this.investigations = new Map();

        this.transitions = new Map([
            [InvestigationStates.CREATED, new Set([
                InvestigationStates.INVESTIGATING,
                InvestigationStates.CLOSED
            ])],
            [InvestigationStates.INVESTIGATING, new Set([
                InvestigationStates.CONFIRMED,
                InvestigationStates.BENIGN,
                InvestigationStates.INCONCLUSIVE
            ])],
            [InvestigationStates.CONFIRMED, new Set([
                InvestigationStates.CLOSED
            ])],
            [InvestigationStates.BENIGN, new Set([
                InvestigationStates.CLOSED
            ])],
            [InvestigationStates.INCONCLUSIVE, new Set([
                InvestigationStates.INVESTIGATING,
                InvestigationStates.CLOSED
            ])],
            [InvestigationStates.CLOSED, new Set()]
        ]);
    }

    create(detection, analyst) {
        validateString(analyst, 'analyst');

        const id = crypto
            .createHash('sha256')
            .update(`${detection.id}:${analyst}`)
            .digest('hex')
            .slice(0, 20);

        if (this.investigations.has(id)) {
            throw new ValidationError('Investigation already exists.');
        }

        const investigation = {
            id,
            detectionId: detection.id,
            analyst,
            status: InvestigationStates.CREATED,
            evidence: [],
            conclusion: '',
            history: [{
                status: InvestigationStates.CREATED,
                timestamp: new Date().toISOString()
            }]
        };

        this.investigations.set(id, investigation);

        return investigation;
    }

    transition(id, nextStatus, {
        evidence,
        conclusion
    } = {}) {
        const investigation = this.investigations.get(id);

        if (!investigation) {
            throw new HuntingError('Investigation not found.');
        }

        const allowed = this.transitions.get(investigation.status);

        if (!allowed || !allowed.has(nextStatus)) {
            throw new StateTransitionError(
                `Invalid transition to ${nextStatus}`
            );
        }

        if (
            [
                InvestigationStates.CONFIRMED,
                InvestigationStates.BENIGN,
                InvestigationStates.INCONCLUSIVE
            ].includes(nextStatus) &&
            (!conclusion || !conclusion.trim())
        ) {
            throw new ValidationError('A conclusion is required.');
        }

        if (evidence) {
            investigation.evidence.push(
                validateString(evidence, 'evidence', 2000)
            );
        }

        investigation.status = nextStatus;
        investigation.conclusion = conclusion || investigation.conclusion;

        investigation.history.push({
            status: nextStatus,
            timestamp: new Date().toISOString()
        });

        return investigation;
    }
}

class ThreatHuntingPlatform extends EventEmitter {
    constructor() {
        super();

        this.stream = new EventStream();
        this.baseline = new BaselineEngine();
        this.hypotheses = new Map();
        this.detections = new Map();
        this.investigations = new InvestigationService();

        this.processing = false;

        this.stream.on('event', event => {
            this.emit('event-ingested', event);
        });
    }

    registerHypothesis(hypothesis) {
        if (this.hypotheses.has(hypothesis.id)) {
            throw new ValidationError('Duplicate hypothesis.');
        }

        this.hypotheses.set(hypothesis.id, hypothesis);
    }

    async ingestBatch(inputs) {
        if (!Array.isArray(inputs)) {
            throw new ValidationError('Expected an event array.');
        }

        if (this.processing) {
            throw new HuntingError('Concurrent batch ingestion is disabled.');
        }

        this.processing = true;

        let inserted = 0;

        try {
            for (const input of inputs) {
                if (this.stream.ingest(input)) {
                    inserted++;
                }

                // Yield to the event loop during large ingestion batches.
                if (inserted > 0 && inserted % 500 === 0) {
                    await new Promise(resolve => setImmediate(resolve));
                }
            }

            return inserted;
        } finally {
            this.processing = false;
        }
    }

    hunt(hypothesisId, start, end) {
        const hypothesis = this.hypotheses.get(hypothesisId);

        if (!hypothesis) {
            throw new HuntingError('Unknown hypothesis.');
        }

        const events = this.stream.query({
            category: hypothesis.category,
            start,
            end
        });

        const grouped = new Map();

        for (const event of events) {
            const key = `${event.user}:${event.host}`;

            if (!grouped.has(key)) {
                grouped.set(key, []);
            }

            grouped.get(key).push(event);
        }

        const results = [];

        for (const group of grouped.values()) {
            let maximumScore = 0;
            const reasons = new Set();

            for (const event of group) {
                const result = DetectionEngine.evaluateEvent(event);

                maximumScore = Math.max(maximumScore, result.score);

                result.reasons.forEach(reason => reasons.add(reason));
            }

            const first = group[0];

            const baseline = this.baseline.evaluate(
                first.user,
                first.host,
                first.action,
                group.length
            );

            if (baseline.anomalous) {
                maximumScore += 20;
                reasons.add('Behavioral deviation from baseline');
            }

            maximumScore = Math.min(maximumScore, 100);

            if (maximumScore < hypothesis.threshold) {
                continue;
            }

            const eventIds = group.map(event => event.eventId).sort();

            const id = crypto
                .createHash('sha256')
                .update(`${hypothesisId}:${eventIds.join(',')}`)
                .digest('hex')
                .slice(0, 20);

            const detection = Object.freeze({
                id,
                hypothesisId,
                eventIds,
                user: first.user,
                host: first.host,
                score: maximumScore,
                severity: DetectionEngine.severity(maximumScore),
                reasons: [...reasons],
                timestamp: new Date().toISOString()
            });

            this.detections.set(id, detection);
            results.push(detection);

            this.emit('detection-created', detection);
        }

        return results;
    }

    trainBaseline() {
        this.baseline.train(
            [...this.stream.events.values()]
        );
    }

    report() {
        const severity = Object.fromEntries(
            Object.values(Severity).map(value => [value, 0])
        );

        for (const detection of this.detections.values()) {
            severity[detection.severity]++;
        }

        return {
            eventCount: this.stream.events.size,
            hypothesisCount: this.hypotheses.size,
            detectionCount: this.detections.size,
            severity,
            investigationCount: this.investigations.investigations.size
        };
    }

    async exportReport(path) {
        const report = {
            generatedAt: new Date().toISOString(),
            metrics: this.report(),
            detections: [...this.detections.values()],
            investigations: [
                ...this.investigations.investigations.values()
            ]
        };

        const temporary = `${path}.tmp`;

        try {
            await fs.writeFile(
                temporary,
                JSON.stringify(report, null, 2),
                { encoding: 'utf8', mode: 0o600, flag: 'w' }
            );

            await fs.rename(temporary, path);
        } catch (error) {
            await fs.rm(temporary, { force: true }).catch(() => {});
            throw error;
        }
    }
}

async function main() {
    const platform = new ThreatHuntingPlatform();

    platform.on('detection-created', detection => {
        console.log(
            `[DETECTION] ${detection.severity} ${detection.id}`
        );
    });

    platform.registerHypothesis(
        new Hypothesis({
            id: 'TH-001',
            title: 'Suspicious account authentication',
            category: Categories.AUTHENTICATION,
            threshold: 50,
            windowMs: 3600000,
            conditions: ['repeated_failures', 'unusual_location']
        })
    );

    const now = Date.now();

    const events = [
        {
            eventId: 'AUTH-001',
            timestamp: new Date(now - 60000).toISOString(),
            category: Categories.AUTHENTICATION,
            host: 'workstation-01',
            user: 'analyst01',
            action: 'login',
            sourceIp: '192.0.2.10',
            success: false,
            attributes: {
                failureCount: 8,
                unusualLocation: true,
                privilegedAccount: true
            }
        },
        {
            eventId: 'AUTH-002',
            timestamp: new Date(now - 30000).toISOString(),
            category: Categories.AUTHENTICATION,
            host: 'workstation-01',
            user: 'analyst01',
            action: 'login',
            sourceIp: '192.0.2.10',
            success: true,
            attributes: {
                failureCount: 8,
                unusualLocation: true
            }
        },
        {
            eventId: 'NET-001',
            timestamp: new Date(now - 10000).toISOString(),
            category: Categories.NETWORK,
            host: 'server-01',
            user: 'service01',
            action: 'connection',
            sourceIp: '192.0.2.20',
            destination: '203.0.113.50',
            attributes: {
                rareDestination: true,
                highEgress: true
            }
        }
    ];

    await platform.ingestBatch(events);

    const start = new Date(now - 3600000).toISOString();
    const end = new Date(now + 1000).toISOString();

    const detections = platform.hunt('TH-001', start, end);

    for (const detection of detections) {
        const investigation = platform.investigations.create(
            detection,
            'security-analyst'
        );

        platform.investigations.transition(
            investigation.id,
            InvestigationStates.INVESTIGATING,
            { evidence: 'Correlated authentication events.' }
        );
    }

    console.log('\nReport:');
    console.log(JSON.stringify(platform.report(), null, 2));

    await platform.exportReport('threat_hunting_report.json');
}

if (require.main === module) {
    main().catch(error => {
        console.error('Threat hunting failed:', error.message);
        process.exitCode = 1;
    });
}

module.exports = {
    ThreatHuntingPlatform,
    Hypothesis,
    EventStream,
    BaselineEngine,
    DetectionEngine,
    InvestigationService,
    Categories,
    InvestigationStates,
    Severity
};
