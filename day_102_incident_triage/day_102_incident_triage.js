"use strict";

/**
 * Incident Triage and Security Alert Assessment Engine.
 *
 * Node.js 18+
 *
 * Provides:
 * - Event-driven alert ingestion.
 * - Alert validation and deduplication.
 * - Time-window-based correlation.
 * - Host and account scoping.
 * - Risk-based severity assessment.
 * - Triage policy evaluation.
 * - Incident state management.
 * - Asynchronous reporting.
 *
 * Run:
 * node incident-triage.js
 */

const fs = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const Severity = Object.freeze({
    INFORMATIONAL: 1,
    LOW: 2,
    MEDIUM: 3,
    HIGH: 4,
    CRITICAL: 5
});

const Confidence = Object.freeze({
    LOW: "LOW",
    MEDIUM: "MEDIUM",
    HIGH: "HIGH"
});

const AlertStatus = Object.freeze({
    NEW: "NEW",
    VALIDATED: "VALIDATED",
    INVALID: "INVALID",
    CORRELATED: "CORRELATED"
});

const IncidentStatus = Object.freeze({
    OPEN: "OPEN",
    INVESTIGATING: "INVESTIGATING",
    CONTAINED: "CONTAINED",
    RESOLVED: "RESOLVED",
    FALSE_POSITIVE: "FALSE_POSITIVE"
});

const AssetCriticality = Object.freeze({
    LOW: 1,
    MEDIUM: 2,
    HIGH: 3,
    CRITICAL: 4
});

const MAX_ALERTS = 100000;
const MAX_STRING = 500;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

class TriageError extends Error {
    constructor(message, code = "TRIAGE_ERROR") {
        super(message);
        this.name = "TriageError";
        this.code = code;
    }
}

class ValidationError extends TriageError {
    constructor(message) {
        super(message, "VALIDATION_ERROR");
        this.name = "ValidationError";
    }
}

class StateTransitionError extends TriageError {
    constructor(message) {
        super(message, "INVALID_TRANSITION");
        this.name = "StateTransitionError";
    }
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

function requireString(value, field) {
    if (
        typeof value !== "string" ||
        value.trim().length === 0 ||
        value.length > MAX_STRING
    ) {
        throw new ValidationError(`Invalid ${field}.`);
    }

    return value.trim();
}

function requireEnum(value, allowed, field) {
    if (!allowed.includes(value)) {
        throw new ValidationError(`Invalid ${field}: ${value}`);
    }
    return value;
}

function parseTimestamp(value, field) {
    const timestamp = new Date(value);

    if (Number.isNaN(timestamp.getTime())) {
        throw new ValidationError(`Invalid ${field} timestamp.`);
    }

    return timestamp;
}

function intersection(left, right) {
    return [...left].filter(value => right.has(value));
}

function unique(values) {
    return [...new Set(values)];
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

class Inventory {

    constructor() {
        this.hosts = new Map();
        this.accounts = new Map();
    }

    addHost(host) {
        const id = requireString(host.id, "host identifier");

        if (this.hosts.has(id)) {
            throw new ValidationError(`Duplicate host ${id}`);
        }

        if (!(host.criticality in AssetCriticality)) {
            throw new ValidationError("Invalid host criticality.");
        }

        this.hosts.set(id, Object.freeze({
            id,
            hostname: requireString(host.hostname, "hostname"),
            criticality: host.criticality,
            environment: requireString(host.environment, "environment"),
            businessUnit: requireString(host.businessUnit, "business unit"),
            internetExposed: Boolean(host.internetExposed)
        }));
    }

    addAccount(account) {
        const id = requireString(account.id, "account identifier");

        if (this.accounts.has(id)) {
            throw new ValidationError(`Duplicate account ${id}`);
        }

        if (
            !Number.isInteger(account.privilegeLevel) ||
            account.privilegeLevel < 0 ||
            account.privilegeLevel > 10
        ) {
            throw new ValidationError("Privilege level must be 0-10.");
        }

        this.accounts.set(id, Object.freeze({
            id,
            type: requireString(account.type, "account type"),
            privilegeLevel: account.privilegeLevel,
            businessUnit: requireString(account.businessUnit, "business unit"),
            privileged: Boolean(account.privileged),
            serviceAccount: Boolean(account.serviceAccount)
        }));
    }

    scope(alerts) {
        const hostIds = new Set();
        const accountIds = new Set();

        for (const alert of alerts) {
            alert.hostIds.forEach(id => hostIds.add(id));
            alert.accountIds.forEach(id => accountIds.add(id));
        }

        const hosts = intersection(hostIds, new Set(this.hosts.keys()))
            .map(id => this.hosts.get(id));

        const accounts = intersection(
            accountIds,
            new Set(this.accounts.keys())
        ).map(id => this.accounts.get(id));

        return {
            hosts,
            accounts,
            hostCount: hostIds.size,
            accountCount: accountIds.size,
            unknownHosts: [...hostIds].filter(id => !this.hosts.has(id)),
            unknownAccounts: [...accountIds].filter(
                id => !this.accounts.has(id)
            ),
            criticalHosts: hosts
                .filter(h => h.criticality === "CRITICAL")
                .map(h => h.id),
            internetExposedHosts: hosts
                .filter(h => h.internetExposed)
                .map(h => h.id),
            privilegedAccounts: accounts
                .filter(a => a.privileged)
                .map(a => a.id),
            serviceAccounts: accounts
                .filter(a => a.serviceAccount)
                .map(a => a.id)
        };
    }
}

// ---------------------------------------------------------------------------
// Alert model
// ---------------------------------------------------------------------------

class SecurityAlert {

    constructor(data) {
        this.id = requireString(data.id, "alert ID");
        this.ruleId = requireString(data.ruleId, "rule ID");
        this.title = requireString(data.title, "title");
        this.source = requireString(data.source, "source");

        this.observedAt = parseTimestamp(
            data.observedAt,
            "observation"
        );

        this.receivedAt = parseTimestamp(
            data.receivedAt,
            "receipt"
        );

        this.hostIds = new Set(data.hostIds || []);
        this.accountIds = new Set(data.accountIds || []);
        this.indicators = new Set(data.indicators || []);

        this.severity = data.severity;
        this.confidence = requireEnum(
            data.confidence,
            Object.values(Confidence),
            "confidence"
        );

        if (
            !Number.isInteger(this.severity) ||
            this.severity < 1 ||
            this.severity > 5
        ) {
            throw new ValidationError("Severity must be between 1 and 5.");
        }

        this.status = AlertStatus.NEW;
        this.validationErrors = [];
        this.evidence = data.evidence || [];
    }

    validate() {
        const errors = [];

        if (this.observedAt > new Date(this.receivedAt.getTime() + 300000)) {
            errors.push("Observation time is too far in the future.");
        }

        if (this.hostIds.size === 0 && this.accountIds.size === 0) {
            errors.push("No affected host or account.");
        }

        for (const value of [
            ...this.hostIds,
            ...this.accountIds,
            ...this.indicators
        ]) {
            if (
                typeof value !== "string" ||
                value.trim().length === 0 ||
                value.length > MAX_STRING
            ) {
                errors.push("Invalid entity identifier.");
                break;
            }
        }

        if (!Array.isArray(this.evidence) || this.evidence.length > 100) {
            errors.push("Invalid evidence collection.");
        }

        this.validationErrors = errors;
        this.status = errors.length
            ? AlertStatus.INVALID
            : AlertStatus.VALIDATED;

        return errors.length === 0;
    }

    entities() {
        return [
            ...[...this.hostIds].map(x => `H:${x}`),
            ...[...this.accountIds].map(x => `A:${x}`),
            ...[...this.indicators].map(x => `I:${x}`)
        ];
    }
}

// ---------------------------------------------------------------------------
// Event-driven alert processing
// ---------------------------------------------------------------------------

class AlertPipeline extends EventEmitter {

    constructor(inventory) {
        super();
        this.inventory = inventory;
        this.alerts = new Map();
    }

    ingest(data) {
        const alert = new SecurityAlert(data);

        if (this.alerts.has(alert.id)) {
            throw new ValidationError(
                `Duplicate alert ID: ${alert.id}`
            );
        }

        if (this.alerts.size >= MAX_ALERTS) {
            throw new TriageError("Alert capacity exceeded.");
        }

        const valid = alert.validate();

        this.alerts.set(alert.id, alert);

        this.emit(
            valid ? "alert.validated" : "alert.invalid",
            alert
        );

        if (valid) {
            for (const hostId of alert.hostIds) {
                if (!this.inventory.hosts.has(hostId)) {
                    this.emit("inventory.unknown", {
                        type: "HOST",
                        id: hostId,
                        alertId: alert.id
                    });
                }
            }

            for (const accountId of alert.accountIds) {
                if (!this.inventory.accounts.has(accountId)) {
                    this.emit("inventory.unknown", {
                        type: "ACCOUNT",
                        id: accountId,
                        alertId: alert.id
                    });
                }
            }
        }

        return alert;
    }
}

// ---------------------------------------------------------------------------
// Correlation engine
// ---------------------------------------------------------------------------

class CorrelationEngine {

    constructor(windowMinutes = 60) {
        if (!Number.isFinite(windowMinutes) || windowMinutes <= 0) {
            throw new ValidationError("Invalid correlation window.");
        }

        this.windowMs = windowMinutes * 60 * 1000;
    }

    correlate(alerts) {
        const valid = alerts
            .filter(a => a.status === AlertStatus.VALIDATED)
            .sort((a, b) => a.observedAt - b.observedAt);

        const index = new Map();

        for (const alert of valid) {
            for (const entity of alert.entities()) {
                if (!index.has(entity)) {
                    index.set(entity, new Set());
                }
                index.get(entity).add(alert.id);
            }
        }

        const byId = new Map(valid.map(a => [a.id, a]));
        const remaining = new Set(byId.keys());
        const groups = [];

        while (remaining.size > 0) {
            const rootId = remaining.values().next().value;
            remaining.delete(rootId);

            const queue = [rootId];
            const group = [];

            while (queue.length) {
                const current = byId.get(queue.shift());
                group.push(current);

                const candidates = new Set();

                for (const entity of current.entities()) {
                    for (const id of index.get(entity) || []) {
                        if (remaining.has(id)) {
                            candidates.add(id);
                        }
                    }
                }

                for (const candidateId of candidates) {
                    const candidate = byId.get(candidateId);

                    if (
                        Math.abs(
                            candidate.observedAt - current.observedAt
                        ) <= this.windowMs
                    ) {
                        remaining.delete(candidateId);
                        queue.push(candidateId);
                    }
                }
            }

            groups.push(group);
        }

        return groups;
    }
}

// ---------------------------------------------------------------------------
// Severity and risk scoring
// ---------------------------------------------------------------------------

class RiskAssessment {

    assess(alerts, scope) {
        if (alerts.length === 0) {
            throw new ValidationError("Cannot assess an empty alert group.");
        }

        let score = Math.max(...alerts.map(a => a.severity)) * 12;
        const rationale = [
            `Maximum alert severity: ${score} points`
        ];

        if (alerts.some(a => a.confidence === "HIGH")) {
            score += 15;
            rationale.push("High-confidence detection: +15");
        } else if (alerts.some(a => a.confidence === "MEDIUM")) {
            score += 8;
            rationale.push("Medium-confidence detection: +8");
        }

        if (scope.criticalHosts.length) {
            score += 20;
            rationale.push("Critical infrastructure: +20");
        }

        if (scope.internetExposedHosts.length) {
            score += 10;
            rationale.push("Internet exposure: +10");
        }

        if (scope.privilegedAccounts.length) {
            score += 20;
            rationale.push("Privileged account exposure: +20");
        }

        if (
            scope.unknownHosts.length ||
            scope.unknownAccounts.length
        ) {
            score += 10;
            rationale.push("Unregistered entities: +10");
        }

        if (alerts.length >= 5) {
            score += 10;
            rationale.push("Multiple correlated alerts: +10");
        }

        if (scope.hostCount >= 5) {
            score += 5;
            rationale.push("Broad host scope: +5");
        }

        score = Math.min(score, 100);

        let severity;

        if (score >= 100) severity = "CRITICAL";
        else if (score >= 80) severity = "HIGH";
        else if (score >= 55) severity = "MEDIUM";
        else if (score >= 30) severity = "LOW";
        else severity = "INFORMATIONAL";

        return { score, severity, rationale };
    }
}

// ---------------------------------------------------------------------------
// Triage decision policy
// ---------------------------------------------------------------------------

class TriagePolicy {

    evaluate(assessment, scope, confidence) {
        if (assessment.severity === "CRITICAL") {
            return "ESCALATE";
        }

        if (
            assessment.severity === "HIGH" &&
            confidence !== "LOW"
        ) {
            return "ESCALATE";
        }

        if (
            scope.criticalHosts.length ||
            scope.privilegedAccounts.length
        ) {
            return "ESCALATE";
        }

        if (
            assessment.severity === "HIGH" ||
            assessment.severity === "MEDIUM"
        ) {
            return "INVESTIGATE";
        }

        if (confidence === "LOW") {
            return "MONITOR";
        }

        return assessment.severity === "LOW"
            ? "MONITOR"
            : "CLOSE";
    }
}

// ---------------------------------------------------------------------------
// Incident aggregate
// ---------------------------------------------------------------------------

const TRANSITIONS = Object.freeze({
    OPEN: ["INVESTIGATING", "CONTAINED", "FALSE_POSITIVE"],
    INVESTIGATING: ["CONTAINED", "RESOLVED", "FALSE_POSITIVE"],
    CONTAINED: ["INVESTIGATING", "RESOLVED"],
    RESOLVED: ["INVESTIGATING"],
    FALSE_POSITIVE: []
});

class Incident {

    constructor(alerts, scope, assessment) {
        this.id = crypto.randomUUID();
        this.title = `Security incident: ${alerts[0].title}`;
        this.alertIds = unique(alerts.map(a => a.id));
        this.hostIds = unique(alerts.flatMap(a => [...a.hostIds]));
        this.accountIds = unique(alerts.flatMap(a => [...a.accountIds]));
        this.indicators = unique(alerts.flatMap(a => [...a.indicators]));

        this.severity = assessment.severity;
        this.riskScore = assessment.score;

        this.confidence = alerts.some(a => a.confidence === "HIGH")
            ? "HIGH"
            : alerts.some(a => a.confidence === "MEDIUM")
                ? "MEDIUM"
                : "LOW";

        this.status = IncidentStatus.OPEN;
        this.createdAt = new Date().toISOString();
        this.updatedAt = this.createdAt;
        this.rationale = assessment.rationale;
        this.scope = scope;

        this.timeline = [{
            event: "INCIDENT_CREATED",
            timestamp: this.createdAt,
            alertCount: alerts.length
        }];
    }

    transition(nextStatus, actor, reason) {
        requireString(actor, "actor");
        requireString(reason, "reason");

        if (!Object.values(IncidentStatus).includes(nextStatus)) {
            throw new StateTransitionError("Unknown incident status.");
        }

        if (!TRANSITIONS[this.status].includes(nextStatus)) {
            throw new StateTransitionError(
                `${this.status} -> ${nextStatus} is prohibited.`
            );
        }

        const previous = this.status;
        this.status = nextStatus;
        this.updatedAt = new Date().toISOString();

        this.timeline.push({
            event: "STATUS_CHANGED",
            previous,
            next: nextStatus,
            actor,
            reason,
            timestamp: this.updatedAt
        });
    }
}

// ---------------------------------------------------------------------------
// Triage orchestration
// ---------------------------------------------------------------------------

class IncidentTriageService {

    constructor(inventory) {
        this.inventory = inventory;
        this.pipeline = new AlertPipeline(inventory);
        this.correlator = new CorrelationEngine(60);
        this.assessment = new RiskAssessment();
        this.policy = new TriagePolicy();
        this.incidents = new Map();

        this.pipeline.on("alert.invalid", alert => {
            console.warn(
                `[INVALID] ${alert.id}: ${alert.validationErrors.join("; ")}`
            );
        });

        this.pipeline.on("inventory.unknown", entity => {
            console.warn(
                `[UNKNOWN ${entity.type}] ${entity.id}`
            );
        });
    }

    process(alertData) {
        if (!Array.isArray(alertData) || alertData.length > MAX_ALERTS) {
            throw new ValidationError("Invalid alert batch.");
        }

        for (const data of alertData) {
            this.pipeline.ingest(data);
        }

        const groups = this.correlator.correlate(
            [...this.pipeline.alerts.values()]
        );

        const reports = [];

        for (const group of groups) {
            const scope = this.inventory.scope(group);
            const assessment = this.assessment.assess(group, scope);

            const incident = new Incident(
                group,
                scope,
                assessment
            );

            const decision = this.policy.evaluate(
                assessment,
                scope,
                incident.confidence
            );

            if (decision === "ESCALATE") {
                incident.transition(
                    IncidentStatus.INVESTIGATING,
                    "SOC_TIER_1",
                    "High-risk automated triage assessment."
                );
            }

            this.incidents.set(incident.id, incident);

            reports.push({
                incidentId: incident.id,
                title: incident.title,
                status: incident.status,
                severity: incident.severity,
                riskScore: incident.riskScore,
                confidence: incident.confidence,
                decision,
                alertIds: incident.alertIds,
                affectedHosts: incident.hostIds,
                affectedAccounts: incident.accountIds,
                scope: {
                    hostCount: scope.hostCount,
                    accountCount: scope.accountCount,
                    criticalHosts: scope.criticalHosts,
                    internetExposedHosts: scope.internetExposedHosts,
                    privilegedAccounts: scope.privilegedAccounts,
                    serviceAccounts: scope.serviceAccounts,
                    unknownHosts: scope.unknownHosts,
                    unknownAccounts: scope.unknownAccounts
                },
                rationale: incident.rationale,
                timeline: incident.timeline
            });
        }

        return reports;
    }
}

// ---------------------------------------------------------------------------
// Asynchronous report persistence
// ---------------------------------------------------------------------------

async function saveReport(reports, outputFile) {
    const absolutePath = path.resolve(outputFile);
    const directory = path.dirname(absolutePath);

    await fs.mkdir(directory, { recursive: true });

    const temporaryPath = `${absolutePath}.${crypto.randomUUID()}.tmp`;

    const content = JSON.stringify({
        generatedAt: new Date().toISOString(),
        incidentCount: reports.length,
        incidents: reports
    }, null, 2);

    try {
        await fs.writeFile(
            temporaryPath,
            content,
            { encoding: "utf8", flag: "wx", mode: 0o600 }
        );

        await fs.rename(temporaryPath, absolutePath);
    } catch (error) {
        await fs.rm(temporaryPath, { force: true });
        throw error;
    }
}

// ---------------------------------------------------------------------------
// Demonstration
// ---------------------------------------------------------------------------

async function main() {
    const inventory = new Inventory();

    inventory.addHost({
        id: "HOST-001",
        hostname: "finance-db-01",
        criticality: "CRITICAL",
        environment: "PRODUCTION",
        businessUnit: "FINANCE",
        internetExposed: true
    });

    inventory.addHost({
        id: "HOST-002",
        hostname: "web-server-01",
        criticality: "HIGH",
        environment: "PRODUCTION",
        businessUnit: "APPLICATIONS",
        internetExposed: true
    });

    inventory.addHost({
        id: "HOST-003",
        hostname: "workstation-01",
        criticality: "MEDIUM",
        environment: "CORPORATE",
        businessUnit: "OPERATIONS"
    });

    inventory.addAccount({
        id: "ACC-001",
        type: "HUMAN",
        privilegeLevel: 10,
        businessUnit: "FINANCE",
        privileged: true
    });

    inventory.addAccount({
        id: "ACC-002",
        type: "SERVICE",
        privilegeLevel: 8,
        businessUnit: "APPLICATIONS",
        privileged: true,
        serviceAccount: true
    });

    inventory.addAccount({
        id: "ACC-003",
        type: "HUMAN",
        privilegeLevel: 2,
        businessUnit: "OPERATIONS"
    });

    const now = new Date();

    const alerts = [
        {
            id: "ALT-001",
            ruleId: "DET-AUTH-001",
            title: "Privileged account anomalous login",
            source: "IDENTITY_MONITOR",
            observedAt: new Date(now - 8 * 60000),
            receivedAt: now,
            hostIds: ["HOST-001"],
            accountIds: ["ACC-001"],
            indicators: ["IP:198.51.100.20"],
            severity: Severity.HIGH,
            confidence: Confidence.HIGH,
            evidence: ["Unusual login location"]
        },
        {
            id: "ALT-002",
            ruleId: "DET-ENDPOINT-002",
            title: "Suspicious process execution",
            source: "ENDPOINT_DETECTION",
            observedAt: new Date(now - 5 * 60000),
            receivedAt: now,
            hostIds: ["HOST-001", "HOST-002"],
            accountIds: ["ACC-002"],
            indicators: ["IP:198.51.100.20", "HASH:abc123"],
            severity: Severity.HIGH,
            confidence: Confidence.HIGH
        },
        {
            id: "ALT-003",
            ruleId: "DET-NETWORK-003",
            title: "Suspicious outbound connection",
            source: "NETWORK_MONITOR",
            observedAt: new Date(now - 3 * 60000),
            receivedAt: now,
            hostIds: ["HOST-002"],
            accountIds: ["ACC-002"],
            indicators: ["IP:198.51.100.20"],
            severity: Severity.MEDIUM,
            confidence: Confidence.MEDIUM
        },
        {
            id: "ALT-004",
            ruleId: "DET-INVALID-004",
            title: "Unattributed event",
            source: "UNKNOWN_SENSOR",
            observedAt: now,
            receivedAt: now,
            hostIds: [],
            accountIds: [],
            severity: Severity.LOW,
            confidence: Confidence.LOW
        }
    ];

    const service = new IncidentTriageService(inventory);

    const reports = service.process(alerts);

    for (const report of reports) {
        console.log(JSON.stringify(report, null, 2));
    }

    await saveReport(reports, "incident_triage_report.json");

    if (reports.length === 0) {
        throw new TriageError("No valid incidents were produced.");
    }

    console.log(`Processed ${reports.length} incidents.`);
    console.log("Report: incident_triage_report.json");
}

main().catch(error => {
    console.error(`[FATAL] ${error.name}: ${error.message}`);
    process.exitCode = 1;
});
