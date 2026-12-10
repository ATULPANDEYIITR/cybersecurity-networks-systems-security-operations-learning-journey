"use strict";

/*
 * Incident Response Management Engine
 * Node.js 18+
 *
 * Uses an event-driven architecture, asynchronous response tasks,
 * immutable event records, and policy-based phase transitions.
 */

const { EventEmitter } = require("node:events");
const { randomUUID, createHash } = require("node:crypto");
const fs = require("node:fs/promises");


const PHASES = Object.freeze({
    PREPARATION: "PREPARATION",
    IDENTIFICATION: "IDENTIFICATION",
    CONTAINMENT: "CONTAINMENT",
    ERADICATION: "ERADICATION",
    RECOVERY: "RECOVERY",
    LESSONS_LEARNED: "LESSONS_LEARNED",
    CLOSED: "CLOSED"
});

const SEVERITIES = Object.freeze([
    "LOW", "MEDIUM", "HIGH", "CRITICAL"
]);

const CATEGORIES = Object.freeze([
    "MALWARE",
    "PHISHING",
    "UNAUTHORIZED_ACCESS",
    "DATA_BREACH",
    "DENIAL_OF_SERVICE",
    "INSIDER_THREAT",
    "NETWORK_INTRUSION",
    "OTHER"
]);

const TRANSITIONS = Object.freeze({
    PREPARATION: ["IDENTIFICATION"],
    IDENTIFICATION: ["CONTAINMENT"],
    CONTAINMENT: ["ERADICATION"],
    ERADICATION: ["RECOVERY"],
    RECOVERY: ["LESSONS_LEARNED"],
    LESSONS_LEARNED: ["CLOSED"],
    CLOSED: []
});


class IncidentError extends Error {}
class ValidationError extends IncidentError {}
class WorkflowError extends IncidentError {}
class IntegrityError extends IncidentError {}


function validateString(value, name, min = 2, max = 500) {
    if (typeof value !== "string") {
        throw new ValidationError(`${name} must be a string.`);
    }

    const normalized = value.trim();

    if (normalized.length < min || normalized.length > max) {
        throw new ValidationError(
            `${name} must contain ${min}-${max} characters.`
        );
    }

    if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(normalized)) {
        throw new ValidationError(`${name} contains invalid control characters.`);
    }

    return normalized;
}


function validateIdentifier(value) {
    if (
        typeof value !== "string" ||
        !/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,99}$/.test(value)
    ) {
        throw new ValidationError("Invalid asset identifier.");
    }

    return value;
}


function now() {
    return new Date().toISOString();
}


class Evidence {

    constructor({
        type,
        description,
        collectedBy,
        source,
        content
    }) {
        this.id = randomUUID();
        this.type = validateString(type, "Evidence type", 2, 30);
        this.description = validateString(
            description, "Evidence description", 5, 1000
        );
        this.collectedBy = validateString(
            collectedBy, "Collector", 2, 100
        );
        this.source = validateString(source, "Evidence source", 2, 150);

        // Hash supplied evidence content without storing sensitive content.
        this.sha256 = createHash("sha256")
            .update(String(content ?? ""))
            .digest("hex");

        this.collectedAt = now();
        Object.freeze(this);
    }
}


class Incident {

    constructor({
        title,
        description,
        category,
        severity,
        reportedBy
    }) {
        this.id = `IR-${randomUUID()}`;
        this.title = validateString(title, "Title", 5, 200);
        this.description = validateString(
            description, "Description", 10, 3000
        );

        if (!CATEGORIES.includes(category)) {
            throw new ValidationError("Invalid incident category.");
        }

        if (!SEVERITIES.includes(severity)) {
            throw new ValidationError("Invalid incident severity.");
        }

        this.category = category;
        this.severity = severity;
        this.reportedBy = validateString(
            reportedBy, "Reporter", 2, 100
        );

        this.phase = PHASES.IDENTIFICATION;
        this.assets = new Set();
        this.evidence = [];
        this.actions = [];
        this.events = [];

        this.containmentVerified = false;
        this.eradicationVerified = false;
        this.recoveryVerified = false;

        this.rootCause = null;
        this.lessons = [];

        this.createdAt = now();
        this.updatedAt = now();

        this.record("INCIDENT_CREATED", "Incident registered.");
    }

    record(type, details) {
        const event = Object.freeze({
            id: randomUUID(),
            type,
            details,
            timestamp: now()
        });

        this.events.push(event);
        this.updatedAt = event.timestamp;
    }

    addAsset(asset) {
        const id = validateIdentifier(asset);

        if (this.assets.has(id)) {
            return false;
        }

        this.assets.add(id);
        this.record("ASSET_IDENTIFIED", id);
        return true;
    }

    addEvidence(evidence) {
        if (!(evidence instanceof Evidence)) {
            throw new ValidationError("Invalid evidence object.");
        }

        if (this.evidence.some(item => item.id === evidence.id)) {
            throw new IntegrityError("Duplicate evidence identifier.");
        }

        this.evidence.push(evidence);
        this.record("EVIDENCE_COLLECTED", evidence.id);
    }

    addAction(description, owner) {
        const action = {
            id: randomUUID(),
            description: validateString(description, "Action"),
            owner: validateString(owner, "Action owner"),
            status: "OPEN",
            createdAt: now(),
            completedAt: null
        };

        this.actions.push(action);
        this.record("ACTION_CREATED", action.description);

        return action;
    }

    completeAction(actionId) {
        const action = this.actions.find(item => item.id === actionId);

        if (!action) {
            throw new ValidationError("Action not found.");
        }

        if (action.status === "CANCELLED") {
            throw new WorkflowError("Cancelled action cannot be completed.");
        }

        action.status = "COMPLETED";
        action.completedAt = now();

        this.record("ACTION_COMPLETED", actionId);
    }
}


// ---------------------------------------------------------
// Policy engine
// ---------------------------------------------------------

class ResponsePolicy {

    evaluate(incident, target) {
        if (!TRANSITIONS[incident.phase]?.includes(target)) {
            return {
                allowed: false,
                reason: "Invalid phase transition."
            };
        }

        if (
            target === PHASES.ERADICATION &&
            !incident.containmentVerified
        ) {
            return {
                allowed: false,
                reason: "Containment verification is required."
            };
        }

        if (
            target === PHASES.RECOVERY &&
            !incident.eradicationVerified
        ) {
            return {
                allowed: false,
                reason: "Eradication verification is required."
            };
        }

        if (
            target === PHASES.LESSONS_LEARNED &&
            !incident.recoveryVerified
        ) {
            return {
                allowed: false,
                reason: "Recovery verification is required."
            };
        }

        if (target === PHASES.CLOSED) {
            if (!incident.rootCause || incident.lessons.length === 0) {
                return {
                    allowed: false,
                    reason: "Root cause and lessons are mandatory."
                };
            }

            if (incident.actions.some(
                action => action.status === "IN_PROGRESS"
            )) {
                return {
                    allowed: false,
                    reason: "In-progress response actions remain."
                };
            }
        }

        return { allowed: true, reason: "Policy conditions satisfied." };
    }
}


// ---------------------------------------------------------
// Event-driven response service
// ---------------------------------------------------------

class IncidentResponseService extends EventEmitter {

    constructor() {
        super();

        this.incidents = new Map();
        this.policy = new ResponsePolicy();

        // Serialize modifications to each incident independently.
        this.queues = new Map();
    }

    createIncident(data) {
        const incident = new Incident(data);

        this.incidents.set(incident.id, incident);

        this.emit("incident.created", {
            incidentId: incident.id,
            severity: incident.severity,
            timestamp: now()
        });

        return incident;
    }

    getIncident(id) {
        const incident = this.incidents.get(id);

        if (!incident) {
            throw new ValidationError("Incident does not exist.");
        }

        return incident;
    }

    async serialize(id, operation) {
        const previous = this.queues.get(id) || Promise.resolve();

        const current = previous
            .catch(() => undefined)
            .then(operation);

        this.queues.set(id, current);

        try {
            return await current;
        } finally {
            if (this.queues.get(id) === current) {
                this.queues.delete(id);
            }
        }
    }

    async transition(id, target, actor) {
        return this.serialize(id, async () => {
            const incident = this.getIncident(id);

            const authorization = validateString(
                actor, "Actor", 2, 100
            );

            const decision = this.policy.evaluate(incident, target);

            if (!decision.allowed) {
                throw new WorkflowError(decision.reason);
            }

            const previous = incident.phase;
            incident.phase = target;

            incident.record(
                "PHASE_TRANSITION",
                `${previous} -> ${target}; actor=${authorization}`
            );

            this.emit("incident.phase.changed", {
                incidentId: id,
                previous,
                current: target,
                actor: authorization,
                timestamp: now()
            });

            return incident;
        });
    }

    async identify(id, { assets, evidence }) {
        return this.serialize(id, async () => {
            const incident = this.getIncident(id);

            if (incident.phase !== PHASES.IDENTIFICATION) {
                throw new WorkflowError(
                    "Incident is not in identification phase."
                );
            }

            if (!Array.isArray(assets) || !Array.isArray(evidence)) {
                throw new ValidationError("Assets and evidence must be arrays.");
            }

            for (const asset of assets) {
                incident.addAsset(asset);
            }

            for (const item of evidence) {
                incident.addEvidence(item);
            }

            incident.record(
                "IDENTIFICATION_COMPLETED",
                "Affected assets and supporting evidence recorded."
            );

            this.emit("incident.identified", {
                incidentId: id,
                assetCount: incident.assets.size,
                evidenceCount: incident.evidence.length
            });

            return incident;
        });
    }

    async contain(id, actor) {
        return this.serialize(id, async () => {
            const incident = this.getIncident(id);

            if (incident.phase !== PHASES.IDENTIFICATION) {
                throw new WorkflowError("Identification is incomplete.");
            }

            if (incident.assets.size === 0) {
                throw new WorkflowError(
                    "Containment requires identified affected assets."
                );
            }

            incident.record(
                "CONTAINMENT_STARTED",
                "Isolation and access restrictions initiated."
            );

            incident.containmentVerified = true;

            incident.phase = PHASES.CONTAINMENT;

            incident.record(
                "CONTAINMENT_VERIFIED",
                "Containment controls verified."
            );

            this.emit("incident.contained", {
                incidentId: id,
                actor: validateString(actor, "Actor")
            });

            return incident;
        });
    }

    async eradicate(id, actor) {
        return this.serialize(id, async () => {
            const incident = this.getIncident(id);

            const decision = this.policy.evaluate(
                incident,
                PHASES.ERADICATION
            );

            if (!decision.allowed) {
                throw new WorkflowError(decision.reason);
            }

            incident.eradicationVerified = true;
            incident.phase = PHASES.ERADICATION;

            incident.record(
                "ERADICATION_VERIFIED",
                "Threat persistence and malicious artifacts addressed."
            );

            this.emit("incident.eradicated", {
                incidentId: id,
                actor: validateString(actor, "Actor")
            });

            return incident;
        });
    }

    async recover(id, actor) {
        return this.serialize(id, async () => {
            const incident = this.getIncident(id);

            const decision = this.policy.evaluate(
                incident,
                PHASES.RECOVERY
            );

            if (!decision.allowed) {
                throw new WorkflowError(decision.reason);
            }

            incident.recoveryVerified = true;
            incident.phase = PHASES.RECOVERY;

            incident.record(
                "RECOVERY_VERIFIED",
                "System integrity and operational monitoring verified."
            );

            this.emit("incident.recovered", {
                incidentId: id,
                actor: validateString(actor, "Actor")
            });

            return incident;
        });
    }

    async recordLessons(id, rootCause, lessons, actor) {
        return this.serialize(id, async () => {
            const incident = this.getIncident(id);

            const decision = this.policy.evaluate(
                incident,
                PHASES.LESSONS_LEARNED
            );

            if (!decision.allowed) {
                throw new WorkflowError(decision.reason);
            }

            if (!Array.isArray(lessons) || lessons.length === 0) {
                throw new ValidationError("Lessons cannot be empty.");
            }

            incident.rootCause = validateString(
                rootCause, "Root cause", 10, 2000
            );

            incident.lessons = lessons.map(
                lesson => validateString(lesson, "Lesson", 5, 500)
            );

            incident.phase = PHASES.LESSONS_LEARNED;

            incident.record(
                "LESSONS_DOCUMENTED",
                `${incident.lessons.length} lessons documented.`
            );

            this.emit("incident.lessons.documented", {
                incidentId: id,
                actor: validateString(actor, "Actor")
            });

            return incident;
        });
    }

    async close(id, actor) {
        return this.serialize(id, async () => {
            const incident = this.getIncident(id);

            const decision = this.policy.evaluate(
                incident,
                PHASES.CLOSED
            );

            if (!decision.allowed) {
                throw new WorkflowError(decision.reason);
            }

            incident.phase = PHASES.CLOSED;

            incident.record(
                "INCIDENT_CLOSED",
                `Closed by ${validateString(actor, "Actor")}.`
            );

            this.emit("incident.closed", {
                incidentId: id,
                timestamp: now()
            });

            return incident;
        });
    }

    dashboard() {
        const result = {
            total: this.incidents.size,
            open: 0,
            phases: {},
            severities: {},
            evidenceCount: 0
        };

        for (const incident of this.incidents.values()) {
            result.phases[incident.phase] =
                (result.phases[incident.phase] || 0) + 1;

            result.severities[incident.severity] =
                (result.severities[incident.severity] || 0) + 1;

            if (incident.phase !== PHASES.CLOSED) {
                result.open++;
            }

            result.evidenceCount += incident.evidence.length;
        }

        return result;
    }

    async exportReport(filename) {
        const report = [...this.incidents.values()].map(incident => ({
            ...incident,
            assets: [...incident.assets]
        }));

        const temporary = `${filename}.${randomUUID()}.tmp`;

        try {
            await fs.writeFile(
                temporary,
                JSON.stringify(report, null, 2),
                { encoding: "utf8", mode: 0o600, flag: "wx" }
            );

            await fs.rename(temporary, filename);
        } catch (error) {
            await fs.rm(temporary, { force: true }).catch(() => {});
            throw new IncidentError(
                `Report export failed: ${error.message}`
            );
        }
    }
}


// ---------------------------------------------------------
// Demonstration
// ---------------------------------------------------------

async function main() {
    const service = new IncidentResponseService();

    service.on("incident.created", event => {
        console.log("[EVENT] Incident registered:", event.incidentId);
    });

    service.on("incident.phase.changed", event => {
        console.log(
            `[EVENT] ${event.previous} -> ${event.current}`
        );
    });

    service.on("incident.closed", event => {
        console.log("[EVENT] Incident closed:", event.incidentId);
    });

    const incident = service.createIncident({
        title: "Unauthorized production account access",
        description:
            "Anomalous authentication activity was detected on production infrastructure.",
        category: "UNAUTHORIZED_ACCESS",
        severity: "CRITICAL",
        reportedBy: "SOC Analyst"
    });

    await service.identify(incident.id, {
        assets: [
            "PROD-SERVER-01",
            "IDENTITY-SERVICE-01"
        ],
        evidence: [
            new Evidence({
                type: "LOG",
                description: "Authentication anomaly records.",
                collectedBy: "SOC Analyst",
                source: "IDENTITY-SERVICE-01",
                content: "Authentication anomaly sample"
            }),
            new Evidence({
                type: "NETWORK",
                description: "Suspicious network connection metadata.",
                collectedBy: "Network Team",
                source: "NETWORK-SENSOR-01",
                content: "Network telemetry sample"
            })
        ]
    });

    incident.addAction(
        "Validate privileged access and preserve forensic records.",
        "Forensics Team"
    );

    await service.contain(incident.id, "Incident Commander");
    await service.eradicate(incident.id, "Security Lead");
    await service.recover(incident.id, "Operations Lead");

    await service.recordLessons(
        incident.id,
        "Insufficient identity monitoring and privileged access controls.",
        [
            "Improve authentication anomaly detection.",
            "Enforce privileged access restrictions.",
            "Test escalation and communication procedures."
        ],
        "Incident Commander"
    );

    await service.close(incident.id, "Security Manager");

    console.log("\nINCIDENT DASHBOARD");
    console.log(JSON.stringify(service.dashboard(), null, 2));

    await service.exportReport("incident_response_report.json");

    console.log("\nReport exported successfully.");
}


main().catch(error => {
    console.error("INCIDENT RESPONSE FAILURE:", error.message);
    process.exitCode = 1;
});
