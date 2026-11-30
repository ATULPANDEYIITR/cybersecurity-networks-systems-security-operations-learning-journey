"use strict";

/*
 * MITRE ATT&CK Mapping and Threat Intelligence Engine
 *
 * Event-driven architecture:
 * Security events -> Candidate mappings -> Policy evaluation
 * -> Analyst validation -> Coverage and reporting.
 *
 * Runtime: Node.js 18+
 * Dependencies: Node.js standard library only.
 */

const fs = require("node:fs/promises");
const path = require("node:path");
const { EventEmitter } = require("node:events");
const crypto = require("node:crypto");

const TACTICS = Object.freeze({
    RECONNAISSANCE: "TA0043",
    RESOURCE_DEVELOPMENT: "TA0042",
    INITIAL_ACCESS: "TA0001",
    EXECUTION: "TA0002",
    PERSISTENCE: "TA0003",
    PRIVILEGE_ESCALATION: "TA0004",
    DEFENSE_EVASION: "TA0005",
    CREDENTIAL_ACCESS: "TA0006",
    DISCOVERY: "TA0007",
    LATERAL_MOVEMENT: "TA0008",
    COLLECTION: "TA0009",
    COMMAND_AND_CONTROL: "TA0011",
    EXFILTRATION: "TA0010",
    IMPACT: "TA0040"
});

const STATUS = Object.freeze({
    PROPOSED: "proposed",
    VALIDATED: "validated",
    REJECTED: "rejected",
    NEEDS_REVIEW: "needs_review"
});

const CATALOG = Object.freeze({
    "T1059": {
        name: "Command and Scripting Interpreter",
        tactics: ["TA0002"],
        children: ["T1059.001", "T1059.003", "T1059.004"]
    },
    "T1059.001": {
        name: "PowerShell",
        tactics: ["TA0002"],
        children: []
    },
    "T1059.003": {
        name: "Windows Command Shell",
        tactics: ["TA0002"],
        children: []
    },
    "T1059.004": {
        name: "Unix Shell",
        tactics: ["TA0002"],
        children: []
    },
    "T1003": {
        name: "OS Credential Dumping",
        tactics: ["TA0006"],
        children: ["T1003.001"]
    },
    "T1003.001": {
        name: "LSASS Memory",
        tactics: ["TA0006"],
        children: []
    },
    "T1021": {
        name: "Remote Services",
        tactics: ["TA0008"],
        children: ["T1021.001"]
    },
    "T1021.001": {
        name: "Remote Desktop Protocol",
        tactics: ["TA0008"],
        children: []
    },
    "T1566": {
        name: "Phishing",
        tactics: ["TA0001"],
        children: ["T1566.001", "T1566.002"]
    },
    "T1566.001": {
        name: "Spearphishing Attachment",
        tactics: ["TA0001"],
        children: []
    },
    "T1566.002": {
        name: "Spearphishing Link",
        tactics: ["TA0001"],
        children: []
    },
    "T1071": {
        name: "Application Layer Protocol",
        tactics: ["TA0011"],
        children: ["T1071.001"]
    },
    "T1071.001": {
        name: "Web Protocols",
        tactics: ["TA0011"],
        children: []
    },
    "T1041": {
        name: "Exfiltration Over C2 Channel",
        tactics: ["TA0010"],
        children: []
    },
    "T1486": {
        name: "Data Encrypted for Impact",
        tactics: ["TA0040"],
        children: []
    }
});

class DomainError extends Error {
    constructor(message) {
        super(message);
        this.name = "DomainError";
    }
}

class TechniqueRegistry {
    get(id) {
        const technique = CATALOG[id];

        if (!technique) {
            throw new DomainError(`Unknown technique: ${id}`);
        }

        return Object.freeze({
            id,
            ...technique
        });
    }

    search(keyword) {
        const normalized = keyword.trim().toLowerCase();

        if (!normalized) {
            throw new DomainError("Search keyword is required");
        }

        return Object.entries(CATALOG)
            .filter(([, item]) =>
                item.name.toLowerCase().includes(normalized)
            )
            .map(([id]) => this.get(id));
    }

    isSubtechnique(id) {
        return /^\w+\.\d{3}$/.test(id);
    }
}

class MappingPolicy {
    constructor({ minimumConfidence = 0.70 } = {}) {
        if (
            typeof minimumConfidence !== "number" ||
            minimumConfidence < 0 ||
            minimumConfidence > 1
        ) {
            throw new DomainError("Invalid confidence threshold");
        }

        this.minimumConfidence = minimumConfidence;
        Object.freeze(this);
    }

    evaluate(mapping, evidence) {
        const reasons = [];

        if (mapping.confidence < this.minimumConfidence) {
            reasons.push("Confidence below policy threshold");
        }

        if (!evidence.source.trim()) {
            reasons.push("Evidence source missing");
        }

        if (!mapping.rationale.trim()) {
            reasons.push("Mapping rationale missing");
        }

        return Object.freeze({
            eligible: reasons.length === 0,
            reasons
        });
    }
}

class AttackRepository {
    #evidence = new Map();
    #mappings = new Map();
    #techniques = new TechniqueRegistry();
    #events = new EventEmitter();

    constructor(policy = new MappingPolicy()) {
        this.policy = policy;
    }

    on(event, callback) {
        this.#events.on(event, callback);
    }

    addEvidence(input) {
        if (!input.id || !input.type || !input.source) {
            throw new DomainError("Incomplete evidence record");
        }

        if (this.#evidence.has(input.id)) {
            throw new DomainError("Duplicate evidence ID");
        }

        const timestamp = new Date(input.timestamp);

        if (Number.isNaN(timestamp.getTime())) {
            throw new DomainError("Invalid evidence timestamp");
        }

        const evidence = Object.freeze({
            ...input,
            indicators: Object.freeze([...(input.indicators || [])]),
            timestamp: timestamp.toISOString()
        });

        this.#evidence.set(input.id, evidence);
        this.#events.emit("evidence.created", evidence);

        return evidence;
    }

    proposeMapping(input) {
        const evidence = this.#evidence.get(input.evidenceId);

        if (!evidence) {
            throw new DomainError("Evidence not found");
        }

        this.#techniques.get(input.techniqueId);

        if (
            typeof input.confidence !== "number" ||
            input.confidence < 0 ||
            input.confidence > 1
        ) {
            throw new DomainError("Confidence must be between 0 and 1");
        }

        if (!input.rationale || !input.rationale.trim()) {
            throw new DomainError("Rationale is mandatory");
        }

        const id = crypto.randomUUID();

        const mapping = {
            id,
            evidenceId: input.evidenceId,
            techniqueId: input.techniqueId,
            confidence: input.confidence,
            rationale: input.rationale,
            status: STATUS.PROPOSED,
            createdAt: new Date().toISOString()
        };

        const evaluation = this.policy.evaluate(mapping, evidence);

        if (!evaluation.eligible) {
            mapping.status = STATUS.NEEDS_REVIEW;
        }

        this.#mappings.set(id, mapping);

        this.#events.emit("mapping.proposed", {
            mapping: structuredClone(mapping),
            evaluation
        });

        return {
            mapping: structuredClone(mapping),
            evaluation
        };
    }

    transitionMapping(id, targetStatus) {
        const mapping = this.#mappings.get(id);

        if (!mapping) {
            throw new DomainError("Mapping does not exist");
        }

        const transitions = {
            proposed: ["validated", "rejected", "needs_review"],
            needs_review: ["validated", "rejected"],
            validated: ["needs_review", "rejected"],
            rejected: []
        };

        if (!transitions[mapping.status]?.includes(targetStatus)) {
            throw new DomainError(
                `Invalid transition: ${mapping.status} -> ${targetStatus}`
            );
        }

        mapping.status = targetStatus;

        this.#events.emit("mapping.updated", {
            ...mapping
        });

        return structuredClone(mapping);
    }

    getCoverage() {
        const coverage = new Map();

        for (const mapping of this.#mappings.values()) {
            if (mapping.status !== STATUS.VALIDATED) {
                continue;
            }

            const technique = this.#techniques.get(
                mapping.techniqueId
            );

            for (const tactic of technique.tactics) {
                if (!coverage.has(tactic)) {
                    coverage.set(tactic, new Set());
                }

                coverage.get(tactic).add(mapping.techniqueId);
            }
        }

        return Object.fromEntries(
            [...coverage.entries()].map(([tactic, ids]) => [
                tactic,
                [...ids].sort()
            ])
        );
    }

    getMappings() {
        return [...this.#mappings.values()].map(mapping => ({
            ...mapping,
            technique: this.#techniques.get(mapping.techniqueId)
        }));
    }

    getEvidence(id) {
        const evidence = this.#evidence.get(id);

        if (!evidence) {
            throw new DomainError("Evidence not found");
        }

        return evidence;
    }
}

class EventAnalyzer {
    static rules = [
        {
            pattern: /powershell/i,
            technique: "T1059.001",
            confidence: 0.90,
            rationale: "PowerShell interpreter activity detected."
        },
        {
            pattern: /lsass/i,
            technique: "T1003.001",
            confidence: 0.85,
            rationale: "Possible LSASS memory access."
        },
        {
            pattern: /\brdp\b|remote_desktop/i,
            technique: "T1021.001",
            confidence: 0.85,
            rationale: "Remote Desktop activity detected."
        },
        {
            pattern: /phishing_attachment/i,
            technique: "T1566.001",
            confidence: 0.90,
            rationale: "Suspicious phishing attachment detected."
        },
        {
            pattern: /https_beacon/i,
            technique: "T1071.001",
            confidence: 0.75,
            rationale: "Potential web-protocol C2 behavior."
        },
        {
            pattern: /mass_file_encryption/i,
            technique: "T1486",
            confidence: 0.90,
            rationale: "Potential encryption-based impact behavior."
        },
        {
            pattern: /outbound_data_transfer/i,
            technique: "T1041",
            confidence: 0.65,
            rationale: "Potential outbound data exfiltration."
        }
    ];

    static analyze(event) {
        const normalized = [
            event.type,
            ...(event.indicators || [])
        ].join(" ");

        return this.rules
            .filter(rule => rule.pattern.test(normalized))
            .map(rule => ({
                techniqueId: rule.technique,
                confidence: rule.confidence,
                rationale: rule.rationale
            }));
    }
}

class ReportService {
    static async export(repository, filename) {
        const report = {
            generatedAt: new Date().toISOString(),
            mappings: repository.getMappings(),
            coverage: repository.getCoverage()
        };

        await fs.mkdir(path.dirname(filename), {
            recursive: true
        });

        await fs.writeFile(
            filename,
            JSON.stringify(report, null, 2),
            { encoding: "utf8", mode: 0o600 }
        );

        return report;
    }
}

async function main() {
    const repository = new AttackRepository(
        new MappingPolicy({
            minimumConfidence: 0.70
        })
    );

    repository.on("mapping.proposed", event => {
        console.log(
            "Mapping proposed:",
            event.mapping.techniqueId,
            event.evaluation.eligible
        );
    });

    repository.on("mapping.updated", event => {
        console.log(
            "Mapping state changed:",
            event.id,
            event.status
        );
    });

    const events = [
        {
            id: "EV-101",
            type: "powershell_execution",
            source: "EDR",
            timestamp: "2026-11-30T08:00:00Z",
            indicators: ["powershell.exe"]
        },
        {
            id: "EV-102",
            type: "lsass_memory_access",
            source: "EDR",
            timestamp: "2026-11-30T08:05:00Z",
            indicators: ["lsass.exe"]
        },
        {
            id: "EV-103",
            type: "rdp_login",
            source: "Windows Event Log",
            timestamp: "2026-11-30T08:10:00Z",
            indicators: ["remote_desktop"]
        },
        {
            id: "EV-104",
            type: "https_beacon",
            source: "Network IDS",
            timestamp: "2026-11-30T08:15:00Z",
            indicators: ["periodic_connection"]
        }
    ];

    for (const event of events) {
        repository.addEvidence(event);

        for (const candidate of EventAnalyzer.analyze(event)) {
            const result = repository.proposeMapping({
                evidenceId: event.id,
                techniqueId: candidate.techniqueId,
                confidence: candidate.confidence,
                rationale: candidate.rationale
            });

            if (result.evaluation.eligible) {
                repository.transitionMapping(
                    result.mapping.id,
                    STATUS.VALIDATED
                );
            }
        }
    }

    const report = await ReportService.export(
        repository,
        "attack_output/javascript-report.json"
    );

    console.log("\nValidated ATT&CK mappings:");

    for (const mapping of report.mappings) {
        console.log(
            mapping.techniqueId,
            mapping.technique.name,
            mapping.status
        );
    }

    console.log("\nTactic coverage:");
    console.log(JSON.stringify(report.coverage, null, 2));

    console.log("\nATT&CK analysis completed.");
}

main().catch(error => {
    console.error("Analysis failed:", error.message);
    process.exitCode = 1;
});
