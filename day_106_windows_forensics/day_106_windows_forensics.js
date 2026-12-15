"use strict";

/*
 * Windows Forensics Artifact Analyzer
 * Node.js implementation.
 *
 * Supports normalized Prefetch, Amcache, Shimcache,
 * Windows Event Log and Registry records.
 *
 * Usage:
 * node windows_forensics.js input.csv [output.json]
 */

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const ARTIFACTS = new Set([
    "prefetch",
    "amcache",
    "shimcache",
    "eventlog",
    "registry"
]);

const REQUIRED_COLUMNS = [
    "timestamp",
    "artifact",
    "path",
    "sha256",
    "event_id",
    "details"
];

const EXECUTION_EVENTS = new Set(["1", "4688"]);

function parseCSV(content) {
    const rows = [];
    let row = [];
    let field = "";
    let quoted = false;

    for (let i = 0; i < content.length; i++) {
        const char = content[i];

        if (quoted) {
            if (char === '"') {
                if (content[i + 1] === '"') {
                    field += '"';
                    i++;
                } else {
                    quoted = false;
                }
            } else {
                field += char;
            }
        } else if (char === '"') {
            if (field.length !== 0) {
                throw new Error("Unexpected quote in CSV field");
            }
            quoted = true;
        } else if (char === ",") {
            row.push(field);
            field = "";
        } else if (char === "\n") {
            row.push(field);
            rows.push(row);
            row = [];
            field = "";
        } else if (char !== "\r") {
            field += char;
        }
    }

    if (quoted) {
        throw new Error("Unterminated CSV quoted field");
    }

    if (field.length || row.length) {
        row.push(field);
        rows.push(row);
    }

    return rows;
}

function normalizePath(value) {
    return value.trim().replaceAll("/", "\\").toLowerCase();
}

function validateTimestamp(value) {
    return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)
        && Number.isFinite(Date.parse(value));
}

function validateHash(value) {
    return value === "" || /^[a-fA-F0-9]{64}$/.test(value);
}

function classify(record) {
    const details = record.details.toLowerCase();

    if (record.artifact === "prefetch") {
        return ["execution_evidence", "Prefetch execution-related artifact"];
    }

    if (
        record.artifact === "eventlog" &&
        EXECUTION_EVENTS.has(record.event_id)
    ) {
        return ["execution_evidence", "Process creation event"];
    }

    if (record.artifact === "amcache") {
        return ["inventory_evidence", "Application inventory evidence"];
    }

    if (record.artifact === "shimcache") {
        return [
            "compatibility_evidence",
            "Application compatibility evidence; not proof of execution"
        ];
    }

    if (record.artifact === "registry") {
        const indicators = [
            "currentversion\\run",
            "currentversion\\runonce",
            "services\\",
            "winlogon",
            "image file execution options"
        ];

        if (indicators.some(term => details.includes(term))) {
            return [
                "persistence_indicator",
                "Potential persistence registry entry"
            ];
        }

        return ["registry_evidence", "Registry artifact"];
    }

    return ["informational", "Unclassified evidence"];
}

function loadRecords(filePath) {
    const content = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
    const rows = parseCSV(content);

    if (rows.length < 1) {
        throw new Error("CSV file is empty");
    }

    const headers = rows[0].map(value => value.trim());

    if (new Set(headers).size !== headers.length) {
        throw new Error("Duplicate CSV headers are not permitted");
    }

    for (const column of REQUIRED_COLUMNS) {
        if (!headers.includes(column)) {
            throw new Error(`Missing required column: ${column}`);
        }
    }

    return rows.slice(1).map((row, index) => {
        if (row.length !== headers.length) {
            throw new Error(`Invalid column count at line ${index + 2}`);
        }

        const data = Object.fromEntries(
            headers.map((header, i) => [header, row[i].trim()])
        );

        data.artifact = data.artifact.toLowerCase();
        data.sha256 = data.sha256.toLowerCase();

        if (!ARTIFACTS.has(data.artifact)) {
            throw new Error(`Invalid artifact at line ${index + 2}`);
        }

        if (!validateTimestamp(data.timestamp)) {
            throw new Error(`Invalid timestamp at line ${index + 2}`);
        }

        if (!data.path) {
            throw new Error(`Missing path at line ${index + 2}`);
        }

        if (!validateHash(data.sha256)) {
            throw new Error(`Invalid SHA-256 at line ${index + 2}`);
        }

        if (data.event_id && !/^\d+$/.test(data.event_id)) {
            throw new Error(`Invalid event ID at line ${index + 2}`);
        }

        return {
            ...data,
            normalized_path: normalizePath(data.path)
        };
    });
}

function analyze(records) {
    const groups = new Map();
    const analyzed = [];

    for (const record of records) {
        const [classification, explanation] = classify(record);

        const item = {
            ...record,
            classification,
            explanation
        };

        analyzed.push(item);

        if (!groups.has(record.normalized_path)) {
            groups.set(record.normalized_path, []);
        }

        groups.get(record.normalized_path).push(item);
    }

    const findings = [];

    for (const [normalizedPath, entries] of groups) {
        const artifacts = [...new Set(entries.map(e => e.artifact))].sort();

        const hashes = [...new Set(
            entries.map(e => e.sha256).filter(Boolean)
        )].sort();

        const executionSources = [...new Set(
            entries
                .filter(e => e.classification === "execution_evidence")
                .map(e => e.artifact)
        )].sort();

        const inventorySources = [...new Set(
            entries
                .filter(e => ["amcache", "shimcache"].includes(e.artifact))
                .map(e => e.artifact)
        )].sort();

        const persistence = entries.some(
            e => e.classification === "persistence_indicator"
        );

        findings.push({
            path: entries[0].path,
            normalized_path: normalizedPath,
            artifact_count: entries.length,
            artifacts,
            sha256_values: hashes,
            execution_corroborated: executionSources.length > 0,
            execution_sources: executionSources,
            inventory_sources: inventorySources,
            persistence_indicator: persistence,
            first_observed: entries
                .map(e => e.timestamp)
                .sort()[0],
            last_observed: entries
                .map(e => e.timestamp)
                .sort()
                .at(-1),
            assessment: persistence
                ? "POTENTIAL_PERSISTENCE"
                : executionSources.length
                    ? "EXECUTION_EVIDENCE"
                    : inventorySources.length
                        ? "INVENTORY_OR_COMPATIBILITY_ONLY"
                        : "REVIEW_REQUIRED"
        });
    }

    findings.sort((a, b) =>
        a.normalized_path.localeCompare(b.normalized_path)
    );

    const artifactSummary = {};

    for (const artifact of [...ARTIFACTS].sort()) {
        artifactSummary[artifact] = records.filter(
            record => record.artifact === artifact
        ).length;
    }

    return {
        report_type: "Windows Forensic Artifact Analysis",
        generated_at: new Date().toISOString(),
        record_count: records.length,
        unique_paths: findings.length,
        artifact_summary: artifactSummary,
        records: analyzed,
        findings,
        limitations: [
            "Prefetch is execution-related evidence, not definitive attribution.",
            "Amcache does not independently prove execution.",
            "Shimcache does not independently prove execution.",
            "Registry indicators require contextual validation.",
            "Missing artifacts do not establish that an event did not occur.",
            "Timestamps must be interpreted using their original time zones."
        ]
    };
}

function main() {
    const input = process.argv[2];
    const output = process.argv[3] || "windows_forensics_report.json";

    if (!input) {
        throw new Error(
            "Usage: node windows_forensics.js input.csv [output.json]"
        );
    }

    const inputPath = path.resolve(input);
    const outputPath = path.resolve(output);

    if (inputPath === outputPath) {
        throw new Error("Output cannot overwrite the evidence CSV");
    }

    const inputStat = fs.lstatSync(inputPath);

    if (!inputStat.isFile() || inputStat.isSymbolicLink()) {
        throw new Error("Input must be a regular, non-symbolic-link file");
    }

    const records = loadRecords(inputPath);
    const report = analyze(records);

    const temporaryPath = `${outputPath}.${crypto.randomUUID()}.tmp`;

    try {
        fs.writeFileSync(
            temporaryPath,
            JSON.stringify(report, null, 2),
            { encoding: "utf8", flag: "wx", mode: 0o600 }
        );

        fs.renameSync(temporaryPath, outputPath);
    } catch (error) {
        try {
            fs.unlinkSync(temporaryPath);
        } catch {
            // Temporary file may not have been created.
        }
        throw error;
    }

    console.log(JSON.stringify({
        status: "success",
        records: report.record_count,
        unique_paths: report.unique_paths,
        output: outputPath
    }, null, 2));
}

try {
    main();
} catch (error) {
    console.error(`Analysis failed: ${error.message}`);
    process.exitCode = 1;
}
