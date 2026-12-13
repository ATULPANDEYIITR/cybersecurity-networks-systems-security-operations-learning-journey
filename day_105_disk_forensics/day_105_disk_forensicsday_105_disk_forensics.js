#!/usr/bin/env node
"use strict";

/*
 * Disk Forensics Evidence Analyzer
 * JavaScript / Node.js 20+
 *
 * Features:
 * - Filesystem artifact analysis
 * - Timestamp validation
 * - Browser history artifact classification
 * - Deleted-file evidence classification
 * - SHA-256 verification
 * - JSON forensic report generation
 *
 * Input: CSV evidence manifest.
 * Output: JSON report.
 */

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const MAX_FILE_SIZE = 100 * 1024 * 1024;
const MAX_ROWS = 1_000_000;

const FIELDS = [
    "artifact_type",
    "path",
    "source",
    "created_utc",
    "modified_utc",
    "accessed_utc",
    "size_bytes",
    "sha256",
    "url",
    "title",
    "deleted"
];

const VALID_TYPES = new Set([
    "filesystem",
    "browser_history",
    "deleted_file",
    "metadata"
]);

function parseArguments(args) {
    const options = {};

    for (let i = 0; i < args.length; i += 2) {
        const key = args[i];
        const value = args[i + 1];

        if (!key.startsWith("--") || !value) {
            throw new Error("Invalid command-line arguments");
        }

        if (options[key]) {
            throw new Error(`Duplicate argument: ${key}`);
        }

        options[key] = value;
    }

    if (!options["--manifest"] || !options["--root"]) {
        throw new Error(
            "Usage: node disk_forensics.js --manifest evidence.csv --root ./evidence [--output report.json]"
        );
    }

    return {
        manifest: options["--manifest"],
        root: options["--root"],
        output: options["--output"] || "forensic_report.json"
    };
}

function parseCSV(content) {
    const rows = [];
    let row = [];
    let field = "";
    let quoted = false;

    for (let i = 0; i < content.length; i++) {
        const char = content[i];

        if (quoted) {
            if (char === '"' && content[i + 1] === '"') {
                field += '"';
                i++;
            } else if (char === '"') {
                quoted = false;
            } else {
                field += char;
            }
        } else if (char === '"') {
            if (field.length !== 0) {
                throw new Error("Invalid CSV quote placement");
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
        throw new Error("Unclosed CSV quoted field");
    }

    if (field.length || row.length) {
        row.push(field);
        rows.push(row);
    }

    return rows;
}

function parseTimestamp(value) {
    if (!value) return null;

    const timestamp = Date.parse(value);

    if (!Number.isFinite(timestamp) || !/[zZ]|[+-]\d{2}:\d{2}$/.test(value)) {
        throw new Error("Invalid or timezone-free timestamp");
    }

    return new Date(timestamp).toISOString();
}

function calculateHash(filePath) {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);

    return new Promise((resolve, reject) => {
        stream.on("data", chunk => hash.update(chunk));
        stream.on("error", reject);
        stream.on("end", () => resolve(hash.digest("hex")));
    });
}

function isInsideRoot(root, candidate) {
    const relative = path.relative(root, candidate);

    return relative === "" ||
        (!relative.startsWith(`..${path.sep}`) &&
         relative !== ".." &&
         !path.isAbsolute(relative));
}

async function analyzeRecord(row, root) {
    const type = row.artifact_type.trim().toLowerCase();

    if (!VALID_TYPES.has(type)) {
        throw new Error(`Unsupported artifact type: ${type}`);
    }

    let size = null;

    if (row.size_bytes.trim()) {
        if (!/^\d+$/.test(row.size_bytes.trim())) {
            throw new Error("Invalid file size");
        }

        size = Number(row.size_bytes);

        if (!Number.isSafeInteger(size)) {
            throw new Error("File size exceeds safe integer range");
        }
    }

    const suppliedHash = row.sha256.trim().toLowerCase();

    if (suppliedHash && !/^[a-f0-9]{64}$/.test(suppliedHash)) {
        throw new Error("Invalid SHA-256 value");
    }

    const result = {
        artifact_type: type,
        path: row.path.trim(),
        source: row.source.trim(),
        created_utc: parseTimestamp(row.created_utc.trim()),
        modified_utc: parseTimestamp(row.modified_utc.trim()),
        accessed_utc: parseTimestamp(row.accessed_utc.trim()),
        size_bytes: size,
        sha256: suppliedHash || null,
        url: row.url.trim() || null,
        title: row.title.trim() || null,
        deleted: ["true", "1", "yes"].includes(
            row.deleted.trim().toLowerCase()
        ),
        hash_verification: "not_requested"
    };

    if (suppliedHash && result.path && type === "filesystem") {
        const candidate = path.resolve(root, result.path);

        if (!isInsideRoot(root, candidate)) {
            throw new Error("Path escapes evidence directory");
        }

        try {
            const stat = await fs.promises.stat(candidate);

            if (stat.isFile()) {
                const actualHash = await calculateHash(candidate);

                result.hash_verification =
                    actualHash === suppliedHash ? "match" : "mismatch";
            } else {
                result.hash_verification = "file_unavailable";
            }
        } catch (error) {
            if (error.code === "ENOENT") {
                result.hash_verification = "file_unavailable";
            } else {
                throw error;
            }
        }
    }

    return result;
}

async function main() {
    try {
        const options = parseArguments(process.argv.slice(2));

        const root = fs.realpathSync(options.root);
        const manifest = fs.realpathSync(options.manifest);

        if (!fs.statSync(root).isDirectory()) {
            throw new Error("Evidence root must be a directory");
        }

        if (!fs.statSync(manifest).isFile()) {
            throw new Error("Manifest must be a regular file");
        }

        if (fs.statSync(manifest).size > MAX_FILE_SIZE) {
            throw new Error("Manifest exceeds maximum size");
        }

        const output = path.resolve(options.output);

        if (output === manifest) {
            throw new Error("Cannot overwrite input manifest");
        }

        if (isInsideRoot(root, output)) {
            throw new Error("Report must be outside evidence directory");
        }

        const content = fs.readFileSync(manifest, "utf8");
        const rows = parseCSV(content);

        if (!rows.length) {
            throw new Error("CSV is empty");
        }

        const headers = rows.shift().map(value => value.trim());

        const missing = FIELDS.filter(field => !headers.includes(field));

        if (missing.length) {
            throw new Error(`Missing columns: ${missing.join(", ")}`);
        }

        if (rows.length > MAX_ROWS) {
            throw new Error("Maximum evidence record count exceeded");
        }

        const evidence = [];
        const errors = [];

        for (let i = 0; i < rows.length; i++) {
            try {
                if (rows[i].length !== headers.length) {
                    throw new Error("CSV column count mismatch");
                }

                const record = Object.fromEntries(
                    headers.map((header, index) => [
                        header,
                        rows[i][index]
                    ])
                );

                evidence.push(await analyzeRecord(record, root));
            } catch (error) {
                errors.push({
                    line: i + 2,
                    error: error.message
                });
            }
        }

        const artifactTypes = {};
        const hashVerification = {};

        for (const record of evidence) {
            artifactTypes[record.artifact_type] =
                (artifactTypes[record.artifact_type] || 0) + 1;

            hashVerification[record.hash_verification] =
                (hashVerification[record.hash_verification] || 0) + 1;
        }

        const report = {
            report_version: "1.0",
            generated_utc: new Date().toISOString(),
            evidence_directory: root,
            input_file: path.basename(manifest),
            summary: {
                total_records: evidence.length,
                invalid_records: errors.length,
                deleted_file_records: evidence.filter(
                    record => record.deleted
                ).length,
                artifact_types: artifactTypes,
                hash_verification: hashVerification
            },
            evidence,
            validation_errors: errors
        };

        await fs.promises.mkdir(path.dirname(output), {
            recursive: true
        });

        const temporary = `${output}.tmp`;

        try {
            await fs.promises.writeFile(
                temporary,
                JSON.stringify(report, null, 2),
                { encoding: "utf8", flag: "wx" }
            );

            await fs.promises.rename(temporary, output);
        } finally {
            await fs.promises.rm(temporary, { force: true });
        }

        console.log(JSON.stringify(report.summary, null, 2));
        console.log(`Report saved: ${output}`);

        process.exitCode = errors.length ? 1 : 0;

    } catch (error) {
        console.error(`Forensic analysis failed: ${error.message}`);
        process.exitCode = 2;
    }
}

main();
