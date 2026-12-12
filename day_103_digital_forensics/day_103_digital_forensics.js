"use strict";

/*
 * Digital Forensics Evidence Management System
 * Node.js
 *
 * Features:
 * - Verified evidence acquisition.
 * - SHA-256 evidence hashing.
 * - Chain-of-custody management.
 * - Tamper detection.
 * - Atomic manifest creation.
 * - Evidence integrity verification.
 *
 * Requirements: Node.js 18+
 */

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

class ForensicError extends Error {}

function timestamp() {
    return new Date().toISOString();
}

function validate(value, field) {
    if (
        typeof value !== "string" ||
        value.length === 0 ||
        value.length > 128 ||
        /[\x00-\x1f\x7f]/.test(value)
    ) {
        throw new ForensicError(`Invalid ${field}.`);
    }
    return value;
}

function sha256File(filePath) {
    return new Promise((resolve, reject) => {
        const hash = crypto.createHash("sha256");
        const stream = fs.createReadStream(filePath);

        stream.on("data", chunk => hash.update(chunk));
        stream.on("error", reject);
        stream.on("end", () => resolve(hash.digest("hex")));
    });
}

function readJson(filePath, fallback) {
    if (!fs.existsSync(filePath)) return fallback;

    try {
        return JSON.parse(fs.readFileSync(filePath, "utf8"));
    } catch (error) {
        throw new ForensicError(
            `Cannot read ${filePath}: ${error.message}`
        );
    }
}

function atomicWrite(filePath, data) {
    const directory = path.dirname(filePath);
    fs.mkdirSync(directory, { recursive: true });

    const temporary = path.join(
        directory,
        `.forensic-${crypto.randomUUID()}.tmp`
    );

    try {
        const fd = fs.openSync(temporary, "wx", 0o600);

        try {
            fs.writeFileSync(fd, JSON.stringify(data, null, 2) + "\n");
            fs.fsyncSync(fd);
        } finally {
            fs.closeSync(fd);
        }

        fs.renameSync(temporary, filePath);
    } catch (error) {
        try {
            fs.unlinkSync(temporary);
        } catch (_) {}
        throw error;
    }
}

function eventHash(event) {
    const canonical = {
        sequence: event.sequence,
        timestamp: event.timestamp,
        action: event.action,
        actor: event.actor,
        details: event.details,
        previous_hash: event.previous_hash
    };

    return crypto.createHash("sha256")
        .update(JSON.stringify(canonical))
        .digest("hex");
}

function verifyCustody(vault) {
    const ledger = path.join(vault, "custody.json");
    const events = readJson(ledger, []);
    let previous = "0".repeat(64);

    if (!Array.isArray(events)) {
        throw new ForensicError("Invalid custody ledger.");
    }

    events.forEach((event, index) => {
        if (event.sequence !== index + 1) {
            throw new ForensicError("Custody sequence mismatch.");
        }

        if (event.previous_hash !== previous) {
            throw new ForensicError("Custody chain linkage failure.");
        }

        if (event_hash(event) !== event.event_hash) {
            throw new ForensicError("Custody integrity failure.");
        }

        previous = event.event_hash;
    });

    return events.length;
}

function event_hash(event) {
    return eventHash(event);
}

function appendEvent(vault, action, actor, details) {
    const ledger = path.join(vault, "custody.json");
    const events = readJson(ledger, []);

    verifyCustody(vault);

    const event = {
        sequence: events.length + 1,
        timestamp: timestamp(),
        action,
        actor,
        details,
        previous_hash: events.length
            ? events[events.length - 1].event_hash
            : "0".repeat(64)
    };

    event.event_hash = eventHash(event);
    events.push(event);

    atomicWrite(ledger, events);
}

async function acquire(args) {
    const source = path.resolve(args.source);
    const vault = path.resolve(args.vault);

    const sourceStat = fs.lstatSync(source);

    if (!sourceStat.isFile() || sourceStat.isSymbolicLink()) {
        throw new ForensicError(
            "Source must be an existing regular file."
        );
    }

    const caseId = validate(args.caseId, "case ID");
    const evidenceId = validate(args.evidenceId, "evidence ID");
    const collector = validate(args.collector, "collector");

    fs.mkdirSync(vault, { recursive: true });

    const evidencePath = path.join(
        vault, `${evidenceId}.evidence`
    );

    const manifestPath = path.join(
        vault, `${evidenceId}.manifest.json`
    );

    if (fs.existsSync(evidencePath) || fs.existsSync(manifestPath)) {
        throw new ForensicError("Evidence ID already exists.");
    }

    const sourceHash = await sha256File(source);
    const temporary = path.join(
        vault, `.acquisition-${crypto.randomUUID()}.tmp`
    );

    try {
        await fs.promises.copyFile(
            source,
            temporary,
            fs.constants.COPYFILE_EXCL
        );

        const copiedHash = await sha256File(temporary);
        const copiedStat = fs.statSync(temporary);

        if (
            sourceHash !== copiedHash ||
            sourceStat.size !== copiedStat.size
        ) {
            throw new ForensicError("Acquisition verification failed.");
        }

        fs.chmodSync(temporary, 0o400);
        fs.renameSync(temporary, evidencePath);
    } catch (error) {
        try {
            fs.unlinkSync(temporary);
        } catch (_) {}
        throw error;
    }

    const manifest = {
        case_id: caseId,
        evidence_id: evidenceId,
        source_name: path.basename(source),
        evidence_file: path.basename(evidencePath),
        collector,
        acquisition_time: timestamp(),
        file_size: sourceStat.size,
        hash_algorithm: "SHA-256",
        source_sha256: sourceHash,
        evidence_sha256: sourceHash,
        acquisition_method: "Verified file-level copy",
        limitations:
            "Does not acquire physical disk sectors, unallocated space, " +
            "deleted data, or volatile memory."
    };

    atomicWrite(manifestPath, manifest);

    appendEvent(vault, "ACQUISITION", collector, {
        case_id: caseId,
        evidence_id: evidenceId,
        sha256: sourceHash,
        file_size: sourceStat.size
    });

    console.log(JSON.stringify(manifest, null, 2));
}

async function transfer(args) {
    const vault = path.resolve(args.vault);
    const evidenceId = validate(args.evidenceId, "evidence ID");

    const manifestPath = path.join(
        vault, `${evidenceId}.manifest.json`
    );

    const manifest = readJson(manifestPath, null);

    if (!manifest) {
        throw new ForensicError("Evidence manifest not found.");
    }

    verifyCustody(vault);

    appendEvent(
        vault,
        "TRANSFER",
        validate(args.actor, "actor"),
        {
            case_id: manifest.case_id,
            evidence_id: evidenceId,
            recipient: validate(args.recipient, "recipient"),
            location: validate(args.location, "location"),
            reason: validate(args.reason, "reason")
        }
    );

    console.log("Custody transfer recorded successfully.");
}

async function verify(args) {
    const vault = path.resolve(args.vault);
    const evidenceId = validate(args.evidenceId, "evidence ID");

    const manifest = readJson(
        path.join(vault, `${evidenceId}.manifest.json`),
        null
    );

    if (!manifest) {
        throw new ForensicError("Evidence manifest not found.");
    }

    const evidencePath = path.resolve(
        vault, manifest.evidence_file
    );

    if (path.dirname(evidencePath) !== vault) {
        throw new ForensicError("Invalid evidence file path.");
    }

    const stat = fs.lstatSync(evidencePath);

    if (!stat.isFile() || stat.isSymbolicLink()) {
        throw new ForensicError("Invalid evidence file.");
    }

    const actualHash = await sha256File(evidencePath);
    const custodyCount = verifyCustody(vault);

    const hashValid = actualHash === manifest.evidence_sha256;
    const sizeValid = stat.size === manifest.file_size;

    const result = {
        evidence_id: evidenceId,
        sha256_valid: hashValid,
        file_size_valid: sizeValid,
        custody_events: custodyCount,
        integrity_status:
            hashValid && sizeValid ? "VERIFIED" : "FAILED"
    };

    console.log(JSON.stringify(result, null, 2));

    if (!hashValid || !sizeValid) {
        throw new ForensicError("Evidence integrity verification failed.");
    }
}

function parseArguments(argv) {
    const [command, ...rest] = argv;
    const args = {};

    if (!["acquire", "transfer", "verify"].includes(command)) {
        throw new ForensicError(
            "Usage: node forensic.js acquire|transfer|verify [options]"
        );
    }

    for (let i = 0; i < rest.length; i += 2) {
        const key = rest[i];
        const value = rest[i + 1];

        if (!key.startsWith("--") || !value) {
            throw new ForensicError("Invalid command-line arguments.");
        }

        const name = key.slice(2).replace(/-([a-z])/g,
            (_, letter) => letter.toUpperCase());

        if (Object.hasOwn(args, name)) {
            throw new ForensicError(`Duplicate argument: ${key}`);
        }

        args[name] = value;
    }

    const required = {
        acquire: ["source", "vault", "caseId", "evidenceId", "collector"],
        transfer: [
            "vault", "evidenceId", "actor",
            "recipient", "location", "reason"
        ],
        verify: ["vault", "evidenceId"]
    };

    for (const field of required[command]) {
        if (!args[field]) {
            throw new ForensicError(`Missing argument: ${field}`);
        }
    }

    return { command, args };
}

async function main() {
    try {
        const { command, args } = parseArguments(process.argv.slice(2));

        if (command === "acquire") await acquire(args);
        if (command === "transfer") await transfer(args);
        if (command === "verify") await verify(args);
    } catch (error) {
        console.error(`ERROR: ${error.message}`);
        process.exitCode = 1;
    }
}

main();
