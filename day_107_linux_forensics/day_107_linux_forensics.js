"use strict";

/*
 * Linux Forensics Analyzer
 * Node.js 18+
 *
 * Examines Bash history, authentication logs, cron,
 * SSH artifacts, and filesystem metadata.
 *
 * Read-only evidence collection.
 */

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const PATTERNS = {
    bash_history: [
        /\bcurl\b.*\|\s*(sudo\s+)?(ba)?sh/i,
        /\bwget\b.*\|\s*(sudo\s+)?(ba)?sh/i,
        /\buseradd\b/i,
        /\busermod\b/i,
        /\bchmod\s+[0-7]*777\b/i,
        /\bbase64\s+-d\b/i,
        /\brm\s+-rf\b/i,
        /\bcrontab\b/i,
        /\bauthorized_keys\b/i,
        /\bpython[23]?\s+-c\b/i
    ],

    authentication: [
        /Failed password/i,
        /Invalid user/i,
        /authentication failure/i,
        /Accepted password/i,
        /Accepted publickey/i,
        /session opened/i,
        /session closed/i
    ],

    cron: [
        /curl|wget/i,
        /base64/i,
        /\/tmp\//i,
        /\/dev\/shm\//i,
        /\bnc\b/i,
        /\bchmod\b/i,
        /\bpython[23]?\b/i,
        /\bperl\b/i
    ],

    ssh: [
        /ssh-rsa/i,
        /ssh-ed25519/i,
        /ssh-dss/i,
        /command=/i,
        /no-pty/i,
        /permitopen=/i,
        /from=/i
    ]
};

function sha256(filePath) {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);

    return new Promise((resolve, reject) => {
        stream.on("data", chunk => hash.update(chunk));
        stream.on("end", () => resolve(hash.digest("hex")));
        stream.on("error", reject);
    });
}

function classify(stat) {
    if (stat.isSymbolicLink()) return "symlink";
    if (stat.isDirectory()) return "directory";
    if (stat.isFile()) return "regular_file";
    return "other";
}

async function metadata(filePath) {
    try {
        const info = await fs.promises.lstat(filePath);

        return {
            path: filePath,
            type: classify(info),
            mode: info.mode.toString(8),
            uid: info.uid,
            gid: info.gid,
            size: info.size,
            inode: info.ino,
            links: info.nlink,
            modified: info.mtime.toISOString(),
            changed: info.ctime.toISOString(),
            accessed: info.atime.toISOString(),
            sha256: info.isFile()
                ? await sha256(filePath)
                : null
        };
    } catch (error) {
        return {
            path: filePath,
            error: error.message
        };
    }
}

async function analyzeText(filePath, category) {
    const findings = [];

    try {
        const content = await fs.promises.readFile(
            filePath,
            "utf8"
        );

        const lines = content.split(/\r?\n/);

        lines.forEach((line, index) => {
            const matches = PATTERNS[category]
                .filter(pattern => pattern.test(line))
                .map(pattern => pattern.source);

            if (matches.length > 0) {
                findings.push({
                    line: index + 1,
                    content: line.slice(0, 1000),
                    matched_patterns: matches
                });
            }
        });

        return { findings };
    } catch (error) {
        return {
            error: error.message,
            findings
        };
    }
}

async function analyzeArtifact(filePath, category) {
    const text = await analyzeText(filePath, category);
    const fileMetadata = await metadata(filePath);

    return {
        path: filePath,
        ...text,
        metadata: fileMetadata
    };
}

async function walkFilesystem(root, limit) {
    const results = [];
    const stack = [root];

    while (stack.length && results.length < limit) {
        const current = stack.pop();

        let entries;

        try {
            entries = await fs.promises.readdir(
                current,
                { withFileTypes: true }
            );
        } catch (error) {
            results.push({
                path: current,
                error: error.message
            });
            continue;
        }

        for (const entry of entries) {
            if (results.length >= limit) break;

            const fullPath = path.join(current, entry.name);

            results.push(await metadata(fullPath));

            if (entry.isDirectory() && !entry.isSymbolicLink()) {
                stack.push(fullPath);
            }
        }
    }

    return results;
}

async function findArtifacts(root, category) {
    const candidates = {
        bash_history: [
            path.join(root, "root/.bash_history"),
            path.join(root, "home")
        ],
        authentication: [
            path.join(root, "var/log/auth.log"),
            path.join(root, "var/log/secure")
        ],
        cron: [
            path.join(root, "etc/crontab"),
            path.join(root, "etc/cron.d"),
            path.join(root, "var/spool/cron"),
            path.join(root, "var/spool/cron/crontabs")
        ],
        ssh: [
            path.join(root, "root/.ssh/authorized_keys"),
            path.join(root, "etc/ssh/sshd_config")
        ]
    };

    const results = [];

    for (const candidate of candidates[category]) {
        try {
            const info = await fs.promises.lstat(candidate);

            if (info.isSymbolicLink()) continue;

            if (info.isDirectory()) {
                if (
                    category === "bash_history" ||
                    category === "cron"
                ) {
                    const entries = await fs.promises.readdir(
                        candidate,
                        { withFileTypes: true }
                    );

                    for (const entry of entries) {
                        if (!entry.isFile()) continue;

                        if (
                            category === "bash_history" &&
                            entry.name !== ".bash_history"
                        ) continue;

                        results.push(
                            await analyzeArtifact(
                                path.join(candidate, entry.name),
                                category
                            )
                        );
                    }
                }
            } else if (info.isFile()) {
                results.push(
                    await analyzeArtifact(candidate, category)
                );
            }
        } catch (error) {
            if (error.code !== "ENOENT") {
                results.push({
                    path: candidate,
                    error: error.message
                });
            }
        }
    }

    return results;
}

async function main() {
    const args = process.argv.slice(2);

    let root = "/";
    let output = "linux_forensics_report.json";
    let limit = 10000;

    for (let i = 0; i < args.length; i++) {
        if (args[i] === "--root" && args[i + 1]) {
            root = path.resolve(args[++i]);
        } else if (args[i] === "--output" && args[i + 1]) {
            output = path.resolve(args[++i]);
        } else if (args[i] === "--limit" && args[i + 1]) {
            limit = Number(args[++i]);
        } else {
            throw new Error(`Invalid argument: ${args[i]}`);
        }
    }

    const rootInfo = await fs.promises.lstat(root);

    if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) {
        throw new Error("Evidence root must be a real directory.");
    }

    if (!Number.isSafeInteger(limit) || limit <= 0) {
        throw new Error("Limit must be a positive integer.");
    }

    const report = {
        generated_at: new Date().toISOString(),
        evidence_root: root,
        read_only: true,
        results: {}
    };

    for (const category of Object.keys(PATTERNS)) {
        report.results[category] = await findArtifacts(
            root,
            category
        );
    }

    report.results.filesystem = await walkFilesystem(root, limit);

    report.statistics = {};

    for (const [category, items] of Object.entries(report.results)) {
        if (category === "filesystem") continue;

        report.statistics[category] = items.reduce(
            (total, item) =>
                total + (item.findings?.length || 0),
            0
        );
    }

    const outputInfo = await fs.promises.lstat(output).catch(
        error => error.code === "ENOENT" ? null : Promise.reject(error)
    );

    if (outputInfo) {
        throw new Error("Output file already exists.");
    }

    await fs.promises.writeFile(
        output,
        JSON.stringify(report, null, 4),
        { flag: "wx", mode: 0o600 }
    );

    console.log("Forensic analysis completed.");
    console.log(JSON.stringify(report.statistics, null, 4));
    console.log(`Report: ${output}`);
}

main().catch(error => {
    console.error(`Error: ${error.message}`);
    process.exitCode = 1;
});
