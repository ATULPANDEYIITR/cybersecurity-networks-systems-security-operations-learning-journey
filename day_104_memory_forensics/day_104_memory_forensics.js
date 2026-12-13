"use strict";

/*
 * Memory Forensics Analyzer
 * Node.js 18+
 *
 * Offline analysis of:
 * Processes, network connections, DLLs, handles and memory regions.
 *
 * Input: tab-separated records.
 *
 * PROCESS      pid  ppid  name  path  signer
 * CONNECTION   pid  local  remote  state
 * DLL          pid  name  path  signer
 * HANDLE       pid  type  target
 * REGION       pid  address  size  protection  type
 *
 * Run:
 * node memory_forensics.js input.tsv
 * node memory_forensics.js input.tsv report.json
 */

const fs = require("node:fs");
const readline = require("node:readline");

const MAX_RECORDS = 100000;
const MAX_LINE_LENGTH = 16384;
const MAX_INTEGER = Number.MAX_SAFE_INTEGER;

const SUSPICIOUS_PATHS = [
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\appdata\\local\\temp\\"
];

const SUSPICIOUS_PROCESSES = new Set([
    "mimikatz.exe",
    "procdump.exe",
    "nanodump.exe"
]);

class MemoryForensicsAnalyzer {
    constructor() {
        this.processes = new Map();
        this.connections = [];
        this.dlls = [];
        this.handles = [];
        this.regions = [];
        this.findings = [];
    }

    static integer(value, field) {
        if (!/^\d+$/.test(value)) {
            throw new Error(`Invalid ${field}: ${value}`);
        }

        const number = Number(value);

        if (!Number.isSafeInteger(number) || number < 0) {
            throw new Error(`Invalid ${field}: ${value}`);
        }

        return number;
    }

    static text(value, field) {
        const result = value.trim();

        if (
            result.length === 0 ||
            result.length > 4096 ||
            /[\x00-\x1F]/.test(result)
        ) {
            throw new Error(`Invalid ${field}`);
        }

        return result;
    }

    add(severity, category, pid, description, evidence) {
        this.findings.push({
            severity,
            category,
            pid,
            description,
            evidence
        });
    }

    parse(line, lineNumber) {
        if (line.length > MAX_LINE_LENGTH) {
            throw new Error(`Line ${lineNumber}: record too long`);
        }

        if (!line.trim() || line.trimStart().startsWith("#")) {
            return;
        }

        const fields = line.split("\t");
        const type = fields[0].toUpperCase();

        try {
            if (type === "PROCESS" && fields.length === 6) {
                const pid = MemoryForensicsAnalyzer.integer(
                    fields[1], "PID"
                );

                const ppid = MemoryForensicsAnalyzer.integer(
                    fields[2], "PPID"
                );

                if (pid === 0 || this.processes.has(pid)) {
                    throw new Error("Invalid or duplicate PID");
                }

                this.processes.set(pid, {
                    pid,
                    ppid,
                    name: MemoryForensicsAnalyzer.text(fields[3], "name"),
                    path: MemoryForensicsAnalyzer.text(fields[4], "path"),
                    signer: MemoryForensicsAnalyzer.text(fields[5], "signer")
                });

            } else if (type === "CONNECTION" && fields.length === 5) {
                this.connections.push({
                    pid: MemoryForensicsAnalyzer.integer(fields[1], "PID"),
                    local: MemoryForensicsAnalyzer.text(fields[2], "local"),
                    remote: MemoryForensicsAnalyzer.text(fields[3], "remote"),
                    state: MemoryForensicsAnalyzer.text(
                        fields[4], "state"
                    ).toUpperCase()
                });

            } else if (type === "DLL" && fields.length === 5) {
                this.dlls.push({
                    pid: MemoryForensicsAnalyzer.integer(fields[1], "PID"),
                    name: MemoryForensicsAnalyzer.text(fields[2], "DLL name"),
                    path: MemoryForensicsAnalyzer.text(fields[3], "DLL path"),
                    signer: MemoryForensicsAnalyzer.text(fields[4], "signer")
                });

            } else if (type === "HANDLE" && fields.length === 4) {
                this.handles.push({
                    pid: MemoryForensicsAnalyzer.integer(fields[1], "PID"),
                    type: MemoryForensicsAnalyzer.text(fields[2], "type"),
                    target: MemoryForensicsAnalyzer.text(fields[3], "target")
                });

            } else if (type === "REGION" && fields.length === 6) {
                const size = MemoryForensicsAnalyzer.integer(
                    fields[3], "region size"
                );

                if (size === 0) {
                    throw new Error("Region size must be positive");
                }

                this.regions.push({
                    pid: MemoryForensicsAnalyzer.integer(fields[1], "PID"),
                    address: MemoryForensicsAnalyzer.text(
                        fields[2], "address"
                    ),
                    size,
                    protection: MemoryForensicsAnalyzer.text(
                        fields[4], "protection"
                    ).toUpperCase(),
                    type: MemoryForensicsAnalyzer.text(
                        fields[5], "region type"
                    ).toUpperCase()
                });

            } else {
                throw new Error(
                    "Unknown record type or incorrect field count"
                );
            }
        } catch (error) {
            throw new Error(`Line ${lineNumber}: ${error.message}`);
        }
    }

    validateReferences() {
        const collections = [
            this.connections,
            this.dlls,
            this.handles,
            this.regions
        ];

        for (const collection of collections) {
            for (const record of collection) {
                if (!this.processes.has(record.pid)) {
                    throw new Error(
                        `Unknown process PID: ${record.pid}`
                    );
                }
            }
        }
    }

    suspiciousPath(path) {
        const normalized = "\\" + path.toLowerCase().replaceAll("/", "\\");

        return SUSPICIOUS_PATHS.some(
            marker => normalized.includes(marker)
        );
    }

    analyze() {
        for (const [pid, process] of this.processes) {
            if (SUSPICIOUS_PROCESSES.has(process.name.toLowerCase())) {
                this.add(
                    "HIGH",
                    "PROCESS",
                    pid,
                    "Known memory-analysis or credential-dumping tool name",
                    process.name
                );
            }

            if (process.ppid !== 0 && !this.processes.has(process.ppid)) {
                this.add(
                    "MEDIUM",
                    "PROCESS",
                    pid,
                    "Parent process absent from supplied snapshot",
                    `PPID=${process.ppid}`
                );
            }
        }

        for (const dll of this.dlls) {
            const signer = dll.signer.toUpperCase();

            if (
                ["UNSIGNED", "UNKNOWN", "NONE"].includes(signer) &&
                this.suspiciousPath(dll.path)
            ) {
                this.add(
                    "HIGH",
                    "DLL",
                    dll.pid,
                    "Unverified DLL loaded from a writable-style path",
                    `${dll.name} | ${dll.path} | ${dll.signer}`
                );
            }
        }

        for (const region of this.regions) {
            if (["RWX", "WX"].includes(region.protection)) {
                this.add(
                    "HIGH",
                    "INJECTED_CODE",
                    region.pid,
                    "Memory region has simultaneous write and execute permissions",
                    `Address=${region.address}; Size=${region.size}; Protection=${region.protection}; Type=${region.type}`
                );

            } else if (
                ["RX", "X"].includes(region.protection) &&
                ["PRIVATE", "MEM_PRIVATE"].includes(region.type)
            ) {
                this.add(
                    "MEDIUM",
                    "INJECTED_CODE",
                    region.pid,
                    "Executable private memory region requires investigation",
                    `Address=${region.address}; Size=${region.size}; Protection=${region.protection}`
                );
            }
        }

        for (const handle of this.handles) {
            if (!["process", "thread"].includes(handle.type.toLowerCase())) {
                continue;
            }

            const match = /^PID:(\d+)$/i.exec(handle.target);

            if (match && Number(match[1]) !== handle.pid) {
                this.add(
                    "INFO",
                    "HANDLE",
                    handle.pid,
                    "Cross-process or cross-thread handle observed",
                    `Type=${handle.type}; Target PID=${match[1]}`
                );
            }
        }

        for (const connection of this.connections) {
            if (!["ESTABLISHED", "SYN_SENT"].includes(connection.state)) {
                continue;
            }

            this.add(
                "INFO",
                "NETWORK",
                connection.pid,
                "Active or pending network connection observed",
                `${connection.local} -> ${connection.remote}; State=${connection.state}`
            );
        }

        const severity = { HIGH: 0, MEDIUM: 1, INFO: 2 };

        this.findings.sort((a, b) =>
            severity[a.severity] - severity[b.severity] ||
            a.pid - b.pid ||
            a.category.localeCompare(b.category)
        );

        return this.findings;
    }

    report() {
        const count = severity =>
            this.findings.filter(f => f.severity === severity).length;

        return {
            summary: {
                processes: this.processes.size,
                connections: this.connections.length,
                dlls: this.dlls.length,
                handles: this.handles.length,
                memory_regions: this.regions.length,
                findings: this.findings.length,
                high: count("HIGH"),
                medium: count("MEDIUM"),
                info: count("INFO")
            },
            findings: this.findings
        };
    }
}

async function main() {
    const inputPath = process.argv[2];
    const outputPath = process.argv[3];

    if (process.argv.length > 4) {
        throw new Error("Usage: node memory_forensics.js [input.tsv] [report.json]");
    }

    const input = inputPath
        ? fs.createReadStream(inputPath, { encoding: "utf8" })
        : process.stdin;

    const analyzer = new MemoryForensicsAnalyzer();
    const reader = readline.createInterface({
        input,
        crlfDelay: Infinity
    });

    let lineNumber = 0;
    let recordCount = 0;

    for await (const line of reader) {
        lineNumber++;

        if (line.trim() && !line.trimStart().startsWith("#")) {
            recordCount++;

            if (recordCount > MAX_RECORDS) {
                throw new Error("Maximum record count exceeded");
            }
        }

        analyzer.parse(line, lineNumber);
    }

    analyzer.validateReferences();
    analyzer.analyze();

    const output = JSON.stringify(analyzer.report(), null, 2) + "\n";

    if (outputPath) {
        fs.writeFileSync(outputPath, output, {
            encoding: "utf8",
            flag: "w",
            mode: 0o600
        });
    } else {
        process.stdout.write(output);
    }
}

main().catch(error => {
    console.error(`Error: ${error.message}`);
    process.exitCode = 1;
});
