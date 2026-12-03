'use strict';

/*
 * Windows Detection and Security Monitoring
 * Event-driven Node.js implementation.
 *
 * Features:
 * - Process event analysis
 * - PowerShell command-line inspection
 * - Encoded command identification
 * - Startup persistence assessment
 * - Risk scoring and policy evaluation
 * - JSON and CSV reporting
 *
 * Runtime: Node.js 18+
 * Dependencies: Node.js standard library only
 */

const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');

const SEVERITY = Object.freeze({
    LOW: 1,
    MEDIUM: 2,
    HIGH: 3,
    CRITICAL: 4
});

const PROCESS_PATTERNS = Object.freeze([
    {
        name: 'mimikatz.exe',
        severity: 'HIGH',
        reason: 'Known credential-access utility name'
    },
    {
        name: 'procdump.exe',
        severity: 'MEDIUM',
        reason: 'Process dumping utility requires verification'
    },
    {
        name: 'psexec.exe',
        severity: 'MEDIUM',
        reason: 'Remote administration utility'
    },
    {
        name: 'mshta.exe',
        severity: 'MEDIUM',
        reason: 'HTML application execution'
    },
    {
        name: 'regsvr32.exe',
        severity: 'MEDIUM',
        reason: 'Scriptlet-capable system utility'
    },
    {
        name: 'rundll32.exe',
        severity: 'LOW',
        reason: 'System utility requiring contextual inspection'
    }
]);

const WRITABLE_PATHS = [
    '\\appdata\\local\\temp\\',
    '\\appdata\\roaming\\',
    '\\users\\public\\',
    '\\downloads\\'
];

const SUSPICIOUS_TOKENS = [
    'downloadstring',
    'invoke-expression',
    'frombase64string',
    'start-bitstransfer',
    'invoke-webrequest',
    'amsiutils',
    'virtualalloc',
    'reflection.assembly'
];

class ValidationError extends Error {
    constructor(message) {
        super(message);
        this.name = 'ValidationError';
    }
}

class DetectionEvent {
    constructor({
        category,
        severity,
        description,
        evidence,
        pid = null,
        indicators = []
    }) {
        this.id = crypto.randomUUID();
        this.timestamp = new Date().toISOString();
        this.category = category;
        this.severity = severity;
        this.description = description;
        this.evidence = String(evidence).slice(0, 2000);
        this.pid = pid;
        this.indicators = indicators;
    }
}

class InputValidator {
    static process(record) {
        if (!record || typeof record !== 'object') {
            throw new ValidationError('Process must be an object.');
        }

        if (!Number.isSafeInteger(record.pid) || record.pid <= 0) {
            throw new ValidationError('Invalid process identifier.');
        }

        if (
            typeof record.name !== 'string' ||
            record.name.trim().length === 0
        ) {
            throw new ValidationError('Process name is required.');
        }

        for (const field of ['executable', 'commandLine', 'parentName']) {
            if (
                record[field] !== undefined &&
                typeof record[field] !== 'string'
            ) {
                throw new ValidationError(`${field} must be a string.`);
            }
        }

        if ((record.commandLine || '').length > 32768) {
            throw new ValidationError('Command line is too long.');
        }

        return Object.freeze({
            pid: record.pid,
            name: record.name.trim(),
            executable: record.executable || '',
            commandLine: record.commandLine || '',
            parentName: record.parentName || ''
        });
    }

    static persistence(record) {
        if (
            !record ||
            typeof record.category !== 'string' ||
            typeof record.name !== 'string' ||
            typeof record.location !== 'string'
        ) {
            throw new ValidationError(
                'Persistence record requires category, name and location.'
            );
        }

        if ((record.command || '').length > 32768) {
            throw new ValidationError('Persistence command is too long.');
        }

        return Object.freeze({
            category: record.category.toLowerCase(),
            name: record.name,
            location: record.location,
            command: record.command || '',
            writableByUser: Boolean(record.writableByUser)
        });
    }
}

class PowerShellDetector {
    static decode(encoded) {
        try {
            const normalized = encoded
                .replace(/-/g, '+')
                .replace(/_/g, '/');

            if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
                return null;
            }

            const buffer = Buffer.from(normalized, 'base64');

            if (buffer.length === 0 || buffer.length % 2 !== 0) {
                return null;
            }

            return buffer.toString('utf16le');
        } catch {
            return null;
        }
    }

    static analyze(processRecord) {
        const name = processRecord.name.toLowerCase();
        const command = processRecord.commandLine;
        const lower = command.toLowerCase();

        if (!name.includes('powershell') && !name.includes('pwsh')) {
            return [];
        }

        const events = [];

        const encodedMatch = command.match(
            /(?:^|\s)-(?:encodedcommand|enc|ec|e)(?:\s+)(?:"([^"]+)"|'([^']+)'|(\S+))/i
        );

        if (encodedMatch) {
            const encoded = encodedMatch[1] ||
                encodedMatch[2] ||
                encodedMatch[3];

            const decoded = this.decode(encoded);
            const indicators = ['Encoded PowerShell argument'];

            if (decoded !== null) {
                indicators.push('Successfully decoded UTF-16LE payload');

                for (const token of SUSPICIOUS_TOKENS) {
                    if (decoded.toLowerCase().includes(token)) {
                        indicators.push(`Suspicious token: ${token}`);
                    }
                }
            }

            events.push(new DetectionEvent({
                category: 'ENCODED_POWERSHELL',
                severity: decoded === null ? 'MEDIUM' : 'HIGH',
                description: 'PowerShell encoded command detected.',
                evidence: command,
                pid: processRecord.pid,
                indicators
            }));
        }

        const suspiciousFlags = [
            '-windowstyle hidden',
            '-w hidden',
            '-executionpolicy bypass',
            '-ep bypass',
            '-noprofile',
            '-noninteractive'
        ].filter(flag => lower.includes(flag));

        if (suspiciousFlags.length > 0) {
            events.push(new DetectionEvent({
                category: 'SUSPICIOUS_ARGUMENT',
                severity: 'MEDIUM',
                description: 'PowerShell uses unusual execution arguments.',
                evidence: command,
                pid: processRecord.pid,
                indicators: suspiciousFlags
            }));
        }

        const tokens = SUSPICIOUS_TOKENS.filter(
            token => lower.includes(token)
        );

        if (tokens.length > 0) {
            events.push(new DetectionEvent({
                category: 'SUSPICIOUS_POWERSHELL_CONTENT',
                severity: 'HIGH',
                description: 'PowerShell command contains suspicious content.',
                evidence: command,
                pid: processRecord.pid,
                indicators: tokens
            }));
        }

        return events;
    }
}

class ProcessDetector {
    static analyze(processRecord) {
        const events = [];
        const name = processRecord.name.toLowerCase();
        const executable = processRecord.executable.toLowerCase();
        const parent = processRecord.parentName.toLowerCase();

        for (const pattern of PROCESS_PATTERNS) {
            if (pattern.name === name) {
                events.push(new DetectionEvent({
                    category: 'SUSPICIOUS_PROCESS',
                    severity: pattern.severity,
                    description: pattern.reason,
                    evidence: processRecord.executable,
                    pid: processRecord.pid,
                    indicators: [pattern.name]
                }));
            }
        }

        const writable = WRITABLE_PATHS.filter(
            location => executable.includes(location)
        );

        if (writable.length > 0) {
            events.push(new DetectionEvent({
                category: 'USER_WRITABLE_EXECUTION',
                severity: 'HIGH',
                description: 'Process executes from a writable location.',
                evidence: processRecord.executable,
                pid: processRecord.pid,
                indicators: writable
            }));
        }

        const officeParents = [
            'winword.exe',
            'excel.exe',
            'outlook.exe',
            'powerpnt.exe'
        ];

        if (officeParents.includes(parent)) {
            events.push(new DetectionEvent({
                category: 'OFFICE_CHILD_PROCESS',
                severity: 'HIGH',
                description: 'Office application launched a child process.',
                evidence: `${parent} -> ${name}`,
                pid: processRecord.pid,
                indicators: ['Office process ancestry']
            }));
        }

        return events;
    }
}

class PersistenceDetector {
    static analyze(record) {
        const categories = new Set([
            'run_key',
            'runonce_key',
            'scheduled_task',
            'startup_folder',
            'service',
            'wmi_subscription',
            'winlogon',
            'appinit_dll'
        ]);

        const indicators = [];
        const command = record.command.toLowerCase();

        if (categories.has(record.category)) {
            indicators.push(`Persistence type: ${record.category}`);
        }

        if (record.writableByUser) {
            indicators.push('User-writable persistence location');
        }

        if (
            WRITABLE_PATHS.some(location => command.includes(location))
        ) {
            indicators.push('Persistence references writable directory');
        }

        for (const token of SUSPICIOUS_TOKENS) {
            if (command.includes(token)) {
                indicators.push(`Suspicious command token: ${token}`);
            }
        }

        if (indicators.length === 0) {
            return [];
        }

        return [
            new DetectionEvent({
                category: 'PERSISTENCE',
                severity: record.writableByUser ||
                    indicators.some(item => item.includes('Suspicious'))
                    ? 'HIGH'
                    : 'MEDIUM',
                description: 'Potential startup persistence requires review.',
                evidence: `${record.name} at ${record.location}`,
                indicators
            })
        ];
    }
}

class DetectionEngine extends EventEmitter {
    constructor() {
        super();
        this.processes = new Map();
        this.persistence = new Map();
        this.events = [];
        this.processing = false;
    }

    submitProcess(record) {
        const processRecord = InputValidator.process(record);

        this.processes.set(processRecord.pid, processRecord);
        this.emit('process', processRecord);
    }

    submitPersistence(record) {
        const persistenceRecord = InputValidator.persistence(record);

        this.persistence.set(
            `${persistenceRecord.category}:${persistenceRecord.name}`,
            persistenceRecord
        );

        this.emit('persistence', persistenceRecord);
    }

    async analyze() {
        if (this.processing) {
            throw new Error('An analysis operation is already running.');
        }

        this.processing = true;
        this.events = [];

        try {
            for (const record of this.processes.values()) {
                const findings = [
                    ...ProcessDetector.analyze(record),
                    ...PowerShellDetector.analyze(record)
                ];

                this.events.push(...findings);

                for (const event of findings) {
                    this.emit('detection', event);
                }
            }

            for (const record of this.persistence.values()) {
                const findings = PersistenceDetector.analyze(record);
                this.events.push(...findings);

                for (const event of findings) {
                    this.emit('detection', event);
                }
            }

            return this.createReport();
        } finally {
            this.processing = false;
        }
    }

    createReport() {
        const statistics = Object.fromEntries(
            Object.keys(SEVERITY).map(level => [
                level,
                this.events.filter(
                    event => event.severity === level
                ).length
            ])
        );

        return {
            schemaVersion: '1.0',
            generatedAt: new Date().toISOString(),
            hostname: os.hostname(),
            totalProcesses: this.processes.size,
            totalPersistenceRecords: this.persistence.size,
            totalDetections: this.events.length,
            statistics,
            detections: [...this.events]
        };
    }
}

class ReportExporter {
    static async writeJSON(report, destination) {
        const directory = path.dirname(destination);
        await fs.mkdir(directory, { recursive: true });

        const temporary = `${destination}.${crypto.randomUUID()}.tmp`;

        try {
            await fs.writeFile(
                temporary,
                JSON.stringify(report, null, 2),
                { encoding: 'utf8', flag: 'wx', mode: 0o600 }
            );

            await fs.rename(temporary, destination);
        } catch (error) {
            await fs.rm(temporary, { force: true }).catch(() => {});
            throw error;
        }
    }

    static async writeCSV(events, destination) {
        const escape = value =>
            `"${String(value ?? '').replace(/"/g, '""')}"`;

        const headers = [
            'timestamp',
            'category',
            'severity',
            'pid',
            'description',
            'evidence',
            'indicators'
        ];

        const lines = [headers.join(',')];

        for (const event of events) {
            lines.push([
                event.timestamp,
                event.category,
                event.severity,
                event.pid,
                event.description,
                event.evidence,
                event.indicators.join('; ')
            ].map(escape).join(','));
        }

        await fs.writeFile(
            destination,
            lines.join('\n') + '\n',
            { encoding: 'utf8', mode: 0o600 }
        );
    }
}

function sampleData() {
    const encoded = Buffer.from(
        'Invoke-Expression',
        'utf16le'
    ).toString('base64');

    return {
        processes: [
            {
                pid: 100,
                name: 'explorer.exe',
                executable: 'C:\\Windows\\explorer.exe',
                commandLine: 'explorer.exe',
                parentName: 'winlogon.exe'
            },
            {
                pid: 200,
                name: 'powershell.exe',
                executable: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
                commandLine: `powershell.exe -NoProfile -EncodedCommand ${encoded}`,
                parentName: 'winword.exe'
            },
            {
                pid: 300,
                name: 'unknown.exe',
                executable: 'C:\\Users\\Public\\unknown.exe',
                commandLine: 'unknown.exe --background',
                parentName: 'explorer.exe'
            }
        ],
        persistence: [
            {
                category: 'run_key',
                name: 'Updater',
                location: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
                command: 'C:\\Users\\Public\\updater.exe',
                writableByUser: true
            },
            {
                category: 'scheduled_task',
                name: 'SystemMaintenance',
                location: '\\Microsoft\\Windows\\SystemMaintenance',
                command: 'maintenance.exe',
                writableByUser: false
            }
        ]
    };
}

async function loadSnapshot(filePath) {
    const stats = await fs.stat(filePath);

    if (stats.size > 10 * 1024 * 1024) {
        throw new Error('Snapshot exceeds the 10 MB limit.');
    }

    const content = await fs.readFile(filePath, 'utf8');
    const parsed = JSON.parse(content);

    if (
        !parsed ||
        !Array.isArray(parsed.processes) ||
        !Array.isArray(parsed.persistence)
    ) {
        throw new ValidationError(
            'Snapshot must contain processes and persistence arrays.'
        );
    }

    return parsed;
}

async function runSelfTests() {
    const encoded = Buffer.from(
        'Write-Output test',
        'utf16le'
    ).toString('base64');

    if (PowerShellDetector.decode(encoded) !== 'Write-Output test') {
        throw new Error('PowerShell decoding test failed.');
    }

    if (PowerShellDetector.decode('invalid@@') !== null) {
        throw new Error('Invalid encoding test failed.');
    }

    const engine = new DetectionEngine();

    let observed = 0;
    engine.on('detection', () => observed++);

    const sample = sampleData();

    for (const processRecord of sample.processes) {
        engine.submitProcess(processRecord);
    }

    for (const record of sample.persistence) {
        engine.submitPersistence(record);
    }

    const report = await engine.analyze();

    if (report.totalDetections === 0 || observed === 0) {
        throw new Error('Detection event test failed.');
    }

    try {
        engine.submitProcess({
            pid: -1,
            name: 'invalid.exe'
        });
        throw new Error('Invalid process was accepted.');
    } catch (error) {
        if (!(error instanceof ValidationError)) {
            throw error;
        }
    }

    process.stdout.write('All JavaScript tests passed.\n');
}

async function main() {
    const args = process.argv.slice(2);
    const testMode = args.includes('--test');
    const sampleMode = args.includes('--sample');

    if (testMode) {
        await runSelfTests();
        return;
    }

    const inputIndex = args.indexOf('--input');
    const outputIndex = args.indexOf('--output');
    const csvIndex = args.indexOf('--csv');

    let data;

    if (sampleMode) {
        data = sampleData();
    } else if (inputIndex >= 0 && args[inputIndex + 1]) {
        data = await loadSnapshot(args[inputIndex + 1]);
    } else {
        throw new Error('Specify --sample or --input snapshot.json.');
    }

    const engine = new DetectionEngine();

    engine.on('detection', event => {
        process.stderr.write(
            `[${event.severity}] ${event.category}: ${event.description}\n`
        );
    });

    for (const record of data.processes) {
        engine.submitProcess(record);
    }

    for (const record of data.persistence) {
        engine.submitPersistence(record);
    }

    const report = await engine.analyze();

    const output = outputIndex >= 0
        ? args[outputIndex + 1]
        : 'windows_detection_report.json';

    await ReportExporter.writeJSON(report, output);

    if (csvIndex >= 0 && args[csvIndex + 1]) {
        await ReportExporter.writeCSV(
            report.detections,
            args[csvIndex + 1]
        );
    }

    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
}

main().catch(error => {
    process.stderr.write(`ERROR: ${error.message}\n`);
    process.exitCode = 1;
});
