'use strict';

/**
 * Network Security Monitoring Engine
 *
 * Event-driven monitoring of:
 * - Network connections
 * - DNS queries
 * - HTTP metadata
 * - TLS metadata
 * - File hashes
 * - TCP protocol behavior
 *
 * Runtime: Node.js 18+
 * Dependencies: Node.js standard library only
 *
 * Run:
 *   node network_security_monitor.js
 *   node network_security_monitor.js --test
 *   node network_security_monitor.js --json
 */

const fs = require('node:fs/promises');
const crypto = require('node:crypto');
const EventEmitter = require('node:events');
const assert = require('node:assert/strict');

const Severity = Object.freeze({
    INFO: 'INFO',
    LOW: 'LOW',
    MEDIUM: 'MEDIUM',
    HIGH: 'HIGH',
    CRITICAL: 'CRITICAL'
});

const EventType = Object.freeze({
    CONNECTION: 'CONNECTION',
    DNS: 'DNS',
    HTTP: 'HTTP',
    TLS: 'TLS',
    FILE: 'FILE',
    PROTOCOL: 'PROTOCOL'
});

class ValidationError extends Error {
    constructor(message) {
        super(message);
        this.name = 'ValidationError';
    }
}

function validateIPv4(address) {
    const parts = address.split('.');

    if (
        parts.length !== 4 ||
        parts.some(
            part =>
                !/^(0|[1-9]\d{0,2})$/.test(part) ||
                Number(part) > 255
        )
    ) {
        throw new ValidationError(`Invalid IPv4 address: ${address}`);
    }

    return address;
}

function validateDomain(domain) {
    const normalized = domain.toLowerCase().replace(/\.$/, '');

    if (
        normalized.length > 253 ||
        !normalized.split('.').every(
            label =>
                label.length >= 1 &&
                label.length <= 63 &&
                /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
        )
    ) {
        throw new ValidationError(`Invalid DNS domain: ${domain}`);
    }

    return normalized;
}

function validateEvent(event) {
    if (!event || typeof event !== 'object') {
        throw new ValidationError('Event must be an object');
    }

    if (!event.id || typeof event.id !== 'string') {
        throw new ValidationError('Event ID is required');
    }

    validateIPv4(event.sourceIP);
    validateIPv4(event.destinationIP);

    if (!Object.values(EventType).includes(event.type)) {
        throw new ValidationError('Unsupported event type');
    }

    if (!Number.isFinite(Date.parse(event.timestamp))) {
        throw new ValidationError('Invalid event timestamp');
    }

    for (const key of ['sourcePort', 'destinationPort']) {
        if (
            !Number.isInteger(event[key]) ||
            event[key] < 0 ||
            event[key] > 65535
        ) {
            throw new ValidationError(`Invalid ${key}`);
        }
    }

    for (const key of ['bytesSent', 'bytesReceived']) {
        if (
            !Number.isSafeInteger(event[key] ?? 0) ||
            (event[key] ?? 0) < 0
        ) {
            throw new ValidationError(`Invalid ${key}`);
        }
    }

    if (
        event.metadata !== undefined &&
        (
            event.metadata === null ||
            typeof event.metadata !== 'object' ||
            Array.isArray(event.metadata)
        )
    ) {
        throw new ValidationError('Metadata must be an object');
    }
}

class ThreatIntelligence {
    constructor() {
        this.ips = new Set([
            '198.51.100.66',
            '203.0.113.99'
        ]);

        this.domains = new Set([
            'malware.example',
            'command-control.example'
        ]);

        this.hashes = new Set([
            'a'.repeat(64),
            'b'.repeat(64)
        ]);
    }

    checkIP(ip) {
        return this.ips.has(ip);
    }

    checkDomain(domain) {
        return this.domains.has(domain);
    }

    checkHash(hash) {
        return this.hashes.has(hash.toLowerCase());
    }
}

class SlidingWindow {
    constructor(windowMilliseconds) {
        if (!Number.isFinite(windowMilliseconds) || windowMilliseconds <= 0) {
            throw new ValidationError('Invalid window duration');
        }

        this.windowMilliseconds = windowMilliseconds;
        this.events = [];
        this.start = 0;
    }

    add(timestamp) {
        const time = Date.parse(timestamp);

        if (!Number.isFinite(time)) {
            throw new ValidationError('Invalid window timestamp');
        }

        this.events.push(time);

        // A queue index avoids repeated Array.shift() operations.
        while (
            this.start < this.events.length &&
            time - this.events[this.start] > this.windowMilliseconds
        ) {
            this.start++;
        }

        if (this.start > 1000 && this.start * 2 > this.events.length) {
            this.events = this.events.slice(this.start);
            this.start = 0;
        }

        return this.events.length - this.start;
    }

    get count() {
        return this.events.length - this.start;
    }
}

class NetworkSecurityMonitor extends EventEmitter {
    constructor({
        connectionThreshold = 5,
        dnsThreshold = 8,
        windowSeconds = 60
    } = {}) {
        super();

        if (connectionThreshold < 1 || dnsThreshold < 1) {
            throw new ValidationError('Thresholds must be positive');
        }

        this.connectionThreshold = connectionThreshold;
        this.dnsThreshold = dnsThreshold;
        this.windowMilliseconds = windowSeconds * 1000;

        this.intelligence = new ThreatIntelligence();

        this.seen = new Set();
        this.connectionWindows = new Map();
        this.dnsWindows = new Map();

        this.protocolCounts = new Map();
        this.destinationCounts = new Map();
        this.httpMethods = new Map();
        this.tlsVersions = new Map();

        this.alerts = [];
        this.statistics = {
            processed: 0,
            duplicates: 0,
            invalid: 0,
            alerts: 0
        };

        this.on('alert', alert => {
            this.alerts.push(alert);
            this.statistics.alerts++;
        });
    }

    increment(map, key) {
        map.set(key, (map.get(key) || 0) + 1);
    }

    getWindow(map, key) {
        if (!map.has(key)) {
            map.set(
                key,
                new SlidingWindow(this.windowMilliseconds)
            );
        }

        return map.get(key);
    }

    createAlert(event, severity, category, description, evidence = {}) {
        const alert = Object.freeze({
            id: crypto.randomUUID(),
            timestamp: new Date().toISOString(),
            severity,
            category,
            sourceIP: event.sourceIP,
            destinationIP: event.destinationIP,
            description,
            evidence: Object.freeze({ ...evidence })
        });

        this.emit('alert', alert);
        return alert;
    }

    process(event) {
        validateEvent(event);

        if (this.seen.has(event.id)) {
            this.statistics.duplicates++;
            return [];
        }

        this.seen.add(event.id);
        this.statistics.processed++;

        const initialCount = this.alerts.length;

        this.increment(this.protocolCounts, event.protocol);
        this.increment(this.destinationCounts, event.destinationIP);

        if (this.intelligence.checkIP(event.destinationIP)) {
            this.createAlert(
                event,
                Severity.CRITICAL,
                'THREAT_INTELLIGENCE_IP',
                'Destination IP matches a local suspicious indicator'
            );
        }

        switch (event.type) {
            case EventType.CONNECTION:
                this.analyzeConnection(event);
                break;
            case EventType.DNS:
                this.analyzeDNS(event);
                break;
            case EventType.HTTP:
                this.analyzeHTTP(event);
                break;
            case EventType.TLS:
                this.analyzeTLS(event);
                break;
            case EventType.FILE:
                this.analyzeFile(event);
                break;
            case EventType.PROTOCOL:
                this.analyzeProtocol(event);
                break;
            default:
                throw new ValidationError('Unhandled event type');
        }

        return this.alerts.slice(initialCount);
    }

    analyzeConnection(event) {
        const count = this.getWindow(
            this.connectionWindows,
            event.sourceIP
        ).add(event.timestamp);

        if (count >= this.connectionThreshold) {
            this.createAlert(
                event,
                Severity.MEDIUM,
                'CONNECTION_BURST',
                'High connection frequency detected',
                { connectionCount: count }
            );
        }

        if ([4444, 5555, 6667, 31337].includes(event.destinationPort)) {
            this.createAlert(
                event,
                Severity.HIGH,
                'SUSPICIOUS_PORT',
                'Connection to a monitored destination port',
                { port: event.destinationPort }
            );
        }

        if ((event.bytesSent || 0) > 10_000_000) {
            this.createAlert(
                event,
                Severity.MEDIUM,
                'HIGH_OUTBOUND_VOLUME',
                'Large outbound traffic volume',
                { bytesSent: event.bytesSent }
            );
        }
    }

    analyzeDNS(event) {
        const domain = validateDomain(event.metadata?.query || '');

        const count = this.getWindow(
            this.dnsWindows,
            event.sourceIP
        ).add(event.timestamp);

        if (this.intelligence.checkDomain(domain)) {
            this.createAlert(
                event,
                Severity.CRITICAL,
                'SUSPICIOUS_DNS',
                'DNS query matches a suspicious domain',
                { domain }
            );
        }

        if (count >= this.dnsThreshold) {
            this.createAlert(
                event,
                Severity.MEDIUM,
                'DNS_BURST',
                'High DNS query frequency',
                { queryCount: count }
            );
        }

        if (domain.length > 100 || domain.split('.')[0].length >= 45) {
            this.createAlert(
                event,
                Severity.HIGH,
                'DNS_TUNNELING_INDICATOR',
                'Unusually long DNS name requires investigation',
                { domainLength: domain.length }
            );
        }
    }

    analyzeHTTP(event) {
        const method = String(event.metadata?.method || '').toUpperCase();
        const status = Number(event.metadata?.status ?? 200);

        const allowed = new Set([
            'GET', 'POST', 'PUT', 'DELETE',
            'PATCH', 'HEAD', 'OPTIONS'
        ]);

        if (!allowed.has(method)) {
            throw new ValidationError(`Unsupported HTTP method: ${method}`);
        }

        if (!Number.isInteger(status) || status < 100 || status > 599) {
            throw new ValidationError('Invalid HTTP status');
        }

        this.increment(this.httpMethods, method);

        if (['CONNECT', 'TRACE'].includes(method)) {
            this.createAlert(
                event,
                Severity.MEDIUM,
                'HTTP_METHOD_ANOMALY',
                'HTTP method requires policy verification',
                { method }
            );
        }

        if (event.metadata?.host) {
            const host = validateDomain(event.metadata.host);

            if (this.intelligence.checkDomain(host)) {
                this.createAlert(
                    event,
                    Severity.CRITICAL,
                    'HTTP_SUSPICIOUS_HOST',
                    'HTTP host matches a local indicator',
                    { host }
                );
            }
        }

        if (status >= 500) {
            this.createAlert(
                event,
                Severity.LOW,
                'HTTP_SERVER_ERROR',
                'HTTP server returned an error',
                { status }
            );
        }
    }

    analyzeTLS(event) {
        const version = String(event.metadata?.version || 'UNKNOWN');

        this.increment(this.tlsVersions, version);

        if (
            ['SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1'].includes(version)
        ) {
            this.createAlert(
                event,
                Severity.HIGH,
                'WEAK_TLS_VERSION',
                'Deprecated TLS version observed',
                { version }
            );
        }

        if (!event.metadata?.cipher || event.metadata.cipher === 'UNKNOWN') {
            this.createAlert(
                event,
                Severity.LOW,
                'TLS_CIPHER_UNAVAILABLE',
                'Cipher metadata unavailable',
                {}
            );
        }
    }

    analyzeFile(event) {
        const hash = String(event.metadata?.sha256 || '').toLowerCase();

        if (!/^[a-f0-9]{64}$/.test(hash)) {
            throw new ValidationError('A valid SHA-256 hash is required');
        }

        if (this.intelligence.checkHash(hash)) {
            this.createAlert(
                event,
                Severity.CRITICAL,
                'MALICIOUS_FILE_HASH',
                'File hash matches a local suspicious indicator',
                { sha256: hash }
            );
        }

        const size = Number(event.metadata?.size ?? 0);

        if (!Number.isSafeInteger(size) || size < 0) {
            throw new ValidationError('Invalid file size');
        }

        if (size > 100_000_000) {
            this.createAlert(
                event,
                Severity.MEDIUM,
                'LARGE_FILE_TRANSFER',
                'Large file transfer requires investigation',
                { size }
            );
        }
    }

    analyzeProtocol(event) {
        const flags = event.metadata?.flags || [];

        if (!Array.isArray(flags) || flags.some(f => typeof f !== 'string')) {
            throw new ValidationError('TCP flags must be an array of strings');
        }

        const flagSet = new Set(flags);

        if (flagSet.has('SYN') && flagSet.has('FIN')) {
            this.createAlert(
                event,
                Severity.HIGH,
                'TCP_FLAG_ANOMALY',
                'SYN and FIN flags observed together',
                { flags: [...flagSet] }
            );
        }

        if (flagSet.has('SYN') && flagSet.has('RST')) {
            this.createAlert(
                event,
                Severity.MEDIUM,
                'TCP_RESET_ANOMALY',
                'SYN and RST flags observed together',
                { flags: [...flagSet] }
            );
        }
    }

    dashboard() {
        const severityCounts = new Map();

        for (const alert of this.alerts) {
            this.increment(severityCounts, alert.severity);
        }

        return {
            statistics: { ...this.statistics },
            protocols: Object.fromEntries(this.protocolCounts),
            destinations: Object.fromEntries(this.destinationCounts),
            httpMethods: Object.fromEntries(this.httpMethods),
            tlsVersions: Object.fromEntries(this.tlsVersions),
            severityCounts: Object.fromEntries(severityCounts),
            alerts: this.alerts
        };
    }

    async exportJSON(filename) {
        const target = require('node:path').resolve(filename);
        const temporary = `${target}.${crypto.randomUUID()}.tmp`;

        try {
            await fs.writeFile(
                temporary,
                JSON.stringify(this.dashboard(), null, 2),
                { encoding: 'utf8', flag: 'wx', mode: 0o600 }
            );

            await fs.rename(temporary, target);
        } catch (error) {
            await fs.rm(temporary, { force: true }).catch(() => {});
            throw error;
        }
    }
}

function sampleEvents() {
    const timestamp = new Date().toISOString();

    const make = (
        id, type, sourceIP, destinationIP,
        protocol, sourcePort, destinationPort, metadata = {},
        bytesSent = 500
    ) => ({
        id,
        type,
        timestamp,
        sourceIP,
        destinationIP,
        protocol,
        sourcePort,
        destinationPort,
        bytesSent,
        bytesReceived: 1000,
        metadata
    });

    const events = [
        make(
            'JS-001', EventType.CONNECTION,
            '10.0.0.10', '203.0.113.20',
            'TCP', 50001, 443
        ),
        make(
            'JS-002', EventType.DNS,
            '10.0.0.10', '10.0.0.53',
            'UDP', 53001, 53,
            { query: 'example.com' }
        ),
        make(
            'JS-003', EventType.HTTP,
            '10.0.0.10', '203.0.113.20',
            'TCP', 50002, 80,
            { method: 'GET', host: 'example.com', status: 200 }
        ),
        make(
            'JS-004', EventType.TLS,
            '10.0.0.10', '203.0.113.20',
            'TCP', 50003, 443,
            { version: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384' }
        ),
        make(
            'JS-005', EventType.FILE,
            '10.0.0.10', '203.0.113.20',
            'TCP', 50004, 443,
            { sha256: 'c'.repeat(64), size: 1024 }
        ),
        make(
            'JS-006', EventType.CONNECTION,
            '10.0.0.11', '198.51.100.66',
            'TCP', 50100, 4444
        ),
        make(
            'JS-007', EventType.DNS,
            '10.0.0.12', '10.0.0.53',
            'UDP', 53002, 53,
            { query: 'malware.example' }
        ),
        make(
            'JS-008', EventType.TLS,
            '10.0.0.13', '203.0.113.25',
            'TCP', 50101, 443,
            { version: 'TLSv1.0', cipher: 'UNKNOWN' }
        ),
        make(
            'JS-009', EventType.HTTP,
            '10.0.0.14', '203.0.113.30',
            'TCP', 50102, 80,
            { method: 'POST', host: 'example.com', status: 503 }
        ),
        make(
            'JS-010', EventType.PROTOCOL,
            '10.0.0.15', '203.0.113.40',
            'TCP', 50103, 443,
            { flags: ['SYN', 'FIN'] }
        )
    ];

    for (let index = 0; index < 5; index++) {
        events.push(
            make(
                `JS-BURST-${index}`,
                EventType.CONNECTION,
                '10.0.0.20',
                '203.0.113.50',
                'TCP',
                51000 + index,
                443
            )
        );
    }

    return events;
}

function runTests() {
    const monitor = new NetworkSecurityMonitor({
        connectionThreshold: 3,
        dnsThreshold: 3
    });

    const events = sampleEvents();

    monitor.process(events[0]);
    monitor.process(events[0]);

    assert.equal(monitor.statistics.processed, 1);
    assert.equal(monitor.statistics.duplicates, 1);

    const malicious = monitor.process(events[5]);

    assert.ok(
        malicious.some(alert => alert.severity === Severity.CRITICAL)
    );

    assert.throws(
        () => validateIPv4('999.1.1.1'),
        ValidationError
    );

    assert.throws(
        () => validateDomain('invalid domain'),
        ValidationError
    );

    assert.throws(
        () => monitor.process({
            ...events[0],
            id: 'INVALID-PORT',
            destinationPort: 99999
        }),
        ValidationError
    );

    assert.throws(
        () => monitor.process({
            ...events[4],
            id: 'INVALID-HASH',
            metadata: { sha256: 'bad' }
        }),
        ValidationError
    );

    console.log('All JavaScript tests passed.');
}

async function main() {
    if (process.argv.includes('--test')) {
        runTests();
        return;
    }

    const monitor = new NetworkSecurityMonitor();

    for (const event of sampleEvents()) {
        try {
            monitor.process(event);
        } catch (error) {
            monitor.statistics.invalid++;

            console.error(
                `Rejected ${event.id}: ${error.message}`
            );
        }
    }

    console.log(JSON.stringify(monitor.dashboard(), null, 2));

    if (process.argv.includes('--json')) {
        await monitor.exportJSON('network_security_report.json');
        console.log('JSON report exported.');
    }
}

main().catch(error => {
    console.error(`Monitoring failure: ${error.message}`);
    process.exitCode = 1;
});
