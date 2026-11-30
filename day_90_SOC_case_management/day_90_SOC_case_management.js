'use strict';

/**
 * SOC Case Management Engine
 * Runtime: Node.js 18+
 *
 * Event-driven implementation of:
 * - Security incident tickets
 * - Evidence integrity and custody
 * - Analyst notes
 * - Incident timelines
 * - Escalation
 * - SLA monitoring
 * - Stakeholder communication
 * - Role-based authorization
 * - Concurrent update protection
 */

const crypto = require('node:crypto');
const fs = require('node:fs/promises');

const Severity = Object.freeze({
    CRITICAL: 'critical',
    HIGH: 'high',
    MEDIUM: 'medium',
    LOW: 'low'
});

const Status = Object.freeze({
    NEW: 'new',
    TRIAGED: 'triaged',
    INVESTIGATING: 'investigating',
    CONTAINED: 'contained',
    ERADICATED: 'eradicated',
    RECOVERED: 'recovered',
    RESOLVED: 'resolved',
    CLOSED: 'closed',
    REOPENED: 'reopened'
});

const Role = Object.freeze({
    ANALYST: 'analyst',
    SENIOR: 'senior_analyst',
    MANAGER: 'incident_manager',
    ADMIN: 'admin',
    AUDITOR: 'auditor'
});

const EvidenceType = Object.freeze({
    LOG: 'log',
    PCAP: 'network_capture',
    MEMORY: 'memory_dump',
    DISK: 'disk_image',
    SCREENSHOT: 'screenshot',
    EMAIL: 'email',
    MALWARE: 'malware_sample'
});

const Escalation = Object.freeze({
    L1: 1,
    L2: 2,
    L3: 3,
    MANAGEMENT: 4
});

const SLA_HOURS = Object.freeze({
    critical: 1,
    high: 4,
    medium: 24,
    low: 72
});

const TRANSITIONS = Object.freeze({
    new: ['triaged', 'closed'],
    triaged: ['investigating', 'closed'],
    investigating: ['contained', 'eradicated', 'resolved'],
    contained: ['investigating', 'eradicated'],
    eradicated: ['recovered'],
    recovered: ['resolved'],
    resolved: ['closed', 'reopened'],
    closed: ['reopened'],
    reopened: ['triaged', 'investigating']
});

class SOCError extends Error {
    constructor(message, code = 'SOC_ERROR') {
        super(message);
        this.name = this.constructor.name;
        this.code = code;
    }
}

class AuthorizationError extends SOCError {}
class ValidationError extends SOCError {}
class NotFoundError extends SOCError {}
class ConflictError extends SOCError {}
class IntegrityError extends SOCError {}

function id(prefix) {
    return `${prefix}-${crypto.randomUUID()}`;
}

function now() {
    return new Date();
}

function validateText(value, field) {
    if (typeof value !== 'string' || !value.trim()) {
        throw new ValidationError(`${field} is required`);
    }
    return value.trim();
}

function clone(value) {
    return structuredClone(value);
}

class EventBus {
    #listeners = new Map();

    on(event, listener) {
        if (!this.#listeners.has(event)) {
            this.#listeners.set(event, new Set());
        }

        this.#listeners.get(event).add(listener);

        return () => this.off(event, listener);
    }

    off(event, listener) {
        this.#listeners.get(event)?.delete(listener);
    }

    async emit(event, payload) {
        const listeners = [
            ...(this.#listeners.get(event) || [])
        ];

        // Await subscribers so failures are visible to the caller.
        for (const listener of listeners) {
            await listener(clone(payload));
        }
    }
}

class SOCRepository {
    #cases = new Map();
    #users = new Map();

    addUser(user) {
        if (this.#users.has(user.id)) {
            throw new ConflictError('User already exists');
        }

        if (!Object.values(Role).includes(user.role)) {
            throw new ValidationError('Invalid role');
        }

        this.#users.set(user.id, Object.freeze({ ...user }));
    }

    getUser(userId) {
        const user = this.#users.get(userId);

        if (!user) {
            throw new AuthorizationError('Unknown user');
        }

        return user;
    }

    saveCase(caseRecord, expectedVersion = null) {
        const existing = this.#cases.get(caseRecord.id);

        if (existing && expectedVersion !== null) {
            if (existing.version !== expectedVersion) {
                throw new ConflictError(
                    'Concurrent modification detected'
                );
            }
        }

        if (!existing && expectedVersion !== null) {
            throw new ConflictError('Case does not exist');
        }

        this.#cases.set(caseRecord.id, clone(caseRecord));
    }

    getCase(caseId) {
        const record = this.#cases.get(caseId);

        if (!record) {
            throw new NotFoundError(`Case ${caseId} not found`);
        }

        return clone(record);
    }

    listCases(filters = {}) {
        return [...this.#cases.values()]
            .filter(record =>
                !filters.severity ||
                record.severity === filters.severity
            )
            .filter(record =>
                !filters.status ||
                record.status === filters.status
            )
            .filter(record =>
                !filters.assignedTo ||
                record.assignedTo === filters.assignedTo
            )
            .map(clone);
    }
}

class SOCService {
    constructor(repository, eventBus) {
        this.repository = repository;
        this.events = eventBus;
    }

    authorize(actorId, allowedRoles) {
        const actor = this.repository.getUser(actorId);

        if (!allowedRoles.includes(actor.role)) {
            throw new AuthorizationError(
                `Role ${actor.role} cannot perform this operation`
            );
        }

        return actor;
    }

    async mutate(caseId, actorId, eventType, operation) {
        const actor = this.authorize(actorId, [
            Role.ANALYST,
            Role.SENIOR,
            Role.MANAGER,
            Role.ADMIN
        ]);

        const record = this.repository.getCase(caseId);
        const originalVersion = record.version;

        operation(record, actor);

        record.version++;
        record.updatedAt = now().toISOString();

        // Persist before notifying external event subscribers.
        this.repository.saveCase(record, originalVersion);

        await this.events.emit(eventType, {
            caseId,
            actorId,
            version: record.version,
            timestamp: record.updatedAt
        });

        return record;
    }

    async createCase(actorId, input) {
        const actor = this.authorize(actorId, [
            Role.ANALYST,
            Role.SENIOR,
            Role.MANAGER,
            Role.ADMIN
        ]);

        const title = validateText(input.title, 'Title');
        const description = validateText(
            input.description,
            'Description'
        );

        if (!Object.hasOwn(SLA_HOURS, input.severity)) {
            throw new ValidationError('Invalid severity');
        }

        const source = validateText(input.source, 'Source');
        const assets = input.affectedAssets || [];

        if (!Array.isArray(assets) ||
            assets.some(asset => typeof asset !== 'string' || !asset.trim()) ||
            new Set(assets).size !== assets.length) {
            throw new ValidationError('Invalid affected assets');
        }

        const createdAt = now();

        const record = {
            id: id('SOC'),
            title,
            description,
            severity: input.severity,
            status: Status.NEW,
            source,
            createdBy: actor.id,
            assignedTo: actor.id,
            createdAt: createdAt.toISOString(),
            updatedAt: createdAt.toISOString(),
            slaDeadline: new Date(
                createdAt.getTime() +
                SLA_HOURS[input.severity] * 3600000
            ).toISOString(),
            affectedAssets: [...assets],
            tags: [...new Set(input.tags || [])],
            escalationLevel: Escalation.L1,
            version: 1,
            evidence: [],
            notes: [],
            communications: [],
            timeline: [],
            escalations: []
        };

        record.timeline.push({
            id: id('EVT'),
            type: 'CASE_CREATED',
            actorId,
            timestamp: createdAt.toISOString(),
            description: 'Security case created'
        });

        this.repository.saveCase(record);

        await this.events.emit('case.created', {
            caseId: record.id,
            severity: record.severity,
            actorId
        });

        return record;
    }

    async transition(caseId, actorId, targetStatus) {
        return this.mutate(
            caseId,
            actorId,
            'case.status.changed',
            record => {
                if (!Object.hasOwn(TRANSITIONS, targetStatus) ||
                    !TRANSITIONS[record.status].includes(targetStatus)) {
                    throw new ValidationError(
                        `Invalid transition: ${record.status} -> ${targetStatus}`
                    );
                }

                if (targetStatus === Status.REOPENED) {
                    this.authorize(actorId, [
                        Role.SENIOR,
                        Role.MANAGER,
                        Role.ADMIN
                    ]);
                }

                const previous = record.status;
                record.status = targetStatus;

                this.addTimeline(record, {
                    type: 'STATUS_CHANGED',
                    description: `${previous} -> ${targetStatus}`,
                    actorId
                });
            }
        );
    }

    addTimeline(record, event) {
        record.timeline.push({
            id: id('EVT'),
            type: event.type,
            description: event.description,
            actorId: event.actorId,
            timestamp: now().toISOString(),
            metadata: event.metadata || {}
        });
    }

    async assign(caseId, actorId, assigneeId) {
        this.authorize(actorId, [
            Role.SENIOR,
            Role.MANAGER,
            Role.ADMIN
        ]);

        const assignee = this.repository.getUser(assigneeId);

        if (assignee.role === Role.AUDITOR) {
            throw new AuthorizationError('Auditors cannot own cases');
        }

        return this.mutate(
            caseId,
            actorId,
            'case.assigned',
            record => {
                const previous = record.assignedTo;
                record.assignedTo = assigneeId;

                this.addTimeline(record, {
                    type: 'ASSIGNED',
                    description: `${previous} -> ${assigneeId}`,
                    actorId
                });
            }
        );
    }

    async addNote(caseId, actorId, content, classification = 'internal') {
        validateText(content, 'Note');

        if (!['internal', 'restricted'].includes(classification)) {
            throw new ValidationError('Invalid classification');
        }

        let createdNote;

        await this.mutate(
            caseId,
            actorId,
            'case.note.added',
            record => {
                createdNote = {
                    id: id('NOTE'),
                    authorId: actorId,
                    content: content.trim(),
                    classification,
                    createdAt: now().toISOString()
                };

                record.notes.push(createdNote);

                this.addTimeline(record, {
                    type: 'NOTE_ADDED',
                    description: `Note added (${classification})`,
                    actorId,
                    metadata: { noteId: createdNote.id }
                });
            }
        );

        return createdNote;
    }

    async addEvidence(
        caseId,
        actorId,
        filename,
        data,
        evidenceType,
        storageReference
    ) {
        this.authorize(actorId, [
            Role.ANALYST,
            Role.SENIOR,
            Role.MANAGER,
            Role.ADMIN
        ]);

        validateText(filename, 'Filename');
        validateText(storageReference, 'Storage reference');

        if (!Object.values(EvidenceType).includes(evidenceType)) {
            throw new ValidationError('Unsupported evidence type');
        }

        if (!Buffer.isBuffer(data) || data.length === 0) {
            throw new ValidationError('Evidence must be a non-empty Buffer');
        }

        if (data.length > 50 * 1024 * 1024) {
            throw new ValidationError('Evidence exceeds 50 MB limit');
        }

        if (!storageReference.startsWith('evidence://')) {
            throw new ValidationError('Uncontrolled storage reference');
        }

        const digest = crypto
            .createHash('sha256')
            .update(data)
            .digest('hex');

        let result;

        await this.mutate(
            caseId,
            actorId,
            'case.evidence.added',
            record => {
                result = {
                    id: id('EVD'),
                    filename: filename.split(/[\\/]/).pop(),
                    type: evidenceType,
                    sha256: digest,
                    collectedBy: actorId,
                    collectedAt: now().toISOString(),
                    storageReference,
                    custody: [{
                        action: 'COLLECTED',
                        actorId,
                        timestamp: now().toISOString(),
                        sha256: digest
                    }]
                };

                record.evidence.push(result);

                this.addTimeline(record, {
                    type: 'EVIDENCE_ADDED',
                    description: `Evidence collected: ${result.filename}`,
                    actorId,
                    metadata: {
                        evidenceId: result.id,
                        sha256: digest
                    }
                });
            }
        );

        return result;
    }

    verifyEvidence(evidence, data) {
        const actual = crypto
            .createHash('sha256')
            .update(data)
            .digest('hex');

        const valid = crypto.timingSafeEqual(
            Buffer.from(actual, 'hex'),
            Buffer.from(evidence.sha256, 'hex')
        );

        if (!valid) {
            throw new IntegrityError('Evidence integrity verification failed');
        }

        return true;
    }

    async transferEvidence(
        caseId,
        evidenceId,
        actorId,
        recipientId
    ) {
        this.authorize(actorId, [
            Role.SENIOR,
            Role.MANAGER,
            Role.ADMIN
        ]);

        this.repository.getUser(recipientId);

        return this.mutate(
            caseId,
            actorId,
            'case.evidence.transferred',
            record => {
                const evidence = record.evidence.find(
                    item => item.id === evidenceId
                );

                if (!evidence) {
                    throw new NotFoundError('Evidence not found');
                }

                evidence.custody.push({
                    action: 'TRANSFERRED',
                    actorId,
                    recipientId,
                    timestamp: now().toISOString(),
                    sha256: evidence.sha256
                });

                this.addTimeline(record, {
                    type: 'EVIDENCE_TRANSFERRED',
                    description: `Evidence transferred to ${recipientId}`,
                    actorId
                });
            }
        );
    }

    async escalate(
        caseId,
        actorId,
        targetLevel,
        reason,
        assigneeId
    ) {
        this.authorize(actorId, [
            Role.SENIOR,
            Role.MANAGER,
            Role.ADMIN
        ]);

        validateText(reason, 'Escalation reason');

        if (!Object.hasOwn(Escalation, targetLevel)) {
            throw new ValidationError('Invalid escalation level');
        }

        const assignee = this.repository.getUser(assigneeId);

        if (assignee.role === Role.AUDITOR) {
            throw new AuthorizationError('Auditor cannot own escalation');
        }

        return this.mutate(
            caseId,
            actorId,
            'case.escalated',
            record => {
                const previous = record.escalationLevel;
                const next = Escalation[targetLevel];

                if (next <= previous) {
                    throw new ValidationError(
                        'Escalation level must increase'
                    );
                }

                record.escalationLevel = next;
                record.assignedTo = assigneeId;

                record.escalations.push({
                    id: id('ESC'),
                    previousLevel: previous,
                    newLevel: next,
                    reason: reason.trim(),
                    assignedTo: assigneeId,
                    escalatedAt: now().toISOString()
                });

                this.addTimeline(record, {
                    type: 'ESCALATED',
                    description: `Level ${previous} -> ${next}: ${reason}`,
                    actorId
                });
            }
        );
    }

    async communicate(
        caseId,
        actorId,
        recipient,
        channel,
        message
    ) {
        validateText(recipient, 'Recipient');
        validateText(message, 'Message');

        const validChannels = [
            'internal',
            'email',
            'secure_message',
            'phone'
        ];

        if (!validChannels.includes(channel)) {
            throw new ValidationError('Unsupported communication channel');
        }

        let communication;

        await this.mutate(
            caseId,
            actorId,
            'case.communication.recorded',
            record => {
                communication = {
                    id: id('COM'),
                    senderId: actorId,
                    recipient,
                    channel,
                    message: message.trim(),
                    deliveryStatus: 'recorded',
                    createdAt: now().toISOString()
                };

                record.communications.push(communication);

                this.addTimeline(record, {
                    type: 'COMMUNICATION_RECORDED',
                    description: `Communication through ${channel}`,
                    actorId
                });
            }
        );

        return communication;
    }

    evaluateSLA(record) {
        const completed = [
            Status.RESOLVED,
            Status.CLOSED
        ].includes(record.status);

        const deadline = new Date(record.slaDeadline);
        const remaining = deadline.getTime() - now().getTime();

        return {
            deadline: record.slaDeadline,
            completed,
            breached: !completed && remaining < 0,
            remainingMilliseconds: Math.max(0, remaining)
        };
    }

    report(caseId, actorId) {
        this.authorize(actorId, [
            Role.SENIOR,
            Role.MANAGER,
            Role.ADMIN,
            Role.AUDITOR
        ]);

        const record = this.repository.getCase(caseId);

        return {
            caseId: record.id,
            title: record.title,
            severity: record.severity,
            status: record.status,
            assignedTo: record.assignedTo,
            escalationLevel: record.escalationLevel,
            version: record.version,
            sla: this.evaluateSLA(record),
            counts: {
                evidence: record.evidence.length,
                notes: record.notes.length,
                communications: record.communications.length,
                timeline: record.timeline.length
            },
            timeline: record.timeline
        };
    }

    async exportReport(caseId, actorId, filename) {
        const report = this.report(caseId, actorId);
        const output = JSON.stringify(report, null, 2);
        const temporary = `${filename}.tmp`;

        try {
            await fs.writeFile(temporary, output, {
                encoding: 'utf8',
                flag: 'wx',
                mode: 0o600
            });

            await fs.rename(temporary, filename);
        } catch (error) {
            await fs.rm(temporary, { force: true });
            throw error;
        }
    }
}

async function main() {
    const repository = new SOCRepository();
    const events = new EventBus();
    const service = new SOCService(repository, events);

    const analyst = {
        id: 'U001',
        name: 'SOC Analyst',
        role: Role.ANALYST
    };

    const senior = {
        id: 'U002',
        name: 'Senior Analyst',
        role: Role.SENIOR
    };

    const auditor = {
        id: 'U003',
        name: 'Security Auditor',
        role: Role.AUDITOR
    };

    repository.addUser(analyst);
    repository.addUser(senior);
    repository.addUser(auditor);

    events.on('case.created', event => {
        console.log('[EVENT] Case created:', event.caseId);
    });

    events.on('case.escalated', event => {
        console.log('[EVENT] Case escalated:', event.caseId);
    });

    const record = await service.createCase(analyst.id, {
        title: 'Suspected credential compromise',
        description: 'Unusual administrator login and repeated authentication failures.',
        severity: Severity.HIGH,
        source: 'SIEM',
        affectedAssets: ['AD-001', 'SRV-001'],
        tags: ['identity', 'authentication']
    });

    await service.addNote(
        record.id,
        analyst.id,
        'Source IP is inconsistent with normal administrator activity.'
    );

    await service.transition(
        record.id,
        analyst.id,
        Status.TRIAGED
    );

    await service.transition(
        record.id,
        analyst.id,
        Status.INVESTIGATING
    );

    const evidence = await service.addEvidence(
        record.id,
        analyst.id,
        'authentication.log',
        Buffer.from('admin login from 192.0.2.10'),
        EvidenceType.LOG,
        'evidence://soc/authentication-001'
    );

    service.verifyEvidence(
        evidence,
        Buffer.from('admin login from 192.0.2.10')
    );

    await service.assign(
        record.id,
        senior.id,
        senior.id
    );

    await service.escalate(
        record.id,
        senior.id,
        'L2',
        'Privileged account compromise requires senior investigation.',
        senior.id
    );

    await service.transferEvidence(
        record.id,
        evidence.id,
        senior.id,
        analyst.id
    );

    await service.communicate(
        record.id,
        senior.id,
        'security-team@example.org',
        'secure_message',
        'Preserve authentication logs and review privileged access.'
    );

    const report = service.report(record.id, auditor.id);

    console.log(JSON.stringify(report, null, 2));

    try {
        await service.transition(
            record.id,
            analyst.id,
            Status.CLOSED
        );
    } catch (error) {
        console.log('[EXPECTED VALIDATION]', error.message);
    }

    try {
        service.verifyEvidence(
            evidence,
            Buffer.from('modified evidence')
        );
    } catch (error) {
        console.log('[EXPECTED INTEGRITY FAILURE]', error.message);
    }

    console.log('SOC case management demonstration completed.');
}

main().catch(error => {
    console.error('[FATAL]', error.code || error.name, error.message);
    process.exitCode = 1;
});
