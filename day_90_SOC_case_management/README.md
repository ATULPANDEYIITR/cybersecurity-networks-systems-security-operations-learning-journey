# SOC Case Management System

## 1. System Overview

This project implements a Security Operations Center (SOC) case management system across Python, JavaScript, C++17, Java 17, and PostgreSQL.

The system provides structured management of security incidents from initial detection through investigation, containment, eradication, recovery, resolution, and closure.

Its primary responsibilities are:

- Security incident ticket registration.
- Case ownership and analyst assignment.
- Severity classification and SLA monitoring.
- Digital evidence registration and integrity tracking.
- Evidence chain-of-custody documentation.
- Analyst notes and investigation records.
- Chronological incident timelines.
- Escalation and management intervention.
- Internal and external stakeholder communication.
- Role-based authorization.
- Operational reporting and case retrieval.

The implementations use a common domain model but demonstrate different engineering approaches.

## 2. SOC Case Management Concepts

### 2.1 Security Incident

A security incident is an event or collection of related events requiring investigation or response.

Examples include:

- Credential compromise.
- Ransomware activity.
- Malware execution.
- Unauthorized privilege escalation.
- Suspicious network communication.
- Data exfiltration.
- Lateral movement.
- Denial-of-service activity.
- Suspicious administrator access.

A security alert is not necessarily a confirmed incident. An alert may produce a new SOC case after initial assessment.

### 2.2 Case and Ticket

A ticket is the operational record used to track work.

A SOC case provides a broader incident-management structure containing:

| Component | Purpose |
|---|---|
| Case identity | Unique incident reference |
| Title | Short incident description |
| Description | Initial incident context |
| Severity | Operational priority |
| Status | Current investigation stage |
| Source | SIEM, EDR, NDR, user report, or other source |
| Assignment | Responsible analyst |
| Affected assets | Systems requiring investigation |
| Evidence | Collected digital artifacts |
| Notes | Analyst observations |
| Timeline | Chronological activity |
| Escalations | Increased response authority |
| Communications | Recorded stakeholder interactions |
| SLA | Response and resolution deadlines |

A ticket is therefore the primary operational record, while its associated entities preserve the investigation history.

### 2.3 Incident Severity

Severity expresses the potential impact and urgency of an incident.

The implementations use four levels.

| Severity | Response target | Example |
|---|---:|---|
| Critical | 1 hour | Active ransomware affecting critical infrastructure |
| High | 4 hours | Suspected privileged account compromise |
| Medium | 24 hours | Suspicious outbound network activity |
| Low | 72 hours | Low-impact policy violation |

The Python and JavaScript implementations use these targets as demonstration resolution deadlines. The Java implementation uses the same values. The PostgreSQL SLA policy distinguishes response targets from resolution targets.

Severity should not be confused with confidence.

- Severity estimates impact and urgency.
- Confidence estimates the reliability of the available evidence.
- Priority determines the order in which operational work should be handled.

A high-severity alert may initially have low confidence and require rapid triage.

## 3. Case Lifecycle and State Management

The system uses an explicit state machine rather than allowing arbitrary status changes.

### 3.1 Supported States

| Status | Meaning |
|---|---|
| NEW | Incident registered |
| TRIAGED | Initial assessment completed |
| INVESTIGATING | Active investigation |
| CONTAINED | Immediate spread or impact restricted |
| ERADICATED | Threat removed |
| RECOVERED | Affected services restored |
| RESOLVED | Investigation and response completed |
| CLOSED | Administrative closure |
| REOPENED | Previously resolved or closed case returned to active handling |

### 3.2 Valid State Transitions

The permitted transitions are:

    NEW
      |
      v
    TRIAGED
      |
      v
    INVESTIGATING
      |
      +------> CONTAINED
      |             |
      |             v
      |        INVESTIGATING
      |
      +------> ERADICATED
      |             |
      |             v
      |          RECOVERED
      |             |
      |             v
      +----------> RESOLVED
                     |
                     v
                   CLOSED

    RESOLVED ------> REOPENED
    CLOSED --------> REOPENED

The transition policy prevents unsupported operations such as directly closing an incident under investigation.

Reopening is restricted to senior analysts, incident managers, and administrators in the demonstration implementations.

### 3.3 State and Assignment Are Different

Case status describes the investigation stage.

Assignment identifies the person responsible for handling the case.

For example:

- A case may remain INVESTIGATING while moving from one analyst to another.
- A case may be escalated without changing its investigation status.
- A case may be CLOSED while retaining its historical assignee.

This distinction prevents operational ownership changes from being confused with investigation progress.

## 4. Evidence Management and Chain of Custody

Evidence management is essential for incident investigation, forensic examination, and subsequent audit.

### 4.1 Evidence Categories

The domain supports:

- System and application logs.
- Network packet captures.
- Memory dumps.
- Disk images.
- Screenshots.
- Email artifacts.
- Malware samples.
- Other investigation artifacts.

### 4.2 Evidence Metadata

Every registered evidence item contains:

| Field | Purpose |
|---|---|
| Evidence ID | Unique identifier |
| Case ID | Associated incident |
| Filename | Original artifact filename |
| Evidence type | Artifact category |
| SHA-256 | Integrity fingerprint |
| Storage reference | Controlled storage location |
| Collected by | Responsible collector |
| Collection timestamp | Time of collection |
| Custody history | Recorded handling operations |

### 4.3 SHA-256 Integrity Verification

SHA-256 produces a 256-bit digest, conventionally represented by 64 hexadecimal characters.

The Python implementation calculates the digest using `hashlib`.

The JavaScript implementation uses Node.js `crypto`.

The Java and C++ examples model and validate the evidence fingerprint as metadata. They do not implement the complete file hashing process.

Evidence verification follows:

    Original artifact
          |
          v
    SHA-256 calculation
          |
          v
    Digest registration
          |
          v
    Controlled evidence storage
          |
          v
    Subsequent verification
          |
          v
    Digest comparison
          |
          +---- Match: integrity check passes
          |
          +---- Mismatch: integrity failure

A matching digest indicates that the compared content produces the same hash. It does not independently establish authenticity, lawful collection, or an uninterrupted custody history.

### 4.4 Chain of Custody

Chain of custody records who collected, transferred, accessed, or verified an artifact.

A custody event contains:

- Evidence reference.
- Action.
- Responsible actor.
- Recipient where applicable.
- Timestamp.
- Integrity fingerprint.

A transfer should not silently overwrite the original collector information.

The Python and JavaScript implementations maintain custody histories within evidence objects. Java uses immutable evidence records and creates replacement records when custody changes. PostgreSQL stores custody events separately.

### 4.5 Storage Security

The implementations use controlled storage references rather than treating an arbitrary filename as a storage location.

A production deployment should also implement:

- Encryption at rest.
- Encryption in transit.
- Access-controlled object storage.
- Malware-safe evidence ingestion.
- Retention policies.
- Evidence access logging.
- Immutable or write-once storage where required.
- Backup and recovery.
- Separate storage permissions for sensitive artifacts.

A SHA-256 value alone does not provide access control or secure evidence storage.

## 5. Analyst Notes and Investigation Records

Analyst notes preserve observations, hypotheses, findings, and investigative decisions.

Examples include:

- Suspicious login patterns.
- Correlated endpoint alerts.
- Firewall observations.
- User interview findings.
- Indicators of compromise.
- Containment decisions.
- Reasons for escalation.

The system distinguishes:

| Classification | Intended use |
|---|---|
| Internal | Normal investigation documentation |
| Restricted | Sensitive investigative information |

Notes are associated with their author and creation timestamp.

The JavaScript and Python implementations append notes to case records. The Java implementation uses immutable note records. PostgreSQL prevents updates and deletions of historical notes through a database trigger.

In a production environment, corrections should be recorded as new entries with references to the original note rather than silently rewriting historical investigation records.

## 6. Incident Timeline

The incident timeline is a chronological record of important case events.

Supported event categories include:

- Case creation.
- Status transition.
- Assignment change.
- Analyst note creation.
- Evidence registration.
- Evidence transfer.
- Escalation.
- Stakeholder communication.
- Case reopening.
- Case closure.

A timeline event contains:

    Event ID
       |
       +---- Case ID
       |
       +---- Event type
       |
       +---- Description
       |
       +---- Actor
       |
       +---- Timestamp
       |
       +---- Metadata

The timeline provides an operational history of the incident.

It differs from the current case state:

- The case state describes the latest recorded position.
- The timeline describes how that position was reached.

The timeline is useful for incident reconstruction, management reporting, audit, and post-incident analysis.

## 7. Escalation Management

Escalation transfers an incident to a higher level of investigation or authority.

The implementations define four escalation levels.

| Level | Responsibility |
|---|---|
| L1 | Initial monitoring and triage |
| L2 | Senior technical investigation |
| L3 | Specialist investigation and coordinated response |
| Management | Management-level intervention and decision-making |

Escalation records preserve:

- Previous level.
- New level.
- Reason.
- Escalating user.
- New assignee.
- Escalation timestamp.

An escalation must move upward.

For example:

    L1 -> L2 -> L3 -> MANAGEMENT

A direct transition from L3 to L1 is not an escalation.

Escalation does not automatically change the incident status. A case can remain INVESTIGATING while its escalation level changes from L1 to L2.

This separation is important because investigation progress and organizational response authority represent different dimensions of incident management.

## 8. SLA Monitoring

A Service Level Agreement defines operational time targets.

The project models severity-based deadlines.

### 8.1 SLA Evaluation

The system compares the current time with the recorded deadline.

    Remaining Time = SLA Deadline - Current Time

The evaluation produces:

| Condition | SLA state |
|---|---|
| Deadline not reached | Within SLA |
| Deadline approaching | Approaching deadline |
| Deadline exceeded and case active | Breached |
| Case resolved or closed | Completed |

Completed cases are not treated as currently breached by the demonstration SLA evaluation.

### 8.2 Response and Resolution Targets

These are separate operational measures.

- Response time measures how quickly the SOC begins the required response.
- Resolution time measures how long the incident takes to reach the required completion state.

The PostgreSQL implementation stores both targets in `sla_policies`.

The demonstration applications use simplified deadline calculations. A production SLA engine should maintain separate response and resolution timestamps, business calendars, pause conditions, and severity-change rules.

## 9. Stakeholder Communication

Incident response requires communication between analysts, incident managers, infrastructure teams, application owners, management, and other stakeholders.

The system supports four channels:

| Channel | Use |
|---|---|
| Internal | Internal SOC communication |
| Email | Recorded email communication |
| Secure message | Protected messaging channel |
| Phone | Recorded telephone communication |

Each communication record includes:

- Sender.
- Recipient.
- Channel.
- Message.
- Creation timestamp.
- Delivery status.

The communication record represents documented interaction. It does not automatically send an email, make a phone call, or establish successful delivery.

A production integration should separate message creation, message delivery, delivery confirmation, retry handling, and communication audit.

Sensitive incident information should not be transmitted through unapproved channels.

## 10. Role-Based Access Control

Role-Based Access Control (RBAC) determines which users may perform particular operations.

### 10.1 Defined Roles

| Role | Responsibility |
|---|---|
| ANALYST | Initial investigation and evidence registration |
| SENIOR_ANALYST | Advanced investigation, assignment, and escalation |
| INCIDENT_MANAGER | Incident coordination and management |
| ADMIN | Administrative control |
| AUDITOR | Read-oriented reporting and examination |

### 10.2 Authorization Boundaries

The demonstration policy includes:

- Analysts can create cases and record investigation information.
- Senior analysts can assign and escalate cases.
- Incident managers can coordinate escalation and communication.
- Administrators can perform privileged operations.
- Auditors cannot own cases or perform investigative modifications.

Authorization is evaluated separately from input validation.

A valid case operation can still be rejected when the requesting user lacks permission.

The SQL implementation demonstrates a role-checking function and restricted database roles. A production application should use dedicated database identities, row-level security where appropriate, and carefully controlled execution privileges.

## 11. Python Implementation

**File:** `soc_case_management.py`

The Python implementation models SOC operations through an object-oriented workflow engine.

### Main components

| Component | Responsibility |
|---|---|
| `SOCCase` | Incident aggregate |
| `User` | User identity and role |
| `Evidence` | Evidence metadata and custody |
| `AnalystNote` | Investigation notes |
| `TimelineEvent` | Event history |
| `Escalation` | Escalation record |
| `Communication` | Stakeholder communication |
| `SOCCaseManager` | Workflow operations |

### Technical mechanisms

- Dataclasses model structured domain objects.
- Enums restrict valid domain values.
- Dictionaries provide case and user lookup.
- Sets prevent duplicate tags.
- Lists preserve event and evidence ordering.
- Exceptions distinguish authorization, validation, concurrency, and integrity failures.
- SHA-256 verifies evidence content.
- JSON exports case reports.
- UTC timestamps provide consistent time representation.

The `STATUS_TRANSITIONS` mapping implements the state machine.

The `version` field provides optimistic concurrency checking when callers supply an expected version.

The `run_tests` function exercises state transitions and evidence-integrity validation.

The implementation uses in-memory persistence. Its state is lost when the process terminates.

## 12. JavaScript Implementation

**File:** `soc_case_management.js`

The JavaScript implementation emphasizes event-driven processing and service boundaries.

### Main components

| Component | Responsibility |
|---|---|
| `SOCRepository` | In-memory persistence |
| `SOCService` | Case-management operations |
| `EventBus` | Event subscription and dispatch |
| `SOCError` | Common error structure |
| `EvidenceType` | Evidence classification |
| `TRANSITIONS` | Workflow policy |

### Event-driven processing

The `EventBus` uses a `Map` of event names and `Set` collections of listeners.

Examples include:

- `case.created`
- `case.status.changed`
- `case.assigned`
- `case.evidence.added`
- `case.escalated`
- `case.communication.recorded`

Event subscribers receive structured event information.

The event bus awaits subscribers, making processing failures visible to the caller.

### Asynchronous behavior

Service methods use asynchronous functions and Promises.

This structure allows future integration with:

- SIEM platforms.
- EDR APIs.
- Notification services.
- Ticketing platforms.
- Evidence storage.
- External communication systems.

The demonstration does not make external network requests.

### Integrity and concurrency

Node.js `crypto` calculates SHA-256 fingerprints.

`timingSafeEqual` compares fixed-length hash buffers.

The repository uses version checking to identify stale updates. Its in-memory implementation is suitable for a single-process demonstration, not distributed concurrency control.

## 13. C++17 Implementation

**File:** `soc_case_management.cpp`

The C++ implementation focuses on a typed repository governance engine and explicit operational state.

### Main components

- `SecurityCase`
- `User`
- `Evidence`
- `AnalystNote`
- `TimelineEvent`
- `Escalation`
- `Communication`
- `SOCGovernanceEngine`

### Engineering decisions

The implementation uses:

- `enum class` for strongly typed states.
- `struct` for domain records.
- `unordered_map` for user and case lookup.
- `unordered_set` for duplicate asset detection.
- `set` for unique tags.
- `vector` for ordered historical records.
- `optional` for optional search filters.
- `reference_wrapper` for efficient search results.
- Custom exception classes for operational failures.

Average hash-table lookup is approximately O(1), subject to hash distribution.

Searching cases is O(n), where n is the number of stored cases.

Timeline insertion is amortized O(1) for the vector-backed implementation.

The program deliberately avoids external dependencies.

Its evidence interface accepts a SHA-256 fingerprint as metadata. Actual artifact hashing and persistent forensic storage are responsibilities of a production evidence service.

## 14. Java 17 Implementation

**File:** `SOCCaseManagement.java`

The Java implementation presents an enterprise-oriented service architecture.

### Main architectural layers

    AuthorizationService
            |
            v
       SOCService
            |
       +----+----+
       |         |
       v         v
    Workflow   Evidence
    Policy     Service
       |         |
       +----+----+
            |
            v
       SOCRepository
            |
            v
       CaseAggregate
            |
            v
       CaseSnapshot

### Domain modeling

Java records represent immutable data structures such as:

- `User`
- `TimelineEvent`
- `Evidence`
- `AnalystNote`
- `Communication`
- `Escalation`
- `CaseSnapshot`
- `SLAAssessment`

The mutable `CaseAggregate` manages the lifecycle of an individual incident.

`CaseSnapshot` provides an immutable representation for reporting and retrieval.

### Service separation

`AuthorizationService` manages role validation.

`WorkflowPolicy` defines valid state transitions.

`EvidenceService` manages evidence metadata and custody records.

`SLAService` evaluates operational deadlines.

`SOCRepository` provides case storage and retrieval.

`SOCService` coordinates these components.

### Concurrency

The demonstration synchronizes modifications to individual case aggregates.

It also accepts an expected version for state transitions.

A production implementation should use database transactions, row-level locking or optimistic version columns, and distributed concurrency controls where required.

The in-memory repository is not a distributed persistence system.

## 15. PostgreSQL Implementation

**File:** `soc_case_management.sql`

The PostgreSQL implementation models the system as a relational database with explicit integrity constraints.

### 15.1 Relational Structure

The principal entities are:

| Table | Purpose |
|---|---|
| `users` | User identities and roles |
| `assets` | Managed security assets |
| `cases` | Main incident records |
| `case_assets` | Case-to-asset relationships |
| `case_tags` | Incident classification |
| `allowed_transitions` | Valid workflow transitions |
| `case_timeline` | Chronological event history |
| `analyst_notes` | Investigation notes |
| `evidence` | Evidence registry |
| `evidence_custody` | Evidence handling history |
| `escalations` | Escalation history |
| `communications` | Stakeholder interactions |
| `sla_policies` | SLA targets |
| `audit_log` | Database operation history |

### 15.2 Entity Relationships

    USERS
      |
      +------ CASES
                 |
                 +------ CASE_ASSETS ------ ASSETS
                 |
                 +------ CASE_TAGS
                 |
                 +------ CASE_TIMELINE
                 |
                 +------ ANALYST_NOTES
                 |
                 +------ EVIDENCE
                 |          |
                 |          +------ EVIDENCE_CUSTODY
                 |
                 +------ ESCALATIONS
                 |
                 +------ COMMUNICATIONS
                 |
                 +------ SLA_POLICIES

The case-to-asset relationship is many-to-many.

A single case can affect multiple assets, while one asset can be involved in multiple incidents.

### 15.3 Database Integrity

The schema uses:

- Primary keys for entity identification.
- Foreign keys for referential integrity.
- Unique constraints for usernames, email addresses, and asset tags.
- Check constraints for severity-related metadata and valid values.
- Enum types for controlled domain states.
- Indexes for common operational searches.

The evidence table uses a SHA-256 validation constraint.

The evidence custody table separates collection metadata from subsequent handling operations.

### 15.4 Triggers

The SQL implementation uses triggers to:

- Record case creation.
- Update modification timestamps.
- Increment case versions.
- Record status changes.
- Record assignment changes.
- Record note creation.
- Register initial evidence custody.
- Prevent historical analyst-note modification.

The status validation trigger checks the transition table before accepting a new status.

The database-level note protection provides an additional safeguard against accidental historical modification.

A database owner or privileged administrator can still alter schema-level controls. Production audit integrity requires appropriate privilege separation and external audit retention.

### 15.5 Functions and Procedures

| Database routine | Responsibility |
|---|---|
| `require_role` | Validates user authorization |
| `create_case` | Registers a new incident |
| `change_case_status` | Applies a validated transition |
| `assign_case` | Changes incident ownership |
| `escalate_case` | Records escalation |
| `record_communication` | Registers stakeholder communication |

The routines use PostgreSQL transactions and row locking where appropriate.

The `change_case_status` procedure uses an expected version to detect stale operations.

### 15.6 Views

| View | Purpose |
|---|---|
| `v_case_sla` | SLA state and remaining time |
| `v_case_dashboard` | Consolidated case information |
| `v_sla_breaches` | Cases exceeding SLA |
| `v_operational_metrics` | Severity and status aggregation |

These views support reporting without repeatedly implementing the same joins.

### 15.7 Indexing

The schema includes indexes for:

- Case status and severity.
- Analyst assignment.
- Active SLA deadlines.
- Case creation timestamps.
- Asset hostnames.
- Case-to-asset relationships.
- Evidence collection history.
- Evidence fingerprints.
- Timeline timestamps.
- Escalation history.
- Communication history.
- JSONB event metadata.

Indexes improve frequently used retrieval operations but introduce additional storage and write overhead.

Index selection should be reviewed against actual query plans and operational data volumes.

## 16. Operational Workflow

The common SOC workflow is:

    Security Alert / User Report
               |
               v
         Case Creation
               |
               v
         Initial Triage
               |
               v
         Severity Assessment
               |
               v
         Analyst Assignment
               |
               v
         Investigation
               |
        +------+------+
        |             |
        v             v
    Evidence       Analyst Notes
    Collection
        |             |
        +------+------+
               |
               v
        Timeline Updates
               |
               v
        Escalation if Needed
               |
               v
        Stakeholder Communication
               |
               v
        Containment
               |
               v
        Eradication
               |
               v
        Recovery
               |
               v
        Resolution
               |
               v
        Administrative Closure

Not every incident follows an identical sequence. The state machine allows only explicitly defined transitions, while escalation, evidence registration, assignment, and communication remain separate operations.

## 17. Important Distinctions

| Concept | What it represents |
|---|---|
| Alert | A detected security event or suspicious condition |
| Incident | A security event requiring investigation or response |
| Case | The operational record of incident handling |
| Ticket | A tracked unit of operational work |
| Evidence | An artifact supporting investigation |
| Analyst note | An investigative observation or decision |
| Timeline | Chronological history of case activities |
| Escalation | Movement to a higher response level |
| Assignment | Ownership of operational work |
| Severity | Estimated impact and urgency |
| SLA | Agreed operational time target |
| Communication | Recorded interaction with stakeholders |
| Resolution | Completion of the incident response process |
| Closure | Administrative completion of the case |

These concepts are related but should not be represented by a single status field or record.

## 18. Validation and Failure Handling

The implementations demonstrate several important failure conditions.

| Failure | Expected behavior |
|---|---|
| Missing case title | Reject case creation |
| Invalid severity | Reject invalid classification |
| Unknown user | Reject authorization |
| Auditor assignment | Reject operational ownership |
| Invalid status transition | Reject state change |
| Stale case version | Reject conflicting update |
| Missing evidence | Reject custody transfer |
| Incorrect SHA-256 | Report integrity failure |
| Invalid escalation direction | Reject escalation |
| Empty note | Reject note creation |
| Empty communication | Reject communication |
| Invalid storage reference | Reject evidence registration |

Validation should take place both at application and database levels.

Database constraints remain important because data can be inserted through more than one application or service.

## 19. Security and Production Considerations

The implementations are executable learning models, not complete production SOC platforms.

A production deployment should address the following areas.

### Identity and access

- Centralized identity management.
- Multi-factor authentication.
- Least-privilege authorization.
- Role separation.
- Privileged account monitoring.
- Session management.
- Service account restrictions.

### Evidence protection

- Encrypted artifact storage.
- Cryptographic integrity verification.
- Immutable custody records.
- Controlled evidence access.
- Evidence retention and deletion policies.
- Malware-safe artifact processing.

### Application security

- Input validation.
- Parameterized database queries.
- Secret management.
- Secure API authentication.
- Rate limiting.
- Audit logging.
- Protection against unauthorized case modification.

### Reliability

- Persistent database storage.
- Transaction management.
- Backup and disaster recovery.
- Message delivery retries.
- Idempotent event processing.
- Concurrent update protection.
- Monitoring and alerting.

### Operational scalability

An enterprise implementation may separate:

- Case management service.
- Evidence storage service.
- Identity and authorization service.
- Notification service.
- SLA monitoring service.
- SIEM and EDR integration.
- Reporting and analytics.

Large evidence files should normally be stored in dedicated object storage rather than directly in relational case tables.

## 20. Limitations of the Demonstration

| Area | Current implementation | Production requirement |
|---|---|---|
| Persistence | In-memory in Python, JavaScript, C++, and Java | Durable database |
| Evidence storage | Controlled references and metadata | Secure artifact storage |
| Cryptography | SHA-256 in Python and JavaScript | Independent verification and key management |
| Java and C++ hashing | Fingerprint metadata validation | Complete artifact hashing |
| Notifications | Communication records | Delivery integrations |
| SLA | Simplified deadline evaluation | Full response and resolution policy engine |
| Authorization | Demonstration RBAC | Central identity and access management |
| Concurrency | Local version or synchronization checks | Database-level distributed concurrency |
| Auditing | Application and database event records | Tamper-resistant centralized audit infrastructure |
| Reporting | Case-level and aggregate reports | Enterprise analytics and dashboards |

The PostgreSQL schema provides durable relational modeling, but its authorization examples require careful configuration of database ownership, execution privileges, and application identities before deployment.

The Python, JavaScript, C++, and Java implementations use in-memory repositories and should be treated as standalone domain simulations.

## 21. Execution Requirements

| File | Runtime |
|---|---|
| `soc_case_management.py` | Python 3.10+ |
| `soc_case_management.js` | Node.js 18+ |
| `soc_case_management.cpp` | C++17 compiler |
| `SOCCaseManagement.java` | Java 17 |
| `soc_case_management.sql` | PostgreSQL 15+ |

No third-party application dependencies are required for the four standalone programs.

The PostgreSQL script requires appropriate database privileges to create its schema, extension, roles, and database objects.

## 22. Learning Outcomes

The implementations demonstrate how SOC case management connects security operations with software engineering and database design.

The principal technical areas are:

- Incident lifecycle modeling.
- Finite-state workflow validation.
- Domain-driven entity design.
- Role-based access control.
- Digital evidence integrity.
- Chain-of-custody recording.
- Event-driven processing.
- Chronological audit history.
- Escalation policy implementation.
- SLA calculations.
- Immutable historical records.
- Optimistic concurrency.
- Relational database normalization.
- Database triggers and stored procedures.
- Operational reporting.
- Security-oriented error handling.

The five implementations use different technical structures while maintaining a consistent SOC domain model.
