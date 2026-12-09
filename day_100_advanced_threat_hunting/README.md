# Advanced Threat Hunting and Detection Engineering

## 1. Technical Scope

Advanced Threat Hunting is a defensive security discipline that investigates suspicious activity through endpoint, authentication, network, file-system, and infrastructure telemetry.

Traditional security monitoring often depends on known signatures or predefined alerts. Threat hunting extends this approach by examining behavioral relationships, uncommon execution patterns, changes to system configuration, and activity that deviates from established baselines.

The implementations in this project model five detection areas:

| Detection area | Primary investigation objective |
|---|---|
| Living-off-the-land activity | Identify suspicious use of legitimate native utilities |
| Persistence | Identify mechanisms that maintain execution or access |
| Authentication anomalies | Detect unusual authentication failure patterns |
| Lateral movement | Identify suspicious movement between systems |
| Rare events | Prioritize uncommon process and system activity |

The project contains four independent implementations and a relational database model. Each implementation uses the same defensive detection concepts while applying different programming and architectural techniques.

## 2. Threat Hunting Architecture

The logical processing architecture is:

    Telemetry Sources
           |
           v
    Event Collection
           |
           v
    Validation and Normalization
           |
           v
    Event Storage
           |
           v
    Detection Rules
           |
           v
    Event Correlation
           |
           v
    Finding Generation
           |
           v
    Investigation and Classification
           |
           v
    Reporting and Audit

### Telemetry sources

Relevant data sources include:

- Endpoint process creation records.
- Operating-system authentication records.
- Network connection logs.
- File-system modification records.
- Windows service configuration records.
- Scheduled task activity.
- Remote administration logs.
- Identity and privilege-management events.

The implementations use structured security events to represent normalized telemetry.

### Event normalization

Different telemetry providers represent the same activity in different formats. Normalization provides a consistent structure for analysis.

The common event attributes are:

| Attribute | Meaning |
|---|---|
| Event ID | Unique identifier |
| Timestamp | Time of occurrence |
| Host | Originating endpoint or server |
| User | Associated identity |
| Event type | Classification of activity |
| Process | Executable associated with the event |
| Parent process | Process that initiated execution |
| Command line | Available execution arguments |
| Source IP | Originating network address |
| Destination | Remote system or network destination |
| Success | Outcome of the activity |
| Privileged | Whether elevated access was involved |

Timestamps are represented with timezone information. Duplicate identifiers are rejected to protect event integrity.

## 3. Living-off-the-Land Detection

Living-off-the-land activity involves using legitimate operating-system utilities and administrative capabilities to perform operations that may also be associated with malicious behavior.

These utilities are normally present in enterprise environments. Their presence alone does not establish compromise.

Examples include:

- PowerShell.
- Windows Management Instrumentation.
- Certificate utilities.
- Script execution hosts.
- Dynamic library execution utilities.
- Remote administration utilities.
- System service-management tools.

### Detection logic

The implementations examine process names and command-line indicators.

Examples of relevant indicators include:

| Indicator | Investigation context |
|---|---|
| Encoded command argument | Possible concealed command execution |
| DownloadString | Possible remote content retrieval |
| FromBase64String | Possible encoded data handling |
| Invoke-Expression | Dynamic expression execution |
| Invoke-WebRequest | Remote resource access |
| Unexpected HTTP or HTTPS reference | Possible external communication |

The detection engine combines executable identity with command-line context.

A PowerShell execution that performs routine service administration should not automatically be classified as malicious.

The analyst should compare:

- Parent-child process relationships.
- User identity.
- Host role.
- Administrative change records.
- Execution frequency.
- Command-line arguments.
- Network destination.
- Historical activity.

The Python, JavaScript, C++17, and Java implementations assign a high-priority finding to matching combinations of executable and suspicious arguments.

## 4. Persistence Detection

Persistence refers to mechanisms that allow execution or access to continue after an initial session or system restart.

Common persistence categories include:

| Mechanism | Relevant evidence |
|---|---|
| Registry startup entries | Registry modification telemetry |
| Startup folders | File creation or modification |
| Scheduled tasks | Task registration or modification |
| Services | Service installation or configuration changes |
| System startup services | Linux service configuration |
| Login initialization | User or system startup configuration |

### Investigation requirements

A persistence-related event should be examined against:

1. The identity responsible for the modification.
2. The executable or script being registered.
3. The affected host.
4. The creation timestamp.
5. The executable's publisher or signature.
6. The associated change request.
7. The process that initiated the modification.

A scheduled task created by an authorized infrastructure-management system may be legitimate.

A similar event created by an unexpected user on a sensitive server deserves investigation.

The persistence rule uses indicators to prioritize records. It does not claim that every matching modification is malicious.

## 5. Authentication Anomalies

Authentication hunting examines the frequency, origin, timing, and outcome of access attempts.

A common detection pattern is a burst of failed authentication attempts involving the same host, account, and source address.

### Sliding-window detection

The implementations use a configurable time window.

Let:

- \(N\) represent the minimum failure threshold.
- \(W\) represent the observation window.
- \(t_i\) represent the timestamp of an authentication event.

A burst is detected when:

\[
\sum_{i \in W} \mathbf{1}(\text{failure}_i) \geq N
\]

The default demonstration configuration uses five failures within ten minutes.

The sliding-window approach is more useful than a simple daily count because it identifies concentrated activity.

The implementation groups records by:

- Host.
- Account.
- Source IP.

Events are sorted by timestamp before correlation.

For a group of \(n\) events, the sliding-window evaluation operates in \(O(n)\) time after sorting.

### Investigation considerations

A failure burst can result from:

- Password guessing.
- Misconfigured applications.
- Expired service credentials.
- Automated monitoring systems.
- Incorrect user input.
- Identity synchronization problems.

A successful authentication immediately following repeated failures may warrant a separate correlation rule.

## 6. Lateral Movement Detection

Lateral movement describes activity involving access from one system to another within an environment.

The investigation focuses on relationships between source systems, identities, processes, and destinations.

Potential evidence includes:

- Remote administration activity.
- Unexpected remote process execution.
- Administrative share access.
- Remote session creation.
- Unusual host-to-host communication.
- Privileged authentication from an unusual endpoint.

### Detection model

The implementations examine process names, command-line patterns, remote-access event types, and destination information.

The C++ implementation uses a separate lateral-movement rule to illustrate polymorphic rule evaluation.

The Java implementation uses a dedicated detection-rule interface, while Python uses independent rule classes.

### Contextual validation

Remote administration is common in enterprise infrastructure.

The analyst should compare detected activity with:

- Approved management servers.
- Administrative access schedules.
- Asset ownership.
- Identity privileges.
- Network segmentation.
- Previous source-destination relationships.
- Authorized maintenance activity.

A remote administrative process is an indicator, not proof of an attack.

## 7. Rare Event Analysis

Rare-event hunting identifies activity that occurs infrequently within an observed environment.

The central idea is that uncommon activity may deserve additional investigation, especially when it occurs on sensitive systems.

Examples include:

- An unusual executable on a domain controller.
- A rarely observed administrative utility.
- A new process relationship.
- An unexpected service.
- A process executed by a privileged account.
- A new remote destination.

### Frequency model

Let:

- \(f(p)\) represent the observed frequency of process \(p\).
- \(T\) represent the configured rarity threshold.

A process is prioritized when:

\[
f(p) \leq T
\]

The sample implementations use a configurable threshold of three observations.

This is a simple frequency-based model. It does not account for every factor that influences rarity.

Production detection should consider:

- Host-specific baselines.
- User-specific baselines.
- Time-of-day patterns.
- Asset criticality.
- Process signer information.
- Software deployment schedules.
- Historical frequency.
- Peer-group comparisons.

A process that is rare across the entire organization may be normal on a specialized server.

## 8. Detection Rules and Findings

Detection rules convert event patterns into investigation candidates.

The project uses five rule identifiers.

| Rule ID | Detection | Default severity |
|---|---|---|
| TH-001 | Living-off-the-land execution | HIGH |
| TH-002 | Persistence modification | HIGH |
| TH-003 | Authentication failure burst | MEDIUM |
| TH-004 | Potential lateral movement | HIGH |
| TH-005 | Rare process execution | MEDIUM |

Each finding includes:

- Rule identifier.
- Finding title.
- Severity.
- Supporting event identifiers.
- Affected hosts.
- Explanation.
- Confidence.
- Detection indicators.
- Creation time where supported.

### Severity and confidence

Severity represents the potential investigation priority.

Confidence represents the strength of the available evidence under the detection rule.

These values are not interchangeable.

A high-severity finding can have moderate confidence. An analyst should not interpret either value as a statistically calibrated probability of compromise.

## 9. Python Implementation

The Python implementation provides an object-oriented simulation engine.

### Main components

| Component | Responsibility |
|---|---|
| `SecurityEvent` | Immutable normalized event |
| `Severity` | Finding priority classification |
| `EventType` | Telemetry classification |
| `ThreatRule` | Common detection interface |
| `LivingOffTheLandRule` | Native utility analysis |
| `PersistenceRule` | Persistence indicator detection |
| `AuthenticationAnomalyRule` | Time-window correlation |
| `LateralMovementRule` | Remote activity analysis |
| `RareEventRule` | Process frequency analysis |
| `ThreatHuntingEngine` | Rule orchestration |
| `Finding` | Structured investigation result |

### Technical mechanisms

The implementation uses:

- Dataclasses for structured event and finding models.
- Enums for controlled classifications.
- Dictionaries for grouping and correlation.
- Sets for duplicate detection.
- List sorting for chronological processing.
- Exceptions for validation.
- JSON Lines input for telemetry ingestion.
- JSON report output.
- Logging for detection-rule failures.
- Assertions for basic validation tests.

The engine isolates rule execution so that a failure in one rule does not automatically prevent the remaining rules from running.

### Input format

The input file uses one JSON object per line.

Each record contains the event identifier, timestamp, host, user, and event type.

Optional properties provide process, parent-process, command-line, destination, source address, success status, privilege context, and metadata.

### Execution

The script supports sample execution, external JSON Lines input, report generation, and self-tests.

The default report is written to `hunt_report.json`.

## 10. JavaScript Implementation

The JavaScript implementation uses an event-driven architecture.

### Main components

| Component | Responsibility |
|---|---|
| `SecurityEvent` | Validated event object |
| `Finding` | Structured detection result |
| `DetectionRule` | Rule abstraction |
| `HuntingEngine` | Event ingestion and orchestration |
| `EventEmitter` | Event and finding notifications |
| `loadJsonLines` | Asynchronous input processing |

### Event-driven behavior

The engine emits:

- `event` when telemetry is accepted.
- `finding` when a detection rule produces a result.
- `ruleError` when a detection rule fails.

The event-driven design allows additional consumers to subscribe to detection activity without changing the rule implementations.

### Asynchronous processing

Node.js asynchronous file operations prevent the input and output operations from requiring synchronous file access.

The rule execution interface also supports asynchronous results through promises.

The implementation writes its report through a temporary file before renaming it to the final destination.

This reduces the chance of exposing a partially written report.

### Data structures

Maps maintain event groups and frequency counters.

Sets prevent duplicate event identifiers and repeated detection indicators.

Regular expressions are used for persistence pattern evaluation.

The implementation uses the Node.js standard library without third-party packages.

## 11. C++17 Implementation

The C++17 implementation focuses on efficient event storage and polymorphic detection.

### Main components

| Component | Responsibility |
|---|---|
| `SecurityEvent` | Event structure |
| `Finding` | Detection result structure |
| `EventStore` | Validated event storage |
| `DetectionRule` | Abstract detection interface |
| `LivingOffTheLandRule` | Native utility detection |
| `PersistenceRule` | Persistence analysis |
| `AuthenticationRule` | Sliding-window detection |
| `LateralMovementRule` | Remote activity analysis |
| `RareProcessRule` | Process frequency detection |
| `GovernanceEngine` | Detection orchestration |

### Engineering decisions

The implementation uses:

- `vector` for event collections.
- `unordered_set` for duplicate identifiers.
- `unordered_map` for frequency counting.
- `map` for grouped authentication records.
- `tuple` for compound correlation keys.
- Virtual functions for rule polymorphism.
- STL sorting for chronological and severity ordering.
- Exceptions for invalid input and execution failures.

The event store maintains a separate identifier set to make duplicate checks efficient.

The authentication detector groups records before performing sliding-window evaluation.

The program does not require third-party libraries.

### Complexity

Let \(n\) be the number of events.

| Operation | Expected complexity |
|---|---|
| Event insertion | \(O(1)\) average |
| Duplicate check | \(O(1)\) average |
| Chronological sorting | \(O(n \log n)\) |
| Process frequency calculation | \(O(n)\) average |
| Authentication grouping | \(O(n)\) average |
| Sliding-window evaluation | \(O(n)\) per group |
| Report generation | \(O(n + f)\), where \(f\) is finding output size |

The program is a local analytical engine rather than a distributed telemetry platform.

## 12. Java 17 Implementation

The Java implementation emphasizes enterprise-oriented domain modeling and service separation.

### Domain model

The implementation uses Java records for immutable event and finding data.

The event model validates required fields and normalizes missing optional text attributes.

The `FindingStatus` enumeration represents investigation states:

| State | Meaning |
|---|---|
| OPEN | Finding awaits investigation |
| INVESTIGATING | An analyst is reviewing evidence |
| CONFIRMED | Evidence supports the finding |
| FALSE_POSITIVE | Investigation identifies benign activity |
| CLOSED | Investigation is completed |

### Service architecture

The architecture separates:

- Event storage.
- Detection rule interfaces.
- Individual detection policies.
- Finding generation.
- Report creation.

`Repository` provides synchronized ingestion and immutable snapshots.

`HuntingService` evaluates configured rules and orders findings by severity and confidence.

### Enterprise considerations

The design provides explicit validation, duplicate detection, immutable collections, custom rule boundaries, and controlled failure handling.

A production deployment could extend the service boundary with:

- Role-based investigation permissions.
- Case-management integration.
- Centralized event storage.
- Audit logging.
- Detection-rule versioning.
- Alert deduplication.
- Analyst assignment.
- Evidence retention policies.

These enterprise capabilities are not represented as completed integrations in the demonstration program.

## 13. PostgreSQL Data Model

The PostgreSQL implementation provides persistent relational storage for security telemetry and investigations.

### Entity relationships

    ORGANIZATIONS
         |
         +------ HOSTS
         |
         +------ USERS
         |
         +------ SECURITY_EVENTS
                     |
                     +------ FINDING_EVENTS
                                  |
                                  v
                            THREAT_FINDINGS
                                  |
                       +----------+----------+
                       |                     |
                       v                     v
                FINDING_INDICATORS    INVESTIGATION_NOTES
                       |
                       v
                STATUS HISTORY

### Table responsibilities

| Table | Purpose |
|---|---|
| `organizations` | Tenant or organization inventory |
| `hosts` | Managed systems |
| `users` | Identity inventory |
| `security_events` | Normalized telemetry |
| `detection_rules` | Detection rule definitions |
| `threat_findings` | Investigation findings |
| `finding_events` | Evidence relationships |
| `finding_indicators` | Supporting indicators |
| `investigation_notes` | Analyst observations |
| `finding_status_history` | Investigation state transitions |

### Data integrity

The database uses:

- Primary keys.
- Foreign keys.
- Unique constraints.
- Check constraints.
- Enumerated types.
- JSONB validation.
- Organization ownership validation.
- Event-to-finding relationships.
- Status history triggers.

The event ownership trigger prevents an event from associating a host or user belonging to another organization.

### Indexing

The database includes indexes for:

- Event timestamp retrieval.
- Host-specific investigations.
- Event-category filtering.
- Source IP searches.
- Process-name searches.
- JSONB metadata searches.
- Open investigation retrieval.
- Rule-specific reporting.

These indexes support common investigation queries but introduce additional write and storage costs.

### Database functions

The SQL implementation includes:

| Function | Purpose |
|---|---|
| `detect_authentication_bursts` | Identifies repeated authentication failures |
| `detect_rare_processes` | Finds uncommon process execution |
| `detect_lateral_movement` | Retrieves suspicious remote activity |
| `validate_event_ownership` | Enforces organization consistency |
| `record_finding_status` | Maintains investigation history |

The `register_finding` procedure associates findings with evidence events and indicators in a single database transaction.

## 14. Threat Hunting Workflow

A realistic investigation follows a sequence of evidence-driven decisions.

### Stage 1: Collection

Collect endpoint, identity, network, and infrastructure events.

### Stage 2: Normalization

Convert provider-specific telemetry into consistent event structures.

### Stage 3: Validation

Reject malformed timestamps, missing identifiers, unsupported event types, and duplicate event identifiers.

### Stage 4: Baseline comparison

Compare current behavior with established organizational activity.

### Stage 5: Detection

Execute rules for suspicious utility usage, persistence, authentication anomalies, lateral movement, and rare events.

### Stage 6: Correlation

Connect related events through host, user, source address, destination, and time relationships.

### Stage 7: Finding creation

Generate a finding containing its supporting evidence and detection explanation.

### Stage 8: Investigation

Review operational context, identify false positives, validate evidence, and assign an investigation status.

### Stage 9: Reporting

Produce structured findings for security operations and incident investigation.

## 15. Detection Quality and False Positives

A detection rule should identify meaningful behavior without treating every unusual event as malicious.

Common false-positive sources include:

| Detection | Possible benign explanation |
|---|---|
| Encoded PowerShell | Approved deployment automation |
| Scheduled task creation | Infrastructure maintenance |
| Repeated login failures | Expired service credentials |
| Remote administration | Authorized IT operations |
| Rare process | Specialized enterprise application |

Detection quality improves when rules incorporate asset roles, approved administrative identities, historical behavior, process signatures, and change-management records.

The sample confidence values are illustrative rule scores. They are not validated statistical probabilities.

## 16. Security and Operational Controls

A production threat-hunting system should implement controls beyond the local simulation.

### Access control

- Restrict access to sensitive telemetry.
- Apply role-based access to investigation records.
- Separate analyst and administrator permissions.
- Protect privileged identity information.

### Data protection

- Encrypt telemetry during transport.
- Encrypt retained security records.
- Restrict access to exported reports.
- Apply retention and deletion policies.
- Avoid unnecessary storage of credentials and secrets.

### Detection integrity

- Version detection rules.
- Record rule execution failures.
- Maintain evidence references.
- Preserve investigation history.
- Validate event source authenticity.
- Monitor collection gaps.

### Performance

- Partition high-volume event tables by time where appropriate.
- Use bounded event-processing windows.
- Avoid unbounded in-memory telemetry retention.
- Apply retention policies.
- Use asynchronous ingestion.
- Separate collection, detection, and reporting workloads.

### Reliability

- Handle malformed input without terminating the entire pipeline.
- Monitor ingestion delays.
- Record failed rule executions.
- Use transactional database operations.
- Validate report generation.
- Maintain backup and recovery procedures.

## 17. Limitations

The implementations are defensive educational detection engines using structured sample telemetry.

They do not provide:

- Live endpoint monitoring.
- Direct operating-system telemetry collection.
- Real-time network packet inspection.
- Automated incident containment.
- Malware execution or reverse engineering.
- Complete attack-chain reconstruction.
- A calibrated anomaly-detection model.
- Production-scale distributed event streaming.
- Full identity-provider integration.
- A complete security information and event management platform.

The detection patterns are intentionally conservative examples. They require environmental baselines and analyst validation before operational deployment.

## 18. Execution and Validation

The five source files are independent implementations.

| File | Runtime | Output |
|---|---|---|
| Python | Python 3.10+ | `hunt_report.json` |
| JavaScript | Node.js 18+ | `threat_hunt_report.json` |
| C++17 | C++17 compiler | `threat_hunt_report.txt` |
| Java | Java 17 | `threat_hunt_report.txt` |
| PostgreSQL | PostgreSQL 15+ | Relational telemetry and findings |

The Python script supports `--test` for validation.

The JavaScript program uses Node.js built-in modules.

The C++17 program supports `--test`.

The Java program supports `--test`.

The SQL file creates its schema, tables, indexes, functions, triggers, sample records, and reporting queries inside a transaction.

The sample data uses documentation-only IP address ranges and synthetic host and account names.

## 19. Important Terminology

| Term | Definition |
|---|---|
| Threat hunting | Proactive investigation of potentially malicious activity |
| Telemetry | Recorded observations of system or network activity |
| Living-off-the-land | Use of legitimate system utilities for potentially malicious purposes |
| Persistence | Mechanisms that maintain execution or access |
| Lateral movement | Activity involving movement between systems |
| Baseline | Representation of expected normal activity |
| Rare event | Activity with low observed frequency |
| Correlation | Connecting related observations across events |
| Detection rule | Defined logic for identifying suspicious behavior |
| False positive | An alert incorrectly classified as malicious |
| Finding | Structured detection result requiring investigation |
| Confidence | Assessment of evidence strength |
| Severity | Priority assigned to a security finding |
| Sliding window | Time-bounded method for correlating event sequences |
| Evidence | Telemetry supporting an investigation |
| Investigation status | Current state of finding analysis |

## 20. Technical Distinctions

The detection categories answer different investigative questions.

| Category | Primary question |
|---|---|
| Living-off-the-land | Is a legitimate utility being used in an unusual way? |
| Persistence | Has an unexpected mechanism been configured to maintain execution? |
| Authentication anomalies | Is access activity unusual in frequency or context? |
| Lateral movement | Is an identity or process accessing unexpected systems? |
| Rare events | Is activity uncommon relative to the observed environment? |

These categories can overlap.

For example, suspicious PowerShell execution may create a scheduled task, use a privileged account, and communicate with another system.

A mature hunting workflow correlates these observations rather than treating every alert as an independent incident.

The quality of an investigation depends on reliable telemetry, environmental context, evidence preservation, and careful interpretation of detection results.
