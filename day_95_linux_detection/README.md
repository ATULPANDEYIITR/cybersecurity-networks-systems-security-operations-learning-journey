# Linux Detection and Security Monitoring

## 1. System scope

This project implements a Linux security detection system that identifies suspicious system activity through four independent monitoring areas:

1. Suspicious processes and executable behavior.
2. SSH authentication anomalies.
3. Privilege modifications and unexpected privilege transitions.
4. Persistence indicators involving startup and scheduled-task configuration.

The implementations use event-driven detection, rule evaluation, time-window correlation, relational storage, and investigation workflows.

The central objective is to distinguish normal system activity from activity that requires security investigation.

A detection represents a suspicious observation, not proof that a system has been compromised.

## 2. Linux security detection architecture

The monitoring architecture separates collection, validation, detection, correlation, investigation, and reporting.

    Linux Host
        |
        +-- Process Inventory
        |
        +-- SSH Authentication Logs
        |
        +-- Privilege and Audit Events
        |
        +-- Persistence Configuration
        |
        v
    Event Validation
        |
        v
    Security Event Processing
        |
        +-- Process Detection
        |
        +-- SSH Detection
        |
        +-- Privilege Detection
        |
        +-- Persistence Detection
        |
        v
    Detection Correlation
        |
        v
    Security Alerts
        |
        v
    Investigation and Resolution
        |
        v
    Reporting and Audit Storage

Each monitoring category has its own detection logic. This separation makes it possible to modify one detection mechanism without changing the others.

## 3. Suspicious process detection

A Linux process is an executing program instance managed by the operating system.

Process inspection examines information such as:

- Process identifier (PID).
- Parent process identifier (PPID).
- Process name.
- Executable location.
- Command-line arguments.
- Real user identifier.
- Effective user identifier.
- Executable file availability.
- Execution location.

### 3.1 Suspicious process names

Certain process names are associated with known malicious activity, including unauthorized cryptocurrency mining and suspicious background execution.

The implementations include illustrative indicators such as:

| Process indicator | Detection concern |
|---|---|
| `xmrig` | Cryptocurrency mining |
| `kinsing` | Suspicious Linux malware activity |
| `kdevtmpfsi` | Cryptocurrency mining malware indicator |
| `cryptominer` | Potential unauthorized mining |
| `reverse-shell` | Potential unauthorized remote access |

A process-name match is an indicator rather than definitive evidence. Legitimate software can use unexpected names, and attackers can rename executable files.

### 3.2 Executable location

Executables running from writable directories deserve additional inspection.

Important locations include:

- `/tmp`
- `/var/tmp`
- `/dev/shm`

These directories are commonly writable by applications or users. An executable operating from one of these locations may indicate temporary malware execution, unauthorized software deployment, or a legitimate application workflow.

The Python and Java implementations represent writable-directory execution as a separate detection rule.

### 3.3 Suspicious command patterns

Command-line inspection identifies potentially dangerous execution patterns.

Examples include:

- Downloading a script and passing it directly to a shell.
- Executing programs from shared-memory directories.
- Using network utilities for unexpected command execution.
- Running suspicious binaries from temporary directories.

The implementations use bounded command strings and pattern matching to reduce unnecessary processing.

Command-line matches require contextual investigation. An administrative installation script, for example, may legitimately download and execute software.

### 3.4 Deleted executables

A Linux process can continue running after its executable file has been removed.

This behavior is possible because the running process retains references to its executable while the directory entry has been deleted.

An executable reference ending in `(deleted)` can therefore be an investigation indicator.

It is not automatically malicious. Package updates and legitimate software replacement can also produce this condition.

## 4. SSH authentication detection

SSH provides encrypted remote access to Linux systems.

Authentication monitoring examines successful and unsuccessful login attempts, account names, source addresses, authentication methods, and event timestamps.

### 4.1 Failed authentication

Repeated unsuccessful login attempts from one address can indicate password guessing or brute-force activity.

The implementations use the following illustrative policy:

| Parameter | Value |
|---|---:|
| Failed authentication threshold | 5 |
| Observation window | 10 minutes |
| Detection severity | HIGH |

The detection algorithm groups failed authentication events by source address and counts attempts within the configured time window.

Conceptually:

    Source address
        |
        v
    Authentication events
        |
        v
    Time-window filtering
        |
        v
    Failed-attempt counting
        |
        v
    Threshold evaluation
        |
        +-- Below threshold: No alert
        |
        +-- At or above threshold: Detection

This method reduces the impact of historical authentication failures on current detection decisions.

### 4.2 Successful authentication anomalies

Repeated successful sessions from one source may require investigation.

Relevant contextual information includes:

- Whether the source address is expected.
- Whether the account normally uses SSH.
- Whether authentication uses a public key or password.
- Whether the account is privileged.
- Whether the login is followed by suspicious process execution.
- Whether the login time matches expected administrative activity.

A successful authentication event is not itself evidence of an intrusion.

### 4.3 Authentication log sources

Common Linux authentication log locations include:

| Distribution family | Typical log |
|---|---|
| Ubuntu and Debian | `/var/log/auth.log` |
| RHEL and related systems | `/var/log/secure` |

Some systems primarily expose authentication records through `systemd-journald`.

The supplied implementations include parsers for common SSH authentication messages. Their sample parsers use the current observation time rather than reconstructing the original timestamp from every syslog format.

Production ingestion should parse the original timestamp, hostname, service identifier, and event metadata.

## 5. Privilege modification detection

Linux uses user identifiers and group identifiers to control access to operating-system resources.

The distinction between real and effective user identifiers is important.

| Identifier | Meaning |
|---|---|
| Real UID | Identifies the user associated with the process |
| Effective UID | Determines the identity used for many permission checks |
| Saved UID | Supports privilege transitions in certain execution models |
| GID | Identifies the process group identity |
| Effective GID | Determines the effective group identity |

A process running with a non-root real UID but an effective UID of `0` deserves particular attention.

### 5.1 Sensitive privilege operations

The detection implementations examine operations including:

- `chmod u+s`
- `chmod 4755`
- `setcap`
- `usermod -aG sudo`
- `usermod -aG wheel`
- `visudo`

These operations can modify permissions, capabilities, or administrative access.

### 5.2 Set-user-ID behavior

The set-user-ID permission bit can cause an executable to run with the effective user identity of its owner under applicable Linux execution rules.

An unexpected set-user-ID executable can provide a route to elevated privileges.

Inspection should consider:

- File ownership.
- Permission bits.
- Executable location.
- File modification time.
- File integrity.
- Package ownership.
- Whether the executable is expected to possess elevated privileges.

### 5.3 Linux capabilities

Capabilities divide traditional root privileges into smaller permission units.

Examples include:

- `CAP_NET_ADMIN`
- `CAP_NET_RAW`
- `CAP_SYS_ADMIN`
- `CAP_SETUID`
- `CAP_SETGID`

Unexpected capability assignments may indicate privilege expansion.

The detection implementation recognizes `setcap` as a sensitive operation. It does not independently enumerate every capability or establish whether an assignment is authorized.

## 6. Persistence indicators

Persistence refers to mechanisms that allow a program or configuration to remain active across reboots, login sessions, or scheduled execution events.

Linux provides several legitimate persistence mechanisms. Attackers may also misuse them to maintain unauthorized access.

### 6.1 Systemd services

Systemd manages services and other system units.

Important locations include:

- `/etc/systemd/system/`
- `/usr/lib/systemd/system/`
- `/lib/systemd/system/`

Security monitoring should examine:

- New service files.
- Modified service definitions.
- Unexpected executable paths.
- Unusual service users.
- Unexpected service dependencies.
- Unexpected enablement changes.
- Ownership and file permissions.

A service-file modification should be compared with its previous known-good version.

### 6.2 Cron jobs

Cron executes scheduled tasks.

Important locations include:

- `/etc/crontab`
- `/etc/cron.d/`
- `/etc/cron.daily/`
- `/etc/cron.hourly/`
- `/etc/cron.weekly/`
- User-specific crontabs.

Unexpected scheduled tasks can indicate unauthorized recurring execution.

The supplied implementations monitor representative system-wide cron directories.

### 6.3 Shell startup configuration

Shell initialization files can execute commands when users start interactive or login sessions.

Examples include:

- `/etc/profile`
- `/etc/bash.bashrc`
- `~/.profile`
- `~/.bashrc`
- `~/.bash_profile`

Changes to these files may affect subsequent user sessions.

### 6.4 SSH authorized keys

SSH public-key authentication uses authorized-key files to identify permitted login credentials.

Common locations include:

- `~/.ssh/authorized_keys`
- `/root/.ssh/authorized_keys`

An unexpected key addition can create persistent remote access.

The PostgreSQL model includes `SSH_AUTHORIZED_KEYS` as a persistence mechanism classification.

### 6.5 Persistence detection limitations

A directory scan identifies existing files but does not establish whether they have changed.

Reliable change detection requires historical state.

A practical monitoring design stores:

- File path.
- File owner.
- File permissions.
- File hash.
- Previous file hash.
- Observation timestamp.
- Change classification.

Comparing the current file hash against a trusted baseline helps identify content changes.

The supplied Python live inventory provides a basic directory inventory. Its persistence records do not establish modification history automatically. Historical comparison must be implemented by retaining previous observations.

## 7. Detection rules and correlation

Detection rules translate observed activity into structured security findings.

The project uses the following rule identifiers:

| Rule ID | Category | Detection |
|---|---|---|
| PROC-001 | Process | Suspicious process execution |
| PROC-002 | Process | Execution from writable directory |
| PROC-003 | Process | Deleted executable remains active |
| SSH-001 | SSH | Possible brute-force activity |
| SSH-002 | SSH | Repeated successful SSH sessions |
| PRIV-001 | Privilege | Suspicious privilege modification |
| PERSIST-001 | Persistence | Persistence configuration modification |

A detection contains:

- Rule identifier.
- Severity.
- Title.
- Description.
- Evidence.
- Observation timestamp.
- Investigation status where supported.

### 7.1 Event correlation

Individual events may appear harmless when examined independently.

A sequence of related events can reveal a more significant security concern.

For example:

    SSH authentication
          |
          v
    Successful remote login
          |
          v
    Unexpected process execution
          |
          v
    Privilege modification
          |
          v
    Startup configuration change
          |
          v
    Correlated security investigation

Correlation is stronger when events share a host, user, process lineage, source address, or sufficiently close timestamps.

The supplied implementations provide separate event detectors and basic SSH time-window correlation. They do not implement a complete process-lineage or multi-host correlation platform.

## 8. Severity and investigation workflow

Severity describes the potential importance of a detection.

| Severity | Interpretation |
|---|---|
| LOW | Informational activity |
| MEDIUM | Anomaly requiring contextual review |
| HIGH | Significant suspicious behavior |
| CRITICAL | Potentially serious privilege or security compromise |

Severity should not be confused with investigation outcome.

A critical alert may eventually be classified as a false positive, while several medium-severity observations may collectively indicate a serious incident.

### 8.1 Investigation states

The C++ and Java implementations provide an investigation state model.

    NEW
      |
      v
    INVESTIGATING
      |
      +------> CONFIRMED
      |
      +------> FALSE_POSITIVE
      |
      +------> RESOLVED

A new detection must enter investigation before it can receive a final investigation outcome.

The Java implementation records state transitions in an investigation audit trail.

The PostgreSQL implementation enforces valid state transitions using a trigger and stores changes in `investigation_audit`.

This separates automated detection from human investigation decisions.

## 9. Python implementation

**File:** `linux_security_detection.py`

The Python implementation models the monitoring system as a collection of independent detection services.

### 9.1 Architecture

| Component | Responsibility |
|---|---|
| `DetectionConfig` | Detection thresholds and indicators |
| `SecurityEvent` | Structured event representation |
| `Detection` | Detection result |
| `ProcessDetector` | Process anomaly identification |
| `SSHDetector` | Authentication correlation |
| `PrivilegeDetector` | Privilege operation inspection |
| `PersistenceDetector` | Startup configuration inspection |
| `LinuxInventory` | Linux process and file inventory |
| `DetectionEngine` | Event processing and reporting |

### 9.2 Important implementation decisions

Python dataclasses represent structured events and detections.

Enumerations prevent inconsistent category and severity values.

Regular expressions identify selected suspicious command patterns.

Dictionaries group SSH authentication events by source address.

The standard-library `pathlib` and `os` modules provide filesystem and process information.

The report writer uses a temporary file and atomic replacement to reduce the risk of partially written reports.

The live mode reads process information from `/proc` and attempts to inspect common authentication logs.

Access restrictions and disappearing processes are handled without terminating the entire inventory operation.

### 9.3 Execution

The script supports three modes:

| Mode | Function |
|---|---|
| `demo` | Runs a predefined security scenario |
| `live` | Collects selected information from a Linux host |
| `test` | Executes validation and detection assertions |

The live mode requires Linux. Running with appropriate permissions improves visibility but does not eliminate every access restriction.

The script does not automatically terminate processes, modify permissions, block addresses, or change system configurations.

## 10. JavaScript implementation

**File:** `linux_security_detection.js`

The JavaScript implementation uses Node.js event-driven architecture.

Its principal design decision is to use `EventEmitter` to separate event ingestion from detection processing.

### 10.1 Architecture

| Component | Responsibility |
|---|---|
| `LinuxSecurityMonitor` | Event orchestration |
| `ProcessRuleEngine` | Process rules |
| `SSHRuleEngine` | Time-window SSH correlation |
| `PrivilegeRuleEngine` | Privilege analysis |
| `PersistenceRuleEngine` | Persistence analysis |
| `Detection` | Immutable detection evidence |

The monitoring service emits a `security-event` event after validation.

The corresponding handler selects the relevant detection engine and emits a `detection` event when a rule matches.

### 10.2 Asynchronous processing

The JavaScript implementation uses asynchronous file operations for report storage and asynchronous line-by-line processing for SSH logs.

This avoids requiring an entire authentication log to be loaded into memory.

The SSH detector maintains a map of authentication attempts grouped by source.

Old observations are removed when they fall outside the configured time window.

### 10.3 Error handling

The implementation rejects:

- Invalid event categories.
- Invalid timestamps.
- Invalid source addresses.
- Invalid usernames.
- Invalid process identifiers.
- Excessive event volume.
- Invalid persistence paths.

The monitoring service also limits retained authentication attempts to prevent unbounded growth.

## 11. C++17 implementation

**File:** `linux_security_detection.cpp`

The C++ implementation emphasizes explicit domain modeling and efficient event evaluation.

### 11.1 Core structures

| Structure or class | Purpose |
|---|---|
| `SecurityEvent` | Represents an observation |
| `Detection` | Represents a rule result |
| `ProtectionPolicy` | Holds detection configuration |
| `Validator` | Enforces event constraints |
| `DetectionEngine` | Evaluates security events |
| `SecurityException` | Reports validation and processing failures |

Enumerations represent event categories, severity, and investigation states.

STL containers provide storage and indexing.

A set prevents duplicate event identifiers.

An unordered or ordered map groups related information when needed.

### 11.2 Detection algorithm

Process events are evaluated independently.

SSH events are grouped by source address.

The engine identifies the latest observation and counts failures within the configured time window.

Privilege events compare original and effective UID information.

Persistence events are checked against monitored system directories.

### 11.3 Investigation state management

The C++ implementation supports the following transitions:

- `NOT_REVIEWED` to `UNDER_INVESTIGATION`.
- `UNDER_INVESTIGATION` to `CONFIRMED`.
- `UNDER_INVESTIGATION` to `FALSE_POSITIVE`.
- `UNDER_INVESTIGATION` to `RESOLVED`.

Invalid transitions are rejected.

The implementation also prevents duplicate event identifiers.

### 11.4 Complexity considerations

Let:

- N represent the number of ingested events.
- P represent the number of process events.
- S represent the number of SSH events.
- R represent the number of configured detection rules.

Basic event validation is approximately O(1), excluding string processing.

Process inspection depends on the command length and number of patterns.

SSH grouping uses map-based source indexing and time-window filtering.

The demonstration implementation uses straightforward in-memory storage rather than a persistent streaming engine.

## 12. Java 17 implementation

**File:** `LinuxSecurityDetection.java`

The Java implementation emphasizes enterprise service separation, immutable domain objects, validation, and investigation management.

### 12.1 Domain model

Java records represent:

- `SecurityEvent`
- `Detection`
- `DetectionPolicy`

Records provide compact immutable data structures.

The implementation uses defensive copies for collections to prevent external modification of stored event attributes and detection evidence.

### 12.2 Detection services

The `DetectionRule` interface defines a common evaluation contract.

Four independent services implement the interface:

- `ProcessDetectionService`
- `SSHDetectionService`
- `PrivilegeDetectionService`
- `PersistenceDetectionService`

`SecurityMonitoringService` coordinates the rules and aggregates their results.

This design allows detection rules to evolve independently.

### 12.3 Enterprise investigation workflow

The `Investigation` class maintains state and an audit trail.

Synchronized state-transition methods prevent simultaneous callers from performing conflicting transitions on the same investigation object.

The monitoring service uses concurrent collections for event and detection storage.

The implementation demonstrates service-oriented domain modeling without requiring external frameworks.

## 13. PostgreSQL implementation

**File:** `linux_security_detection.sql`

The database implementation provides persistent storage and relational integrity.

### 13.1 Relational architecture

The main relationships are:

    monitored_hosts
         |
         +---- monitored_users
         |
         +---- security_events
         |          |
         |          +---- privilege_events
         |          |
         |          +---- detection_event_links
         |
         +---- process_inventory
         |
         +---- ssh_authentication
         |
         +---- persistence_changes
         |
         +---- detections
                    |
                    +---- detection_rules
                    |
                    +---- investigation_audit

### 13.2 Database entities

| Table | Purpose |
|---|---|
| `monitored_hosts` | Linux host inventory |
| `monitored_users` | User and account information |
| `security_events` | Historical event records |
| `process_inventory` | Process observations |
| `ssh_authentication` | SSH login activity |
| `privilege_events` | Privilege modification records |
| `persistence_changes` | Startup configuration changes |
| `detection_rules` | Detection definitions |
| `detections` | Generated security findings |
| `detection_event_links` | Event-to-detection relationships |
| `investigation_audit` | Investigation state history |

### 13.3 PostgreSQL-specific mechanisms

The schema uses:

- `INET` for network addresses.
- `JSONB` for flexible event attributes.
- Identity columns for generated identifiers.
- Foreign keys for relational integrity.
- Check constraints for value validation.
- GIN indexing for JSONB searches.
- Partial indexes for failed authentication queries.
- CTEs for temporal correlation.
- Views for security reporting.
- Functions for detection queries.
- Procedures for investigation processing.
- Triggers for investigation auditing and state validation.

### 13.4 SSH correlation

The `detect_ssh_bruteforce` function groups failed authentication records by source address.

It evaluates a configurable threshold and observation window.

The function returns the source address, attempt count, first attempt, and last attempt.

The default policy uses five failures within ten minutes.

### 13.5 Detection registration

The `register_detection` function creates a detection record and links it to the originating security event.

It verifies that the detection rule is enabled and that the monitored host is active.

The operation is performed within the calling transaction.

### 13.6 Investigation auditing

The `transition_detection` procedure updates investigation status.

The validation trigger prevents invalid transitions.

The audit trigger records the previous state, new state, actor, and timestamp.

The database therefore preserves investigation history separately from the original security event.

### 13.7 Security and permissions

The supplied SQL creates the schema and its objects. It does not create a complete production database access-control policy.

Production deployment should use separate database roles for:

- Event ingestion.
- Detection processing.
- Investigation management.
- Read-only reporting.
- Database administration.

The ingestion service should not receive permission to modify investigation history or database configuration.

Parameterized queries should be used by applications.

Database credentials should be supplied through protected configuration rather than embedded in source files.

## 14. Comparison of implementation perspectives

| Dimension | Python | JavaScript | C++17 | Java 17 | PostgreSQL |
|---|---|---|---|---|---|
| Primary purpose | Workflow simulation | Event-driven processing | Efficient detection engine | Enterprise service model | Persistent security data |
| Process detection | Yes | Yes | Yes | Yes | Query-based |
| SSH correlation | Time-window grouping | Map-based window | Source grouping | Concurrent source grouping | SQL aggregation |
| Privilege detection | Rule-based | Event-driven | Attribute evaluation | Dedicated service | Relational analysis |
| Persistence detection | Filesystem inventory | Path rules | Path rules | Policy service | Historical records |
| Investigation | Detection records | Event reporting | Explicit states | State machine | Audited transitions |
| Storage | JSON report | JSON report | Memory | Memory | Relational database |

The implementations share detection concepts but use different programming models.

Python emphasizes rapid rule development and system inspection.

JavaScript emphasizes event processing and asynchronous operations.

C++17 emphasizes explicit state management and efficient in-memory processing.

Java 17 emphasizes enterprise service boundaries and domain validation.

PostgreSQL provides durable records, integrity enforcement, and analytical queries.

## 15. Validation and failure conditions

The implementations include checks for common data-quality and processing failures.

| Failure condition | Handling |
|---|---|
| Invalid username | Reject event |
| Invalid source address | Reject event |
| Missing process identifier | Reject invalid process record |
| Negative process identifier | Reject record |
| Invalid event category | Reject event |
| Excessive event volume | Enforce capacity limit |
| Malformed privilege information | Reject event |
| Invalid persistence path | Reject path |
| Duplicate event identifier | Reject duplicate |
| Missing authentication log | Report unavailable source |
| Permission denied | Record restricted visibility |
| Invalid investigation transition | Reject state change |

Detection quality also depends on the quality and completeness of the source events.

Missing audit records can cause false negatives.

Incorrect timestamps can distort correlation.

Renamed processes can evade name-based detection.

Legitimate administration can produce suspicious-looking commands.

These limitations require contextual investigation rather than automatic conclusions.

## 16. Performance and scalability

### 16.1 Event volume

The in-memory implementations are designed for demonstrations and moderate event datasets.

A production deployment should consider:

- Bounded ingestion queues.
- Event batching.
- Time-based partitions.
- Retention policies.
- Efficient source-address indexing.
- Duplicate-event handling.
- Backpressure.
- Concurrent event processing.
- Durable event storage.

### 16.2 Database performance

The PostgreSQL implementation includes indexes for common access patterns.

The SSH source-and-time index supports authentication correlation.

The event host-and-category index supports host-specific monitoring.

The JSONB GIN index supports flexible attribute searches.

For large installations, partitioning `security_events` and `ssh_authentication` by time can improve retention management and query performance.

Indexes should be selected using actual query plans and workload measurements because additional indexes increase write and storage costs.

### 16.3 Detection tuning

Detection thresholds should reflect the monitored environment.

A shared SSH gateway, an internet-facing server, and an isolated development host may require different policies.

A fixed threshold is useful for demonstrations but is not universally appropriate.

## 17. Security limitations and operational boundaries

The supplied implementations are detection prototypes, not complete endpoint detection and response platforms.

They do not provide:

- Kernel-level process monitoring.
- Complete system-call auditing.
- Full network packet inspection.
- Automated malware analysis.
- File integrity monitoring with a continuously maintained trusted baseline.
- Distributed event correlation.
- Automated containment.
- Tamper-resistant remote logging.
- Comprehensive IPv6 validation in every implementation.
- Complete process ancestry reconstruction.
- Full systemd, cron, and shell-profile change tracking.

The Python live mode reads selected Linux interfaces but does not establish complete visibility.

The JavaScript live example focuses on authentication-log processing rather than a complete live process inventory.

The C++ and Java implementations evaluate supplied security events rather than independently collecting kernel telemetry.

The PostgreSQL schema stores and analyzes observations supplied by an external collection service.

No implementation automatically kills a process, deletes a file, changes user permissions, modifies firewall rules, or disables an account.

This separation is intentional: detection and investigation should be established before automated remediation is introduced.

## 18. Execution and verification

The five deliverables are independent.

| File | Runtime |
|---|---|
| `linux_security_detection.py` | Python 3.10+ |
| `linux_security_detection.js` | Node.js 18+ |
| `linux_security_detection.cpp` | C++17 compiler |
| `LinuxSecurityDetection.java` | Java 17 |
| `linux_security_detection.sql` | PostgreSQL 15+ |

The Python script supports `demo`, `live`, and `test` modes.

The JavaScript file supports the same three modes.

The C++ program supports demonstration and test execution.

The Java program supports demonstration and test execution.

The PostgreSQL script creates the schema, sample records, detection functions, reporting views, investigation procedures, and validation examples.

The demonstrations use reserved documentation IP addresses and synthetic security events. They do not attempt authentication against external systems or execute suspicious commands.

## 19. Interpretation of detection results

Security detections should be evaluated using multiple sources of evidence.

A suspicious process name becomes more significant when combined with an unexpected executable location, unusual parent process, abnormal network activity, and a recent SSH login.

A privilege modification becomes more significant when it affects an unexpected executable and follows an unusual authentication event.

A persistence modification becomes more significant when its owner, content, or execution target differs from the trusted baseline.

A practical investigation therefore considers:

- Host identity.
- User identity.
- Process ancestry.
- Executable integrity.
- Authentication history.
- Privilege transitions.
- Persistence configuration.
- Event timestamps.
- Previous known-good system state.

The distinction between an observation, a detection, and a confirmed incident is essential to accurate Linux security monitoring.
