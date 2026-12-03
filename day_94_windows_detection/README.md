# Windows Detection and Security Monitoring

## 1. Project Scope

This project implements a Windows endpoint detection model covering three related security areas:

- Suspicious process execution.
- PowerShell command-line and encoded-command inspection.
- Windows persistence mechanisms.

The system examines process metadata, parent-child relationships, executable locations, command-line arguments, and startup configuration records.

The implementation provides five independent technical perspectives:

| Implementation | Primary engineering perspective |
|---|---|
| Python | Modular detection and snapshot-based monitoring |
| JavaScript | Event-driven detection and asynchronous reporting |
| C++17 | Efficient rule evaluation and detection-state management |
| Java 17 | Enterprise security services and policy evaluation |
| PostgreSQL | Relational telemetry storage, investigation, and auditing |

The system is designed for defensive monitoring and investigation. It does not execute suspicious commands, modify endpoint configurations, terminate processes, or remove persistence entries.

## 2. Windows Detection Fundamentals

### 2.1 Process monitoring

A process is an executing instance of a program.

Important process attributes include:

| Attribute | Description |
|---|---|
| PID | Unique process identifier during its lifetime |
| Process name | Executable name |
| Executable path | Location of the executable |
| Command line | Arguments supplied during execution |
| Parent process | Process responsible for creating the child |
| Username | Security identity associated with execution |
| Observation time | Time at which the process was collected |

A process name alone is insufficient to establish malicious activity.

For example, `powershell.exe`, `rundll32.exe`, and `regsvr32.exe` are legitimate Windows utilities. Their execution becomes more interesting when combined with unusual arguments, suspicious parent processes, unexpected executable locations, or abnormal execution patterns.

The implementations therefore evaluate multiple characteristics rather than automatically classifying every occurrence as malicious.

### 2.2 Parent-child relationships

Process ancestry provides context about how an executable started.

A conventional relationship might be:

`explorer.exe → notepad.exe`

An unusual relationship might be:

`winword.exe → powershell.exe`

Office applications normally create documents and interact with other applications. Their unexpected creation of command interpreters can indicate malicious document activity or unauthorized automation.

The detection implementations identify selected Office-to-child-process relationships.

This rule is an investigation indicator, not proof of compromise. Legitimate administrative workflows can also create these relationships.

### 2.3 User-writable execution locations

Executables operating from directories commonly writable by standard users deserve additional examination.

Examples include:

- `%TEMP%`
- `%APPDATA%`
- `%LOCALAPPDATA%`
- `C:\Users\Public`
- User Downloads directories

A program executing from these locations may have been installed legitimately, downloaded by a user, or introduced through unauthorized activity.

The detection engine assigns higher priority to unusual execution paths.

## 3. PowerShell Detection

### 3.1 PowerShell execution

PowerShell is a Windows command-line environment and scripting platform used for system administration, automation, configuration, and security management.

Security monitoring should consider:

- Executable identity.
- Command-line parameters.
- Execution policy settings.
- Window visibility settings.
- Profile loading behavior.
- Encoded command arguments.
- Suspicious command content.
- Parent-process relationships.

### 3.2 Encoded commands

PowerShell supports the `-EncodedCommand` parameter.

Windows PowerShell conventionally represents encoded command content using Base64-encoded UTF-16LE text.

Detection involves three operations:

1. Identify the encoded-command argument.
2. Extract and decode the Base64 content.
3. Examine decoded text for suspicious indicators.

The implementations do not execute decoded content.

An encoded command is not necessarily malicious. Administrators and enterprise deployment systems can use encoding for legitimate automation.

The presence of encoding therefore establishes an investigation condition rather than a definitive malware classification.

### 3.3 Suspicious execution arguments

The detection rules monitor selected arguments:

| Argument | Security relevance |
|---|---|
| `-EncodedCommand` | Indicates encoded command content |
| `-ExecutionPolicy Bypass` | Requests execution without the normal execution-policy restriction |
| `-WindowStyle Hidden` | Requests a hidden execution window |
| `-NoProfile` | Prevents loading the PowerShell profile |
| `-NonInteractive` | Disables interactive prompts |

These arguments have legitimate administrative uses.

Their combination with unusual process ancestry, unexpected paths, and suspicious command content increases investigative priority.

### 3.4 Suspicious command indicators

The implementations inspect selected strings associated with potentially risky operations:

- `DownloadString`
- `Invoke-Expression`
- `FromBase64String`
- `Start-BitsTransfer`
- `Invoke-WebRequest`
- `AmsiUtils`
- `VirtualAlloc`
- `Reflection.Assembly`

These are indicators for investigation, not an exhaustive malware signature database.

String matching can produce false positives and miss obfuscated or dynamically constructed commands.

## 4. Windows Persistence Detection

### 4.1 Persistence mechanisms

Persistence refers to techniques that allow software or an unauthorized component to execute again after logoff, restart, or another system event.

The implementations represent the following categories:

| Mechanism | Purpose |
|---|---|
| Run registry keys | Launch applications during user logon |
| RunOnce registry keys | Launch applications during a designated startup or logon cycle |
| Scheduled tasks | Execute configured actions according to triggers |
| Startup folders | Launch applications when a user signs in |
| Windows services | Run background components |
| WMI subscriptions | Support event-triggered execution |
| Winlogon configuration | Integrate software with Windows logon behavior |
| AppInit DLL configuration | Configure DLL loading for applicable Windows processes |

These mechanisms are legitimate Windows administration features.

Their presence does not independently establish malicious persistence.

### 4.2 Persistence risk assessment

A persistence record is assessed using:

- Mechanism category.
- Entry name.
- Registry or filesystem location.
- Associated execution command.
- Whether the location is writable by standard users.
- Suspicious command indicators.

An entry referencing a user-writable directory receives additional attention.

The detection engine deliberately separates persistence discovery from the decision that an entry is malicious.

### 4.3 Persistence investigation workflow

A typical investigation follows this sequence:

`Discovery → Collection → Validation → Context analysis → Analyst review → Resolution`

An analyst should establish:

- Whether the entry is expected.
- Which account owns it.
- Which executable it references.
- Whether its publisher and file integrity are trustworthy.
- Whether the configuration has changed unexpectedly.
- Whether associated process activity supports the finding.

## 5. Detection Architecture

The system follows a modular architecture.

`Windows Telemetry`

`↓`

`Process and Persistence Records`

`↓`

`Input Validation`

`↓`

`Detection Rules`

`↓`

`Finding Generation`

`↓`

`Severity Assessment`

`↓`

`Analyst Investigation`

`↓`

`Reporting and Audit`

### 5.1 Input validation

Validation prevents malformed telemetry from entering the detection pipeline.

Examples include:

- Non-positive process identifiers.
- Missing executable names.
- Excessively long command lines.
- Invalid persistence records.
- Duplicate process identifiers.
- Invalid encoded-command data.

Validation errors are separated from detection findings.

A malformed record should not be silently treated as evidence of malicious behavior.

### 5.2 Detection rules

Each detection rule evaluates a distinct security characteristic.

| Rule | Input | Output |
|---|---|---|
| Process rule | Process metadata | Suspicious process findings |
| PowerShell rule | Process name and command line | Encoded command and argument findings |
| Persistence rule | Startup configuration | Persistence findings |
| Policy rule | Findings and review state | Security assessment |

The separation supports independent rule testing and future integration with additional telemetry sources.

### 5.3 Severity levels

The implementations use four severity levels.

| Severity | Interpretation |
|---|---|
| LOW | Informational observation |
| MEDIUM | Unusual behavior requiring contextual review |
| HIGH | Significant security concern |
| CRITICAL | Severe condition requiring priority investigation |

Severity is assigned by detection rules. It should not be interpreted as a statistically calibrated probability of compromise.

### 5.4 False positives

A false positive occurs when a detection rule identifies legitimate activity as suspicious.

Examples include:

- Administrative PowerShell automation.
- Authorized software installed in a user directory.
- Legitimate scheduled tasks.
- Enterprise scripts using encoded command arguments.
- Approved remote administration utilities.

Analyst review is therefore an essential part of the detection workflow.

## 6. Python Implementation

The Python implementation uses a modular architecture based on classes and dataclasses.

### Main components

| Component | Responsibility |
|---|---|
| `ProcessRecord` | Process data representation |
| `PersistenceRecord` | Persistence data representation |
| `PowerShellAnalyzer` | Encoded commands and suspicious arguments |
| `ProcessAnalyzer` | Process identity and ancestry |
| `PersistenceAnalyzer` | Startup configuration assessment |
| `WindowsCollector` | Read-only Windows data collection |
| `DetectionEngine` | Detection orchestration |
| `DetectionReport` | Structured reporting |

### Collection mechanisms

The Windows collector uses PowerShell and CIM process information to obtain:

- Process identifiers.
- Executable names.
- Executable paths.
- Command lines.
- Parent process identifiers.

The startup collector inspects selected Run and RunOnce registry locations.

The collector is read-only and does not change Windows configuration.

### Reporting

The implementation supports:

- JSON reports.
- CSV exports.
- Sample telemetry.
- JSON snapshot input.
- Automated assertions.

JSON provides structured evidence suitable for further processing, while CSV supports spreadsheet-based investigation.

### Execution

Run the self-tests:

`python windows_detection.py --test`

Run the sample scenario:

`python windows_detection.py --sample`

Create JSON and CSV reports:

`python windows_detection.py --sample --output report.json --csv report.csv`

Analyze a supplied JSON snapshot:

`python windows_detection.py --input snapshot.json`

Collect information from a Windows endpoint:

`python windows_detection.py --live`

Live collection requires Windows and sufficient permissions to access the selected process and registry information.

## 7. JavaScript Implementation

The JavaScript implementation emphasizes event-driven processing and asynchronous report generation.

### Main components

| Component | Responsibility |
|---|---|
| `InputValidator` | Validates telemetry |
| `DetectionEvent` | Represents individual findings |
| `PowerShellDetector` | Inspects PowerShell commands |
| `ProcessDetector` | Evaluates process characteristics |
| `PersistenceDetector` | Evaluates startup records |
| `DetectionEngine` | Coordinates detection events |
| `ReportExporter` | Generates JSON and CSV reports |

### Event-driven architecture

The implementation extends Node.js `EventEmitter`.

Important events include:

- `process`
- `persistence`
- `detection`

A detection event is emitted when a rule identifies suspicious behavior.

This design separates detection logic from consumers of the results.

For example, a future reporting component could listen for detection events without changing the underlying process-analysis rules.

### State management

The implementation uses JavaScript `Map` structures to maintain process and persistence records.

Process identifiers act as keys, preventing duplicate process entries.

A processing-state flag prevents concurrent analysis operations from modifying the same detection state.

### Asynchronous operations

File operations use the Node.js `fs/promises` interface.

JSON reports are written to temporary files before replacement of the destination file.

This reduces the likelihood of leaving partially written reports.

### Execution

Run tests:

`node windows_detection.js --test`

Run sample monitoring:

`node windows_detection.js --sample`

Generate reports:

`node windows_detection.js --sample --output report.json --csv report.csv`

Analyze a snapshot:

`node windows_detection.js --input snapshot.json --output report.json`

## 8. C++17 Implementation

The C++17 implementation focuses on structured domain modeling and efficient detection-rule execution.

### Main components

| Component | Responsibility |
|---|---|
| `Process` | Process representation |
| `Persistence` | Persistence representation |
| `Detection` | Security finding |
| `ProcessValidator` | Input integrity |
| `RiskEngine` | Rule evaluation |
| `ReportWriter` | CSV report generation |

### Data structures

The implementation uses:

- `vector` for process and finding collections.
- `unordered_set` for monitored executable names.
- `unordered_map` for efficient keyed data where required.
- `map` for ordered severity statistics.

These structures provide efficient lookups and predictable reporting.

### Detection state

Each finding has a review state:

- `PENDING`
- `CONFIRMED`
- `FALSE_POSITIVE`

This separates the technical observation from the analyst's final assessment.

A suspicious process can be detected without being confirmed malicious.

### Risk assessment

The C++ engine evaluates process characteristics and persistence indicators.

It also demonstrates a governance decision in which unresolved HIGH or CRITICAL findings prevent the simulated security assessment from being considered eligible.

This is an application-level assessment rule, not a Windows security enforcement mechanism.

### Compilation

Compile using a C++17-compatible compiler:

`g++ -std=c++17 -O2 -Wall -Wextra -pedantic windows_detection.cpp -o windows_detection`

Run tests:

`./windows_detection --test`

Run monitoring:

`./windows_detection`

The executable produces `windows_detection_report.csv`.

## 9. Java 17 Implementation

The Java implementation models an enterprise-oriented monitoring service.

### Main components

| Component | Responsibility |
|---|---|
| `ProcessRecord` | Immutable process record |
| `PersistenceRecord` | Immutable startup record |
| `SecurityFinding` | Immutable detection result |
| `DetectionRule` | Common rule interface |
| `ProcessRule` | Process detection |
| `PowerShellRule` | PowerShell inspection |
| `PersistenceRule` | Persistence analysis |
| `DetectionService` | Detection orchestration |
| `GovernancePolicy` | Review and eligibility requirements |
| `ReportService` | Report export |

### Records and immutability

Java records provide concise immutable data structures.

This reduces unintended modification of collected telemetry and makes the detection rules easier to test.

Finding updates create a new record containing the revised decision.

### Rule interface

The `DetectionRule` interface separates rule behavior from service orchestration.

Different detection rules can operate on different input types while returning the same finding structure.

### Enterprise policy evaluation

The governance policy evaluates:

- Minimum completed reviews.
- Unresolved high-risk findings.
- Whether every finding requires review.

The result is represented by `PolicyResult`.

This separates security detection from organizational approval requirements.

### Review decisions

A security finding begins in `PENDING`.

An analyst may classify it as:

- `CONFIRMED`
- `FALSE_POSITIVE`

The implementation does not treat a detection as confirmed merely because its rule generated a finding.

### Compilation and execution

Compile:

`javac --release 17 WindowsDetection.java`

Run tests:

`java WindowsDetection --test`

Run the sample:

`java WindowsDetection`

The program creates `windows_detection_report.csv`.

## 10. PostgreSQL Data Model

The PostgreSQL implementation provides persistent storage for endpoint telemetry, findings, analyst decisions, and policy evaluations.

### Relational structure

`security_hosts`

`↓`

`monitored_processes`

`↓`

`detections`

`↓`

`detection_indicators`

`↓`

`detection_reviews`

The persistence workflow uses:

`security_hosts → persistence_records → detections`

Analyst and policy information is maintained separately.

### Table responsibilities

| Table | Purpose |
|---|---|
| `security_hosts` | Endpoint inventory |
| `security_users` | Endpoint user identities |
| `monitored_processes` | Process observations |
| `persistence_records` | Startup configuration |
| `detections` | Security findings |
| `detection_indicators` | Supporting indicators |
| `security_analysts` | Analyst identities and roles |
| `detection_reviews` | Analyst decisions |
| `security_policies` | Security assessment requirements |
| `policy_evaluations` | Policy evaluation results |
| `audit_events` | Database change history |

### Integrity constraints

The database uses:

- Primary keys for record identity.
- Foreign keys for relationships.
- Unique constraints for duplicate prevention.
- Check constraints for valid identifiers and risk scores.
- Enum types for controlled classification values.
- Triggers for audit generation and review validation.

### Detection risk calculation

The `calculate_detection_risk` function provides a configurable scoring mechanism based on severity and selected contextual indicators.

The function is deterministic and does not independently establish whether a process is malicious.

### Review workflow

The `submit_detection_review` function:

1. Validates the review comments.
2. Locks the detection record.
3. Verifies the finding exists.
4. Rejects review of closed findings.
5. Validates the analyst's eligibility.
6. Inserts or updates the review.
7. Updates the detection status.

The operation executes within the surrounding database transaction.

### Policy evaluation

The `evaluate_host_policy` function checks:

- Minimum review requirements.
- Unresolved high-risk findings.
- Persistence assessment requirements.

The function stores its result in `policy_evaluations`.

An evaluation records the state observed at that time. Later telemetry changes require a new evaluation.

### Reporting views

Three views support operational reporting:

| View | Purpose |
|---|---|
| `v_detection_dashboard` | Detection distribution and risk statistics |
| `v_powershell_findings` | PowerShell-related findings |
| `v_persistence_exposure` | Persistence records and related detections |

### SQL execution

Execute the complete script against a PostgreSQL database:

`psql -U postgres -d security_monitoring -f windows_detection.sql`

The script creates the schema, domain types, tables, indexes, functions, triggers, views, sample records, and reporting queries.

The database transaction commits the installation and sample data together.

## 11. Detection Rules and Decision Logic

The following table distinguishes detection evidence from its interpretation.

| Observation | Detection outcome | Required investigation |
|---|---|---|
| Encoded PowerShell argument | Encoded command finding | Decode and inspect content |
| Hidden PowerShell execution | Suspicious argument finding | Establish execution purpose |
| Office-created PowerShell process | Unusual ancestry finding | Inspect document and process lineage |
| Executable in Public directory | Unusual execution finding | Verify file origin and integrity |
| Run registry entry | Persistence finding | Verify entry ownership and command |
| Writable scheduled execution path | Persistence finding | Verify task configuration and permissions |

Multiple indicators may describe the same underlying activity.

Production implementations should correlate related findings to avoid treating every indicator as an independent security incident.

## 12. Limitations and Operational Considerations

### Detection coverage

The implementations use predefined heuristic rules.

They do not provide comprehensive Windows endpoint detection and response coverage.

Notable limitations include:

- No complete Windows Event Log ingestion.
- No Sysmon event ingestion.
- No kernel-level process monitoring.
- No complete registry inventory.
- No scheduled-task or service enumeration in the live Python collector.
- No executable signature verification.
- No network connection correlation.
- No memory analysis.
- No machine-learning classification.
- No automatic threat-intelligence enrichment.

### Encoded-command limitations

The implemented decoding logic focuses on conventional Base64 and UTF-16LE PowerShell arguments.

Other encodings, malformed input, nested representations, and runtime-generated content may require separate analysis.

A successful decoding operation does not establish malicious intent.

### Security and privacy

Process command lines can contain credentials, tokens, filenames, internal infrastructure details, and other confidential information.

Operational deployment should include:

- Restricted access to collected telemetry.
- Encryption in transit and at rest.
- Controlled report permissions.
- Appropriate data retention periods.
- Secure audit records.
- Input-size limits.
- Separation of analyst and administrative privileges.
- Protection against log injection.
- Regular rule validation.

### Performance

The implementations use indexed collections and targeted matching to keep basic detection operations efficient.

For large endpoint environments, additional architectural components would be required:

- Incremental telemetry ingestion.
- Time-based event partitioning.
- Distributed processing.
- Duplicate-event suppression.
- Host-level correlation.
- Detection-rule versioning.
- Centralized audit retention.

The PostgreSQL indexes support common host, severity, status, process, and persistence queries.

## 13. Technical Distinctions

The three detection domains answer different security questions.

| Domain | Main question |
|---|---|
| Process detection | What is executing, where, and under which parent process? |
| PowerShell detection | How is PowerShell being invoked, and what does its command line contain? |
| Persistence detection | What configuration can cause software to execute again? |

These domains are related but not interchangeable.

A suspicious process may have no persistence mechanism.

A persistence entry may exist without an active process.

A PowerShell process may be legitimate even when it uses encoded commands.

The strongest investigation combines process identity, execution context, command content, persistence configuration, and analyst validation.

## 14. Educational and Practical Applications

The five implementations demonstrate different engineering approaches to the same defensive Windows monitoring problem.

They provide practical examples of:

- Windows process telemetry.
- Parent-child process analysis.
- PowerShell argument inspection.
- Base64 and UTF-16LE decoding.
- Persistence classification.
- Rule-based security detection.
- Risk scoring.
- Immutable domain models.
- Event-driven processing.
- Relational database design.
- Transactional analyst workflows.
- Security audit logging.
- Structured reporting.
- Input validation and failure handling.

The resulting architecture establishes a foundation for understanding endpoint detection while preserving the distinction between suspicious behavior, confirmed security incidents, and legitimate administrative activity.
