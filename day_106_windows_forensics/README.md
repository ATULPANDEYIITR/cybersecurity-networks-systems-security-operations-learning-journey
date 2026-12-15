# Windows Forensics Artifact Analyzer

A cross-language Windows forensic artifact analysis project implemented in Python 3, JavaScript (Node.js), C++17, Java 17 and PostgreSQL.

The project analyzes normalized Windows forensic records from five important artifact categories:

1. Prefetch
2. Amcache
3. Shimcache (AppCompatCache)
4. Windows Event Logs
5. Windows Registry

It correlates artifacts using normalized executable paths, identifies execution-related evidence, highlights potential persistence indicators and generates structured forensic reports.

## 1. Problem statement

Windows operating systems maintain multiple artifacts that can assist investigators in understanding application execution, application installation, system activity and persistence mechanisms.

These artifacts are stored in different locations and formats.

Investigators often need to examine multiple sources to establish a useful activity timeline and determine whether independent sources support the same finding.

This project provides a normalized analysis framework for correlating these sources.

The analyzer accepts exported forensic records, validates their structure, classifies evidence and groups records by executable path.

The primary objectives are:

- Identify applications appearing in multiple forensic artifacts.
- Correlate executable paths across evidence sources.
- Associate SHA-256 hashes with executable records.
- Identify process creation events.
- Highlight potentially suspicious registry persistence entries.
- Build a basic forensic timeline.
- Generate structured investigation reports.
- Preserve distinctions between execution evidence, inventory evidence and compatibility evidence.

## 2. Windows forensic artifacts

### 2.1 Prefetch

<escape>Prefetch files are typically stored in:</escape>

`C:\Windows\Prefetch`

Prefetch is designed to improve application startup performance.

Forensic investigators can examine Prefetch records for information such as executable names, execution-related activity, associated files and available timestamps.

Important considerations:

- Prefetch can provide execution-related evidence.
- Its availability depends on operating system configuration and application activity.
- Prefetch records can be deleted or altered.
- Absence of Prefetch does not prove that an application was never executed.
- Available execution-related timestamps must be interpreted according to the artifact format and parser output.

### 2.2 Amcache

Amcache is a Windows application compatibility and inventory-related artifact.

It can contain information about executable files and application inventory.

Investigators use Amcache to examine:

- Application inventory.
- Executable paths.
- Available file metadata.
- Available hashes.
- Related application information.

Important consideration:

Amcache presence alone does not establish that a program was executed.

### 2.3 Shimcache

Shimcache is also known as Application Compatibility Cache or AppCompatCache.

It is associated with Windows application compatibility functionality.

Investigators can use Shimcache information to identify executable paths and examine application compatibility records.

Important consideration:

Shimcache presence alone does not prove program execution.

Its interpretation depends on the Windows version, artifact structure and collection method.

### 2.4 Windows Event Logs

Windows Event Logs provide information about system activity, authentication, process creation and other operating system events.

Relevant sources include:

- Security event logs.
- System event logs.
- Application event logs.
- Microsoft-Windows-Sysmon operational logs.

Examples of relevant event identifiers:

| Event ID | Provider or log | Investigation relevance |
|---|---|---|
| 4688 | Windows Security | Process creation |
| 4689 | Windows Security | Process termination |
| 4624 | Windows Security | Successful logon |
| 4625 | Windows Security | Failed logon |
| 1 | Sysmon | Process creation |
| 3 | Sysmon | Network connection |
| 11 | Sysmon | File creation |
| 13 | Sysmon | Registry value modification |

Event identifiers must be interpreted alongside their provider, channel, configuration and event contents.

The implementation uses Event IDs 1 and 4688 as process creation indicators.

### 2.5 Registry artifacts

Windows Registry artifacts can provide information about application configuration, system settings and persistence mechanisms.

Important registry locations include:

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\SYSTEM\CurrentControlSet\Services`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`
- Image File Execution Options

These locations can be relevant when investigating application startup and persistence.

A matching registry key is an investigative indicator, not proof of malicious activity.

## 3. Architecture and workflow

The project follows a normalized evidence analysis workflow.

Input evidence is exported from forensic collection and parsing tools before being supplied to the analyzer.

Processing stages:

1. Read normalized CSV records.
2. Validate required fields.
3. Validate artifact categories.
4. Validate timestamps.
5. Validate SHA-256 values.
6. Normalize Windows executable paths.
7. Classify individual records.
8. Group records by normalized executable path.
9. Correlate artifact sources and hashes.
10. Generate a structured JSON report.

Architecture:

CSV Evidence Export → Input Validation → Artifact Classification → Path Normalization → Evidence Correlation → Timeline and Findings → JSON Report

The five language implementations use the same normalized input format and apply equivalent core classification rules.

## 4. Input data format

All implementations accept a CSV file with the following columns:

| Column | Description | Required |
|---|---|---|
| timestamp | ISO 8601 timestamp with timezone | Yes |
| artifact | Forensic artifact category | Yes |
| path | Executable or registry-associated path | Yes |
| sha256 | SHA-256 hexadecimal hash | Yes, can be empty |
| event_id | Windows event identifier | Yes, can be empty |
| details | Additional artifact information | Yes, can be empty |

Supported artifact values:

- prefetch
- amcache
- shimcache
- eventlog
- registry

Example input:

timestamp,artifact,path,sha256,event_id,details

2026-12-15T10:00:00Z,prefetch,C:\Windows\System32\cmd.exe,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,,Synthetic Prefetch evidence

2026-12-15T10:01:00Z,amcache,C:\Windows\System32\cmd.exe,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,,Synthetic application inventory

2026-12-15T10:02:00Z,shimcache,C:\Windows\System32\cmd.exe,,,Synthetic compatibility evidence

2026-12-15T10:03:00Z,eventlog,C:\Windows\System32\cmd.exe,,4688,Synthetic process creation event

2026-12-15T10:04:00Z,registry,C:\Program Files\Example\agent.exe,,,HKCU\Software\Microsoft\Windows\CurrentVersion\Run

The SHA-256 value in this example is synthetic and must not be treated as a real file hash.

CSV fields containing commas, quotes or line breaks must use standard CSV quoting.

## 5. Evidence classification

The analyzer uses the following classifications.

| Artifact | Classification | Interpretation |
|---|---|---|
| Prefetch | execution_evidence | Execution-related evidence |
| Event Log 4688 | execution_evidence | Process creation |
| Sysmon Event 1 | execution_evidence | Process creation |
| Amcache | inventory_evidence | Application inventory |
| Shimcache | compatibility_evidence | Compatibility-related evidence |
| Registry Run keys | persistence_indicator | Potential persistence |
| Other registry records | registry_evidence | Registry context |

The analyzer produces four overall assessment categories.

### EXECUTION_EVIDENCE

At least one execution-related artifact is available for the executable path.

This does not establish the identity of the person responsible or prove malicious activity.

### INVENTORY_OR_COMPATIBILITY_ONLY

Amcache or Shimcache records exist without qualifying execution evidence.

These records require additional corroboration.

### POTENTIAL_PERSISTENCE

A registry record matches one of the configured persistence-related indicators.

This requires examination of the original registry key, value, data and surrounding system context.

### REVIEW_REQUIRED

The available evidence does not meet the configured classification conditions.

This is not an indication that the executable is harmless.

## 6. Python implementation

File name:

`windows_forensics.py`

Requirements:

- Python 3.9 or later.
- Standard Python libraries only.

Execution:

`python windows_forensics.py forensic_artifacts.csv`

Specify a custom output:

`python windows_forensics.py forensic_artifacts.csv -o investigation_report.json`

The program validates the CSV, classifies records, correlates executable paths and generates a JSON report.

No external packages are required.

## 7. JavaScript implementation

File name:

`windows_forensics.js`

Requirements:

- Node.js 18 or later.
- Standard Node.js modules only.

Execution:

`node windows_forensics.js forensic_artifacts.csv`

Specify a custom output:

`node windows_forensics.js forensic_artifacts.csv investigation_report.json`

The implementation uses:

- Node.js filesystem operations.
- Native CSV parsing.
- JavaScript Map collections.
- Set-based evidence aggregation.
- JSON serialization.
- Cryptographically generated temporary filenames.

## 8. C++17 implementation

File name:

`windows_forensics.cpp`

Requirements:

- C++17-compatible compiler.
- Standard C++ library.

Compile using GCC:

`g++ -std=c++17 -O2 -Wall -Wextra -pedantic windows_forensics.cpp -o windows_forensics`

Execute:

`./windows_forensics forensic_artifacts.csv`

Windows execution:

`windows_forensics.exe forensic_artifacts.csv`

The implementation uses:

- STL maps.
- STL sets.
- Vectors.
- Regular expressions.
- Stream-based CSV parsing.
- Structured records.
- JSON escaping.

No external C++ dependencies are required.

## 9. Java 17 implementation

File name:

`WindowsForensics.java`

Requirements:

- Java Development Kit 17 or later.

Compile:

`javac WindowsForensics.java`

Execute:

`java WindowsForensics forensic_artifacts.csv`

Specify output:

`java WindowsForensics forensic_artifacts.csv investigation_report.json`

The implementation uses:

- Java 17.
- NIO filesystem APIs.
- OffsetDateTime.
- Collections Framework.
- Regular expressions.
- Buffered file operations.
- Structured record classes.

No external Java dependencies are required.

## 10. PostgreSQL implementation

Database requirements:

- PostgreSQL 14 or later.
- PostgreSQL-compatible SQL client.

The SQL implementation creates:

- `windows_forensics` schema.
- `forensic_artifacts` table.
- Evidence classification view.
- Executable correlation view.
- Forensic summary view.
- Execution evidence view.
- Persistence findings view.
- Timeline investigation function.

Execute:

`psql -U postgres -d forensic_db -f windows_forensics.sql`

The database supports:

- Structured forensic record storage.
- Path-based evidence correlation.
- Hash-based correlation.
- Artifact categorization.
- Timestamp filtering.
- Persistence indicator queries.
- Investigation summaries.

The database transaction includes synthetic test records and rolls them back before completion.

## 11. KAPE integration concepts

KAPE stands for Kroll Artifact Parser and Extractor.

It is widely used in Windows forensic investigations to collect and process relevant artifacts.

KAPE uses two important concepts:

### Targets

Targets identify artifacts that should be collected.

Examples include:

- Windows Prefetch files.
- Amcache files.
- Registry hives.
- Windows Event Logs.
- User profile artifacts.

### Modules

Modules process collected artifacts using available forensic utilities.

A typical investigation workflow is:

1. Identify the Windows evidence source.
2. Select appropriate KAPE targets.
3. Collect the relevant artifacts.
4. Preserve the collected evidence.
5. Process artifacts using appropriate modules.
6. Validate parser outputs.
7. Normalize extracted information.
8. Import normalized records into this project.
9. Perform cross-artifact correlation.
10. Preserve findings and supporting evidence.

KAPE collection and processing configurations should be documented separately from the analysis performed by this project.

Official resources:

- KAPE: https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-and-extractor-kape
- KAPE GitHub: https://github.com/EricZimmerman/KapeFiles

## 12. Eric Zimmerman forensic tools

Eric Zimmerman develops a collection of Windows forensic analysis utilities.

These tools are useful for processing Windows artifacts and producing structured outputs.

Important tools include:

| Tool | Purpose |
|---|---|
| PECmd | Prefetch examination |
| AmcacheParser | Amcache examination |
| AppCompatCacheParser | Shimcache examination |
| EvtxECmd | Windows Event Log examination |
| RECmd | Registry examination |
| Registry Explorer | Interactive Registry analysis |
| MFTECmd | NTFS Master File Table analysis |
| JLECmd | Jump List examination |
| LECmd | LNK file examination |
| Timeline Explorer | Timeline visualization and examination |
| SQLECmd | SQLite database examination |

Official repository:

https://github.com/EricZimmerman

These tools can produce outputs that can be reviewed and transformed into the normalized CSV structure accepted by this project.

Important:

The project does not directly parse proprietary Windows binary artifacts or invoke KAPE and Eric Zimmerman utilities. It analyzes normalized records exported from an appropriate acquisition and parsing workflow.

## 13. Validation and security

The implementations include several input validation measures:

- Required CSV column verification.
- Artifact category validation.
- ISO 8601 timestamp validation.
- SHA-256 hexadecimal validation.
- Event ID numeric validation.
- Executable path validation.
- CSV quoted-field handling.
- Duplicate-header detection.
- JSON escaping.
- Protection against overwriting the input evidence file.

Security considerations:

1. Keep original forensic evidence read-only.
2. Perform analysis on verified working copies.
3. Calculate and preserve evidence hashes.
4. Record acquisition timestamps and examiner information.
5. Restrict access to investigation reports.
6. Use secure storage for evidence and extracted metadata.
7. Maintain chain-of-custody records.
8. Avoid executing suspicious binaries during analysis.
9. Validate parser outputs independently.
10. Preserve original timestamps and their timezone context.

The implementations are designed for authorized forensic investigation.

## 14. Testing strategy

Use synthetic CSV records to validate the project.

Recommended test cases:

| Test | Expected result |
|---|---|
| Valid Prefetch record | Execution-related classification |
| Amcache record | Inventory classification |
| Shimcache record | Compatibility classification |
| Event ID 4688 | Process creation classification |
| Sysmon Event ID 1 | Process creation classification |
| Registry Run entry | Potential persistence classification |
| Invalid artifact | Input rejection |
| Invalid timestamp | Input rejection |
| Invalid SHA-256 | Input rejection |
| Missing executable path | Input rejection |
| Duplicate CSV headers | Input rejection |
| Multiple artifacts for one executable | Correlated finding |
| Same hash across multiple paths | Hash association |
| Empty CSV | Input rejection |
| Empty evidence file | Valid zero-record report, provided the CSV header exists |

Cross-language testing should use identical input files and compare the resulting record counts, artifact summaries, classifications and correlated findings.

## 15. Complexity analysis

Let:

- N = number of forensic records.
- U = number of unique normalized executable paths.
- H = number of distinct SHA-256 values.

### Input validation

Each record is examined once.

Time complexity:

O(N)

### Path normalization

Each path is processed according to its length.

Time complexity:

O(N × L)

Where L represents the average path length.

### Evidence grouping

The Python and JavaScript implementations use hash-based grouping.

Expected time complexity:

O(N)

The C++ and Java implementations use ordered maps.

Time complexity:

O(N log U)

### Evidence aggregation

Records are grouped by executable path, with distinct artifact and hash collections.

Expected time complexity:

O(N log N)

for implementations using ordered collections.

### Report generation

The output size depends on the number of records and findings.

Time complexity:

O(N log N)

for the complete ordered reporting workflow.

### Space complexity

O(N)

The implementations retain normalized records and grouped findings in memory.

For very large enterprise investigations, a database-backed or streaming architecture is preferable.

## 16. Technical limitations

This project is a normalized forensic evidence correlation framework, not a complete Windows forensic acquisition platform.

Important limitations:

- It does not directly decode binary Prefetch files.
- It does not directly parse Amcache registry databases.
- It does not directly decode Shimcache structures.
- It does not directly parse EVTX files.
- It does not directly acquire Registry hives.
- It does not automatically collect Windows artifacts through KAPE.
- It does not calculate executable hashes from original binaries.
- It does not verify digital signatures.
- It does not perform malware classification.
- It does not establish user attribution.
- It does not automatically resolve conflicting timestamps.
- Its basic path normalization does not establish file identity.
- Its persistence rules are indicators and require analyst validation.

The classification logic is deliberately conservative about Amcache and Shimcache evidence.

A production-grade forensic platform should also correlate volume identifiers, file identifiers, executable hashes, process identifiers, event providers, registry hive context and artifact-specific timestamps.

## 17. Future enhancements

Potential extensions include:

1. Direct Prefetch parsing.
2. Direct EVTX parsing.
3. Registry hive extraction and analysis.
4. KAPE automated collection integration.
5. Automated Eric Zimmerman tool orchestration.
6. Digital signature verification.
7. File metadata extraction.
8. NTFS MFT correlation.
9. LNK and Jump List analysis.
10. User logon and process activity correlation.
11. PowerShell operational log analysis.
12. Sysmon event correlation.
13. Network connection correlation.
14. Suspicious execution pattern detection.
15. Interactive forensic timeline visualization.
16. Evidence provenance tracking.
17. Chain-of-custody reporting.
18. PostgreSQL-backed investigation dashboards.
19. JSON and JSONL ingestion.
20. Multi-host forensic correlation.

## 18. Project outcome

The project provides five independent implementations of a common Windows forensic evidence analysis workflow.

It demonstrates:

- Windows artifact knowledge.
- Digital forensic evidence handling.
- Prefetch, Amcache and Shimcache interpretation.
- Windows Event Log analysis.
- Registry persistence investigation.
- KAPE workflow understanding.
- Eric Zimmerman tool integration concepts.
- Cross-artifact evidence correlation.
- Timeline-oriented investigation.
- Python, JavaScript, C++17, Java 17 and PostgreSQL development.

The resulting framework provides a foundation for developing a larger Windows forensic investigation and digital evidence correlation platform.
