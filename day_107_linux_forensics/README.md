# Linux Forensics Analyzer

## 1. Project Overview

Linux Forensics Analyzer is a multi-language digital forensic investigation utility designed to identify, collect, examine, and document important Linux system artifacts.

The project focuses on five major forensic evidence categories:

1. Bash history
2. Authentication logs
3. Cron jobs
4. SSH artifacts
5. Filesystem metadata

It provides independent implementations in Python 3, JavaScript, C++17, and Java 17, along with a PostgreSQL database implementation for evidence storage, investigation, and reporting.

The primary objective is to identify potentially suspicious system activity while preserving original evidence.

The analyzer uses rule-based pattern matching and SHA-256 hashing to support evidence integrity verification.

## 2. Problem Statement

Linux systems maintain several types of operational records that can provide valuable information during cybersecurity investigations.

These records can reveal:

- Commands executed by system users.
- Failed and successful authentication attempts.
- Unexpected account modifications.
- Suspicious scheduled tasks.
- SSH authentication configurations.
- Changes to filesystem permissions.
- File modification and access timestamps.
- Potential evidence of unauthorized system activity.

Manually examining these artifacts across multiple directories is time-consuming.

The project automates initial artifact examination and generates structured forensic reports.

## 3. Architecture

The system follows five major processing stages.

### Stage 1: Evidence Discovery

The application identifies commonly used Linux forensic artifact locations.

Bash history:
- /root/.bash_history
- /home/*/.bash_history

Authentication:
- /var/log/auth.log
- /var/log/secure

Cron:
- /etc/crontab
- /etc/cron.d/
- /var/spool/cron/
- /var/spool/cron/crontabs/

SSH:
- /root/.ssh/authorized_keys
- /etc/ssh/sshd_config

Filesystem:
- File and directory metadata under the selected evidence root.

Artifact availability varies across Linux distributions and system configurations.

### Stage 2: Evidence Examination

Each artifact is examined using predefined detection rules.

Bash history examination identifies indicators such as:

- Remote script execution patterns.
- User account modification commands.
- Suspicious permission changes.
- Base64 decoding.
- Recursive deletion commands.
- Cron modifications.
- SSH key-related commands.

Authentication log examination identifies:

- Failed password attempts.
- Invalid usernames.
- Successful password authentication.
- Successful public-key authentication.
- Session creation and termination.

Cron examination identifies:

- Remote download commands.
- Encoded commands.
- Execution from temporary directories.
- Potentially suspicious scripting commands.

SSH examination identifies:

- SSH public-key types.
- Restricted key options.
- Forced commands.
- Source address restrictions.
- SSH daemon configuration artifacts.

Filesystem examination collects:

- File size.
- Inode information where supported.
- Owner and group identifiers where supported.
- Permissions.
- Access timestamps.
- Modification timestamps.
- Metadata change timestamps.
- SHA-256 hashes for regular files.

### Stage 3: Pattern Detection

The system uses predefined regular expressions to identify potentially suspicious activity.

Detection is indicator-based rather than behavior-based.

A matched pattern does not establish that an attack occurred.

For example, a command using curl may be legitimate administrative activity. Its context, execution time, user identity, and surrounding events must be investigated.

### Stage 4: Integrity Verification

Regular files are hashed using SHA-256.

The resulting hash can be used to verify whether a file has changed between collection and subsequent examination.

A hash alone does not prove that the evidence was authentic before collection.

For stronger forensic assurance, record the acquisition process, collection timestamps, original source, system clock information, and chain of custody.

### Stage 5: Reporting and Database Storage

The Python, JavaScript, C++, and Java implementations produce JSON reports.

The PostgreSQL implementation provides structured storage for:

- Investigation cases.
- Evidence artifacts.
- Original evidence lines.
- Forensic findings.
- SSH authentication events.
- Cron artifacts.

It also provides database views for investigation summaries.

## 4. Implementation Details

### Python 3

Python provides:

- Filesystem traversal.
- Regular-expression matching.
- SHA-256 hashing.
- JSON reporting.
- Metadata collection.
- Exception handling.

Python is suitable for extending the system with additional detection rules and forensic analysis libraries.

### JavaScript

The Node.js implementation uses:

- Node.js filesystem APIs.
- Streams for SHA-256 calculation.
- Regular expressions.
- Asynchronous file operations.
- JSON serialization.

Asynchronous file processing supports efficient examination of multiple artifacts.

### C++17

The C++ implementation uses:

- Standard filesystem operations.
- Regular expressions.
- Stream-based file reading.
- POSIX metadata functions.
- OpenSSL SHA-256.

C++ provides a native implementation suitable for performance-sensitive forensic processing.

### Java 17

The Java implementation uses:

- NIO filesystem operations.
- BufferedReader.
- Regular expressions.
- MessageDigest.
- POSIX filesystem attributes where available.
- Java time APIs.

Java's NIO framework supports filesystem traversal without requiring external dependencies.

### PostgreSQL

The database implementation uses:

- Relational database design.
- Primary and foreign keys.
- Constraints.
- Indexes.
- PL/pgSQL functions.
- Immutable raw evidence records.
- Investigation views.

Raw evidence and interpreted findings are stored separately to distinguish original observations from analytical conclusions.

The database is not responsible for acquiring evidence from Linux systems. Evidence must be collected and inserted through a separate ingestion process.

## 5. Requirements

### Python

- Python 3.9 or later.
- Linux or a compatible environment.
- Read access to the evidence directory.

### JavaScript

- Node.js 18 or later.
- Linux or a compatible environment.

### C++

- C++17-compatible compiler.
- OpenSSL development headers and libraries.
- Linux environment.

### Java

- Java Development Kit 17.
- Linux or a compatible environment.

### PostgreSQL

- PostgreSQL 14 or later.
- Permission to create schemas, tables, functions, and views.

## 6. Execution Instructions

### Python Execution

Save the implementation as:

linux_forensics.py

Run:

python3 linux_forensics.py --root / --output linux_forensics_report.json

For an offline evidence directory:

python3 linux_forensics.py --root /mnt/evidence --output case_report.json

Limit filesystem examination:

python3 linux_forensics.py --root /mnt/evidence --filesystem-limit 5000

### JavaScript Execution

Save the implementation as:

linux_forensics.js

Run:

node linux_forensics.js --root /mnt/evidence --output case_report.json --limit 5000

The implementation uses Node.js built-in modules and does not require npm packages.

### C++17 Execution

Save the implementation as:

linux_forensics.cpp

Compile:

g++ -std=c++17 -O2 -Wall -Wextra linux_forensics.cpp -o linux_forensics -lcrypto

Run:

./linux_forensics --root /mnt/evidence --output case_report.json --limit 5000

Required dependency installation on Debian or Ubuntu:

sudo apt install build-essential libssl-dev

### Java 17 Execution

Save the implementation as:

LinuxForensics.java

Compile:

javac LinuxForensics.java

Run:

java LinuxForensics --root /mnt/evidence --output case_report.json --limit 5000

### PostgreSQL Execution

Save the SQL implementation as:

linux_forensics.sql

Create a database:

createdb linux_forensics_db

Execute:

psql -d linux_forensics_db -f linux_forensics.sql

Inspect the database:

psql -d linux_forensics_db

Example investigation queries:

SELECT * FROM linux_forensics.forensic_case_summary;

SELECT *
FROM linux_forensics.forensic_findings
WHERE severity IN ('HIGH', 'CRITICAL');

SELECT *
FROM linux_forensics.suspicious_authentication_summary;

## 7. Input Validation and Security

The implementations incorporate several security considerations.

### Input Validation

- Validate evidence root directories.
- Validate filesystem traversal limits.
- Reject invalid command-line arguments.
- Validate evidence identifiers and artifact types.
- Validate SHA-256 hash formats.
- Validate file sizes and line numbers.

### Filesystem Security

- Avoid following symbolic links during traversal.
- Use metadata operations that do not follow symbolic links where supported.
- Skip inaccessible files.
- Handle missing evidence files.
- Avoid modifying original evidence.
- Restrict generated reports from silently overwriting existing files.

### Database Security

- Use foreign key constraints.
- Validate artifact types.
- Validate hash formats.
- Restrict modification of raw evidence.
- Separate evidence records from analytical findings.

Production deployments should use dedicated database roles, least-privilege permissions, encrypted storage, authenticated ingestion, and protected backups.

### Evidence Preservation

The applications are designed for read-only examination.

Nevertheless, reading files can update access timestamps on some filesystems.

For strict forensic acquisition, use a properly acquired forensic image mounted read-only with suitable filesystem options.

The report itself is written to a separate output location.

## 8. Validation and Testing

The following test scenarios should be evaluated using synthetic evidence.

### Bash History Tests

Test commands containing:

- curl piped into a shell.
- wget piped into a shell.
- useradd.
- chmod 777.
- base64 decoding.
- rm -rf.
- crontab modification.

Expected result:

Matching commands should appear in the findings section with their original line numbers.

### Authentication Tests

Test log entries containing:

- Failed password.
- Invalid user.
- Accepted password.
- Accepted publickey.
- Session opened.
- Session closed.

Expected result:

Relevant authentication events should be identified.

### Cron Tests

Test scheduled commands containing:

- curl.
- wget.
- base64.
- /tmp/.
- /dev/shm/.

Expected result:

Potentially suspicious scheduled commands should be identified.

### SSH Tests

Test SSH configuration and key files containing:

- ssh-rsa.
- ssh-ed25519.
- command=.
- from=.
- no-pty.
- permitopen=.

Expected result:

Relevant SSH configuration indicators should be reported.

### Filesystem Tests

Test:

- Regular files.
- Directories.
- Symbolic links.
- Files with different permissions.
- Empty files.
- Large files.
- Inaccessible directories.

Expected result:

Metadata should be collected where accessible, and errors should be recorded without terminating the entire investigation.

### Integrity Tests

Calculate a SHA-256 hash for a test file.

Modify the file and calculate its hash again.

Expected result:

The resulting hashes should differ when the file content changes.

### Database Tests

Verify:

- Case creation.
- Artifact registration.
- Evidence ingestion.
- Duplicate line rejection.
- Invalid hash rejection.
- Finding generation.
- Raw evidence modification rejection.
- Case summary generation.

## 9. Complexity Analysis

Let:

- N = Number of filesystem entries examined.
- F = Total number of files processed.
- L = Total number of text lines examined.
- P = Number of detection patterns per artifact category.
- B = Total number of bytes hashed.

### Filesystem Examination

Time complexity:

O(N)

Each discovered filesystem entry is examined once, subject to the configured traversal limit.

### Text Analysis

Time complexity:

Approximately O(L × P × C), where C represents the cost of matching each regular expression against a line.

Actual regular-expression performance depends on pattern complexity and input length.

### SHA-256 Calculation

Time complexity:

O(B)

Each file is processed incrementally using fixed-size buffers.

### Memory Complexity

The text analyzers retain findings rather than loading multiple independent files into memory simultaneously, although Python, JavaScript, and the C++ implementations may retain complete finding collections.

Filesystem traversal and report storage are also subject to the configured entry limit.

For very large investigations, use streaming report generation and incremental database ingestion.

## 10. Technical Limitations

The project provides an initial forensic triage capability rather than a complete digital forensic platform.

Important limitations include:

- Bash history may be disabled, incomplete, modified, or unavailable.
- Bash history does not reliably provide timestamps unless timestamp recording was enabled.
- Authentication logs may be rotated, compressed, missing, or stored in journald.
- Cron jobs can exist in locations not covered by the default artifact list.
- SSH key presence does not prove that a key was used.
- SSH configuration directives require contextual interpretation.
- Filesystem timestamps can be modified.
- Access timestamps depend on filesystem mount options.
- Metadata change timestamps are not creation timestamps.
- SHA-256 verification does not independently establish evidence authenticity.
- Regular expressions cannot reliably determine malicious intent.
- The C++ implementation requires OpenSSL.
- POSIX metadata support varies across platforms.

For comprehensive investigations, extend the collection process to include:

- systemd journal records.
- Rotated and compressed authentication logs.
- Linux auditd records.
- sudo logs.
- Systemd service configurations.
- User account databases.
- Shell startup scripts.
- Package management logs.
- File capabilities.
- Extended filesystem attributes.
- Deleted file recovery.
- Process accounting records.
- Network connection records.

## 11. Future Enhancements

Potential extensions include:

- Automated journalctl ingestion.
- Auditd event correlation.
- SSH brute-force detection.
- Authentication timeline reconstruction.
- Cron persistence analysis.
- User activity correlation.
- File timeline visualization.
- YARA-based file examination.
- Sigma-compatible detection rules.
- JSON and CSV export.
- PostgreSQL-based multi-case management.
- Evidence chain-of-custody tracking.
- Detection rule confidence scoring.
- Automated investigation summaries.
- Integration with SIEM platforms.

## 12. Responsible Use

This project is intended for authorized security investigations, incident response, cybersecurity education, and digital forensic research.

Only examine systems and evidence for which appropriate authorization exists.

Preserve original evidence, maintain an auditable chain of custody, document collection methods, and independently validate important findings.

A suspicious indicator should be treated as an investigative lead rather than proof of malicious activity.
