# DISK FORENSICS EVIDENCE ANALYZER

A cross-language digital forensic evidence analysis project implemented in Python 3, JavaScript, C++17, Java 17, and PostgreSQL.

## 1. Project Overview

Disk forensics is the examination and analysis of digital storage artifacts to identify, preserve, validate, and interpret evidence.

This project provides a read-only forensic evidence analysis system for examining structured evidence exported from authorized forensic acquisition tools.

The system supports five important areas:

1. Filesystem artifacts and file metadata.
2. File creation, modification, and access timestamps.
3. Browser history records, including URLs and page titles.
4. Deleted-file evidence records.
5. SHA-256 integrity verification.

The five implementations use the same CSV evidence manifest format and produce compatible evidence summaries.

## 2. Project Objectives

- Organize digital forensic evidence.
- Validate evidence metadata.
- Examine filesystem timestamps.
- Analyze browser history artifacts.
- Identify records associated with deleted files.
- Verify supplied SHA-256 file hashes.
- Detect potentially inconsistent timestamps.
- Generate structured forensic reports.
- Maintain evidence traceability.
- Support forensic investigation workflows.

## 3. Architecture

The project follows a simple evidence-processing architecture.

Evidence acquisition or forensic export tool

↓

CSV evidence manifest

↓

Input validation

↓

Artifact classification

↓

Timestamp validation

↓

SHA-256 verification

↓

Evidence analysis

↓

JSON forensic report

↓

PostgreSQL evidence storage and reporting

The Python, JavaScript, C++17, and Java 17 implementations independently process the manifest.

The PostgreSQL implementation provides persistent evidence storage, constraints, indexing, and analytical views.

## 4. Supported Artifact Categories

### 4.1 Filesystem Artifacts

Filesystem artifacts contain information about files and directories.

Examples:

- File paths.
- File sizes.
- File hashes.
- File metadata.
- Creation timestamps.
- Modification timestamps.
- Access timestamps.
- File existence information.

The analyzer verifies supplied SHA-256 hashes against files that are available inside the authorized evidence directory.

### 4.2 Timestamp Analysis

Three primary timestamps are supported:

- Created UTC: File creation timestamp.
- Modified UTC: Last modification timestamp.
- Accessed UTC: Last access timestamp.

Timestamps must contain timezone information.

Accepted examples:

2026-12-13T10:30:00Z

2026-12-13T16:00:00+05:30

All timestamps are normalized to UTC in the Python, JavaScript, and Java implementations.

Timestamp anomalies are reported separately.

A timestamp anomaly is an investigative indicator, not proof of malicious activity. Filesystem timestamp semantics differ across operating systems and filesystems.

### 4.3 Browser History

The system supports exported browser history records containing:

- Visited URL.
- Page title.
- Browser or acquisition source.
- Associated timestamps.

Browser history is represented as a structured evidence record.

The system does not directly extract browser databases. Browser history should be exported through an authorized forensic acquisition process.

### 4.4 Deleted Files

Deleted-file evidence can contain:

- Original file path.
- File size.
- Previously calculated SHA-256 hash.
- Available timestamps.
- Acquisition source.
- Deleted-file classification.

The analyzer distinguishes a deleted-file evidence record from an ordinary filesystem record.

A deleted flag does not establish that a file was successfully recovered.

Deleted-file recovery requires a separate forensic acquisition or recovery process.

### 4.5 File Metadata

Metadata records provide additional context about digital evidence.

Examples include:

- Source information.
- File properties.
- Acquisition information.
- Artifact classification.
- Evidence timestamps.

## 5. CSV Evidence Manifest

All implementations use the following eleven-column CSV format.

Column definitions:

1. artifact_type
2. path
3. source
4. created_utc
5. modified_utc
6. accessed_utc
7. size_bytes
8. sha256
9. url
10. title
11. deleted

Supported artifact types:

- filesystem
- browser_history
- deleted_file
- metadata

Example CSV content:

artifact_type,path,source,created_utc,modified_utc,accessed_utc,size_bytes,sha256,url,title,deleted

filesystem,documents/report.txt,forensic_export,2026-12-10T10:00:00Z,2026-12-11T11:00:00Z,2026-12-12T12:00:00Z,1024,, , ,false

browser_history,,Chrome,2026-12-12T09:00:00Z,,,0,,https://example.com,Example Website,false

deleted_file,documents/old_report.txt,forensic_export,2026-12-01T10:00:00Z,2026-12-05T11:00:00Z,,2048,, , ,true

metadata,system-information.txt,forensic_export,,,,512,,,,false

The CSV must contain the complete header.

Timestamps must include UTC or an explicit timezone offset.

SHA-256 values must contain exactly 64 hexadecimal characters.

An empty hash means that hash verification was not requested.

The filesystem path is interpreted relative to the specified evidence directory.

## 6. Implementation Details

### Python 3

File: disk_forensics.py

Libraries:

- pathlib
- hashlib
- csv
- json
- datetime
- argparse
- logging
- collections

Implementation features:

- CSV parsing.
- Filesystem path validation.
- Timestamp normalization.
- SHA-256 verification.
- Artifact classification.
- JSON report generation.
- Input and output validation.
- Exception handling.

Run:

python disk_forensics.py --manifest evidence.csv --root ./evidence --output report.json

### JavaScript

File: disk_forensics.js

Requirements:

- Node.js 20 or newer.

Built-in modules:

- fs
- path
- crypto

Implementation features:

- CSV parsing.
- Asynchronous SHA-256 verification.
- Path containment validation.
- Artifact classification.
- Timestamp normalization.
- JSON reporting.
- Promise-based file operations.
- Error handling.

Run:

node disk_forensics.js --manifest evidence.csv --root ./evidence --output report.json

### C++17

File: disk_forensics.cpp

Requirements:

- C++17-compatible compiler.
- OpenSSL development libraries.

Libraries:

- filesystem
- fstream
- regex
- map
- vector
- OpenSSL EVP

Compile on Linux:

g++ -std=c++17 -O2 -Wall -Wextra disk_forensics.cpp -o disk_forensics -lcrypto

Run:

./disk_forensics --manifest evidence.csv --root ./evidence --output report.json

Compile on Windows with a configured OpenSSL installation:

g++ -std=c++17 -O2 -Wall -Wextra disk_forensics.cpp -o disk_forensics.exe -lcrypto

Run:

.\disk_forensics.exe --manifest evidence.csv --root .\evidence --output report.json

### Java 17

File: DiskForensics.java

Requirements:

- JDK 17 or newer.

Libraries:

- java.nio.file
- java.security
- java.time
- java.util
- java.io

Implementation features:

- Java records.
- Stream-based file hashing.
- Filesystem path validation.
- CSV parsing.
- Timestamp normalization.
- JSON generation.
- Atomic report writing when supported.

Compile:

javac DiskForensics.java

Run:

java DiskForensics --manifest evidence.csv --root ./evidence --output report.json

### PostgreSQL

File: disk_forensics.sql

Requirements:

- PostgreSQL 14 or newer.
- Permission to create the project schema and associated database objects.

Database components:

- evidence
- evidence_staging
- evidence_inventory
- browser_history_analysis
- deleted_file_analysis
- forensic_timeline
- hash_verification_summary
- timestamp_anomalies
- evidence_integrity_overview

The SQL implementation provides:

- Relational evidence storage.
- Data integrity constraints.
- Indexes.
- Immutable evidence records.
- Staging-table imports.
- Evidence classification.
- Timeline queries.
- Hash verification summaries.
- Timestamp anomaly reporting.

Execute:

psql -U postgres -d forensic_db -f disk_forensics.sql

Import the CSV:

\copy disk_forensics.evidence_staging FROM 'evidence.csv' WITH (FORMAT CSV, HEADER TRUE, ENCODING 'UTF8');

Run the import:

SELECT * FROM disk_forensics.import_valid_evidence();

Review the evidence:

SELECT * FROM disk_forensics.evidence_inventory;

## 7. Validation and Security

The implementations incorporate the following controls.

### Input Validation

- Required CSV columns.
- Supported artifact types.
- Nonnegative file sizes.
- Valid SHA-256 format.
- Timestamp validation.
- CSV column-count validation.
- Maximum manifest size.
- Maximum evidence record count.

### Filesystem Security

- Resolve filesystem paths.
- Reject paths escaping the evidence directory.
- Restrict hash verification to authorized evidence files.
- Avoid modifying original evidence files.
- Store reports outside the evidence directory.

### Integrity Verification

SHA-256 is used to verify the identity of available files against hashes supplied in the evidence manifest.

Possible verification results:

- match
- mismatch
- file_unavailable
- not_requested

A matching hash indicates that the calculated file hash agrees with the supplied reference hash.

It does not independently establish acquisition authenticity or chain of custody.

### Evidence Preservation

The project is designed for read-only examination.

It does not:

- Modify original evidence files.
- Recover deleted files.
- Modify browser databases.
- Change filesystem timestamps.
- Bypass access controls.
- Acquire evidence from unauthorized systems.

For defensible investigations, conduct acquisition through an appropriate forensic process, preserve original media, use verified forensic copies, document acquisition procedures, and maintain chain-of-custody records.

## 8. JSON Report Structure

The Python, JavaScript, C++17, and Java 17 implementations generate JSON reports.

Main sections:

report_version

generated_utc

evidence_directory

input_file

summary

evidence

validation_errors

The summary includes:

- Total valid records.
- Invalid records.
- Deleted-file record count.
- Artifact-type distribution.
- Hash verification distribution.

Each evidence record includes:

- Artifact type.
- Path.
- Source.
- Creation timestamp.
- Modification timestamp.
- Access timestamp.
- File size.
- SHA-256 hash.
- Browser URL.
- Browser title.
- Deleted status.
- Hash verification result.

Invalid records are reported with their corresponding CSV line numbers.

## 9. Complexity Analysis

Let:

- N = number of evidence records.
- F = total number of bytes read during SHA-256 verification.
- H = average number of metadata fields per record.

### CSV Processing

Time complexity:

O(N × H)

Since H is fixed at eleven columns:

O(N)

### SHA-256 Verification

Time complexity:

O(F)

Each file is processed in chunks, avoiding the need to load entire files into memory.

### Memory Complexity

The implementations retain validated evidence records for report generation.

Memory complexity:

O(N × H)

The SQL implementation uses database storage and indexes for persistent evidence management.

### Database Queries

Indexed searches on artifact type, timestamps, deletion status, and SHA-256 values improve query performance.

Actual performance depends on record volume, storage hardware, database configuration, and index maintenance.

## 10. Testing Strategy

Recommended validation tests:

1. Valid filesystem evidence.
2. Valid browser history evidence.
3. Valid deleted-file evidence.
4. Valid metadata evidence.
5. Missing CSV columns.
6. Invalid artifact types.
7. Negative file sizes.
8. Invalid timestamps.
9. Timezone-free timestamps.
10. Invalid SHA-256 values.
11. Matching SHA-256 values.
12. Mismatching SHA-256 values.
13. Missing evidence files.
14. Paths escaping the evidence directory.
15. Empty manifests.
16. Oversized manifests.
17. Malformed CSV records.
18. Multiple evidence records.
19. Empty optional metadata fields.
20. Future timestamps.

Cross-language testing should use the same CSV input and compare the resulting evidence classifications and hash-verification results.

## 11. Technical Considerations

- File timestamps may be affected by copying, extraction, restoration, or filesystem behavior.
- Access timestamps may be disabled or updated according to operating-system settings.
- Creation timestamps are not universally supported with identical semantics.
- Browser history retention depends on browser configuration and user activity.
- Deleted-file records may originate from file-system metadata or forensic recovery tools.
- SHA-256 provides integrity comparison, not proof of ownership or authenticity.
- A forensic report should preserve acquisition provenance and collection timestamps.
- Original evidence should remain unmodified.
- Reports should be stored in access-controlled locations.
- Evidence exports should be treated as potentially sensitive information.

## 12. Expected Learning Outcomes

After completing this project, developers should understand:

1. Digital forensic evidence classification.
2. Filesystem artifact analysis.
3. File metadata examination.
4. Timestamp normalization.
5. Browser history analysis.
6. Deleted-file evidence interpretation.
7. SHA-256 integrity verification.
8. CSV-based forensic data exchange.
9. Cross-language implementation.
10. PostgreSQL evidence management.
11. Forensic timeline construction.
12. Evidence integrity and preservation principles.

## 13. Project Scope

This project is an evidence-manifest analyzer, not a complete disk imaging or forensic recovery platform.

It processes records supplied by authorized forensic acquisition tools.

It does not directly parse NTFS, FAT, exFAT, APFS, ext4, SQLite browser databases, or unallocated disk sectors.

Those capabilities require dedicated filesystem parsers and acquisition components.

The common manifest format allows these tools to supply evidence to the analyzer without changing its core processing logic.

## 14. License and Responsible Use

Use this project only for authorized forensic examinations, educational research, incident response, and legitimate digital investigations.

Follow applicable privacy, evidence-handling, data-protection, and digital-forensics requirements.

Preserve original evidence and document every acquisition and analysis operation.
