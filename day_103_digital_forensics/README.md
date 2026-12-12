# Digital Forensics Evidence Management System

A multi-language implementation demonstrating essential digital forensic evidence management concepts.

The project provides five independent implementations of a common evidence management workflow:

1. Python 3
2. JavaScript (Node.js)
3. C++17
4. Java 17
5. PostgreSQL

## 1. Problem Statement

Digital forensics requires evidence to be collected, preserved, documented, examined, and presented in a manner that supports integrity verification and accountability.

Improper acquisition, inadequate documentation, unauthorized handling, or modifications to digital evidence can compromise an investigation.

This project implements an evidence management system that demonstrates:

- Evidence acquisition through verified file copying.
- SHA-256 cryptographic hashing.
- Evidence identification and registration.
- Acquisition metadata management.
- Chain-of-custody documentation.
- Evidence transfer recording.
- Tamper detection.
- Evidence integrity verification.
- Examination record management in PostgreSQL.

The system is designed as an educational forensic evidence management implementation.

It does not replace validated forensic acquisition software or a legally approved evidence management platform.

## 2. Core Digital Forensics Concepts

### 2.1 Evidence Acquisition

Evidence acquisition is the process of collecting digital information while preserving its integrity.

Common acquisition approaches include:

| Acquisition type | Description |
|---|---|
| Physical acquisition | Captures data at the physical storage level. |
| Logical acquisition | Captures selected files and logical structures. |
| Live acquisition | Collects information from a running system. |
| Memory acquisition | Captures volatile memory contents. |
| Disk imaging | Creates a forensic image of a storage device. |
| File-level acquisition | Copies selected files for examination. |

This implementation performs verified file-level acquisition.

It does not directly acquire physical disk sectors, deleted data, unallocated space, partition structures, or volatile memory.

### 2.2 SHA-256 Hashing

SHA-256 is a cryptographic hash algorithm that produces a 256-bit digest.

It is used to check whether evidence content has changed.

The system calculates:

1. The hash of the original source file.
2. The hash of the acquired evidence copy.
3. The hash of the evidence during subsequent verification.

Expected condition:

    SHA256(original) = SHA256(acquired_copy)

If the hashes differ, acquisition verification fails.

A matching hash supports integrity verification but does not independently establish authenticity, provenance, or legal admissibility.

### 2.3 Chain of Custody

Chain of custody is the chronological documentation of evidence possession and handling.

Each custody record includes:

- Event sequence.
- Timestamp.
- Event type.
- Responsible person.
- Recipient, where applicable.
- Storage or transfer location.
- Purpose of handling.
- Previous event hash.
- Current event hash.

The implementations use hash-linked events.

Each event is linked to the preceding event using SHA-256.

This makes unauthorized modifications detectable when the original trusted ledger is available.

A hash chain alone does not prevent an administrator from replacing the entire ledger. Independent signed exports and protected backups are necessary for stronger assurance.

### 2.4 Disk Forensics

Disk forensics involves examining storage devices and forensic disk images.

Important concepts include:

- Master Boot Record (MBR).
- GUID Partition Table (GPT).
- File Allocation Table (FAT).
- New Technology File System (NTFS).
- Extended File System (ext4).
- APFS.
- Partition analysis.
- File-system metadata.
- Deleted-file recovery.
- Unallocated space.
- Slack space.
- File timestamps.
- Disk imaging.
- Write blockers.

A write blocker helps prevent unintended modifications to the original storage device during acquisition.

The evidence management implementations record whether a write blocker was used, but do not operate or validate physical write blockers.

### 2.5 Memory Forensics

Volatile memory contains information that may disappear when a system is powered off.

Memory forensics can examine:

- Running processes.
- Process relationships.
- Loaded modules.
- Network connections.
- Open handles.
- Memory regions.
- Command histories.
- Injected code indicators.
- In-memory malware artifacts.
- Authentication-related artifacts.

Memory acquisition generally requires a live acquisition procedure and specialized forensic tools.

This project records memory-dump evidence as a supported evidence category. It does not capture or analyze physical RAM.

## 3. System Architecture

The common workflow is:

    Original Evidence File
             |
             v
       Input Validation
             |
             v
       SHA-256 Calculation
             |
             v
       Verified File Copy
             |
             v
       Evidence Manifest
             |
             v
    Chain-of-Custody Record
             |
             v
       Evidence Storage
             |
             v
      Integrity Verification

The custody workflow is:

    Evidence Acquisition
             |
             v
       Initial Custodian
             |
             v
       Evidence Transfer
             |
             v
       New Custodian
             |
             v
       Examination
             |
             v
       Integrity Verification

## 4. Python Implementation

### Requirements

- Python 3.9 or later.
- Python standard library only.

### Save File

    forensic.py

### Acquire Evidence

    python forensic.py acquire --source sample.img --vault evidence_vault --case-id CASE-001 --evidence-id EVD-001 --collector Investigator-A

### Transfer Evidence

    python forensic.py transfer --vault evidence_vault --evidence-id EVD-001 --actor Investigator-A --recipient Investigator-B --location Evidence-Room-01 --reason Examination

### Verify Evidence

    python forensic.py verify --vault evidence_vault --evidence-id EVD-001

### Python Output

The acquisition process generates:

- EVD-001.evidence
- EVD-001.manifest.json
- custody.json

The manifest records the acquisition details and SHA-256 values.

The custody file stores the chronological event history.

## 5. JavaScript Implementation

### Requirements

- Node.js 18 or later.
- Node.js built-in modules only.

### Save File

    forensic.js

### Acquire Evidence

    node forensic.js acquire --source sample.img --vault evidence_vault --case-id CASE-001 --evidence-id EVD-001 --collector Investigator-A

### Transfer Evidence

    node forensic.js transfer --vault evidence_vault --evidence-id EVD-001 --actor Investigator-A --recipient Investigator-B --location Evidence-Room-01 --reason Examination

### Verify Evidence

    node forensic.js verify --vault evidence_vault --evidence-id EVD-001

The implementation uses:

- crypto for SHA-256.
- fs for file operations.
- path for safe path handling.
- Promises and asynchronous file hashing.
- Atomic manifest replacement.

## 6. C++17 Implementation

### Requirements

- C++17-compatible compiler.
- OpenSSL development libraries.

### Save File

    forensic.cpp

### Compile on Linux

    g++ -std=c++17 -O2 forensic.cpp -o forensic -lcrypto

### Compile on Windows

Using an OpenSSL-enabled MinGW environment:

    g++ -std=c++17 -O2 forensic.cpp -o forensic.exe -lcrypto

OpenSSL headers and libraries must be available to the compiler and linker.

### Acquire Evidence

    ./forensic acquire sample.img evidence_vault CASE-001 EVD-001 Investigator-A

### Transfer Evidence

    ./forensic transfer evidence_vault EVD-001 Investigator-A Investigator-B Evidence-Room-01 Examination

### Verify Evidence

    ./forensic verify evidence_vault EVD-001

The implementation uses:

- std::filesystem for file operations.
- EVP SHA-256 functions from OpenSSL.
- Standard streams for input and output.
- Exception-based error handling.
- Tab-separated custody records.
- Hexadecimal encoding for custody fields.

## 7. Java 17 Implementation

### Requirements

- Java Development Kit 17 or later.
- No external dependencies.

### Save File

    DigitalForensics.java

### Compile

    javac DigitalForensics.java

### Acquire Evidence

    java DigitalForensics acquire sample.img evidence_vault CASE-001 EVD-001 Investigator-A

### Transfer Evidence

    java DigitalForensics transfer evidence_vault EVD-001 Investigator-A Investigator-B Evidence-Room-01 Examination

### Verify Evidence

    java DigitalForensics verify evidence_vault EVD-001

The implementation uses:

- java.security.MessageDigest.
- java.nio.file.
- BufferedInputStream.
- FileChannel.
- Instant for UTC timestamps.
- HexFormat for hexadecimal encoding.
- Exception-based error handling.

## 8. PostgreSQL Implementation

### Requirements

- PostgreSQL 15 or later.
- Permission to install the pgcrypto extension.
- Database privileges for schema and function creation.

### Database Creation

    CREATE DATABASE digital_forensics_db;

### Connect

    psql -U postgres -d digital_forensics_db

### Execute SQL

    \i forensic.sql

The SQL implementation creates the following tables:

| Table | Purpose |
|---|---|
| forensic_cases | Investigation case registration |
| evidence_items | Evidence metadata and hash records |
| custody_events | Chain-of-custody history |
| examination_records | Examination documentation |

It also creates:

- Evidence registration function.
- Custody transfer function.
- Custody hash generation trigger.
- Custody chain verification function.
- Evidence integrity verification function.
- Investigation reporting view.
- Supporting database indexes.
- Immutability triggers.

### Register a Case

    INSERT INTO digital_forensics.forensic_cases (
        case_number,
        case_title,
        investigation_type,
        investigating_officer
    )
    VALUES (
        'CASE-001',
        'Digital Evidence Investigation',
        'CYBERCRIME',
        'Investigator-A'
    )
    RETURNING case_id;

### Register Evidence

Use the UUID returned by the case registration query.

    SELECT digital_forensics.register_evidence(
        '00000000-0000-0000-0000-000000000001',
        'EVD-001',
        'DISK_IMAGE',
        'FILE_COPY',
        'source.img',
        '/evidence/EVD-001.img',
        1048576,
        repeat('a', 64),
        repeat('a', 64),
        'Investigator-A'
    );

The UUID above is an illustrative value. Replace it with the actual case UUID returned by PostgreSQL.

The sample hashes are illustrative and must not be used as real evidence hashes.

### Record Evidence Transfer

    SELECT digital_forensics.transfer_evidence(
        '00000000-0000-0000-0000-000000000002',
        'Investigator-A',
        'Investigator-B',
        'Evidence-Room-01',
        'Forensic examination'
    );

Use the actual evidence UUID returned during registration.

### Verify Chain of Custody

    SELECT digital_forensics.verify_custody_chain(
        '00000000-0000-0000-0000-000000000002'
    );

### Generate Investigation Report

    SELECT *
    FROM digital_forensics.evidence_investigation_report;

## 9. Validation and Security

The implementations include the following controls:

| Control | Purpose |
|---|---|
| Input validation | Rejects invalid identifiers and parameters. |
| Regular-file checks | Restricts file acquisition to regular files. |
| SHA-256 | Checks evidence integrity. |
| File-size validation | Detects unexpected size changes. |
| Duplicate evidence checks | Prevents accidental evidence replacement. |
| Atomic manifest writes | Reduces partial manifest creation. |
| Custody hash chaining | Detects changes to recorded events. |
| Error handling | Reports unsuccessful operations. |
| Read-only file permissions | Provides a basic protection against accidental modification. |
| SQL constraints | Enforces database-level validation. |
| SQL triggers | Prevents ordinary updates and deletions of registered evidence and custody records. |

### Important Security Considerations

File permissions are not equivalent to forensic write protection.

A privileged user may still modify protected files.

A production implementation should include:

1. Hardware write blockers where applicable.
2. Separate acquisition and examination workstations.
3. Encrypted evidence storage.
4. Role-based access control.
5. Multi-factor authentication.
6. Independent audit logging.
7. Digital signatures for exported manifests.
8. Trusted timestamping.
9. Immutable or WORM storage.
10. Regular integrity verification.
11. Secure backups.
12. Documented examiner authorization.
13. Secure key management.
14. Evidence retention and disposal policies.

The supplied implementations are educational examples. They do not establish legal admissibility or compliance with any particular forensic standard.

## 10. Testing and Validation

### Test 1: Successful Acquisition

Create a test file:

    echo Digital Forensics Test > sample.img

Acquire it using the Python implementation:

    python forensic.py acquire --source sample.img --vault evidence_vault --case-id CASE-001 --evidence-id EVD-001 --collector Investigator-A

Expected result:

    Evidence acquired and verified.

### Test 2: Successful Verification

    python forensic.py verify --vault evidence_vault --evidence-id EVD-001

Expected result:

    "sha256_valid": true
    "file_size_valid": true
    "integrity_status": "VERIFIED"

### Test 3: Evidence Modification

Modify the evidence copy:

    python -c "from pathlib import Path; p=Path('evidence_vault/EVD-001.evidence'); p.chmod(0o600); p.write_text('Modified evidence')"

Verify again:

    python forensic.py verify --vault evidence_vault --evidence-id EVD-001

Expected result:

    "integrity_status": "FAILED"

### Test 4: Custody Transfer

    python forensic.py transfer --vault evidence_vault --evidence-id EVD-001 --actor Investigator-A --recipient Investigator-B --location Evidence-Room-01 --reason Examination

Expected result:

    Custody transfer recorded successfully.

### Test 5: Missing Evidence

Attempt to verify an unknown evidence ID.

Expected result:

    ERROR: Evidence manifest not found.

### Test 6: Duplicate Evidence Registration

Attempt to register an existing evidence ID.

Expected result:

    ERROR: Evidence ID already exists.

### Test 7: Custody Tampering

Modify a custody event manually.

Run the verification command.

Expected result:

    Custody event integrity failure.

Run these tests using separate vaults when comparing implementations. The implementations use different manifest and custody formats and are not interchangeable.

## 11. Complexity Analysis

Let:

- N = evidence file size in bytes.
- B = hashing buffer size.
- E = number of custody events.

| Operation | Time complexity | Auxiliary space |
|---|---|---|
| Evidence hashing | O(N) | O(B) |
| Evidence copying | O(N) | O(B) for buffered implementations |
| Acquisition verification | O(N) | O(B) |
| Custody event creation | O(E) in the supplied file-based implementations | O(E) |
| Custody verification | O(E) | O(E) |
| Evidence metadata lookup | O(1) expected in indexed databases | O(1) expected |
| PostgreSQL custody lookup | O(log E + K) with suitable indexes | O(K) result processing |

K represents the number of custody records returned for a particular evidence item.

Hashing and copying are I/O-bound operations for large forensic images.

The file-based implementations load the custody ledger into memory. For large investigations, a transactional database or append-only event storage system is more suitable.

## 12. Limitations

The project intentionally focuses on evidence registration, preservation metadata, and integrity tracking.

It does not implement:

- Physical disk imaging.
- Bit-for-bit acquisition of complete storage devices.
- Deleted-file recovery.
- Partition reconstruction.
- File-system carving.
- RAM acquisition.
- Process memory analysis.
- Malware reverse engineering.
- Network packet reconstruction.
- Mobile device extraction.
- Automated forensic timeline generation.
- Digital signature verification.
- Hardware write-blocker integration.
- Court-specific evidence admissibility procedures.

The PostgreSQL implementation stores evidence metadata and supplied hash values. It does not independently read the original source file or calculate its hash.

The file-based implementations and SQL implementation use different storage models. Their records are not automatically synchronized.

## 13. Recommended Forensic Tools

The following established tools can support practical digital forensic investigations.

| Tool | Primary application |
|---|---|
| Autopsy | Digital forensic examination |
| The Sleuth Kit | File-system and disk analysis |
| FTK Imager | Forensic acquisition and imaging |
| Guymager | Disk imaging |
| Magnet RAM Capture | Volatile memory acquisition |
| Volatility 3 | Memory forensics |
| Wireshark | Network traffic examination |
| Plaso | Forensic timeline creation |
| KAPE | Windows artifact collection |
| ExifTool | Metadata examination |

Tool selection should depend on the investigation requirements, operating environment, acquisition method, validation requirements, and applicable procedures.

## 14. Learning Outcomes

After implementing this project, the learner should understand:

1. Digital forensic evidence acquisition.
2. Differences between physical and logical acquisition.
3. Disk images and memory dumps.
4. SHA-256 hash calculation.
5. Evidence integrity verification.
6. Chain-of-custody documentation.
7. Evidence transfer and accountability.
8. Hash-linked audit records.
9. Database-backed evidence management.
10. Secure evidence preservation.
11. Validation and error handling.
12. Practical limitations of evidence management software.

## 15. Conclusion

This project provides a practical foundation for digital forensic evidence management across Python, JavaScript, C++17, Java 17, and PostgreSQL.

All five implementations address the same central objective: maintaining evidence metadata, recording custody events, and checking evidence integrity through SHA-256 hashing.

The system can serve as a starting point for developing a larger digital forensics case management and evidence governance platform.
