# Memory Forensics Analyzer

## 1. Project Overview

Memory Forensics Analyzer is a cross-language defensive cybersecurity project for analyzing offline memory-forensics metadata.

It identifies potentially suspicious process activity, network connections, loaded DLLs, process handles, executable memory regions, and indicators associated with process injection.

The project provides six independent implementations:

1. Python 3
2. JavaScript (Node.js)
3. C++17
4. Java 17
5. PostgreSQL
6. Technical documentation

All implementations solve the same analytical problem using native language features.

## 2. Objectives

The project focuses on five major memory-forensics areas.

### 2.1 Process Analysis

Examines:

- Process identifiers (PID).
- Parent process identifiers (PPID).
- Process names.
- Executable paths.
- Process signer information.
- Missing parent processes.
- Known memory-analysis and credential-dumping tool names.

A missing parent process is not automatically malicious. It can occur because the parent was terminated or excluded from the collected snapshot.

### 2.2 Network Connection Analysis

Examines:

- Local addresses.
- Remote addresses.
- Connection states.
- Associated process identifiers.
- Established connections.
- Pending outbound connections.

Connection states include:

- ESTABLISHED
- SYN_SENT
- SYN_RECV
- LISTEN
- CLOSE_WAIT
- TIME_WAIT
- CLOSED

Active connections are recorded as informational findings.

Network connections must be correlated with endpoint logs, DNS records, firewall logs, and known application behavior.

### 2.3 DLL and Module Analysis

Examines:

- DLL names.
- DLL paths.
- Associated process identifiers.
- Signature information.
- Unsigned or unverified modules.
- Modules loaded from temporary or download directories.

A DLL without a verified signature is not necessarily malicious.

### 2.4 Handle Analysis

Examines:

- Process handles.
- Thread handles.
- Handle ownership.
- Target process identifiers.
- Cross-process references.

Cross-process handles can be legitimate.

Their significance depends on access rights, process relationships, execution context, and other forensic evidence.

### 2.5 Memory Region Analysis

Examines:

- Memory addresses.
- Region sizes.
- Memory protection attributes.
- Memory allocation types.
- Executable private memory.
- Writable and executable memory.

Important protection attributes:

| Protection | Meaning |
|---|---|
| R | Read |
| W | Write |
| X | Execute |
| RX | Read and execute |
| RW | Read and write |
| WX | Write and execute |
| RWX | Read, write and execute |

Memory types:

| Type | Meaning |
|---|---|
| PRIVATE | Private process memory |
| MEM_PRIVATE | Windows private memory |
| IMAGE | Image-backed memory |
| MAPPED | Mapped memory |
| UNKNOWN | Unclassified memory |

Writable and executable memory can be associated with injected code, shellcode, or dynamically generated code.

Executable private memory can also be legitimate, particularly in applications using just-in-time compilation.

## 3. Detection Architecture

The analyzer uses five primary detection categories.

### Rule 1: Suspicious Process Names

Severity: HIGH

Identifies configured process names associated with memory-analysis or credential-dumping utilities.

This rule uses process-name matching rather than behavioral proof.

### Rule 2: Missing Parent Process

Severity: MEDIUM

Identifies processes whose recorded parent PID is not present in the supplied snapshot.

This can indicate incomplete evidence or an unusual process lifecycle.

### Rule 3: Unverified DLL in Temporary Directories

Severity: HIGH

Identifies DLLs satisfying both conditions:

- Signature information is UNSIGNED, UNKNOWN, or NONE.
- The DLL path contains a configured temporary or download directory.

### Rule 4: Writable and Executable Memory

Severity: HIGH

Identifies memory regions with RWX or WX protection.

These permissions deserve investigation because they allow memory to be modified and executed.

### Rule 5: Executable Private Memory

Severity: MEDIUM

Identifies private memory regions with RX or X protection.

Further investigation can correlate these regions with:

- Thread start addresses.
- Memory allocation history.
- Module mappings.
- Memory page contents.
- Known executable image boundaries.

### Rule 6: Cross-Process Handles

Severity: INFO

Identifies process or thread handles referencing a different PID.

Handle access rights and ownership should be examined before drawing conclusions.

### Rule 7: Active Network Connections

Severity: INFO

Records established and pending network connections for process-level correlation.

An active connection alone does not indicate compromise.

## 4. Input Data Format

All four programming-language implementations use the same tab-separated input format.

Each line represents one forensic artifact.

The supported record types are:

| Record | Fields | Purpose |
|---|---|---|
| PROCESS | 6 | Process metadata |
| CONNECTION | 5 | Network connection |
| DLL | 5 | Loaded DLL |
| HANDLE | 4 | Process or thread handle |
| REGION | 6 | Memory region |

### 4.1 PROCESS

Format:

    PROCESS    pid    ppid    name    path    signer

Example:

    PROCESS    100    1    explorer.exe    C:\Windows\explorer.exe    Microsoft

### 4.2 CONNECTION

Format:

    CONNECTION    pid    local    remote    state

Example:

    CONNECTION    100    192.168.1.10:50000    203.0.113.10:443    ESTABLISHED

### 4.3 DLL

Format:

    DLL    pid    name    path    signer

Example:

    DLL    100    sample.dll    C:\Temp\sample.dll    UNSIGNED

### 4.4 HANDLE

Format:

    HANDLE    pid    type    target

Example:

    HANDLE    100    Process    PID:200

### 4.5 REGION

Format:

    REGION    pid    address    size    protection    type

Example:

    REGION    100    0x100000    4096    RWX    PRIVATE

**Important:** Fields must be separated by actual tab characters, not multiple spaces. Do not include tab characters inside individual field values.

## 5. Example Input Dataset

Create a file named `input.tsv`.

The following content is tab-separated:

    PROCESS	100	1	explorer.exe	C:\Windows\explorer.exe	Microsoft
    PROCESS	200	100	sample.exe	C:\Program Files\Sample\sample.exe	Verified
    PROCESS	300	200	unknown.exe	C:\Temp\unknown.exe	UNSIGNED
    CONNECTION	200	192.168.1.10:50000	203.0.113.10:443	ESTABLISHED
    DLL	300	unknown.dll	C:\Temp\unknown.dll	UNSIGNED
    HANDLE	200	Process	PID:300
    REGION	300	0x100000	4096	RWX	PRIVATE
    REGION	200	0x200000	8192	RX	PRIVATE

Expected analytical results include:

- One unsigned DLL in a temporary directory.
- One writable and executable memory region.
- One executable private memory region.
- One cross-process handle.
- One active network connection.

## 6. Python Implementation

### Requirements

- Python 3.9 or later.
- No external dependencies.

### Execution

Save the Python implementation as:

    memory_forensics.py

Run:

    python memory_forensics.py input.tsv

Save the JSON report:

    python memory_forensics.py --input input.tsv --output report.json

Alternatively, provide input through standard input:

    python memory_forensics.py < input.tsv

### Python Features

- Dataclasses for findings.
- Dictionary-based process lookup.
- Structured JSON reporting.
- Input validation.
- Referential integrity checks.
- Exception handling.
- Severity-based sorting.
- Bounded input processing.

## 7. JavaScript Implementation

### Requirements

- Node.js 18 or later.
- No external npm dependencies.

### Execution

Save the implementation as:

    memory_forensics.js

Run:

    node memory_forensics.js input.tsv

Save the report:

    node memory_forensics.js input.tsv report.json

### JavaScript Features

- ES2022-compatible JavaScript.
- Map-based process indexing.
- Readline streaming input.
- Native filesystem operations.
- Regular-expression validation.
- Structured JSON output.
- Error propagation.
- Input-size restrictions.

## 8. C++17 Implementation

### Requirements

- C++17-compatible compiler.
- GCC, Clang, or another compatible compiler.

### Compilation

Save the implementation as:

    memory_forensics.cpp

Compile using:

    g++ -std=c++17 -O2 -Wall -Wextra -pedantic memory_forensics.cpp -o memory_forensics

### Execution

    ./memory_forensics input.tsv

Standard input is also supported:

    ./memory_forensics < input.tsv

### C++ Features

- Strongly typed structures.
- STL containers.
- Ordered process indexing using `std::map`.
- Regular-expression validation.
- Exception-based error handling.
- Efficient record processing.
- Severity-based sorting.

## 9. Java 17 Implementation

### Requirements

- JDK 17 or later.

### Compilation

Save the implementation as:

    MemoryForensics.java

Compile:

    javac MemoryForensics.java

### Execution

    java MemoryForensics input.tsv

Alternatively:

    java MemoryForensics < input.tsv

### Java Features

- Java records.
- HashMap-based process indexing.
- ArrayList-based artifact collections.
- BufferedReader input processing.
- Pattern and Matcher validation.
- Structured JSON serialization.
- Exception handling.
- Comparator-based sorting.

## 10. PostgreSQL Implementation

### Requirements

- PostgreSQL 14 or later.
- PostgreSQL command-line client (`psql`).

### Database Creation

    createdb memory_forensics

### Execute SQL

    psql -U postgres -d memory_forensics -f memory_forensics.sql

### Database Components

The SQL implementation creates the following tables:

| Table | Purpose |
|---|---|
| processes | Process metadata |
| network_connections | Network activity |
| loaded_dlls | Loaded modules |
| process_handles | Handle metadata |
| memory_regions | Memory allocation metadata |
| forensic_findings | Detection results |

### Analytical Views

`process_forensics_summary`

Provides aggregated process-level forensic statistics.

`forensic_severity_summary`

Provides findings grouped by severity.

`suspicious_memory_regions`

Provides executable memory-region information.

### Important SQL Features

- Primary keys.
- Foreign keys.
- Check constraints.
- Identity columns.
- Indexes.
- Common SQL aggregation operations.
- Case-insensitive comparisons.
- Transaction management.
- Referential integrity.

The SQL implementation includes a demonstration dataset and generates its findings when executed.

## 11. JSON Report Structure

All four programming-language implementations produce a consistent JSON report.

Example:

    {
      "summary": {
        "processes": 3,
        "connections": 1,
        "dlls": 1,
        "handles": 1,
        "memory_regions": 2,
        "findings": 5,
        "high": 2,
        "medium": 1,
        "info": 2
      },
      "findings": [
        {
          "severity": "HIGH",
          "category": "DLL",
          "pid": 300,
          "description": "Unverified DLL loaded from a writable-style path",
          "evidence": "unknown.dll"
        }
      ]
    }

The exact evidence fields contain the information associated with each finding.

## 12. Validation and Error Handling

All implementations include validation for:

- Invalid process identifiers.
- Negative numerical values.
- Duplicate process identifiers.
- Unknown process references.
- Missing fields.
- Incorrect record types.
- Empty text values.
- Excessively long input records.
- Zero-sized memory regions.
- Invalid handle target formats.
- Invalid input files.
- Unsupported input structures.

The implementations also limit the number of input records to reduce excessive resource consumption.

The input is treated as untrusted forensic metadata.

No record is interpreted as executable code or a shell command.

## 13. Complexity Analysis

Let:

- P = number of processes.
- N = number of network connections.
- D = number of loaded DLLs.
- H = number of handles.
- M = number of memory regions.
- F = number of generated findings.

### Time Complexity

| Operation | Python | JavaScript | C++17 | Java |
|---|---|---|---|---|
| Process insertion | O(1) average | O(1) average | O(log P) | O(1) average |
| Reference validation | O(N+D+H+M) average | O(N+D+H+M) average | O((N+D+H+M) log P) | O(N+D+H+M) average |
| DLL analysis | O(D) average | O(D) average | O(D log P) worst case | O(D) average |
| Region analysis | O(M) average | O(M) average | O(M log P) worst case | O(M) average |
| Handle analysis | O(H) average | O(H) average | O(H) | O(H) |
| Network analysis | O(N) | O(N) | O(N) | O(N) |
| Finding sorting | O(F log F) | O(F log F) | O(F log F) | O(F log F) |

The overall analytical complexity is:

    O(P + N + D + H + M + F log F)

The C++ implementation uses ordered maps, so its process-indexing and reference-lookup costs are logarithmic.

### Space Complexity

    O(P + N + D + H + M + F)

The implementations retain parsed records and generated findings in memory.

The input-reading stage is bounded by the configured maximum record count.

## 14. Security Considerations

This project is designed for defensive digital forensics and incident response.

Recommended operational controls:

1. Analyze authorized memory snapshots.
2. Preserve original evidence without modification.
3. Record acquisition timestamps.
4. Maintain evidence provenance.
5. Calculate SHA-256 hashes of original evidence files.
6. Restrict access to forensic datasets.
7. Maintain an audit trail.
8. Correlate findings with endpoint telemetry.
9. Validate DLL signatures independently.
10. Avoid treating individual indicators as proof of compromise.

### False-Positive Considerations

RWX memory can occur in legitimate applications.

Executable private memory can occur in JIT runtimes.

Unsigned DLLs can be legitimate internal software.

Cross-process handles are common in operating systems.

Established network connections are normal application behavior.

The analyzer therefore distinguishes HIGH, MEDIUM, and INFO findings rather than treating all observations as confirmed malicious activity.

## 15. Technical Limitations

This project analyzes supplied metadata rather than acquiring raw physical memory.

It does not independently:

- Capture RAM.
- Parse raw Windows memory images.
- Resolve kernel structures.
- Recover deleted processes.
- Extract complete DLL contents.
- Disassemble executable memory.
- Verify Authenticode signatures.
- Inspect thread execution contexts.
- Decode injected shellcode.
- Reconstruct complete process-injection sequences.

A production forensic workflow should integrate the metadata with validated memory-acquisition and memory-analysis tools.

Useful tools for further study include:

- Volatility 3
- MemProcFS
- WinDbg
- Windows Sysinternals
- YARA
- PE-bear
- Ghidra

## 16. Future Development

Potential improvements include:

1. Volatility 3 plugin integration.
2. Windows memory-image support.
3. Linux process-memory artifact support.
4. macOS memory-forensics support.
5. YARA-based memory scanning.
6. PE header and module validation.
7. Thread start-address analysis.
8. DLL mapping anomaly detection.
9. Process hollowing indicator correlation.
10. Remote thread creation analysis.
11. Memory allocation timeline reconstruction.
12. Network-to-process correlation.
13. Evidence hashing and chain-of-custody tracking.
14. MITRE ATT&CK technique mapping.
15. Interactive forensic dashboards.
16. Automated incident-report generation.

## 17. Learning Outcomes

Completing this project develops practical understanding of:

- Operating-system process structures.
- Virtual memory management.
- Memory protection attributes.
- DLL loading mechanisms.
- Process and thread handles.
- Network socket metadata.
- Process injection indicators.
- Windows memory-management concepts.
- Digital evidence handling.
- Defensive threat hunting.
- Cross-language software development.
- Relational database design.
- Security-oriented data validation.
- Forensic reporting.

## 18. License and Usage

This project is intended for educational cybersecurity research, authorized digital forensics, defensive security monitoring, and incident response.

Use only forensic datasets that you are authorized to examine.

The analyzer provides heuristic observations and does not establish malicious intent or confirm compromise.
