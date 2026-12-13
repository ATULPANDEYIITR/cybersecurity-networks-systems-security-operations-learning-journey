/*
===============================================================================
MEMORY FORENSICS ANALYZER
PostgreSQL 14+

Purpose:
Offline analysis of memory-forensics metadata.

Analyzed categories:
1. Processes and parent-child relationships
2. Network connections
3. Loaded DLLs and signature information
4. Process and thread handles
5. Executable and writable memory regions
6. Potential injected-code indicators

This script does not acquire live process memory, modify processes,
or execute memory injection techniques.

Run:
psql -U postgres -d memory_forensics -f memory_forensics.sql
===============================================================================
*/

BEGIN;

CREATE SCHEMA IF NOT EXISTS memory_forensics;

SET search_path TO memory_forensics, public;

/*
===============================================================================
1. TABLE DEFINITIONS
===============================================================================
*/

CREATE TABLE IF NOT EXISTS processes (
    pid BIGINT PRIMARY KEY CHECK (pid > 0),
    ppid BIGINT NOT NULL CHECK (ppid >= 0),
    process_name TEXT NOT NULL CHECK (
        length(process_name) BETWEEN 1 AND 4096
    ),
    executable_path TEXT NOT NULL CHECK (
        length(executable_path) BETWEEN 1 AND 4096
    ),
    signer TEXT NOT NULL CHECK (
        length(signer) BETWEEN 1 AND 4096
    ),
    captured_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS network_connections (
    connection_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pid BIGINT NOT NULL REFERENCES processes(pid) ON DELETE CASCADE,
    local_address TEXT NOT NULL,
    remote_address TEXT NOT NULL,
    connection_state TEXT NOT NULL CHECK (
        connection_state IN (
            'ESTABLISHED',
            'SYN_SENT',
            'SYN_RECV',
            'LISTEN',
            'CLOSE_WAIT',
            'TIME_WAIT',
            'CLOSED',
            'UNKNOWN'
        )
    )
);

CREATE TABLE IF NOT EXISTS loaded_dlls (
    dll_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pid BIGINT NOT NULL REFERENCES processes(pid) ON DELETE CASCADE,
    dll_name TEXT NOT NULL,
    dll_path TEXT NOT NULL,
    signer TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS process_handles (
    handle_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pid BIGINT NOT NULL REFERENCES processes(pid) ON DELETE CASCADE,
    handle_type TEXT NOT NULL,
    target TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_regions (
    region_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pid BIGINT NOT NULL REFERENCES processes(pid) ON DELETE CASCADE,
    memory_address TEXT NOT NULL,
    region_size BIGINT NOT NULL CHECK (region_size > 0),
    protection TEXT NOT NULL CHECK (
        protection IN ('R', 'W', 'X', 'RX', 'RW', 'WX', 'RWX', 'NONE')
    ),
    region_type TEXT NOT NULL CHECK (
        region_type IN (
            'PRIVATE',
            'MEM_PRIVATE',
            'IMAGE',
            'MAPPED',
            'UNKNOWN'
        )
    )
);

CREATE TABLE IF NOT EXISTS forensic_findings (
    finding_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    severity TEXT NOT NULL CHECK (
        severity IN ('HIGH', 'MEDIUM', 'INFO')
    ),
    category TEXT NOT NULL,
    pid BIGINT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

/*
===============================================================================
2. INDEXES
===============================================================================
*/

CREATE INDEX IF NOT EXISTS idx_connections_pid
    ON network_connections(pid);

CREATE INDEX IF NOT EXISTS idx_connections_state
    ON network_connections(connection_state);

CREATE INDEX IF NOT EXISTS idx_dlls_pid
    ON loaded_dlls(pid);

CREATE INDEX IF NOT EXISTS idx_dlls_signer
    ON loaded_dlls(signer);

CREATE INDEX IF NOT EXISTS idx_handles_pid
    ON process_handles(pid);

CREATE INDEX IF NOT EXISTS idx_regions_pid
    ON memory_regions(pid);

CREATE INDEX IF NOT EXISTS idx_regions_protection
    ON memory_regions(protection);

CREATE INDEX IF NOT EXISTS idx_findings_severity
    ON forensic_findings(severity);

/*
===============================================================================
3. SAMPLE OFFLINE FORENSIC DATA
===============================================================================
*/

INSERT INTO processes (
    pid, ppid, process_name, executable_path, signer
)
VALUES
(
    100, 1, 'explorer.exe',
    'C:\Windows\explorer.exe',
    'Microsoft'
),
(
    200, 100, 'sample.exe',
    'C:\Program Files\Sample\sample.exe',
    'Verified'
),
(
    300, 200, 'unknown.exe',
    'C:\Temp\unknown.exe',
    'UNSIGNED'
)
ON CONFLICT (pid) DO NOTHING;

INSERT INTO network_connections (
    pid, local_address, remote_address, connection_state
)
SELECT 200, '192.168.1.10:50000', '203.0.113.10:443', 'ESTABLISHED'
WHERE EXISTS (
    SELECT 1 FROM processes WHERE pid = 200
);

INSERT INTO loaded_dlls (
    pid, dll_name, dll_path, signer
)
SELECT
    300,
    'unknown.dll',
    'C:\Temp\unknown.dll',
    'UNSIGNED'
WHERE EXISTS (
    SELECT 1 FROM processes WHERE pid = 300
);

INSERT INTO process_handles (
    pid, handle_type, target
)
SELECT 200, 'Process', 'PID:300'
WHERE EXISTS (
    SELECT 1 FROM processes WHERE pid = 200
);

INSERT INTO memory_regions (
    pid, memory_address, region_size, protection, region_type
)
SELECT
    300,
    '0x100000',
    4096,
    'RWX',
    'PRIVATE'
WHERE EXISTS (
    SELECT 1 FROM processes WHERE pid = 300
);

/*
===============================================================================
4. FINDING GENERATION
===============================================================================
*/

TRUNCATE TABLE forensic_findings RESTART IDENTITY;

/*
4.1 Known suspicious process names.
A name match is an investigative lead, not proof of malicious activity.
*/

INSERT INTO forensic_findings (
    severity, category, pid, description, evidence
)
SELECT
    'HIGH',
    'PROCESS',
    pid,
    'Known memory-analysis or credential-dumping tool name',
    process_name
FROM processes
WHERE lower(process_name) IN (
    'mimikatz.exe',
    'procdump.exe',
    'nanodump.exe'
);

/*
4.2 Parent processes absent from the supplied snapshot.
*/

INSERT INTO forensic_findings (
    severity, category, pid, description, evidence
)
SELECT
    'MEDIUM',
    'PROCESS',
    child.pid,
    'Parent process absent from supplied snapshot',
    'PPID=' || child.ppid::TEXT
FROM processes child
WHERE child.ppid <> 0
AND NOT EXISTS (
    SELECT 1
    FROM processes parent
    WHERE parent.pid = child.ppid
);

/*
4.3 Unverified DLLs in writable-style directories.
*/

INSERT INTO forensic_findings (
    severity, category, pid, description, evidence
)
SELECT
    'HIGH',
    'DLL',
    pid,
    'Unverified DLL loaded from a writable-style path',
    dll_name || ' | ' || dll_path || ' | ' || signer
FROM loaded_dlls
WHERE upper(signer) IN ('UNSIGNED', 'UNKNOWN', 'NONE')
AND (
    position('\temp\' IN lower(replace(dll_path, '/', '\'))) > 0
    OR position('\tmp\' IN lower(replace(dll_path, '/', '\'))) > 0
    OR position('\downloads\' IN lower(replace(dll_path, '/', '\'))) > 0
    OR position(
        '\appdata\local\temp\'
        IN lower(replace(dll_path, '/', '\'))
    ) > 0
);

/*
4.4 Simultaneous write and execute permissions.
*/

INSERT INTO forensic_findings (
    severity, category, pid, description, evidence
)
SELECT
    'HIGH',
    'INJECTED_CODE',
    pid,
    'Memory region has simultaneous write and execute permissions',
    'Address=' || memory_address
        || '; Size=' || region_size::TEXT
        || '; Protection=' || protection
        || '; Type=' || region_type
FROM memory_regions
WHERE protection IN ('RWX', 'WX');

/*
4.5 Executable private memory regions.
These can be legitimate JIT-generated code or other runtime allocations.
*/

INSERT INTO forensic_findings (
    severity, category, pid, description, evidence
)
SELECT
    'MEDIUM',
    'INJECTED_CODE',
    pid,
    'Executable private memory region requires investigation',
    'Address=' || memory_address
        || '; Size=' || region_size::TEXT
        || '; Protection=' || protection
FROM memory_regions
WHERE protection IN ('RX', 'X')
AND region_type IN ('PRIVATE', 'MEM_PRIVATE');

/*
4.6 Cross-process or cross-thread handles.
*/

INSERT INTO forensic_findings (
    severity, category, pid, description, evidence
)
SELECT
    'INFO',
    'HANDLE',
    h.pid,
    'Cross-process or cross-thread handle observed',
    'Type=' || h.handle_type
        || '; Target=' || h.target
FROM process_handles h
WHERE lower(h.handle_type) IN ('process', 'thread')
AND h.target ~ '^PID:[0-9]+$'
AND substring(h.target FROM 5)::BIGINT <> h.pid;

/*
4.7 Active and pending network connections.
*/

INSERT INTO forensic_findings (
    severity, category, pid, description, evidence
)
SELECT
    'INFO',
    'NETWORK',
    pid,
    'Active or pending network connection observed',
    local_address || ' -> ' || remote_address
        || '; State=' || connection_state
FROM network_connections
WHERE connection_state IN ('ESTABLISHED', 'SYN_SENT');

/*
===============================================================================
5. ANALYTICAL VIEWS
===============================================================================
*/

CREATE OR REPLACE VIEW process_forensics_summary AS
SELECT
    p.pid,
    p.ppid,
    p.process_name,
    p.executable_path,
    p.signer,
    COUNT(DISTINCT n.connection_id) AS network_connections,
    COUNT(DISTINCT d.dll_id) AS loaded_dlls,
    COUNT(DISTINCT h.handle_id) AS handles,
    COUNT(DISTINCT r.region_id) AS memory_regions,
    COUNT(DISTINCT f.finding_id) AS findings
FROM processes p
LEFT JOIN network_connections n ON n.pid = p.pid
LEFT JOIN loaded_dlls d ON d.pid = p.pid
LEFT JOIN process_handles h ON h.pid = p.pid
LEFT JOIN memory_regions r ON r.pid = p.pid
LEFT JOIN forensic_findings f ON f.pid = p.pid
GROUP BY
    p.pid,
    p.ppid,
    p.process_name,
    p.executable_path,
    p.signer;

CREATE OR REPLACE VIEW forensic_severity_summary AS
SELECT
    severity,
    COUNT(*) AS finding_count
FROM forensic_findings
GROUP BY severity;

CREATE OR REPLACE VIEW suspicious_memory_regions AS
SELECT
    r.pid,
    p.process_name,
    r.memory_address,
    r.region_size,
    r.protection,
    r.region_type,
    CASE
        WHEN r.protection IN ('RWX', 'WX')
            THEN 'HIGH'
        WHEN r.protection IN ('RX', 'X')
             AND r.region_type IN ('PRIVATE', 'MEM_PRIVATE')
            THEN 'MEDIUM'
        ELSE 'INFO'
    END AS risk_level
FROM memory_regions r
JOIN processes p ON p.pid = r.pid
WHERE r.protection IN ('RWX', 'WX', 'RX', 'X');

/*
===============================================================================
6. REPORT QUERIES
===============================================================================
*/

-- Overall dataset statistics.

SELECT
    (SELECT COUNT(*) FROM processes) AS processes,
    (SELECT COUNT(*) FROM network_connections) AS connections,
    (SELECT COUNT(*) FROM loaded_dlls) AS dlls,
    (SELECT COUNT(*) FROM process_handles) AS handles,
    (SELECT COUNT(*) FROM memory_regions) AS memory_regions,
    (SELECT COUNT(*) FROM forensic_findings) AS findings;

-- Findings ordered by severity and process.

SELECT
    finding_id,
    severity,
    category,
    pid,
    description,
    evidence,
    detected_at
FROM forensic_findings
ORDER BY
    CASE severity
        WHEN 'HIGH' THEN 1
        WHEN 'MEDIUM' THEN 2
        ELSE 3
    END,
    pid,
    category;

-- Per-process forensic summary.

SELECT *
FROM process_forensics_summary
ORDER BY pid;

-- Severity distribution.

SELECT *
FROM forensic_severity_summary
ORDER BY
    CASE severity
        WHEN 'HIGH' THEN 1
        WHEN 'MEDIUM' THEN 2
        ELSE 3
    END;

-- Suspicious memory-region summary.

SELECT *
FROM suspicious_memory_regions
ORDER BY
    CASE risk_level
        WHEN 'HIGH' THEN 1
        WHEN 'MEDIUM' THEN 2
        ELSE 3
    END,
    pid;

COMMIT;

/*
===============================================================================
7. OPERATIONAL AND SECURITY CONSIDERATIONS
===============================================================================

- Use authenticated, authorized forensic snapshots.
- Preserve original evidence and calculate cryptographic hashes separately.
- Maintain acquisition timestamps and source metadata.
- Do not treat a single heuristic as proof of compromise.
- Validate process identity and parent-child relationships.
- Correlate network activity with process and endpoint evidence.
- Verify DLL signatures using a trusted signature-verification process.
- Correlate executable private regions with thread start addresses and
  memory allocation history when those artifacts are available.
- Treat cross-process handles as contextual evidence.
- Apply appropriate database permissions to forensic evidence.
- Retain an audit trail for evidence ingestion and analysis.
===============================================================================
*/
