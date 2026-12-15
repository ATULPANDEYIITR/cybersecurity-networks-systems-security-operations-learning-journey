/*
===============================================================================
WINDOWS FORENSICS ARTIFACT ANALYZER
PostgreSQL 18 compatible
===============================================================================

Purpose:
1. Store normalized Windows forensic artifacts.
2. Analyze Prefetch, Amcache, Shimcache, Event Logs and Registry records.
3. Correlate evidence by normalized executable path.
4. Identify potential persistence indicators.
5. Generate an investigation summary.

Evidence acquisition and parsing should be performed separately using
forensic tools such as KAPE and Eric Zimmerman utilities.

This script analyzes normalized records and does not modify original evidence.
*/

BEGIN;

CREATE SCHEMA IF NOT EXISTS windows_forensics;

SET search_path TO windows_forensics, public;

CREATE TABLE IF NOT EXISTS forensic_artifacts (
    artifact_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    artifact_type TEXT NOT NULL CHECK (
        artifact_type IN (
            'prefetch',
            'amcache',
            'shimcache',
            'eventlog',
            'registry'
        )
    ),

    observed_at TIMESTAMPTZ NOT NULL,

    executable_path TEXT NOT NULL
        CHECK (length(trim(executable_path)) > 0),

    normalized_path TEXT GENERATED ALWAYS AS (
        lower(replace(trim(executable_path), '/', E'\\'))
    ) STORED,

    sha256 CHAR(64) CHECK (
        sha256 IS NULL OR sha256 ~ '^[a-fA-F0-9]{64}$'
    ),

    event_id INTEGER CHECK (
        event_id IS NULL OR event_id >= 0
    ),

    details TEXT NOT NULL DEFAULT '',

    source_file TEXT,

    imported_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_forensic_artifact_path
    ON forensic_artifacts (normalized_path);

CREATE INDEX IF NOT EXISTS idx_forensic_artifact_timestamp
    ON forensic_artifacts (observed_at);

CREATE INDEX IF NOT EXISTS idx_forensic_artifact_type
    ON forensic_artifacts (artifact_type);

CREATE INDEX IF NOT EXISTS idx_forensic_artifact_sha256
    ON forensic_artifacts (sha256)
    WHERE sha256 IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_forensic_artifact_event
    ON forensic_artifacts (event_id)
    WHERE event_id IS NOT NULL;


/*
------------------------------------------------------------------------------
1. Import normalized evidence.

Expected CSV columns:

timestamp,artifact,path,sha256,event_id,details

Example:
2026-12-15T10:00:00Z,prefetch,C:\Windows\System32\cmd.exe,<64-char-hash>,,Prefetch record

Execute COPY from a trusted PostgreSQL server-side file location,
or use psql \copy from the client.
------------------------------------------------------------------------------
*/

/*
Example client-side import:

\copy windows_forensics.forensic_artifacts
(observed_at, artifact_type, executable_path, sha256, event_id, details)
FROM 'forensic_artifacts.csv'
WITH (FORMAT CSV, HEADER TRUE, ENCODING 'UTF8');

For CSV files with the exact six-column normalized format, map
timestamp to observed_at and artifact to artifact_type during preprocessing.
*/


/*
------------------------------------------------------------------------------
2. Evidence classification view
------------------------------------------------------------------------------
*/

CREATE OR REPLACE VIEW artifact_classification AS
SELECT
    artifact_id,
    artifact_type,
    observed_at,
    executable_path,
    normalized_path,
    sha256,
    event_id,
    details,

    CASE
        WHEN artifact_type = 'prefetch'
            THEN 'execution_evidence'

        WHEN artifact_type = 'eventlog'
             AND event_id IN (1, 4688)
            THEN 'execution_evidence'

        WHEN artifact_type = 'amcache'
            THEN 'inventory_evidence'

        WHEN artifact_type = 'shimcache'
            THEN 'compatibility_evidence'

        WHEN artifact_type = 'registry'
             AND (
                lower(details) LIKE '%currentversion\run%'
                OR lower(details) LIKE '%currentversion\runonce%'
                OR lower(details) LIKE '%services\%'
                OR lower(details) LIKE '%winlogon%'
                OR lower(details) LIKE '%image file execution options%'
             )
            THEN 'persistence_indicator'

        WHEN artifact_type = 'registry'
            THEN 'registry_evidence'

        ELSE 'informational'
    END AS classification,

    CASE
        WHEN artifact_type = 'prefetch'
            THEN 'Prefetch execution-related artifact'

        WHEN artifact_type = 'eventlog'
             AND event_id IN (1, 4688)
            THEN 'Process creation event'

        WHEN artifact_type = 'amcache'
            THEN 'Application inventory evidence'

        WHEN artifact_type = 'shimcache'
            THEN 'Application compatibility evidence; not proof of execution'

        WHEN artifact_type = 'registry'
             AND (
                lower(details) LIKE '%currentversion\run%'
                OR lower(details) LIKE '%currentversion\runonce%'
                OR lower(details) LIKE '%services\%'
                OR lower(details) LIKE '%winlogon%'
                OR lower(details) LIKE '%image file execution options%'
             )
            THEN 'Potential persistence registry entry'

        ELSE 'Additional forensic context required'
    END AS explanation

FROM forensic_artifacts;


/*
------------------------------------------------------------------------------
3. Correlation view
------------------------------------------------------------------------------
*/

CREATE OR REPLACE VIEW executable_correlation AS
SELECT
    normalized_path,

    MIN(executable_path) AS executable_path,

    COUNT(*) AS artifact_count,

    COUNT(DISTINCT artifact_type) AS distinct_artifact_types,

    ARRAY_AGG(
        DISTINCT artifact_type ORDER BY artifact_type
    ) AS artifacts,

    ARRAY_AGG(
        DISTINCT sha256 ORDER BY sha256
    ) FILTER (WHERE sha256 IS NOT NULL) AS sha256_values,

    BOOL_OR(
        classification = 'execution_evidence'
    ) AS execution_corroborated,

    ARRAY_AGG(
        DISTINCT artifact_type ORDER BY artifact_type
    ) FILTER (
        WHERE classification = 'execution_evidence'
    ) AS execution_sources,

    ARRAY_AGG(
        DISTINCT artifact_type ORDER BY artifact_type
    ) FILTER (
        WHERE artifact_type IN ('amcache', 'shimcache')
    ) AS inventory_sources,

    BOOL_OR(
        classification = 'persistence_indicator'
    ) AS persistence_indicator,

    MIN(observed_at) AS first_observed,

    MAX(observed_at) AS last_observed,

    CASE
        WHEN BOOL_OR(
            classification = 'persistence_indicator'
        )
            THEN 'POTENTIAL_PERSISTENCE'

        WHEN BOOL_OR(
            classification = 'execution_evidence'
        )
            THEN 'EXECUTION_EVIDENCE'

        WHEN BOOL_OR(
            classification IN (
                'inventory_evidence',
                'compatibility_evidence'
            )
        )
            THEN 'INVENTORY_OR_COMPATIBILITY_ONLY'

        ELSE 'REVIEW_REQUIRED'
    END AS assessment

FROM artifact_classification

GROUP BY normalized_path;


/*
------------------------------------------------------------------------------
4. Forensic investigation summary
------------------------------------------------------------------------------
*/

CREATE OR REPLACE VIEW forensic_summary AS
SELECT
    COUNT(*) AS total_records,

    COUNT(*) FILTER (
        WHERE artifact_type = 'prefetch'
    ) AS prefetch_records,

    COUNT(*) FILTER (
        WHERE artifact_type = 'amcache'
    ) AS amcache_records,

    COUNT(*) FILTER (
        WHERE artifact_type = 'shimcache'
    ) AS shimcache_records,

    COUNT(*) FILTER (
        WHERE artifact_type = 'eventlog'
    ) AS eventlog_records,

    COUNT(*) FILTER (
        WHERE artifact_type = 'registry'
    ) AS registry_records,

    COUNT(DISTINCT normalized_path) AS unique_executable_paths

FROM forensic_artifacts;


/*
------------------------------------------------------------------------------
5. Process execution evidence
------------------------------------------------------------------------------
*/

CREATE OR REPLACE VIEW execution_evidence AS
SELECT
    artifact_id,
    artifact_type,
    observed_at,
    executable_path,
    sha256,
    event_id,
    details

FROM artifact_classification

WHERE classification = 'execution_evidence';


/*
------------------------------------------------------------------------------
6. Potential persistence indicators
------------------------------------------------------------------------------
*/

CREATE OR REPLACE VIEW persistence_findings AS
SELECT
    artifact_id,
    observed_at,
    executable_path,
    details,
    classification,
    explanation

FROM artifact_classification

WHERE classification = 'persistence_indicator';


/*
------------------------------------------------------------------------------
7. Timeline investigation
------------------------------------------------------------------------------
*/

CREATE OR REPLACE FUNCTION get_forensic_timeline(
    p_start TIMESTAMPTZ,
    p_end TIMESTAMPTZ
)
RETURNS TABLE (
    timeline_timestamp TIMESTAMPTZ,
    artifact TEXT,
    executable TEXT,
    sha256_value TEXT,
    event_identifier INTEGER,
    classification TEXT,
    artifact_details TEXT
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    IF p_start IS NULL OR p_end IS NULL THEN
        RAISE EXCEPTION 'Start and end timestamps are required';
    END IF;

    IF p_start > p_end THEN
        RAISE EXCEPTION 'Start timestamp cannot exceed end timestamp';
    END IF;

    RETURN QUERY
    SELECT
        a.observed_at,
        a.artifact_type,
        a.executable_path,
        a.sha256::TEXT,
        a.event_id,
        a.classification,
        a.details

    FROM artifact_classification AS a

    WHERE a.observed_at BETWEEN p_start AND p_end

    ORDER BY a.observed_at, a.artifact_id;
END;
$$;


/*
------------------------------------------------------------------------------
8. Investigation queries
------------------------------------------------------------------------------
*/

-- Query 1: Overall evidence summary.
SELECT *
FROM forensic_summary;


-- Query 2: Correlated executable evidence.
SELECT *
FROM executable_correlation
ORDER BY artifact_count DESC, executable_path;


-- Query 3: Potential persistence findings.
SELECT *
FROM persistence_findings
ORDER BY observed_at DESC;


-- Query 4: Process creation events.
SELECT *
FROM execution_evidence
WHERE artifact_type = 'eventlog'
ORDER BY observed_at DESC;


-- Query 5: Executables supported by multiple artifact types.
SELECT *
FROM executable_correlation
WHERE distinct_artifact_types >= 2
ORDER BY distinct_artifact_types DESC, executable_path;


-- Query 6: Hash-based evidence correlation.
SELECT
    sha256,
    COUNT(*) AS occurrence_count,
    COUNT(DISTINCT normalized_path) AS distinct_paths,
    ARRAY_AGG(DISTINCT artifact_type) AS artifact_types

FROM forensic_artifacts

WHERE sha256 IS NOT NULL

GROUP BY sha256

HAVING COUNT(*) > 1

ORDER BY occurrence_count DESC;


/*
------------------------------------------------------------------------------
9. Optional test data

The following transaction inserts synthetic records only.
Remove the surrounding transaction or roll it back to discard them.
------------------------------------------------------------------------------
*/

SAVEPOINT synthetic_test_data;

INSERT INTO forensic_artifacts (
    artifact_type,
    observed_at,
    executable_path,
    sha256,
    event_id,
    details
)
VALUES
(
    'prefetch',
    '2026-12-15 10:00:00+00',
    'C:\Windows\System32\cmd.exe',
    repeat('a', 64),
    NULL,
    'Synthetic Prefetch evidence'
),
(
    'amcache',
    '2026-12-15 10:01:00+00',
    'C:\Windows\System32\cmd.exe',
    repeat('a', 64),
    NULL,
    'Synthetic application inventory'
),
(
    'shimcache',
    '2026-12-15 10:02:00+00',
    'C:\Windows\System32\cmd.exe',
    NULL,
    NULL,
    'Synthetic compatibility evidence'
),
(
    'eventlog',
    '2026-12-15 10:03:00+00',
    'C:\Windows\System32\cmd.exe',
    NULL,
    4688,
    'Synthetic process creation event'
),
(
    'registry',
    '2026-12-15 10:04:00+00',
    'C:\Program Files\Example\agent.exe',
    NULL,
    NULL,
    'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
);

-- Inspect the synthetic findings.
SELECT *
FROM executable_correlation
ORDER BY executable_path;

SELECT *
FROM forensic_summary;

-- Preserve the database without synthetic records.
ROLLBACK TO SAVEPOINT synthetic_test_data;

COMMIT;


/*
------------------------------------------------------------------------------
10. Security and forensic considerations
------------------------------------------------------------------------------

- Preserve original evidence and its cryptographic hashes.
- Restrict access to forensic evidence tables.
- Use read-only database roles for investigation.
- Record acquisition metadata separately.
- Preserve original timestamps and timezone information.
- Do not treat Shimcache or Amcache as independent proof of execution.
- Correlate Event IDs with event providers and channel context.
- Registry indicators require validation against complete key and value data.
- Maintain chain-of-custody documentation.
*/
