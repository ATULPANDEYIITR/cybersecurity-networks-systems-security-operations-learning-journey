/*
===============================================================================
DISK FORENSICS EVIDENCE ANALYZER
PostgreSQL 14+

Purpose:
    Store, validate, classify, and analyze disk forensic evidence.

Supported artifacts:
    1. Filesystem artifacts
    2. Browser history records
    3. Deleted-file evidence
    4. File metadata
    5. UTC timestamps
    6. SHA-256 evidence hashes

Security:
    - Constraints enforce data integrity.
    - Evidence records are immutable through the supplied trigger.
    - Parameterized queries should be used by applications.
    - No filesystem modification or deleted-file recovery is performed.
===============================================================================
*/

BEGIN;

CREATE SCHEMA IF NOT EXISTS disk_forensics;

SET search_path TO disk_forensics, public;

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    artifact_type VARCHAR(32) NOT NULL,

    artifact_path TEXT NOT NULL DEFAULT '',

    evidence_source TEXT NOT NULL DEFAULT '',

    created_utc TIMESTAMPTZ,

    modified_utc TIMESTAMPTZ,

    accessed_utc TIMESTAMPTZ,

    size_bytes BIGINT,

    sha256 CHAR(64),

    browser_url TEXT,

    browser_title TEXT,

    is_deleted BOOLEAN NOT NULL DEFAULT FALSE,

    hash_verification VARCHAR(32) NOT NULL
        DEFAULT 'not_requested',

    imported_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT valid_artifact_type CHECK (
        artifact_type IN (
            'filesystem',
            'browser_history',
            'deleted_file',
            'metadata'
        )
    ),

    CONSTRAINT valid_size CHECK (
        size_bytes IS NULL OR size_bytes >= 0
    ),

    CONSTRAINT valid_sha256 CHECK (
        sha256 IS NULL OR sha256 ~ '^[a-fA-F0-9]{64}$'
    ),

    CONSTRAINT valid_hash_verification CHECK (
        hash_verification IN (
            'not_requested',
            'match',
            'mismatch',
            'file_unavailable'
        )
    ),

    CONSTRAINT browser_url_type CHECK (
        artifact_type <> 'browser_history'
        OR browser_url IS NOT NULL
    )
);

CREATE INDEX IF NOT EXISTS idx_evidence_type
    ON evidence (artifact_type);

CREATE INDEX IF NOT EXISTS idx_evidence_modified
    ON evidence (modified_utc DESC NULLS LAST);

CREATE INDEX IF NOT EXISTS idx_evidence_created
    ON evidence (created_utc DESC NULLS LAST);

CREATE INDEX IF NOT EXISTS idx_evidence_deleted
    ON evidence (is_deleted)
    WHERE is_deleted = TRUE;

CREATE INDEX IF NOT EXISTS idx_evidence_hash
    ON evidence (sha256)
    WHERE sha256 IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_browser_history_url
    ON evidence (browser_url)
    WHERE artifact_type = 'browser_history';

/*
Prevent accidental modification of previously imported evidence.
Corrections should be represented as separate evidence records or managed
through a controlled administrative process.
*/

CREATE OR REPLACE FUNCTION prevent_evidence_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Evidence records are immutable. Create a new evidence record.';
END;
$$;

DROP TRIGGER IF EXISTS evidence_immutable_trigger ON evidence;

CREATE TRIGGER evidence_immutable_trigger
BEFORE UPDATE OR DELETE ON evidence
FOR EACH ROW
EXECUTE FUNCTION prevent_evidence_modification();

/*
Import staging table.

Import the CSV using PostgreSQL COPY or psql \copy into this table.
CSV columns must follow the Python, JavaScript, C++17, and Java 17
manifest format.
*/

CREATE TABLE IF NOT EXISTS evidence_staging (
    artifact_type TEXT,
    path TEXT,
    source TEXT,
    created_utc TEXT,
    modified_utc TEXT,
    accessed_utc TEXT,
    size_bytes TEXT,
    sha256 TEXT,
    url TEXT,
    title TEXT,
    deleted TEXT
);

/*
Validate and transfer staging records.

Invalid records remain in staging and are not inserted.
*/

CREATE OR REPLACE FUNCTION import_valid_evidence()
RETURNS TABLE (
    inserted_count BIGINT,
    rejected_count BIGINT
)
LANGUAGE plpgsql
AS $$
DECLARE
    valid_count BIGINT;
    invalid_count BIGINT;
BEGIN

    WITH normalized AS (
        SELECT
            LOWER(TRIM(s.artifact_type)) AS artifact_type,
            COALESCE(s.path, '') AS artifact_path,
            COALESCE(s.source, '') AS evidence_source,

            NULLIF(TRIM(s.created_utc), '')::TIMESTAMPTZ
                AS created_utc,

            NULLIF(TRIM(s.modified_utc), '')::TIMESTAMPTZ
                AS modified_utc,

            NULLIF(TRIM(s.accessed_utc), '')::TIMESTAMPTZ
                AS accessed_utc,

            NULLIF(TRIM(s.size_bytes), '')::BIGINT
                AS size_bytes,

            LOWER(NULLIF(TRIM(s.sha256), '')) AS sha256,

            NULLIF(TRIM(s.url), '') AS browser_url,

            NULLIF(TRIM(s.title), '') AS browser_title,

            LOWER(TRIM(COALESCE(s.deleted, 'false'))) IN (
                'true', '1', 'yes'
            ) AS is_deleted

        FROM evidence_staging s
        WHERE LOWER(TRIM(s.artifact_type)) IN (
            'filesystem',
            'browser_history',
            'deleted_file',
            'metadata'
        )
        AND (
            NULLIF(TRIM(s.size_bytes), '') IS NULL
            OR TRIM(s.size_bytes) ~ '^[0-9]+$'
        )
        AND (
            NULLIF(TRIM(s.sha256), '') IS NULL
            OR TRIM(s.sha256) ~ '^[a-fA-F0-9]{64}$'
        )
    ),
    inserted AS (
        INSERT INTO evidence (
            artifact_type,
            artifact_path,
            evidence_source,
            created_utc,
            modified_utc,
            accessed_utc,
            size_bytes,
            sha256,
            browser_url,
            browser_title,
            is_deleted
        )
        SELECT
            artifact_type,
            artifact_path,
            evidence_source,
            created_utc,
            modified_utc,
            accessed_utc,
            size_bytes,
            sha256,
            browser_url,
            browser_title,
            is_deleted
        FROM normalized
        WHERE artifact_type <> 'browser_history'
           OR browser_url IS NOT NULL
        RETURNING evidence_id
    )
    SELECT COUNT(*) INTO valid_count FROM inserted;

    SELECT COUNT(*) INTO invalid_count
    FROM evidence_staging s
    WHERE LOWER(TRIM(COALESCE(s.artifact_type, ''))) NOT IN (
        'filesystem',
        'browser_history',
        'deleted_file',
        'metadata'
    )
    OR (
        NULLIF(TRIM(s.size_bytes), '') IS NOT NULL
        AND TRIM(s.size_bytes) !~ '^[0-9]+$'
    )
    OR (
        NULLIF(TRIM(s.sha256), '') IS NOT NULL
        AND TRIM(s.sha256) !~ '^[a-fA-F0-9]{64}$'
    )
    OR (
        LOWER(TRIM(COALESCE(s.artifact_type, ''))) = 'browser_history'
        AND NULLIF(TRIM(s.url), '') IS NULL
    );

    RETURN QUERY SELECT valid_count, invalid_count;
END;
$$;

/*
===============================================================================
REPORT 1: Overall evidence inventory
===============================================================================
*/

CREATE OR REPLACE VIEW evidence_inventory AS
SELECT
    artifact_type,
    COUNT(*) AS total_artifacts,
    COUNT(*) FILTER (
        WHERE is_deleted
    ) AS deleted_artifacts,
    COUNT(*) FILTER (
        WHERE sha256 IS NOT NULL
    ) AS artifacts_with_hashes,
    COUNT(*) FILTER (
        WHERE created_utc IS NOT NULL
    ) AS artifacts_with_creation_time,
    COUNT(*) FILTER (
        WHERE modified_utc IS NOT NULL
    ) AS artifacts_with_modification_time
FROM evidence
GROUP BY artifact_type;

/*
===============================================================================
REPORT 2: Browser history analysis
===============================================================================
*/

CREATE OR REPLACE VIEW browser_history_analysis AS
SELECT
    evidence_id,
    browser_url,
    browser_title,
    evidence_source,
    created_utc,
    modified_utc,
    imported_at
FROM evidence
WHERE artifact_type = 'browser_history'
ORDER BY created_utc DESC NULLS LAST;

/*
===============================================================================
REPORT 3: Deleted-file evidence
===============================================================================
*/

CREATE OR REPLACE VIEW deleted_file_analysis AS
SELECT
    evidence_id,
    artifact_path,
    evidence_source,
    size_bytes,
    sha256,
    created_utc,
    modified_utc,
    accessed_utc,
    hash_verification
FROM evidence
WHERE is_deleted = TRUE
   OR artifact_type = 'deleted_file';

/*
===============================================================================
REPORT 4: Timeline analysis
===============================================================================
*/

CREATE OR REPLACE VIEW forensic_timeline AS
SELECT
    evidence_id,
    artifact_type,
    artifact_path,
    evidence_source,
    'created'::TEXT AS event_type,
    created_utc AS event_timestamp
FROM evidence
WHERE created_utc IS NOT NULL

UNION ALL

SELECT
    evidence_id,
    artifact_type,
    artifact_path,
    evidence_source,
    'modified',
    modified_utc
FROM evidence
WHERE modified_utc IS NOT NULL

UNION ALL

SELECT
    evidence_id,
    artifact_type,
    artifact_path,
    evidence_source,
    'accessed',
    accessed_utc
FROM evidence
WHERE accessed_utc IS NOT NULL;

/*
===============================================================================
REPORT 5: Hash verification summary
===============================================================================
*/

CREATE OR REPLACE VIEW hash_verification_summary AS
SELECT
    hash_verification,
    COUNT(*) AS record_count
FROM evidence
GROUP BY hash_verification;

/*
===============================================================================
REPORT 6: Potentially inconsistent timestamps
===============================================================================
*/

CREATE OR REPLACE VIEW timestamp_anomalies AS
SELECT
    evidence_id,
    artifact_type,
    artifact_path,
    created_utc,
    modified_utc,
    accessed_utc,
    CASE
        WHEN created_utc > modified_utc
            THEN 'creation_after_modification'
        WHEN modified_utc > CURRENT_TIMESTAMP
            THEN 'future_modification_timestamp'
        WHEN created_utc > CURRENT_TIMESTAMP
            THEN 'future_creation_timestamp'
        ELSE 'no_detected_anomaly'
    END AS anomaly
FROM evidence
WHERE
    (created_utc IS NOT NULL AND modified_utc IS NOT NULL
        AND created_utc > modified_utc)
    OR (modified_utc > CURRENT_TIMESTAMP)
    OR (created_utc > CURRENT_TIMESTAMP);

/*
===============================================================================
REPORT 7: Evidence integrity overview
===============================================================================
*/

CREATE OR REPLACE VIEW evidence_integrity_overview AS
SELECT
    COUNT(*) AS total_records,

    COUNT(*) FILTER (
        WHERE hash_verification = 'match'
    ) AS matching_hashes,

    COUNT(*) FILTER (
        WHERE hash_verification = 'mismatch'
    ) AS mismatching_hashes,

    COUNT(*) FILTER (
        WHERE hash_verification = 'file_unavailable'
    ) AS unavailable_files,

    COUNT(*) FILTER (
        WHERE sha256 IS NULL
    ) AS missing_hashes,

    COUNT(*) FILTER (
        WHERE is_deleted
    ) AS deleted_records

FROM evidence;

COMMIT;

/*
===============================================================================
EXECUTION EXAMPLES
===============================================================================

1. Load CSV into staging using psql:

   \copy disk_forensics.evidence_staging FROM 'evidence.csv'
   WITH (FORMAT CSV, HEADER TRUE, ENCODING 'UTF8');

2. Import validated records:

   SELECT * FROM disk_forensics.import_valid_evidence();

3. View inventory:

   SELECT * FROM disk_forensics.evidence_inventory;

4. Review browser history:

   SELECT * FROM disk_forensics.browser_history_analysis;

5. Review deleted-file evidence:

   SELECT * FROM disk_forensics.deleted_file_analysis;

6. Examine timeline:

   SELECT *
   FROM disk_forensics.forensic_timeline
   ORDER BY event_timestamp;

7. Examine hash results:

   SELECT * FROM disk_forensics.hash_verification_summary;

8. Examine timestamp anomalies:

   SELECT * FROM disk_forensics.timestamp_anomalies;

9. Examine evidence integrity:

   SELECT * FROM disk_forensics.evidence_integrity_overview;

IMPORTANT:
    SHA-256 hashes must be calculated by a trusted evidence acquisition
    process before importing the manifest. PostgreSQL does not independently
    access or hash files on the host filesystem through this script.
*/
