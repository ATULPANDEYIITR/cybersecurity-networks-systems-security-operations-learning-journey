/*
    LINUX FORENSICS DATABASE
    PostgreSQL 14+

    Stores and analyzes:
    1. Bash history
    2. Authentication logs
    3. Cron artifacts
    4. SSH artifacts
    5. Filesystem metadata

    Designed for forensic evidence ingestion.
    Raw evidence is retained separately from findings.
*/

BEGIN;

CREATE SCHEMA IF NOT EXISTS linux_forensics;

SET search_path TO linux_forensics, public;

CREATE TABLE IF NOT EXISTS forensic_cases (
    case_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    case_reference VARCHAR(100) NOT NULL UNIQUE,
    investigator VARCHAR(150) NOT NULL,
    evidence_source TEXT NOT NULL,
    collection_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    description TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'OPEN'
        CHECK (status IN ('OPEN', 'CLOSED', 'UNDER_REVIEW'))
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    artifact_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    case_id BIGINT NOT NULL
        REFERENCES forensic_cases(case_id)
        ON DELETE RESTRICT,

    artifact_type VARCHAR(30) NOT NULL
        CHECK (
            artifact_type IN (
                'BASH_HISTORY',
                'AUTHENTICATION',
                'CRON',
                'SSH',
                'FILESYSTEM'
            )
        ),

    artifact_path TEXT NOT NULL,
    file_name TEXT,

    sha256 CHAR(64)
        CHECK (
            sha256 IS NULL OR
            sha256 ~ '^[a-fA-F0-9]{64}$'
        ),

    file_size BIGINT CHECK (file_size >= 0),

    inode BIGINT,
    owner_uid BIGINT,
    owner_gid BIGINT,
    permissions VARCHAR(20),

    modified_at TIMESTAMPTZ,
    changed_at TIMESTAMPTZ,
    accessed_at TIMESTAMPTZ,

    symbolic_link BOOLEAN NOT NULL DEFAULT FALSE,

    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (case_id, artifact_path, artifact_type)
);

CREATE TABLE IF NOT EXISTS raw_evidence (
    evidence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    artifact_id BIGINT NOT NULL
        REFERENCES evidence_artifacts(artifact_id)
        ON DELETE RESTRICT,

    line_number BIGINT NOT NULL CHECK (line_number > 0),

    raw_content TEXT NOT NULL,

    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (artifact_id, line_number)
);

CREATE TABLE IF NOT EXISTS forensic_findings (
    finding_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    evidence_id BIGINT
        REFERENCES raw_evidence(evidence_id)
        ON DELETE RESTRICT,

    artifact_id BIGINT NOT NULL
        REFERENCES evidence_artifacts(artifact_id)
        ON DELETE RESTRICT,

    category VARCHAR(30) NOT NULL,

    detection_rule VARCHAR(150) NOT NULL,

    severity VARCHAR(20) NOT NULL DEFAULT 'MEDIUM'
        CHECK (
            severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
        ),

    description TEXT NOT NULL,

    observed_value TEXT,

    confidence NUMERIC(5,2)
        CHECK (confidence BETWEEN 0 AND 100),

    reviewed BOOLEAN NOT NULL DEFAULT FALSE,

    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ssh_authentication_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    artifact_id BIGINT NOT NULL
        REFERENCES evidence_artifacts(artifact_id)
        ON DELETE RESTRICT,

    event_timestamp TIMESTAMPTZ,
    username TEXT,
    source_ip INET,

    authentication_method VARCHAR(50),

    result VARCHAR(20)
        CHECK (
            result IN ('SUCCESS', 'FAILURE', 'UNKNOWN')
        ),

    raw_message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cron_artifacts (
    cron_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    artifact_id BIGINT NOT NULL
        REFERENCES evidence_artifacts(artifact_id)
        ON DELETE RESTRICT,

    schedule_expression TEXT,
    execution_user TEXT,
    command TEXT NOT NULL,

    suspicious BOOLEAN NOT NULL DEFAULT FALSE,

    identified_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_artifact_case
    ON evidence_artifacts(case_id);

CREATE INDEX IF NOT EXISTS idx_artifact_type
    ON evidence_artifacts(artifact_type);

CREATE INDEX IF NOT EXISTS idx_evidence_artifact
    ON raw_evidence(artifact_id);

CREATE INDEX IF NOT EXISTS idx_findings_severity
    ON forensic_findings(severity);

CREATE INDEX IF NOT EXISTS idx_findings_category
    ON forensic_findings(category);

CREATE INDEX IF NOT EXISTS idx_auth_timestamp
    ON ssh_authentication_events(event_timestamp);

CREATE INDEX IF NOT EXISTS idx_auth_source_ip
    ON ssh_authentication_events(source_ip);

CREATE INDEX IF NOT EXISTS idx_cron_suspicious
    ON cron_artifacts(suspicious);

-- Prevent modification of original raw evidence.

CREATE OR REPLACE FUNCTION prevent_evidence_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Raw forensic evidence cannot be modified or deleted.';
END;
$$;

DROP TRIGGER IF EXISTS immutable_raw_evidence
ON raw_evidence;

CREATE TRIGGER immutable_raw_evidence
BEFORE UPDATE OR DELETE ON raw_evidence
FOR EACH ROW
EXECUTE FUNCTION prevent_evidence_modification();

-- Record evidence artifact.

CREATE OR REPLACE FUNCTION register_artifact(
    p_case_id BIGINT,
    p_type VARCHAR,
    p_path TEXT,
    p_hash CHAR(64),
    p_size BIGINT,
    p_inode BIGINT,
    p_uid BIGINT,
    p_gid BIGINT,
    p_permissions VARCHAR
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    new_id BIGINT;
BEGIN
    IF p_type NOT IN (
        'BASH_HISTORY',
        'AUTHENTICATION',
        'CRON',
        'SSH',
        'FILESYSTEM'
    ) THEN
        RAISE EXCEPTION 'Invalid artifact type';
    END IF;

    IF p_path IS NULL OR LENGTH(TRIM(p_path)) = 0 THEN
        RAISE EXCEPTION 'Artifact path is required';
    END IF;

    IF p_hash IS NOT NULL AND p_hash !~ '^[a-fA-F0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid SHA-256 hash';
    END IF;

    IF p_size IS NOT NULL AND p_size < 0 THEN
        RAISE EXCEPTION 'Invalid file size';
    END IF;

    INSERT INTO evidence_artifacts (
        case_id,
        artifact_type,
        artifact_path,
        sha256,
        file_size,
        inode,
        owner_uid,
        owner_gid,
        permissions
    )
    VALUES (
        p_case_id,
        p_type,
        p_path,
        p_hash,
        p_size,
        p_inode,
        p_uid,
        p_gid,
        p_permissions
    )
    RETURNING artifact_id INTO new_id;

    RETURN new_id;
END;
$$;

-- Store individual evidence lines.

CREATE OR REPLACE FUNCTION ingest_evidence(
    p_artifact_id BIGINT,
    p_line_number BIGINT,
    p_content TEXT
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    new_id BIGINT;
BEGIN
    IF p_line_number <= 0 THEN
        RAISE EXCEPTION 'Invalid line number';
    END IF;

    IF p_content IS NULL THEN
        RAISE EXCEPTION 'Evidence content cannot be NULL';
    END IF;

    INSERT INTO raw_evidence (
        artifact_id,
        line_number,
        raw_content
    )
    VALUES (
        p_artifact_id,
        p_line_number,
        p_content
    )
    RETURNING evidence_id INTO new_id;

    RETURN new_id;
END;
$$;

-- Detect suspicious commands in stored evidence.

CREATE OR REPLACE FUNCTION scan_evidence(
    p_artifact_id BIGINT
)
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    evidence_record RECORD;
    finding_count INTEGER := 0;
    detected_category TEXT;
    detected_rule TEXT;
    detected_severity TEXT;
BEGIN
    FOR evidence_record IN
        SELECT
            e.evidence_id,
            e.raw_content,
            a.artifact_type
        FROM raw_evidence e
        JOIN evidence_artifacts a
            ON a.artifact_id = e.artifact_id
        WHERE e.artifact_id = p_artifact_id
    LOOP

        detected_category := NULL;
        detected_rule := NULL;
        detected_severity := 'MEDIUM';

        IF evidence_record.artifact_type = 'BASH_HISTORY' THEN

            IF evidence_record.raw_content ~* 'curl.*\|.*sh' THEN
                detected_rule := 'REMOTE_SCRIPT_PIPE';
                detected_severity := 'HIGH';

            ELSIF evidence_record.raw_content ~* 'wget.*\|.*sh' THEN
                detected_rule := 'REMOTE_DOWNLOAD_EXECUTION';
                detected_severity := 'HIGH';

            ELSIF evidence_record.raw_content ~* 'useradd|usermod' THEN
                detected_rule := 'USER_ACCOUNT_MODIFICATION';

            ELSIF evidence_record.raw_content ~* 'chmod[[:space:]]+[0-7]*777' THEN
                detected_rule := 'PERMISSIVE_FILE_MODE';
                detected_severity := 'HIGH';

            ELSIF evidence_record.raw_content ~* 'base64[[:space:]]+-d' THEN
                detected_rule := 'BASE64_DECODING';

            ELSIF evidence_record.raw_content ~* 'rm[[:space:]]+-rf' THEN
                detected_rule := 'RECURSIVE_FILE_DELETION';
                detected_severity := 'HIGH';
            END IF;

        ELSIF evidence_record.artifact_type = 'AUTHENTICATION' THEN

            IF evidence_record.raw_content ~* 'Failed password|Invalid user' THEN
                detected_rule := 'FAILED_AUTHENTICATION';
                detected_severity := 'MEDIUM';

            ELSIF evidence_record.raw_content ~* 'Accepted password|Accepted publickey' THEN
                detected_rule := 'SUCCESSFUL_AUTHENTICATION';
                detected_severity := 'INFO';
            END IF;

        ELSIF evidence_record.artifact_type = 'CRON' THEN

            IF evidence_record.raw_content ~* 'curl|wget|base64|/dev/shm/' THEN
                detected_rule := 'SUSPICIOUS_CRON_COMMAND';
                detected_severity := 'HIGH';

            ELSIF evidence_record.raw_content ~* '/tmp/' THEN
                detected_rule := 'TEMPORARY_DIRECTORY_EXECUTION';
                detected_severity := 'MEDIUM';
            END IF;

        ELSIF evidence_record.artifact_type = 'SSH' THEN

            IF evidence_record.raw_content ~* 'command=|from=|no-pty' THEN
                detected_rule := 'RESTRICTED_SSH_KEY_OPTIONS';
                detected_severity := 'INFO';
            END IF;

        END IF;

        IF detected_rule IS NOT NULL THEN

            detected_category := evidence_record.artifact_type;

            INSERT INTO forensic_findings (
                evidence_id,
                artifact_id,
                category,
                detection_rule,
                severity,
                description,
                observed_value,
                confidence
            )
            VALUES (
                evidence_record.evidence_id,
                p_artifact_id,
                detected_category,
                detected_rule,
                detected_severity,
                'Rule-based forensic indicator detected.',
                evidence_record.raw_content,
                75.00
            );

            finding_count := finding_count + 1;
        END IF;

    END LOOP;

    RETURN finding_count;
END;
$$;

-- Case summary.

CREATE OR REPLACE VIEW forensic_case_summary AS
SELECT
    c.case_id,
    c.case_reference,
    c.investigator,
    c.status,
    COUNT(DISTINCT a.artifact_id) AS artifact_count,
    COUNT(DISTINCT f.finding_id) AS finding_count,
    COUNT(DISTINCT f.finding_id)
        FILTER (WHERE f.severity = 'HIGH') AS high_severity_count,
    COUNT(DISTINCT f.finding_id)
        FILTER (WHERE f.severity = 'CRITICAL') AS critical_count
FROM forensic_cases c
LEFT JOIN evidence_artifacts a
    ON a.case_id = c.case_id
LEFT JOIN forensic_findings f
    ON f.artifact_id = a.artifact_id
GROUP BY
    c.case_id,
    c.case_reference,
    c.investigator,
    c.status;

-- Investigation query.

CREATE OR REPLACE VIEW suspicious_authentication_summary AS
SELECT
    source_ip,
    username,
    COUNT(*) FILTER (
        WHERE result = 'FAILURE'
    ) AS failed_attempts,
    COUNT(*) FILTER (
        WHERE result = 'SUCCESS'
    ) AS successful_attempts,
    MIN(event_timestamp) AS first_seen,
    MAX(event_timestamp) AS last_seen
FROM ssh_authentication_events
GROUP BY source_ip, username;

COMMIT;

-- Example queries:
--
-- SELECT * FROM forensic_case_summary;
--
-- SELECT * FROM forensic_findings
-- WHERE severity IN ('HIGH', 'CRITICAL')
-- ORDER BY detected_at DESC;
--
-- SELECT * FROM suspicious_authentication_summary
-- WHERE failed_attempts >= 5;
--
-- SELECT * FROM cron_artifacts
-- WHERE suspicious = TRUE;
--
-- SELECT * FROM evidence_artifacts
-- WHERE artifact_type = 'SSH';
