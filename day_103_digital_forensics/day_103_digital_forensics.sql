/*
Digital Forensics Evidence Management System
PostgreSQL 15+

Scope:
1. Digital forensic case registration.
2. Evidence acquisition metadata.
3. SHA-256 hash recording.
4. Chain-of-custody management.
5. Hash-linked custody events.
6. Evidence integrity verification.
7. Disk and volatile-memory acquisition metadata.

This implementation stores forensic metadata and hash values.
The PostgreSQL server does not directly acquire physical disks
or volatile memory through this schema.
*/

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS digital_forensics;

SET search_path TO digital_forensics, public;


-- =========================================================
-- 1. CASE MANAGEMENT
-- =========================================================

CREATE TABLE IF NOT EXISTS forensic_cases (
    case_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_number VARCHAR(100) NOT NULL UNIQUE,

    case_title VARCHAR(250) NOT NULL,

    investigation_type VARCHAR(50) NOT NULL
        CHECK (
            investigation_type IN (
                'CYBERCRIME',
                'INCIDENT_RESPONSE',
                'LITIGATION',
                'INTERNAL_INVESTIGATION',
                'RESEARCH',
                'OTHER'
            )
        ),

    investigating_officer VARCHAR(150) NOT NULL,

    case_status VARCHAR(20) NOT NULL DEFAULT 'OPEN'
        CHECK (
            case_status IN (
                'OPEN',
                'UNDER_REVIEW',
                'CLOSED'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (length(trim(case_number)) > 0),
    CHECK (length(trim(case_title)) > 0),
    CHECK (length(trim(investigating_officer)) > 0)
);


-- =========================================================
-- 2. EVIDENCE REGISTRY
-- =========================================================

CREATE TABLE IF NOT EXISTS evidence_items (
    evidence_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES forensic_cases(case_id)
        ON DELETE RESTRICT,

    evidence_number VARCHAR(100) NOT NULL,

    evidence_type VARCHAR(30) NOT NULL
        CHECK (
            evidence_type IN (
                'HARD_DISK',
                'SSD',
                'USB',
                'MEMORY_DUMP',
                'DISK_IMAGE',
                'MOBILE_IMAGE',
                'LOG_FILE',
                'NETWORK_CAPTURE',
                'OTHER'
            )
        ),

    acquisition_method VARCHAR(40) NOT NULL
        CHECK (
            acquisition_method IN (
                'PHYSICAL',
                'LOGICAL',
                'LIVE',
                'MEMORY',
                'FILE_COPY',
                'OTHER'
            )
        ),

    original_source VARCHAR(500) NOT NULL,

    evidence_location VARCHAR(500) NOT NULL,

    file_size_bytes BIGINT NOT NULL
        CHECK (file_size_bytes >= 0),

    hash_algorithm VARCHAR(20) NOT NULL DEFAULT 'SHA-256'
        CHECK (hash_algorithm = 'SHA-256'),

    original_sha256 CHAR(64) NOT NULL
        CHECK (original_sha256 ~ '^[a-f0-9]{64}$'),

    acquired_sha256 CHAR(64) NOT NULL
        CHECK (acquired_sha256 ~ '^[a-f0-9]{64}$'),

    acquisition_tool VARCHAR(150),

    acquisition_tool_version VARCHAR(50),

    collector VARCHAR(150) NOT NULL,

    acquisition_time TIMESTAMPTZ NOT NULL,

    write_blocker_used BOOLEAN NOT NULL DEFAULT FALSE,

    acquisition_notes TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (case_id, evidence_number),

    CHECK (length(trim(evidence_number)) > 0),
    CHECK (length(trim(original_source)) > 0),
    CHECK (length(trim(evidence_location)) > 0),
    CHECK (length(trim(collector)) > 0)
);


-- =========================================================
-- 3. CHAIN OF CUSTODY
-- =========================================================

CREATE TABLE IF NOT EXISTS custody_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    evidence_id UUID NOT NULL
        REFERENCES evidence_items(evidence_id)
        ON DELETE RESTRICT,

    event_sequence INTEGER NOT NULL
        CHECK (event_sequence > 0),

    event_type VARCHAR(30) NOT NULL
        CHECK (
            event_type IN (
                'ACQUISITION',
                'TRANSFER',
                'RECEIPT',
                'EXAMINATION',
                'VERIFICATION',
                'STORAGE',
                'RELEASE',
                'RETURN'
            )
        ),

    event_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    performed_by VARCHAR(150) NOT NULL,

    received_by VARCHAR(150),

    location VARCHAR(500) NOT NULL,

    purpose TEXT NOT NULL,

    condition_notes TEXT,

    previous_event_hash CHAR(64) NOT NULL,

    event_hash CHAR(64) NOT NULL,

    UNIQUE (evidence_id, event_sequence),

    CHECK (length(trim(performed_by)) > 0),
    CHECK (length(trim(location)) > 0),
    CHECK (length(trim(purpose)) > 0),
    CHECK (event_hash ~ '^[a-f0-9]{64}$')
);


-- =========================================================
-- 4. EVIDENCE EXAMINATION RECORDS
-- =========================================================

CREATE TABLE IF NOT EXISTS examination_records (
    examination_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    evidence_id UUID NOT NULL
        REFERENCES evidence_items(evidence_id)
        ON DELETE RESTRICT,

    examiner VARCHAR(150) NOT NULL,

    examination_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    examination_type VARCHAR(50) NOT NULL
        CHECK (
            examination_type IN (
                'DISK_ANALYSIS',
                'FILE_SYSTEM_ANALYSIS',
                'MEMORY_ANALYSIS',
                'TIMELINE_ANALYSIS',
                'METADATA_ANALYSIS',
                'MALWARE_ANALYSIS',
                'NETWORK_ANALYSIS',
                'OTHER'
            )
        ),

    tool_name VARCHAR(150),

    tool_version VARCHAR(50),

    findings TEXT NOT NULL,

    examination_sha256 CHAR(64)
        CHECK (
            examination_sha256 IS NULL
            OR examination_sha256 ~ '^[a-f0-9]{64}$'
        ),

    CHECK (length(trim(examiner)) > 0),
    CHECK (length(trim(findings)) > 0)
);


-- =========================================================
-- 5. IMMUTABLE EVIDENCE RECORDS
-- =========================================================

CREATE OR REPLACE FUNCTION prevent_evidence_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Evidence acquisition records cannot be modified or deleted.';
END;
$$;

DROP TRIGGER IF EXISTS evidence_immutable
ON evidence_items;

CREATE TRIGGER evidence_immutable
BEFORE UPDATE OR DELETE ON evidence_items
FOR EACH ROW
EXECUTE FUNCTION prevent_evidence_modification();


-- =========================================================
-- 6. IMMUTABLE CUSTODY RECORDS
-- =========================================================

CREATE OR REPLACE FUNCTION prevent_custody_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Chain-of-custody records are append-only.';
END;
$$;

DROP TRIGGER IF EXISTS custody_immutable
ON custody_events;

CREATE TRIGGER custody_immutable
BEFORE UPDATE OR DELETE ON custody_events
FOR EACH ROW
EXECUTE FUNCTION prevent_custody_modification();


-- =========================================================
-- 7. AUTOMATIC CHAIN-OF-CUSTODY HASHING
-- =========================================================

CREATE OR REPLACE FUNCTION generate_custody_hash()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    previous_hash CHAR(64);
    next_sequence INTEGER;
    canonical_data TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(
        hashtextextended(NEW.evidence_id::TEXT, 0)
    );

    SELECT
        COALESCE(MAX(event_sequence), 0) + 1,
        COALESCE(
            (
                SELECT event_hash
                FROM custody_events
                WHERE evidence_id = NEW.evidence_id
                ORDER BY event_sequence DESC
                LIMIT 1
            ),
            repeat('0', 64)
        )
    INTO next_sequence, previous_hash
    FROM custody_events
    WHERE evidence_id = NEW.evidence_id;

    NEW.event_sequence := next_sequence;
    NEW.previous_event_hash := previous_hash;

    canonical_data := jsonb_build_object(
        'evidence_id', NEW.evidence_id,
        'event_sequence', NEW.event_sequence,
        'event_type', NEW.event_type,
        'event_time', NEW.event_time,
        'performed_by', NEW.performed_by,
        'received_by', NEW.received_by,
        'location', NEW.location,
        'purpose', NEW.purpose,
        'condition_notes', NEW.condition_notes,
        'previous_event_hash', NEW.previous_event_hash
    )::TEXT;

    NEW.event_hash := encode(
        digest(canonical_data, 'sha256'),
        'hex'
    );

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS custody_hash_trigger
ON custody_events;

CREATE TRIGGER custody_hash_trigger
BEFORE INSERT ON custody_events
FOR EACH ROW
EXECUTE FUNCTION generate_custody_hash();


-- =========================================================
-- 8. EVIDENCE REGISTRATION FUNCTION
-- =========================================================

CREATE OR REPLACE FUNCTION register_evidence(
    p_case_id UUID,
    p_evidence_number VARCHAR,
    p_evidence_type VARCHAR,
    p_acquisition_method VARCHAR,
    p_original_source VARCHAR,
    p_evidence_location VARCHAR,
    p_file_size BIGINT,
    p_original_hash VARCHAR,
    p_acquired_hash VARCHAR,
    p_collector VARCHAR
)
RETURNS UUID
LANGUAGE plpgsql
AS $$
DECLARE
    new_evidence_id UUID;
BEGIN
    IF p_original_hash !~ '^[a-f0-9]{64}$'
       OR p_acquired_hash !~ '^[a-f0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid SHA-256 hash.';
    END IF;

    IF p_file_size < 0 THEN
        RAISE EXCEPTION 'File size cannot be negative.';
    END IF;

    IF p_original_hash <> p_acquired_hash THEN
        RAISE EXCEPTION
            'Acquisition integrity verification failed.';
    END IF;

    INSERT INTO evidence_items (
        case_id,
        evidence_number,
        evidence_type,
        acquisition_method,
        original_source,
        evidence_location,
        file_size_bytes,
        original_sha256,
        acquired_sha256,
        collector,
        acquisition_time
    )
    VALUES (
        p_case_id,
        p_evidence_number,
        p_evidence_type,
        p_acquisition_method,
        p_original_source,
        p_evidence_location,
        p_file_size,
        p_original_hash,
        p_acquired_hash,
        p_collector,
        NOW()
    )
    RETURNING evidence_id INTO new_evidence_id;

    INSERT INTO custody_events (
        evidence_id,
        event_sequence,
        event_type,
        performed_by,
        location,
        purpose,
        previous_event_hash,
        event_hash
    )
    VALUES (
        new_evidence_id,
        1,
        'ACQUISITION',
        p_collector,
        p_evidence_location,
        'Initial evidence registration and acquisition',
        repeat('0', 64),
        repeat('0', 64)
    );

    RETURN new_evidence_id;
END;
$$;


-- =========================================================
-- 9. CUSTODY TRANSFER FUNCTION
-- =========================================================

CREATE OR REPLACE FUNCTION transfer_evidence(
    p_evidence_id UUID,
    p_actor VARCHAR,
    p_recipient VARCHAR,
    p_location VARCHAR,
    p_purpose TEXT
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    new_event_id BIGINT;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM evidence_items
        WHERE evidence_id = p_evidence_id
    ) THEN
        RAISE EXCEPTION 'Evidence does not exist.';
    END IF;

    IF p_actor IS NULL OR length(trim(p_actor)) = 0
       OR p_recipient IS NULL OR length(trim(p_recipient)) = 0 THEN
        RAISE EXCEPTION 'Actor and recipient are required.';
    END IF;

    INSERT INTO custody_events (
        evidence_id,
        event_sequence,
        event_type,
        performed_by,
        received_by,
        location,
        purpose,
        previous_event_hash,
        event_hash
    )
    VALUES (
        p_evidence_id,
        1,
        'TRANSFER',
        p_actor,
        p_recipient,
        p_location,
        p_purpose,
        repeat('0', 64),
        repeat('0', 64)
    )
    RETURNING event_id INTO new_event_id;

    RETURN new_event_id;
END;
$$;


-- =========================================================
-- 10. CUSTODY CHAIN VERIFICATION
-- =========================================================

CREATE OR REPLACE FUNCTION verify_custody_chain(
    p_evidence_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    event_record RECORD;
    expected_previous CHAR(64) := repeat('0', 64);
    calculated_hash TEXT;
    canonical_data TEXT;
    expected_sequence INTEGER := 1;
BEGIN
    FOR event_record IN
        SELECT *
        FROM custody_events
        WHERE evidence_id = p_evidence_id
        ORDER BY event_sequence
    LOOP
        IF event_record.event_sequence <> expected_sequence THEN
            RETURN FALSE;
        END IF;

        IF event_record.previous_event_hash <> expected_previous THEN
            RETURN FALSE;
        END IF;

        canonical_data := jsonb_build_object(
            'evidence_id', event_record.evidence_id,
            'event_sequence', event_record.event_sequence,
            'event_type', event_record.event_type,
            'event_time', event_record.event_time,
            'performed_by', event_record.performed_by,
            'received_by', event_record.received_by,
            'location', event_record.location,
            'purpose', event_record.purpose,
            'condition_notes', event_record.condition_notes,
            'previous_event_hash', event_record.previous_event_hash
        )::TEXT;

        calculated_hash := encode(
            digest(canonical_data, 'sha256'),
            'hex'
        );

        IF calculated_hash <> event_record.event_hash THEN
            RETURN FALSE;
        END IF;

        expected_previous := event_record.event_hash;
        expected_sequence := expected_sequence + 1;
    END LOOP;

    RETURN TRUE;
END;
$$;


-- =========================================================
-- 11. EVIDENCE INTEGRITY VERIFICATION
-- =========================================================

CREATE OR REPLACE FUNCTION verify_evidence_integrity(
    p_evidence_id UUID,
    p_observed_sha256 VARCHAR,
    p_observed_size BIGINT
)
RETURNS TABLE (
    evidence UUID,
    hash_matches BOOLEAN,
    size_matches BOOLEAN,
    custody_valid BOOLEAN,
    integrity_status TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    stored_record evidence_items%ROWTYPE;
    hash_result BOOLEAN;
    size_result BOOLEAN;
    custody_result BOOLEAN;
BEGIN
    IF p_observed_sha256 !~ '^[a-f0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid observed SHA-256 hash.';
    END IF;

    SELECT *
    INTO stored_record
    FROM evidence_items
    WHERE evidence_id = p_evidence_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Evidence not found.';
    END IF;

    hash_result :=
        stored_record.acquired_sha256 = p_observed_sha256;

    size_result :=
        stored_record.file_size_bytes = p_observed_size;

    custody_result := verify_custody_chain(p_evidence_id);

    RETURN QUERY
    SELECT
        p_evidence_id,
        hash_result,
        size_result,
        custody_result,
        CASE
            WHEN hash_result AND size_result AND custody_result
                THEN 'VERIFIED'
            ELSE 'FAILED'
        END;
END;
$$;


-- =========================================================
-- 12. INVESTIGATION REPORT VIEW
-- =========================================================

CREATE OR REPLACE VIEW evidence_investigation_report AS
SELECT
    c.case_number,
    c.case_title,
    c.case_status,
    e.evidence_number,
    e.evidence_type,
    e.acquisition_method,
    e.file_size_bytes,
    e.hash_algorithm,
    e.original_sha256,
    e.acquired_sha256,
    e.collector,
    e.acquisition_time,
    COUNT(ce.event_id) AS custody_event_count,
    MAX(ce.event_time) AS latest_custody_event
FROM forensic_cases c
JOIN evidence_items e
    ON c.case_id = e.case_id
LEFT JOIN custody_events ce
    ON e.evidence_id = ce.evidence_id
GROUP BY
    c.case_number,
    c.case_title,
    c.case_status,
    e.evidence_number,
    e.evidence_type,
    e.acquisition_method,
    e.file_size_bytes,
    e.hash_algorithm,
    e.original_sha256,
    e.acquired_sha256,
    e.collector,
    e.acquisition_time;


-- =========================================================
-- 13. INDEXES
-- =========================================================

CREATE INDEX IF NOT EXISTS idx_evidence_case
    ON evidence_items(case_id);

CREATE INDEX IF NOT EXISTS idx_evidence_type
    ON evidence_items(evidence_type);

CREATE INDEX IF NOT EXISTS idx_evidence_acquisition
    ON evidence_items(acquisition_time);

CREATE INDEX IF NOT EXISTS idx_custody_evidence_sequence
    ON custody_events(evidence_id, event_sequence);

CREATE INDEX IF NOT EXISTS idx_custody_event_time
    ON custody_events(event_time);

CREATE INDEX IF NOT EXISTS idx_examination_evidence
    ON examination_records(evidence_id);


-- =========================================================
-- 14. SECURITY RECOMMENDATIONS
-- =========================================================

-- Execute privilege assignments using dedicated database roles.
-- The database owner should not be used for routine operations.
--
-- Example after creating an authorized application role:
--
-- REVOKE ALL ON SCHEMA digital_forensics FROM PUBLIC;
-- GRANT USAGE ON SCHEMA digital_forensics TO forensic_operator;
-- GRANT SELECT ON ALL TABLES IN SCHEMA digital_forensics
--     TO forensic_operator;
-- GRANT EXECUTE ON FUNCTION register_evidence(
--     UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, VARCHAR,
--     BIGINT, VARCHAR, VARCHAR, VARCHAR
-- ) TO forensic_operator;
--
-- Grant transfer_evidence execution separately when required.
-- Do not grant direct INSERT, UPDATE, or DELETE privileges
-- on evidence_items or custody_events to ordinary operators.
--
-- Database administrators can still modify database objects.
-- For high-assurance evidence preservation, export signed,
-- externally timestamped custody records to independent storage.

COMMIT;
