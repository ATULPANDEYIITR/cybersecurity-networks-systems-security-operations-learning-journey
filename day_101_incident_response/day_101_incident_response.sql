-- ============================================================
-- INCIDENT RESPONSE MANAGEMENT DATABASE
-- PostgreSQL 14+
--
-- Lifecycle:
-- Preparation -> Identification -> Containment
-- -> Eradication -> Recovery -> Lessons Learned -> Closed
--
-- Includes:
-- Incident registration, evidence management, response teams,
-- response actions, audit events, phase controls, reporting,
-- incident metrics, and database-level integrity enforcement.
-- ============================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS incident_response;

SET search_path TO incident_response, public;

-- ============================================================
-- 1. DOMAIN TYPES
-- ============================================================

CREATE TYPE incident_phase AS ENUM (
    'PREPARATION',
    'IDENTIFICATION',
    'CONTAINMENT',
    'ERADICATION',
    'RECOVERY',
    'LESSONS_LEARNED',
    'CLOSED'
);

CREATE TYPE incident_severity AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE incident_category AS ENUM (
    'MALWARE',
    'PHISHING',
    'UNAUTHORIZED_ACCESS',
    'DATA_BREACH',
    'DENIAL_OF_SERVICE',
    'INSIDER_THREAT',
    'NETWORK_INTRUSION',
    'OTHER'
);

CREATE TYPE evidence_type AS ENUM (
    'LOG',
    'NETWORK',
    'FILE',
    'MEMORY',
    'EMAIL',
    'SCREENSHOT',
    'OTHER'
);

CREATE TYPE action_status AS ENUM (
    'OPEN',
    'IN_PROGRESS',
    'COMPLETED',
    'CANCELLED'
);

CREATE TYPE containment_status AS ENUM (
    'NOT_STARTED',
    'IN_PROGRESS',
    'VERIFIED'
);

CREATE TYPE verification_status AS ENUM (
    'PENDING',
    'VERIFIED',
    'FAILED'
);

-- ============================================================
-- 2. PREPARATION: ORGANIZATIONAL READINESS
-- ============================================================

CREATE TABLE response_teams (
    team_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    team_name VARCHAR(120) NOT NULL UNIQUE,
    team_description TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (LENGTH(TRIM(team_name)) >= 2),
    CHECK (LENGTH(TRIM(team_description)) >= 5)
);

CREATE TABLE response_members (
    member_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    full_name VARCHAR(150) NOT NULL,
    email VARCHAR(254) NOT NULL UNIQUE,
    role VARCHAR(50) NOT NULL,
    team_id BIGINT NOT NULL REFERENCES response_teams(team_id),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (LENGTH(TRIM(username)) >= 2),
    CHECK (LENGTH(TRIM(full_name)) >= 2),
    CHECK (email ~* '^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$')
);

CREATE TABLE response_playbooks (
    playbook_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    playbook_name VARCHAR(150) NOT NULL UNIQUE,
    incident_category incident_category NOT NULL,
    version_number INTEGER NOT NULL DEFAULT 1,
    procedure_document TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (version_number > 0),
    CHECK (LENGTH(TRIM(procedure_document)) >= 10)
);

CREATE TABLE response_assets (
    asset_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_code VARCHAR(100) NOT NULL UNIQUE,
    asset_name VARCHAR(150) NOT NULL,
    asset_type VARCHAR(60) NOT NULL,
    criticality incident_severity NOT NULL,
    owner_member_id BIGINT REFERENCES response_members(member_id),
    environment VARCHAR(50) NOT NULL DEFAULT 'PRODUCTION',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (LENGTH(TRIM(asset_code)) >= 2),
    CHECK (LENGTH(TRIM(asset_name)) >= 2)
);

-- ============================================================
-- 3. INCIDENT REGISTRATION
-- ============================================================

CREATE TABLE incidents (
    incident_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_reference VARCHAR(40) NOT NULL UNIQUE,

    title VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,

    category incident_category NOT NULL,
    severity incident_severity NOT NULL,

    phase incident_phase NOT NULL DEFAULT 'IDENTIFICATION',

    reported_by BIGINT NOT NULL REFERENCES response_members(member_id),
    assigned_team BIGINT REFERENCES response_teams(team_id),
    playbook_id BIGINT REFERENCES response_playbooks(playbook_id),

    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at TIMESTAMPTZ,

    root_cause TEXT,

    containment_verified BOOLEAN NOT NULL DEFAULT FALSE,
    eradication_verified BOOLEAN NOT NULL DEFAULT FALSE,
    recovery_verified BOOLEAN NOT NULL DEFAULT FALSE,

    impact_description TEXT,

    version_number INTEGER NOT NULL DEFAULT 1,

    CHECK (LENGTH(TRIM(title)) >= 5),
    CHECK (LENGTH(TRIM(description)) >= 10),
    CHECK (version_number > 0),

    CHECK (
        closed_at IS NULL OR phase = 'CLOSED'
    ),

    CHECK (
        phase <> 'CLOSED' OR
        (
            closed_at IS NOT NULL
            AND root_cause IS NOT NULL
            AND LENGTH(TRIM(root_cause)) >= 10
        )
    )
);

CREATE INDEX idx_incidents_phase
ON incidents(phase);

CREATE INDEX idx_incidents_severity
ON incidents(severity);

CREATE INDEX idx_incidents_detected_at
ON incidents(detected_at DESC);

CREATE INDEX idx_incidents_open_severity
ON incidents(severity, detected_at DESC)
WHERE phase <> 'CLOSED';

CREATE INDEX idx_incidents_category_phase
ON incidents(category, phase);

-- ============================================================
-- 4. AFFECTED ASSETS
-- ============================================================

CREATE TABLE incident_assets (
    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE RESTRICT,

    asset_id BIGINT NOT NULL
        REFERENCES response_assets(asset_id) ON DELETE RESTRICT,

    identified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    impact_level incident_severity NOT NULL,
    isolation_required BOOLEAN NOT NULL DEFAULT FALSE,
    isolated BOOLEAN NOT NULL DEFAULT FALSE,

    PRIMARY KEY (incident_id, asset_id),

    CHECK (NOT isolated OR isolation_required)
);

CREATE INDEX idx_incident_assets_asset
ON incident_assets(asset_id);

-- ============================================================
-- 5. INCIDENT EVIDENCE
-- ============================================================

CREATE TABLE incident_evidence (
    evidence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE RESTRICT,

    evidence_reference VARCHAR(100) NOT NULL,
    evidence_category evidence_type NOT NULL,

    description TEXT NOT NULL,
    source VARCHAR(200) NOT NULL,

    storage_uri TEXT,

    sha256 CHAR(64),

    collected_by BIGINT NOT NULL
        REFERENCES response_members(member_id),

    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    chain_of_custody JSONB NOT NULL DEFAULT '[]'::JSONB,

    UNIQUE (incident_id, evidence_reference),

    CHECK (LENGTH(TRIM(description)) >= 5),
    CHECK (LENGTH(TRIM(source)) >= 2),

    CHECK (
        sha256 IS NULL OR sha256 ~ '^[a-fA-F0-9]{64}$'
    ),

    CHECK (jsonb_typeof(chain_of_custody) = 'array')
);

CREATE INDEX idx_evidence_incident
ON incident_evidence(incident_id);

CREATE INDEX idx_evidence_collected_at
ON incident_evidence(collected_at DESC);

CREATE INDEX idx_evidence_hash
ON incident_evidence(sha256)
WHERE sha256 IS NOT NULL;

-- ============================================================
-- 6. RESPONSE ACTIONS
-- ============================================================

CREATE TABLE response_actions (
    action_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE RESTRICT,

    action_title VARCHAR(200) NOT NULL,
    action_description TEXT NOT NULL,

    assigned_to BIGINT NOT NULL
        REFERENCES response_members(member_id),

    status action_status NOT NULL DEFAULT 'OPEN',

    priority incident_severity NOT NULL DEFAULT 'MEDIUM',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,

    CHECK (LENGTH(TRIM(action_title)) >= 3),
    CHECK (LENGTH(TRIM(action_description)) >= 5),

    CHECK (
        status <> 'COMPLETED' OR completed_at IS NOT NULL
    ),

    CHECK (
        completed_at IS NULL OR started_at IS NOT NULL
    ),

    CHECK (
        started_at IS NULL OR started_at >= created_at
    )
);

CREATE INDEX idx_actions_incident_status
ON response_actions(incident_id, status);

CREATE INDEX idx_actions_assignee
ON response_actions(assigned_to, status);

-- ============================================================
-- 7. CONTAINMENT VERIFICATION
-- ============================================================

CREATE TABLE containment_records (
    containment_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE RESTRICT,

    asset_id BIGINT
        REFERENCES response_assets(asset_id) ON DELETE RESTRICT,

    containment_type VARCHAR(100) NOT NULL,

    status containment_status NOT NULL DEFAULT 'NOT_STARTED',

    performed_by BIGINT NOT NULL
        REFERENCES response_members(member_id),

    verified_by BIGINT
        REFERENCES response_members(member_id),

    initiated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    verified_at TIMESTAMPTZ,

    verification_notes TEXT,

    CHECK (LENGTH(TRIM(containment_type)) >= 3),

    CHECK (
        status <> 'VERIFIED' OR
        (
            verified_by IS NOT NULL
            AND verified_at IS NOT NULL
            AND verified_by <> performed_by
            AND verification_notes IS NOT NULL
            AND LENGTH(TRIM(verification_notes)) >= 5
        )
    )
);

CREATE INDEX idx_containment_incident
ON containment_records(incident_id, status);

-- ============================================================
-- 8. ERADICATION AND RECOVERY VERIFICATION
-- ============================================================

CREATE TABLE phase_verifications (
    verification_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE RESTRICT,

    phase incident_phase NOT NULL,

    status verification_status NOT NULL DEFAULT 'PENDING',

    verified_by BIGINT NOT NULL
        REFERENCES response_members(member_id),

    notes TEXT NOT NULL,

    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (incident_id, phase),

    CHECK (
        phase IN ('ERADICATION', 'RECOVERY')
    ),

    CHECK (LENGTH(TRIM(notes)) >= 5)
);

CREATE INDEX idx_phase_verification_incident
ON phase_verifications(incident_id, phase, status);

-- ============================================================
-- 9. LESSONS LEARNED
-- ============================================================

CREATE TABLE lessons_learned (
    lesson_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE RESTRICT,

    root_cause TEXT NOT NULL,

    lesson_description TEXT NOT NULL,

    corrective_action TEXT NOT NULL,

    responsible_member BIGINT NOT NULL
        REFERENCES response_members(member_id),

    target_date DATE,

    completed BOOLEAN NOT NULL DEFAULT FALSE,

    documented_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (LENGTH(TRIM(root_cause)) >= 10),
    CHECK (LENGTH(TRIM(lesson_description)) >= 5),
    CHECK (LENGTH(TRIM(corrective_action)) >= 5)
);

CREATE INDEX idx_lessons_incident
ON lessons_learned(incident_id);

CREATE INDEX idx_lessons_incomplete
ON lessons_learned(target_date)
WHERE completed = FALSE;

-- ============================================================
-- 10. AUDIT TRAIL
-- ============================================================

CREATE TABLE incident_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE RESTRICT,

    actor_id BIGINT REFERENCES response_members(member_id),

    event_type VARCHAR(100) NOT NULL,
    previous_phase incident_phase,
    new_phase incident_phase,

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    event_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (jsonb_typeof(details) = 'object')
);

CREATE INDEX idx_audit_incident_time
ON incident_audit(incident_id, event_time DESC);

CREATE INDEX idx_audit_event_type
ON incident_audit(event_type);

-- ============================================================
-- 11. INCIDENT PHASE VALIDATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_incident_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    allowed BOOLEAN := FALSE;
    lesson_count BIGINT;
    unfinished_actions BIGINT;
BEGIN
    NEW.updated_at := NOW();

    IF TG_OP = 'INSERT' THEN
        IF NEW.phase NOT IN (
            'PREPARATION',
            'IDENTIFICATION'
        ) THEN
            RAISE EXCEPTION
                'New incidents must begin in PREPARATION or IDENTIFICATION.';
        END IF;

        RETURN NEW;
    END IF;

    IF NEW.phase = OLD.phase THEN
        RETURN NEW;
    END IF;

    allowed := CASE OLD.phase
        WHEN 'PREPARATION' THEN
            NEW.phase = 'IDENTIFICATION'
        WHEN 'IDENTIFICATION' THEN
            NEW.phase = 'CONTAINMENT'
        WHEN 'CONTAINMENT' THEN
            NEW.phase = 'ERADICATION'
        WHEN 'ERADICATION' THEN
            NEW.phase = 'RECOVERY'
        WHEN 'RECOVERY' THEN
            NEW.phase = 'LESSONS_LEARNED'
        WHEN 'LESSONS_LEARNED' THEN
            NEW.phase = 'CLOSED'
        ELSE FALSE
    END;

    IF NOT allowed THEN
        RAISE EXCEPTION
            'Invalid incident phase transition: % -> %',
            OLD.phase,
            NEW.phase;
    END IF;

    IF NEW.phase = 'ERADICATION'
       AND NOT OLD.containment_verified THEN
        RAISE EXCEPTION
            'Containment must be verified before eradication.';
    END IF;

    IF NEW.phase = 'RECOVERY'
       AND NOT OLD.eradication_verified THEN
        RAISE EXCEPTION
            'Eradication must be verified before recovery.';
    END IF;

    IF NEW.phase = 'LESSONS_LEARNED'
       AND NOT OLD.recovery_verified THEN
        RAISE EXCEPTION
            'Recovery must be verified before lessons learned.';
    END IF;

    IF NEW.phase = 'CLOSED' THEN

        IF NEW.root_cause IS NULL
           OR LENGTH(TRIM(NEW.root_cause)) < 10 THEN
            RAISE EXCEPTION
                'A documented root cause is mandatory.';
        END IF;

        SELECT COUNT(*)
        INTO lesson_count
        FROM lessons_learned
        WHERE incident_id = OLD.incident_id;

        IF lesson_count = 0 THEN
            RAISE EXCEPTION
                'At least one lesson learned is required.';
        END IF;

        SELECT COUNT(*)
        INTO unfinished_actions
        FROM response_actions
        WHERE incident_id = OLD.incident_id
          AND status = 'IN_PROGRESS';

        IF unfinished_actions > 0 THEN
            RAISE EXCEPTION
                'In-progress actions prevent incident closure.';
        END IF;

        NEW.closed_at := NOW();
    END IF;

    NEW.version_number := OLD.version_number + 1;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_incident_transition
BEFORE INSERT OR UPDATE OF phase
ON incidents
FOR EACH ROW
EXECUTE FUNCTION validate_incident_transition();

-- ============================================================
-- 12. AUTOMATIC INCIDENT AUDIT FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION audit_incident_changes()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    selected_id BIGINT;
    old_phase incident_phase;
    new_phase incident_phase;
BEGIN
    IF TG_OP = 'INSERT' THEN
        selected_id := NEW.incident_id;
        new_phase := NEW.phase;

    ELSIF TG_OP = 'UPDATE' THEN
        selected_id := NEW.incident_id;
        old_phase := OLD.phase;
        new_phase := NEW.phase;

    ELSE
        selected_id := OLD.incident_id;
    END IF;

    INSERT INTO incident_audit (
        incident_id,
        event_type,
        previous_phase,
        new_phase,
        details
    )
    VALUES (
        selected_id,
        TG_OP,
        old_phase,
        new_phase,
        jsonb_build_object(
            'operation', TG_OP,
            'reference', COALESCE(
                NEW.incident_reference,
                OLD.incident_reference
            )
        )
    );

    RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE TRIGGER trg_incident_audit
AFTER INSERT OR UPDATE
ON incidents
FOR EACH ROW
EXECUTE FUNCTION audit_incident_changes();

-- ============================================================
-- 13. EVIDENCE IMMUTABILITY
-- ============================================================

CREATE OR REPLACE FUNCTION protect_evidence_record()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION
            'Collected evidence records are immutable. '
            'Create a new evidence record for corrections.';
    END IF;

    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'Evidence records cannot be deleted through this workflow.';
    END IF;

    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_evidence_immutable
BEFORE UPDATE OR DELETE
ON incident_evidence
FOR EACH ROW
EXECUTE FUNCTION protect_evidence_record();

-- ============================================================
-- 14. ACTION STATUS VALIDATION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_action_update()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status = 'COMPLETED' THEN
        RAISE EXCEPTION
            'Completed response actions cannot be modified.';
    END IF;

    IF NEW.status = 'IN_PROGRESS'
       AND NEW.started_at IS NULL THEN
        NEW.started_at := NOW();
    END IF;

    IF NEW.status = 'COMPLETED' THEN

        IF NEW.started_at IS NULL THEN
            RAISE EXCEPTION
                'An action must be started before completion.';
        END IF;

        NEW.completed_at := NOW();
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_action_update
BEFORE UPDATE ON response_actions
FOR EACH ROW
EXECUTE FUNCTION validate_action_update();

-- ============================================================
-- 15. WORKFLOW FUNCTIONS
-- ============================================================

CREATE OR REPLACE FUNCTION register_incident(
    p_reference VARCHAR(40),
    p_title VARCHAR(200),
    p_description TEXT,
    p_category incident_category,
    p_severity incident_severity,
    p_reporter BIGINT,
    p_team BIGINT,
    p_playbook BIGINT
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    result_id BIGINT;
BEGIN
    INSERT INTO incidents (
        incident_reference,
        title,
        description,
        category,
        severity,
        reported_by,
        assigned_team,
        playbook_id
    )
    VALUES (
        p_reference,
        p_title,
        p_description,
        p_category,
        p_severity,
        p_reporter,
        p_team,
        p_playbook
    )
    RETURNING incident_id INTO result_id;

    RETURN result_id;
END;
$$;

CREATE OR REPLACE FUNCTION verify_incident_phase(
    p_incident_id BIGINT,
    p_phase incident_phase,
    p_member_id BIGINT,
    p_notes TEXT
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
BEGIN
    IF p_phase NOT IN ('ERADICATION', 'RECOVERY') THEN
        RAISE EXCEPTION 'Unsupported verification phase.';
    END IF;

    IF LENGTH(TRIM(p_notes)) < 5 THEN
        RAISE EXCEPTION 'Verification notes are mandatory.';
    END IF;

    INSERT INTO phase_verifications (
        incident_id,
        phase,
        status,
        verified_by,
        notes
    )
    VALUES (
        p_incident_id,
        p_phase,
        'VERIFIED',
        p_member_id,
        p_notes
    )
    ON CONFLICT (incident_id, phase)
    DO UPDATE SET
        status = EXCLUDED.status,
        verified_by = EXCLUDED.verified_by,
        notes = EXCLUDED.notes,
        verified_at = NOW();

    IF p_phase = 'ERADICATION' THEN
        UPDATE incidents
        SET eradication_verified = TRUE
        WHERE incident_id = p_incident_id;

    ELSIF p_phase = 'RECOVERY' THEN
        UPDATE incidents
        SET recovery_verified = TRUE
        WHERE incident_id = p_incident_id;
    END IF;
END;
$$;

CREATE OR REPLACE PROCEDURE advance_incident(
    p_incident_id BIGINT,
    p_target_phase incident_phase
)
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE incidents
    SET phase = p_target_phase
    WHERE incident_id = p_incident_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Incident % does not exist.',
            p_incident_id;
    END IF;
END;
$$;

-- ============================================================
-- 16. REPORTING VIEWS
-- ============================================================

CREATE OR REPLACE VIEW incident_overview AS
SELECT
    i.incident_id,
    i.incident_reference,
    i.title,
    i.category,
    i.severity,
    i.phase,
    i.detected_at,
    i.closed_at,
    rm.full_name AS reporter,
    rt.team_name AS assigned_team,
    COUNT(DISTINCT ia.asset_id) AS affected_assets,
    COUNT(DISTINCT ev.evidence_id) AS evidence_count,
    COUNT(DISTINCT ra.action_id) AS response_actions
FROM incidents i
JOIN response_members rm
    ON rm.member_id = i.reported_by
LEFT JOIN response_teams rt
    ON rt.team_id = i.assigned_team
LEFT JOIN incident_assets ia
    ON ia.incident_id = i.incident_id
LEFT JOIN incident_evidence ev
    ON ev.incident_id = i.incident_id
LEFT JOIN response_actions ra
    ON ra.incident_id = i.incident_id
GROUP BY
    i.incident_id,
    rm.full_name,
    rt.team_name;

CREATE OR REPLACE VIEW incident_phase_metrics AS
SELECT
    phase,
    COUNT(*) AS incident_count,
    COUNT(*) FILTER (
        WHERE severity = 'CRITICAL'
    ) AS critical_count,
    COUNT(*) FILTER (
        WHERE severity = 'HIGH'
    ) AS high_count
FROM incidents
GROUP BY phase;

CREATE OR REPLACE VIEW response_action_metrics AS
SELECT
    incident_id,
    COUNT(*) AS total_actions,
    COUNT(*) FILTER (
        WHERE status = 'OPEN'
    ) AS open_actions,
    COUNT(*) FILTER (
        WHERE status = 'IN_PROGRESS'
    ) AS in_progress_actions,
    COUNT(*) FILTER (
        WHERE status = 'COMPLETED'
    ) AS completed_actions,
    COUNT(*) FILTER (
        WHERE status = 'CANCELLED'
    ) AS cancelled_actions
FROM response_actions
GROUP BY incident_id;

-- ============================================================
-- 17. MERGE-FREE ELIGIBILITY: INCIDENT CLOSURE CHECK
-- ============================================================

CREATE OR REPLACE FUNCTION incident_closure_eligibility(
    p_incident_id BIGINT
)
RETURNS TABLE (
    incident_reference VARCHAR(40),
    eligible BOOLEAN,
    root_cause_documented BOOLEAN,
    containment_verified BOOLEAN,
    eradication_verified BOOLEAN,
    recovery_verified BOOLEAN,
    lessons_count BIGINT,
    unfinished_actions BIGINT,
    reason TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    incident_row incidents%ROWTYPE;
    v_lessons BIGINT;
    v_unfinished BIGINT;
BEGIN
    SELECT *
    INTO incident_row
    FROM incidents
    WHERE incident_id = p_incident_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Incident not found.';
    END IF;

    SELECT COUNT(*)
    INTO v_lessons
    FROM lessons_learned
    WHERE incident_id = p_incident_id;

    SELECT COUNT(*)
    INTO v_unfinished
    FROM response_actions
    WHERE incident_id = p_incident_id
      AND status = 'IN_PROGRESS';

    RETURN QUERY
    SELECT
        incident_row.incident_reference,

        (
            incident_row.containment_verified
            AND incident_row.eradication_verified
            AND incident_row.recovery_verified
            AND incident_row.root_cause IS NOT NULL
            AND v_lessons > 0
            AND v_unfinished = 0
        ),

        incident_row.root_cause IS NOT NULL,
        incident_row.containment_verified,
        incident_row.eradication_verified,
        incident_row.recovery_verified,
        v_lessons,
        v_unfinished,

        CASE
            WHEN NOT incident_row.containment_verified
                THEN 'Containment not verified'
            WHEN NOT incident_row.eradication_verified
                THEN 'Eradication not verified'
            WHEN NOT incident_row.recovery_verified
                THEN 'Recovery not verified'
            WHEN incident_row.root_cause IS NULL
                THEN 'Root cause missing'
            WHEN v_lessons = 0
                THEN 'Lessons learned missing'
            WHEN v_unfinished > 0
                THEN 'Unfinished response actions exist'
            ELSE 'Eligible for closure'
        END;
END;
$$;

-- ============================================================
-- 18. SAMPLE DATA: PREPARATION
-- ============================================================

INSERT INTO response_teams (
    team_name,
    team_description
)
VALUES
(
    'Security Operations Center',
    'Security monitoring, triage, detection and escalation.'
),
(
    'Digital Forensics Team',
    'Evidence preservation, investigation and forensic analysis.'
),
(
    'Infrastructure Operations',
    'Infrastructure isolation, restoration and service recovery.'
),
(
    'Incident Command',
    'Incident coordination, governance and closure authorization.'
);

INSERT INTO response_members (
    username,
    full_name,
    email,
    role,
    team_id
)
VALUES
(
    'soc.analyst',
    'SOC Analyst',
    'soc.analyst@example.org',
    'SOC_ANALYST',
    1
),
(
    'forensics.lead',
    'Forensics Lead',
    'forensics@example.org',
    'FORENSICS_ANALYST',
    2
),
(
    'security.lead',
    'Security Lead',
    'security.lead@example.org',
    'SECURITY_LEAD',
    1
),
(
    'operations.lead',
    'Operations Lead',
    'operations@example.org',
    'OPERATIONS_LEAD',
    3
),
(
    'incident.commander',
    'Incident Commander',
    'commander@example.org',
    'INCIDENT_COMMANDER',
    4
),
(
    'security.manager',
    'Security Manager',
    'security.manager@example.org',
    'SECURITY_MANAGER',
    4
),
(
    'incident.responder',
    'Incident Responder',
    'responder@example.org',
    'INCIDENT_RESPONDER',
    1
);

INSERT INTO response_playbooks (
    playbook_name,
    incident_category,
    version_number,
    procedure_document
)
VALUES
(
    'Unauthorized Access Response',
    'UNAUTHORIZED_ACCESS',
    1,
    'Identify affected identities, preserve logs, contain access, eradicate persistence, recover services and review controls.'
),
(
    'Malware Response',
    'MALWARE',
    1,
    'Preserve forensic evidence, isolate affected systems, investigate artifacts and validate recovery.'
),
(
    'Data Breach Response',
    'DATA_BREACH',
    1,
    'Determine data exposure, preserve evidence, contain access and coordinate required notifications.'
);

INSERT INTO response_assets (
    asset_code,
    asset_name,
    asset_type,
    criticality,
    owner_member_id,
    environment
)
VALUES
(
    'PROD-SERVER-01',
    'Production Application Server',
    'SERVER',
    'CRITICAL',
    4,
    'PRODUCTION'
),
(
    'IDENTITY-SERVICE-01',
    'Enterprise Identity Service',
    'IDENTITY',
    'CRITICAL',
    3,
    'PRODUCTION'
),
(
    'DB-SERVER-01',
    'Production Database',
    'DATABASE',
    'HIGH',
    4,
    'PRODUCTION'
),
(
    'TEST-SERVER-01',
    'Testing Environment Server',
    'SERVER',
    'LOW',
    4,
    'TEST'
);

-- ============================================================
-- 19. SAMPLE DATA: INCIDENT REGISTRATION
-- ============================================================

INSERT INTO incidents (
    incident_reference,
    title,
    description,
    category,
    severity,
    phase,
    reported_by,
    assigned_team,
    playbook_id,
    detected_at,
    impact_description
)
VALUES
(
    'IR-2026-0001',
    'Unauthorized production server access',
    'Anomalous authentication activity detected in production infrastructure.',
    'UNAUTHORIZED_ACCESS',
    'CRITICAL',
    'IDENTIFICATION',
    1,
    1,
    1,
    NOW() - INTERVAL '3 hours',
    'Potential unauthorized access to production services.'
),
(
    'IR-2026-0002',
    'Suspicious phishing campaign',
    'Employees reported suspicious messages requesting credential verification.',
    'PHISHING',
    'HIGH',
    'IDENTIFICATION',
    1,
    1,
    NULL,
    NOW() - INTERVAL '90 minutes',
    'Potential credential compromise.'
),
(
    'IR-2026-0003',
    'Suspicious malware detection',
    'Endpoint monitoring reported a malware detection on a test environment.',
    'MALWARE',
    'MEDIUM',
    'PREPARATION',
    1,
    2,
    2,
    NOW() - INTERVAL '30 minutes',
    'Testing environment requires investigation.'
);

-- ============================================================
-- 20. SAMPLE DATA: ASSET IDENTIFICATION
-- ============================================================

INSERT INTO incident_assets (
    incident_id,
    asset_id,
    impact_level,
    isolation_required,
    isolated
)
VALUES
(1, 1, 'CRITICAL', TRUE, TRUE),
(1, 2, 'CRITICAL', TRUE, TRUE),
(2, 2, 'HIGH', TRUE, FALSE),
(3, 4, 'MEDIUM', TRUE, FALSE);

-- ============================================================
-- 21. SAMPLE DATA: EVIDENCE
-- ============================================================

INSERT INTO incident_evidence (
    incident_id,
    evidence_reference,
    evidence_category,
    description,
    source,
    sha256,
    collected_by,
    chain_of_custody
)
VALUES
(
    1,
    'EV-0001',
    'LOG',
    'Authentication anomaly records.',
    'IDENTITY-SERVICE-01',
    REPEAT('a', 64),
    2,
    '[{"event":"COLLECTED","collector":"forensics.lead"}]'::JSONB
),
(
    1,
    'EV-0002',
    'NETWORK',
    'Suspicious network connection metadata.',
    'NETWORK-SENSOR-01',
    REPEAT('b', 64),
    2,
    '[{"event":"COLLECTED","collector":"forensics.lead"}]'::JSONB
),
(
    2,
    'EV-0003',
    'EMAIL',
    'Reported suspicious credential verification email.',
    'MAIL-GATEWAY',
    REPEAT('c', 64),
    1,
    '[]'::JSONB
);

-- ============================================================
-- 22. SAMPLE DATA: RESPONSE ACTIONS
-- ============================================================

INSERT INTO response_actions (
    incident_id,
    action_title,
    action_description,
    assigned_to,
    status,
    priority
)
VALUES
(
    1,
    'Preserve authentication logs',
    'Preserve relevant authentication records for forensic analysis.',
    2,
    'COMPLETED',
    'CRITICAL'
),
(
    1,
    'Validate privileged account access',
    'Investigate privileged identities and access activity.',
    3,
    'IN_PROGRESS',
    'HIGH'
),
(
    1,
    'Review production service integrity',
    'Validate production application and identity service integrity.',
    4,
    'OPEN',
    'HIGH'
),
(
    2,
    'Identify phishing recipients',
    'Determine the scope of potentially affected employee accounts.',
    1,
    'OPEN',
    'HIGH'
);

-- Completed actions require started_at and completed_at.
UPDATE response_actions
SET
    started_at = created_at + INTERVAL '1 minute',
    completed_at = NOW()
WHERE action_title = 'Preserve authentication logs';

-- ============================================================
-- 23. SAMPLE DATA: CONTAINMENT
-- ============================================================

INSERT INTO containment_records (
    incident_id,
    asset_id,
    containment_type,
    status,
    performed_by,
    verified_by,
    verification_notes,
    verified_at
)
VALUES
(
    1,
    1,
    'NETWORK_ISOLATION',
    'VERIFIED',
    7,
    3,
    'Network isolation independently verified.',
    NOW()
),
(
    1,
    2,
    'ACCESS_RESTRICTION',
    'VERIFIED',
    7,
    3,
    'Suspicious access restrictions independently verified.',
    NOW()
),
(
    2,
    2,
    'IDENTITY_RESTRICTION',
    'IN_PROGRESS',
    1,
    NULL,
    NULL,
    NULL
);

UPDATE incidents
SET containment_verified = TRUE
WHERE incident_id = 1;

-- ============================================================
-- 24. SAMPLE DATA: VERIFICATION
-- ============================================================

SELECT verify_incident_phase(
    1,
    'ERADICATION',
    3,
    'Malicious access persistence and unauthorized credentials addressed.'
);

SELECT verify_incident_phase(
    1,
    'RECOVERY',
    4,
    'Production integrity and operational monitoring checks passed.'
);

-- ============================================================
-- 25. SAMPLE DATA: LESSONS LEARNED
-- ============================================================

INSERT INTO lessons_learned (
    incident_id,
    root_cause,
    lesson_description,
    corrective_action,
    responsible_member,
    target_date,
    completed
)
VALUES
(
    1,
    'Insufficient identity monitoring and privileged access controls.',
    'Identity anomaly detection requires improvement.',
    'Deploy stronger privileged identity monitoring and alerting.',
    3,
    CURRENT_DATE + 30,
    FALSE
),
(
    1,
    'Insufficient identity monitoring and privileged access controls.',
    'Incident escalation procedures require regular validation.',
    'Conduct periodic incident escalation exercises.',
    5,
    CURRENT_DATE + 45,
    FALSE
);

UPDATE incidents
SET
    root_cause =
        'Insufficient identity monitoring and privileged access controls.'
WHERE incident_id = 1;

-- ============================================================
-- 26. VALID WORKFLOW: COMPLETE INCIDENT CLOSURE
-- ============================================================

-- First resolve the remaining action.
UPDATE response_actions
SET
    status = 'COMPLETED',
    started_at = COALESCE(started_at, NOW()),
    completed_at = NOW()
WHERE incident_id = 1
  AND action_title = 'Validate privileged account access';

UPDATE response_actions
SET
    status = 'COMPLETED',
    started_at = COALESCE(started_at, NOW()),
    completed_at = NOW()
WHERE incident_id = 1
  AND action_title = 'Review production service integrity';

-- Move through the enforced state machine.
CALL advance_incident(1, 'CONTAINMENT');
CALL advance_incident(1, 'ERADICATION');
CALL advance_incident(1, 'RECOVERY');
CALL advance_incident(1, 'LESSONS_LEARNED');

-- Closure is allowed only after all controls are satisfied.
CALL advance_incident(1, 'CLOSED');

-- ============================================================
-- 27. RETRIEVAL QUERIES
-- ============================================================

-- Open incidents ordered by severity and detection time.
SELECT
    incident_reference,
    title,
    category,
    severity,
    phase,
    detected_at
FROM incidents
WHERE phase <> 'CLOSED'
ORDER BY
    CASE severity
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH' THEN 2
        WHEN 'MEDIUM' THEN 3
        WHEN 'LOW' THEN 4
    END,
    detected_at ASC;

-- Detailed incident overview.
SELECT *
FROM incident_overview
ORDER BY detected_at DESC;

-- Retrieve forensic evidence.
SELECT
    i.incident_reference,
    e.evidence_reference,
    e.evidence_category,
    e.description,
    e.source,
    e.sha256,
    e.collected_at
FROM incident_evidence e
JOIN incidents i
    ON i.incident_id = e.incident_id
WHERE i.incident_reference = 'IR-2026-0001'
ORDER BY e.collected_at;

-- ============================================================
-- 28. VALIDATION AND ELIGIBILITY QUERIES
-- ============================================================

-- Incident closure eligibility.
SELECT *
FROM incident_closure_eligibility(1);

-- Response action completion status.
SELECT
    i.incident_reference,
    m.total_actions,
    m.open_actions,
    m.in_progress_actions,
    m.completed_actions
FROM response_action_metrics m
JOIN incidents i
    ON i.incident_id = m.incident_id
ORDER BY i.incident_id;

-- Verify that every containment record has been completed.
SELECT
    incident_id,
    COUNT(*) AS total_records,
    COUNT(*) FILTER (
        WHERE status = 'VERIFIED'
    ) AS verified_records
FROM containment_records
GROUP BY incident_id;

-- ============================================================
-- 29. AGGREGATION AND REPORTING
-- ============================================================

-- Incident count by severity.
SELECT
    severity,
    COUNT(*) AS total_incidents
FROM incidents
GROUP BY severity
ORDER BY total_incidents DESC;

-- Incident distribution by phase.
SELECT *
FROM incident_phase_metrics
ORDER BY incident_count DESC;

-- Category-based incident statistics.
SELECT
    category,
    COUNT(*) AS total,
    COUNT(*) FILTER (
        WHERE phase = 'CLOSED'
    ) AS closed,
    COUNT(*) FILTER (
        WHERE phase <> 'CLOSED'
    ) AS active
FROM incidents
GROUP BY category
ORDER BY total DESC;

-- Average resolution time for closed incidents.
SELECT
    ROUND(
        AVG(
            EXTRACT(EPOCH FROM (closed_at - detected_at)) / 3600
        )::NUMERIC,
        2
    ) AS average_resolution_hours
FROM incidents
WHERE closed_at IS NOT NULL;

-- Evidence collection volume.
SELECT
    evidence_category,
    COUNT(*) AS evidence_count
FROM incident_evidence
GROUP BY evidence_category
ORDER BY evidence_count DESC;

-- ============================================================
-- 30. CTE: INCIDENT RESPONSE PERFORMANCE
-- ============================================================

WITH incident_metrics AS (
    SELECT
        i.incident_id,
        i.incident_reference,
        i.severity,
        i.phase,
        COUNT(DISTINCT ia.asset_id) AS affected_assets,
        COUNT(DISTINCT ev.evidence_id) AS evidence_count,
        COUNT(DISTINCT ra.action_id) AS total_actions,
        COUNT(DISTINCT ra.action_id) FILTER (
            WHERE ra.status = 'COMPLETED'
        ) AS completed_actions
    FROM incidents i
    LEFT JOIN incident_assets ia
        ON ia.incident_id = i.incident_id
    LEFT JOIN incident_evidence ev
        ON ev.incident_id = i.incident_id
    LEFT JOIN response_actions ra
        ON ra.incident_id = i.incident_id
    GROUP BY
        i.incident_id,
        i.incident_reference,
        i.severity,
        i.phase
)
SELECT
    *,
    CASE
        WHEN total_actions = 0 THEN 0
        ELSE ROUND(
            completed_actions::NUMERIC /
            total_actions * 100,
            2
        )
    END AS action_completion_percentage
FROM incident_metrics
ORDER BY
    CASE severity
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH' THEN 2
        WHEN 'MEDIUM' THEN 3
        WHEN 'LOW' THEN 4
    END;

-- ============================================================
-- 31. FAILURE CASE DEMONSTRATIONS
-- ============================================================

-- The following examples are intentionally disabled.
-- Execute individually to observe constraint failures.

-- Invalid phase transition:
-- UPDATE incidents
-- SET phase = 'RECOVERY'
-- WHERE incident_id = 2;

-- Invalid evidence hash:
-- INSERT INTO incident_evidence (
--     incident_id,
--     evidence_reference,
--     evidence_category,
--     description,
--     source,
--     collected_by,
--     sha256
-- )
-- VALUES (
--     2,
--     'INVALID-EVIDENCE',
--     'LOG',
--     'Invalid evidence hash demonstration.',
--     'TEST-SOURCE',
--     1,
--     'not-a-valid-hash'
-- );

-- Unauthorized evidence modification:
-- UPDATE incident_evidence
-- SET description = 'Modified evidence'
-- WHERE evidence_id = 1;

-- Attempt to close an incident without lessons:
-- CALL advance_incident(2, 'CONTAINMENT');

-- ============================================================
-- 32. TRANSACTION HANDLING
-- ============================================================

-- Demonstrates atomic creation of a response action and its audit event.
-- Both changes succeed together or are rolled back together.

SAVEPOINT before_transaction_demo;

DO $$
DECLARE
    v_incident_id BIGINT;
    v_member_id BIGINT;
    v_action_id BIGINT;
BEGIN
    SELECT incident_id
    INTO v_incident_id
    FROM incidents
    WHERE incident_reference = 'IR-2026-0002'
    FOR UPDATE;

    SELECT member_id
    INTO v_member_id
    FROM response_members
    WHERE username = 'soc.analyst';

    INSERT INTO response_actions (
        incident_id,
        action_title,
        action_description,
        assigned_to,
        priority
    )
    VALUES (
        v_incident_id,
        'Validate employee exposure',
        'Determine whether reported employees interacted with suspicious messages.',
        v_member_id,
        'HIGH'
    )
    RETURNING action_id INTO v_action_id;

    INSERT INTO incident_audit (
        incident_id,
        event_type,
        details
    )
    VALUES (
        v_incident_id,
        'RESPONSE_ACTION_CREATED',
        jsonb_build_object(
            'action_id', v_action_id,
            'title', 'Validate employee exposure'
        )
    );
END;
$$;

RELEASE SAVEPOINT before_transaction_demo;

-- ============================================================
-- 33. FINAL REPORTING
-- ============================================================

SELECT
    incident_reference,
    title,
    severity,
    phase,
    containment_verified,
    eradication_verified,
    recovery_verified,
    created_at,
    closed_at
FROM incidents
ORDER BY incident_id;

SELECT
    incident_reference,
    eligible,
    root_cause_documented,
    containment_verified,
    eradication_verified,
    recovery_verified,
    lessons_count,
    unfinished_actions,
    reason
FROM incidents i
CROSS JOIN LATERAL incident_closure_eligibility(i.incident_id)
ORDER BY i.incident_id;

SELECT
    event_time,
    event_type,
    previous_phase,
    new_phase,
    details
FROM incident_audit
WHERE incident_id = 1
ORDER BY event_time;

COMMIT;
