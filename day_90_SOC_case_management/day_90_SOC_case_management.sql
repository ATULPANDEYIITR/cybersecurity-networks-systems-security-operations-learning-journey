/*
 * SOC CASE MANAGEMENT DATABASE
 * PostgreSQL 15+
 *
 * Domain:
 * Security incident tickets, evidence, analyst notes,
 * incident timelines, escalation, SLA monitoring,
 * stakeholder communications and role-based authorization.
 *
 * Run as a database administrator in a dedicated development database.
 */

BEGIN;

CREATE SCHEMA IF NOT EXISTS soc;

SET search_path TO soc, public;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ============================================================
-- ENUMERATED DOMAIN TYPES
-- ============================================================

CREATE TYPE user_role AS ENUM (
    'analyst',
    'senior_analyst',
    'incident_manager',
    'admin',
    'auditor'
);

CREATE TYPE severity_level AS ENUM (
    'critical',
    'high',
    'medium',
    'low'
);

CREATE TYPE case_status AS ENUM (
    'new',
    'triaged',
    'investigating',
    'contained',
    'eradicated',
    'recovered',
    'resolved',
    'closed',
    'reopened'
);

CREATE TYPE evidence_type AS ENUM (
    'log',
    'network_capture',
    'memory_dump',
    'disk_image',
    'screenshot',
    'email',
    'malware_sample',
    'other'
);

CREATE TYPE communication_channel AS ENUM (
    'internal',
    'email',
    'secure_message',
    'phone'
);

CREATE TYPE escalation_level AS ENUM (
    'L1',
    'L2',
    'L3',
    'management'
);

CREATE TYPE timeline_event_type AS ENUM (
    'case_created',
    'status_changed',
    'assignment_changed',
    'note_added',
    'evidence_added',
    'evidence_transferred',
    'escalated',
    'communication_recorded',
    'sla_breached',
    'case_reopened',
    'case_closed'
);

-- ============================================================
-- USERS AND SECURITY IDENTITIES
-- ============================================================

CREATE TABLE soc.users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    username VARCHAR(80) NOT NULL UNIQUE,

    full_name VARCHAR(150) NOT NULL,

    email VARCHAR(254) NOT NULL UNIQUE,

    role user_role NOT NULL,

    active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_username
        CHECK (length(trim(username)) > 0),

    CONSTRAINT valid_full_name
        CHECK (length(trim(full_name)) > 0),

    CONSTRAINT valid_email
        CHECK (email ~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$')
);

CREATE INDEX idx_users_role_active
ON soc.users(role, active);

-- ============================================================
-- SECURITY ASSETS
-- ============================================================

CREATE TABLE soc.assets (
    asset_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    asset_tag VARCHAR(100) NOT NULL UNIQUE,

    hostname VARCHAR(255) NOT NULL,

    asset_type VARCHAR(80) NOT NULL,

    criticality SMALLINT NOT NULL DEFAULT 3,

    owner VARCHAR(150),

    environment VARCHAR(30) NOT NULL DEFAULT 'production',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_criticality
        CHECK (criticality BETWEEN 1 AND 5),

    CONSTRAINT valid_environment
        CHECK (environment IN (
            'production',
            'staging',
            'development',
            'test'
        ))
);

CREATE INDEX idx_assets_hostname
ON soc.assets(hostname);

-- ============================================================
-- SOC CASES
-- ============================================================

CREATE TABLE soc.cases (
    case_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_number BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,

    title VARCHAR(250) NOT NULL,

    description TEXT NOT NULL,

    severity severity_level NOT NULL,

    status case_status NOT NULL DEFAULT 'new',

    source VARCHAR(100) NOT NULL,

    created_by UUID NOT NULL REFERENCES soc.users(user_id),

    assigned_to UUID REFERENCES soc.users(user_id),

    escalation escalation_level NOT NULL DEFAULT 'L1',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    sla_deadline TIMESTAMPTZ NOT NULL,

    resolved_at TIMESTAMPTZ,

    closed_at TIMESTAMPTZ,

    version BIGINT NOT NULL DEFAULT 1,

    CONSTRAINT valid_title
        CHECK (length(trim(title)) > 0),

    CONSTRAINT valid_description
        CHECK (length(trim(description)) > 0),

    CONSTRAINT valid_source
        CHECK (length(trim(source)) > 0),

    CONSTRAINT valid_version
        CHECK (version > 0),

    CONSTRAINT valid_resolution_time
        CHECK (
            resolved_at IS NULL OR resolved_at >= created_at
        ),

    CONSTRAINT valid_closure_time
        CHECK (
            closed_at IS NULL OR closed_at >= created_at
        )
);

CREATE INDEX idx_cases_status_severity
ON soc.cases(status, severity);

CREATE INDEX idx_cases_assignee_status
ON soc.cases(assigned_to, status);

CREATE INDEX idx_cases_sla_active
ON soc.cases(sla_deadline)
WHERE status NOT IN ('resolved', 'closed');

CREATE INDEX idx_cases_created_at
ON soc.cases(created_at DESC);

-- ============================================================
-- CASE / ASSET RELATIONSHIP
-- ============================================================

CREATE TABLE soc.case_assets (
    case_id UUID NOT NULL
        REFERENCES soc.cases(case_id) ON DELETE CASCADE,

    asset_id UUID NOT NULL
        REFERENCES soc.assets(asset_id),

    impact_description TEXT,

    PRIMARY KEY (case_id, asset_id)
);

CREATE INDEX idx_case_assets_asset
ON soc.case_assets(asset_id);

-- ============================================================
-- CASE TAGS
-- ============================================================

CREATE TABLE soc.case_tags (
    case_id UUID NOT NULL
        REFERENCES soc.cases(case_id) ON DELETE CASCADE,

    tag VARCHAR(80) NOT NULL,

    PRIMARY KEY (case_id, tag),

    CHECK (length(trim(tag)) > 0)
);

CREATE INDEX idx_case_tags_tag
ON soc.case_tags(tag);

-- ============================================================
-- STATUS TRANSITION POLICY
-- ============================================================

CREATE TABLE soc.allowed_transitions (
    current_status case_status NOT NULL,

    next_status case_status NOT NULL,

    PRIMARY KEY (current_status, next_status),

    CHECK (current_status <> next_status)
);

INSERT INTO soc.allowed_transitions
(current_status, next_status)
VALUES
('new', 'triaged'),
('new', 'closed'),
('triaged', 'investigating'),
('triaged', 'closed'),
('investigating', 'contained'),
('investigating', 'eradicated'),
('investigating', 'resolved'),
('contained', 'investigating'),
('contained', 'eradicated'),
('eradicated', 'recovered'),
('recovered', 'resolved'),
('resolved', 'closed'),
('resolved', 'reopened'),
('closed', 'reopened'),
('reopened', 'triaged'),
('reopened', 'investigating');

-- ============================================================
-- INCIDENT TIMELINE
-- ============================================================

CREATE TABLE soc.case_timeline (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES soc.cases(case_id) ON DELETE RESTRICT,

    event_type timeline_event_type NOT NULL,

    description TEXT NOT NULL,

    actor_id UUID REFERENCES soc.users(user_id),

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (length(trim(description)) > 0),

    CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE INDEX idx_timeline_case_time
ON soc.case_timeline(case_id, occurred_at);

CREATE INDEX idx_timeline_event_type
ON soc.case_timeline(event_type);

CREATE INDEX idx_timeline_metadata
ON soc.case_timeline USING GIN(metadata);

-- ============================================================
-- ANALYST NOTES
-- ============================================================

CREATE TABLE soc.analyst_notes (
    note_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES soc.cases(case_id) ON DELETE RESTRICT,

    author_id UUID NOT NULL
        REFERENCES soc.users(user_id),

    content TEXT NOT NULL,

    classification VARCHAR(20) NOT NULL DEFAULT 'internal',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (length(trim(content)) > 0),

    CHECK (classification IN ('internal', 'restricted'))
);

CREATE INDEX idx_notes_case_time
ON soc.analyst_notes(case_id, created_at DESC);

-- ============================================================
-- EVIDENCE REGISTRY
-- ============================================================

CREATE TABLE soc.evidence (
    evidence_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES soc.cases(case_id) ON DELETE RESTRICT,

    evidence_type evidence_type NOT NULL,

    filename VARCHAR(255) NOT NULL,

    sha256 CHAR(64) NOT NULL,

    storage_reference TEXT NOT NULL,

    collected_by UUID NOT NULL
        REFERENCES soc.users(user_id),

    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    classification VARCHAR(30) NOT NULL DEFAULT 'restricted',

    CONSTRAINT valid_filename
        CHECK (
            length(trim(filename)) > 0
            AND filename !~ '[/\\]'
        ),

    CONSTRAINT valid_sha256
        CHECK (sha256 ~ '^[a-fA-F0-9]{64}$'),

    CONSTRAINT valid_storage_reference
        CHECK (storage_reference LIKE 'evidence://%'),

    CONSTRAINT valid_evidence_classification
        CHECK (classification IN (
            'internal',
            'restricted',
            'confidential'
        ))
);

CREATE INDEX idx_evidence_case
ON soc.evidence(case_id, collected_at);

CREATE INDEX idx_evidence_hash
ON soc.evidence(sha256);

CREATE TABLE soc.evidence_custody (
    custody_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    evidence_id UUID NOT NULL
        REFERENCES soc.evidence(evidence_id) ON DELETE RESTRICT,

    action VARCHAR(30) NOT NULL,

    actor_id UUID NOT NULL
        REFERENCES soc.users(user_id),

    recipient_id UUID
        REFERENCES soc.users(user_id),

    integrity_hash CHAR(64) NOT NULL,

    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    CHECK (action IN (
        'collected',
        'transferred',
        'verified',
        'accessed'
    )),

    CHECK (integrity_hash ~ '^[a-fA-F0-9]{64}$'),

    CHECK (
        action <> 'transferred' OR recipient_id IS NOT NULL
    )
);

CREATE INDEX idx_custody_evidence_time
ON soc.evidence_custody(evidence_id, occurred_at);

-- ============================================================
-- ESCALATION RECORDS
-- ============================================================

CREATE TABLE soc.escalations (
    escalation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES soc.cases(case_id) ON DELETE RESTRICT,

    previous_level escalation_level NOT NULL,

    new_level escalation_level NOT NULL,

    reason TEXT NOT NULL,

    escalated_by UUID NOT NULL
        REFERENCES soc.users(user_id),

    assigned_to UUID NOT NULL
        REFERENCES soc.users(user_id),

    escalated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (length(trim(reason)) > 0),

    CHECK (
        CASE previous_level
            WHEN 'L1' THEN 1
            WHEN 'L2' THEN 2
            WHEN 'L3' THEN 3
            WHEN 'management' THEN 4
        END
        <
        CASE new_level
            WHEN 'L1' THEN 1
            WHEN 'L2' THEN 2
            WHEN 'L3' THEN 3
            WHEN 'management' THEN 4
        END
    )
);

CREATE INDEX idx_escalations_case_time
ON soc.escalations(case_id, escalated_at DESC);

-- ============================================================
-- COMMUNICATION RECORDS
-- ============================================================

CREATE TABLE soc.communications (
    communication_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES soc.cases(case_id) ON DELETE RESTRICT,

    sender_id UUID NOT NULL
        REFERENCES soc.users(user_id),

    recipient VARCHAR(254) NOT NULL,

    channel communication_channel NOT NULL,

    subject VARCHAR(250),

    message TEXT NOT NULL,

    delivery_status VARCHAR(30) NOT NULL DEFAULT 'recorded',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    delivered_at TIMESTAMPTZ,

    CHECK (length(trim(recipient)) > 0),

    CHECK (length(trim(message)) > 0),

    CHECK (delivery_status IN (
        'recorded',
        'queued',
        'sent',
        'delivered',
        'failed'
    ))
);

CREATE INDEX idx_communications_case_time
ON soc.communications(case_id, created_at DESC);

-- ============================================================
-- SLA POLICY
-- ============================================================

CREATE TABLE soc.sla_policies (
    severity severity_level PRIMARY KEY,

    response_hours INTEGER NOT NULL,

    resolution_hours INTEGER NOT NULL,

    CHECK (response_hours > 0),

    CHECK (resolution_hours >= response_hours)
);

INSERT INTO soc.sla_policies
(severity, response_hours, resolution_hours)
VALUES
('critical', 1, 4),
('high', 4, 12),
('medium', 24, 72),
('low', 72, 168);

-- ============================================================
-- AUDIT LOG
-- ============================================================

CREATE TABLE soc.audit_log (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    case_id UUID
        REFERENCES soc.cases(case_id) ON DELETE RESTRICT,

    actor_id UUID REFERENCES soc.users(user_id),

    action VARCHAR(100) NOT NULL,

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_case_time
ON soc.audit_log(case_id, occurred_at DESC);

-- ============================================================
-- ROLE AUTHORIZATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION soc.require_role(
    p_actor UUID,
    p_allowed user_role[]
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
    v_role user_role;
    v_active BOOLEAN;
BEGIN
    SELECT role, active
    INTO v_role, v_active
    FROM soc.users
    WHERE user_id = p_actor;

    IF NOT FOUND OR NOT v_active THEN
        RAISE EXCEPTION 'Unknown or inactive user';
    END IF;

    IF NOT (v_role = ANY(p_allowed)) THEN
        RAISE EXCEPTION 'Insufficient privileges: %', v_role;
    END IF;
END;
$$;

-- ============================================================
-- AUDIT AND TIMESTAMP TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION soc.audit_case_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_actor UUID;
BEGIN
    v_actor := NULLIF(
        current_setting('soc.actor_id', true),
        ''
    )::UUID;

    IF TG_OP = 'INSERT' THEN
        NEW.version := 1;
        NEW.updated_at := NOW();

        INSERT INTO soc.case_timeline (
            case_id,
            event_type,
            description,
            actor_id
        )
        VALUES (
            NEW.case_id,
            'case_created',
            'SOC case created',
            v_actor
        );

        INSERT INTO soc.audit_log (
            case_id,
            actor_id,
            action,
            details
        )
        VALUES (
            NEW.case_id,
            v_actor,
            'CASE_CREATED',
            jsonb_build_object(
                'severity', NEW.severity,
                'status', NEW.status
            )
        );

    ELSIF TG_OP = 'UPDATE' THEN
        NEW.updated_at := NOW();
        NEW.version := OLD.version + 1;

        IF NEW.status IS DISTINCT FROM OLD.status THEN
            INSERT INTO soc.case_timeline (
                case_id,
                event_type,
                description,
                actor_id,
                metadata
            )
            VALUES (
                NEW.case_id,
                CASE
                    WHEN NEW.status = 'reopened'
                        THEN 'case_reopened'::timeline_event_type
                    WHEN NEW.status = 'closed'
                        THEN 'case_closed'::timeline_event_type
                    ELSE 'status_changed'::timeline_event_type
                END,
                OLD.status::TEXT || ' -> ' || NEW.status::TEXT,
                v_actor,
                jsonb_build_object(
                    'previous_status', OLD.status,
                    'new_status', NEW.status
                )
            );
        END IF;

        IF NEW.assigned_to IS DISTINCT FROM OLD.assigned_to THEN
            INSERT INTO soc.case_timeline (
                case_id,
                event_type,
                description,
                actor_id
            )
            VALUES (
                NEW.case_id,
                'assignment_changed',
                'Case assignment changed',
                v_actor
            );
        END IF;

        INSERT INTO soc.audit_log (
            case_id,
            actor_id,
            action,
            details
        )
        VALUES (
            NEW.case_id,
            v_actor,
            'CASE_UPDATED',
            jsonb_build_object(
                'previous_status', OLD.status,
                'new_status', NEW.status,
                'version', NEW.version
            )
        );
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_case_audit
BEFORE INSERT OR UPDATE ON soc.cases
FOR EACH ROW
EXECUTE FUNCTION soc.audit_case_change();

-- ============================================================
-- STATUS VALIDATION TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION soc.validate_case_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN

        IF NOT EXISTS (
            SELECT 1
            FROM soc.allowed_transitions
            WHERE current_status = OLD.status
              AND next_status = NEW.status
        ) THEN
            RAISE EXCEPTION
                'Invalid case transition: % -> %',
                OLD.status,
                NEW.status;
        END IF;

        IF NEW.status = 'reopened' THEN
            PERFORM soc.require_role(
                NULLIF(
                    current_setting('soc.actor_id', true),
                    ''
                )::UUID,
                ARRAY[
                    'senior_analyst',
                    'incident_manager',
                    'admin'
                ]::user_role[]
            );
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_case_transition
BEFORE UPDATE OF status ON soc.cases
FOR EACH ROW
EXECUTE FUNCTION soc.validate_case_transition();

-- ============================================================
-- NOTE AUDIT TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION soc.audit_note_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO soc.case_timeline (
        case_id,
        event_type,
        description,
        actor_id,
        metadata
    )
    VALUES (
        NEW.case_id,
        'note_added',
        'Analyst note recorded',
        NEW.author_id,
        jsonb_build_object(
            'note_id', NEW.note_id,
            'classification', NEW.classification
        )
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_note_audit
AFTER INSERT ON soc.analyst_notes
FOR EACH ROW
EXECUTE FUNCTION soc.audit_note_insert();

-- Prevent silent modification or deletion of historical notes.
CREATE OR REPLACE FUNCTION soc.prevent_note_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Historical analyst notes cannot be updated or deleted';
END;
$$;

CREATE TRIGGER trg_immutable_notes
BEFORE UPDATE OR DELETE ON soc.analyst_notes
FOR EACH ROW
EXECUTE FUNCTION soc.prevent_note_mutation();

-- ============================================================
-- EVIDENCE REGISTRATION AND CUSTODY AUDITING
-- ============================================================

CREATE OR REPLACE FUNCTION soc.audit_evidence_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO soc.evidence_custody (
        evidence_id,
        action,
        actor_id,
        integrity_hash,
        details
    )
    VALUES (
        NEW.evidence_id,
        'collected',
        NEW.collected_by,
        NEW.sha256,
        jsonb_build_object(
            'filename', NEW.filename,
            'storage_reference', NEW.storage_reference
        )
    );

    INSERT INTO soc.case_timeline (
        case_id,
        event_type,
        description,
        actor_id,
        metadata
    )
    VALUES (
        NEW.case_id,
        'evidence_added',
        'Evidence registered: ' || NEW.filename,
        NEW.collected_by,
        jsonb_build_object(
            'evidence_id', NEW.evidence_id,
            'sha256', NEW.sha256
        )
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_evidence_audit
AFTER INSERT ON soc.evidence
FOR EACH ROW
EXECUTE FUNCTION soc.audit_evidence_insert();

-- ============================================================
-- CASE CREATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION soc.create_case(
    p_actor UUID,
    p_title VARCHAR,
    p_description TEXT,
    p_severity severity_level,
    p_source VARCHAR
)
RETURNS UUID
LANGUAGE plpgsql
AS $$
DECLARE
    v_case_id UUID;
    v_resolution_hours INTEGER;
BEGIN
    PERFORM soc.require_role(
        p_actor,
        ARRAY[
            'analyst',
            'senior_analyst',
            'incident_manager',
            'admin'
        ]::user_role[]
    );

    IF length(trim(p_title)) = 0 OR
       length(trim(p_description)) = 0 OR
       length(trim(p_source)) = 0 THEN
        RAISE EXCEPTION 'Required case fields are missing';
    END IF;

    SELECT resolution_hours
    INTO v_resolution_hours
    FROM soc.sla_policies
    WHERE severity = p_severity;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'No SLA policy for severity %', p_severity;
    END IF;

    PERFORM set_config(
        'soc.actor_id',
        p_actor::TEXT,
        TRUE
    );

    INSERT INTO soc.cases (
        title,
        description,
        severity,
        source,
        created_by,
        assigned_to,
        sla_deadline
    )
    VALUES (
        trim(p_title),
        trim(p_description),
        p_severity,
        trim(p_source),
        p_actor,
        p_actor,
        NOW() + make_interval(hours => v_resolution_hours)
    )
    RETURNING case_id INTO v_case_id;

    RETURN v_case_id;
END;
$$;

-- ============================================================
-- STATUS TRANSITION PROCEDURE
-- ============================================================

CREATE OR REPLACE PROCEDURE soc.change_case_status(
    p_case_id UUID,
    p_actor UUID,
    p_target case_status,
    p_expected_version BIGINT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_version BIGINT;
BEGIN
    PERFORM soc.require_role(
        p_actor,
        ARRAY[
            'analyst',
            'senior_analyst',
            'incident_manager',
            'admin'
        ]::user_role[]
    );

    PERFORM set_config(
        'soc.actor_id',
        p_actor::TEXT,
        TRUE
    );

    SELECT version
    INTO v_version
    FROM soc.cases
    WHERE case_id = p_case_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Case not found';
    END IF;

    IF v_version <> p_expected_version THEN
        RAISE EXCEPTION
            'Concurrent modification: expected %, found %',
            p_expected_version,
            v_version;
    END IF;

    UPDATE soc.cases
    SET status = p_target,
        resolved_at = CASE
            WHEN p_target = 'resolved' THEN NOW()
            ELSE resolved_at
        END,
        closed_at = CASE
            WHEN p_target = 'closed' THEN NOW()
            ELSE closed_at
        END
    WHERE case_id = p_case_id;
END;
$$;

-- ============================================================
-- CASE ASSIGNMENT PROCEDURE
-- ============================================================

CREATE OR REPLACE PROCEDURE soc.assign_case(
    p_case_id UUID,
    p_actor UUID,
    p_assignee UUID
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_role user_role;
BEGIN
    PERFORM soc.require_role(
        p_actor,
        ARRAY[
            'senior_analyst',
            'incident_manager',
            'admin'
        ]::user_role[]
    );

    SELECT role
    INTO v_role
    FROM soc.users
    WHERE user_id = p_assignee
      AND active = TRUE;

    IF NOT FOUND OR v_role = 'auditor' THEN
        RAISE EXCEPTION 'Invalid case assignee';
    END IF;

    PERFORM set_config(
        'soc.actor_id',
        p_actor::TEXT,
        TRUE
    );

    UPDATE soc.cases
    SET assigned_to = p_assignee
    WHERE case_id = p_case_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Case not found';
    END IF;
END;
$$;

-- ============================================================
-- ESCALATION PROCEDURE
-- ============================================================

CREATE OR REPLACE PROCEDURE soc.escalate_case(
    p_case_id UUID,
    p_actor UUID,
    p_target escalation_level,
    p_reason TEXT,
    p_assignee UUID
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_previous escalation_level;
    v_actor_role user_role;
    v_assignee_role user_role;
BEGIN
    PERFORM soc.require_role(
        p_actor,
        ARRAY[
            'senior_analyst',
            'incident_manager',
            'admin'
        ]::user_role[]
    );

    IF length(trim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'Escalation reason is required';
    END IF;

    SELECT role
    INTO v_assignee_role
    FROM soc.users
    WHERE user_id = p_assignee
      AND active = TRUE;

    IF NOT FOUND OR v_assignee_role = 'auditor' THEN
        RAISE EXCEPTION 'Invalid escalation assignee';
    END IF;

    PERFORM set_config(
        'soc.actor_id',
        p_actor::TEXT,
        TRUE
    );

    SELECT escalation
    INTO v_previous
    FROM soc.cases
    WHERE case_id = p_case_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Case not found';
    END IF;

    IF CASE v_previous
        WHEN 'L1' THEN 1
        WHEN 'L2' THEN 2
        WHEN 'L3' THEN 3
        WHEN 'management' THEN 4
    END >= CASE p_target
        WHEN 'L1' THEN 1
        WHEN 'L2' THEN 2
        WHEN 'L3' THEN 3
        WHEN 'management' THEN 4
    END THEN
        RAISE EXCEPTION 'Escalation must increase';
    END IF;

    INSERT INTO soc.escalations (
        case_id,
        previous_level,
        new_level,
        reason,
        escalated_by,
        assigned_to
    )
    VALUES (
        p_case_id,
        v_previous,
        p_target,
        trim(p_reason),
        p_actor,
        p_assignee
    );

    UPDATE soc.cases
    SET escalation = p_target,
        assigned_to = p_assignee
    WHERE case_id = p_case_id;

    INSERT INTO soc.case_timeline (
        case_id,
        event_type,
        description,
        actor_id
    )
    VALUES (
        p_case_id,
        'escalated',
        v_previous::TEXT || ' -> ' || p_target::TEXT,
        p_actor
    );
END;
$$;

-- ============================================================
-- COMMUNICATION REGISTRATION
-- ============================================================

CREATE OR REPLACE FUNCTION soc.record_communication(
    p_case_id UUID,
    p_actor UUID,
    p_recipient VARCHAR,
    p_channel communication_channel,
    p_message TEXT
)
RETURNS UUID
LANGUAGE plpgsql
AS $$
DECLARE
    v_id UUID;
BEGIN
    PERFORM soc.require_role(
        p_actor,
        ARRAY[
            'analyst',
            'senior_analyst',
            'incident_manager',
            'admin'
        ]::user_role[]
    );

    IF length(trim(p_recipient)) = 0 OR
       length(trim(p_message)) = 0 THEN
        RAISE EXCEPTION 'Invalid communication';
    END IF;

    INSERT INTO soc.communications (
        case_id,
        sender_id,
        recipient,
        channel,
        message
    )
    VALUES (
        p_case_id,
        p_actor,
        p_recipient,
        p_channel,
        p_message
    )
    RETURNING communication_id INTO v_id;

    INSERT INTO soc.case_timeline (
        case_id,
        event_type,
        description,
        actor_id,
        metadata
    )
    VALUES (
        p_case_id,
        'communication_recorded',
        'Communication recorded',
        p_actor,
        jsonb_build_object(
            'communication_id', v_id,
            'channel', p_channel
        )
    );

    RETURN v_id;
END;
$$;

-- ============================================================
-- SLA MONITORING VIEW
-- ============================================================

CREATE OR REPLACE VIEW soc.v_case_sla AS
SELECT
    c.case_id,
    c.case_number,
    c.title,
    c.severity,
    c.status,
    c.assigned_to,
    c.created_at,
    c.sla_deadline,

    CASE
        WHEN c.status IN ('resolved', 'closed')
            THEN 'completed'
        WHEN NOW() > c.sla_deadline
            THEN 'breached'
        WHEN NOW() > c.sla_deadline - INTERVAL '1 hour'
            THEN 'approaching_deadline'
        ELSE 'within_sla'
    END AS sla_state,

    GREATEST(
        EXTRACT(
            EPOCH FROM (c.sla_deadline - NOW())
        ),
        0
    ) AS remaining_seconds

FROM soc.cases c;

-- ============================================================
-- CASE MANAGEMENT DASHBOARD VIEW
-- ============================================================

CREATE OR REPLACE VIEW soc.v_case_dashboard AS
SELECT
    c.case_id,
    c.case_number,
    c.title,
    c.severity,
    c.status,
    c.escalation,
    c.created_at,
    c.sla_deadline,
    creator.username AS created_by,
    assignee.username AS assigned_to,

    COUNT(DISTINCT e.evidence_id) AS evidence_count,

    COUNT(DISTINCT n.note_id) AS note_count,

    COUNT(DISTINCT co.communication_id) AS communication_count,

    COUNT(DISTINCT t.event_id) AS timeline_count

FROM soc.cases c

JOIN soc.users creator
    ON creator.user_id = c.created_by

LEFT JOIN soc.users assignee
    ON assignee.user_id = c.assigned_to

LEFT JOIN soc.evidence e
    ON e.case_id = c.case_id

LEFT JOIN soc.analyst_notes n
    ON n.case_id = c.case_id

LEFT JOIN soc.communications co
    ON co.case_id = c.case_id

LEFT JOIN soc.case_timeline t
    ON t.case_id = c.case_id

GROUP BY
    c.case_id,
    c.case_number,
    c.title,
    c.severity,
    c.status,
    c.escalation,
    c.created_at,
    c.sla_deadline,
    creator.username,
    assignee.username;

-- ============================================================
-- SLA BREACH REPORTING
-- ============================================================

CREATE OR REPLACE VIEW soc.v_sla_breaches AS
SELECT *
FROM soc.v_case_sla
WHERE sla_state = 'breached';

-- ============================================================
-- AGGREGATED OPERATIONAL METRICS
-- ============================================================

CREATE OR REPLACE VIEW soc.v_operational_metrics AS
SELECT
    severity,
    status,
    COUNT(*) AS case_count,
    AVG(
        EXTRACT(EPOCH FROM (updated_at - created_at)) / 3600
    ) AS average_update_age_hours

FROM soc.cases

GROUP BY severity, status;

-- ============================================================
-- SAMPLE USERS
-- ============================================================

INSERT INTO soc.users (
    user_id,
    username,
    full_name,
    email,
    role
)
VALUES
(
    '00000000-0000-0000-0000-000000000001',
    'analyst01',
    'SOC Analyst One',
    'analyst01@example.org',
    'analyst'
),
(
    '00000000-0000-0000-0000-000000000002',
    'senior01',
    'Senior Security Analyst',
    'senior01@example.org',
    'senior_analyst'
),
(
    '00000000-0000-0000-0000-000000000003',
    'manager01',
    'Incident Manager',
    'manager01@example.org',
    'incident_manager'
),
(
    '00000000-0000-0000-0000-000000000004',
    'auditor01',
    'Security Auditor',
    'auditor01@example.org',
    'auditor'
);

-- ============================================================
-- SAMPLE SECURITY ASSETS
-- ============================================================

INSERT INTO soc.assets (
    asset_tag,
    hostname,
    asset_type,
    criticality,
    owner
)
VALUES
(
    'AST-001',
    'AD-SERVER-01',
    'Active Directory Server',
    5,
    'Infrastructure Team'
),
(
    'AST-002',
    'WEB-SERVER-01',
    'Web Server',
    4,
    'Application Team'
),
(
    'AST-003',
    'WORKSTATION-101',
    'Employee Workstation',
    2,
    'End User Computing'
);

-- ============================================================
-- SAMPLE CASE CREATION
-- ============================================================

SELECT set_config(
    'soc.actor_id',
    '00000000-0000-0000-0000-000000000001',
    TRUE
);

INSERT INTO soc.cases (
    case_id,
    title,
    description,
    severity,
    status,
    source,
    created_by,
    assigned_to,
    escalation,
    sla_deadline
)
VALUES
(
    '10000000-0000-0000-0000-000000000001',
    'Suspected credential compromise',
    'Unusual privileged account login and repeated authentication failures.',
    'high',
    'new',
    'SIEM',
    '00000000-0000-0000-0000-000000000001',
    '00000000-0000-0000-0000-000000000001',
    'L1',
    NOW() + INTERVAL '12 hours'
),
(
    '10000000-0000-0000-0000-000000000002',
    'Suspicious endpoint encryption',
    'EDR detected suspicious file modification behavior.',
    'critical',
    'investigating',
    'EDR',
    '00000000-0000-0000-0000-000000000001',
    '00000000-0000-0000-0000-000000000002',
    'L2',
    NOW() + INTERVAL '2 hours'
),
(
    '10000000-0000-0000-0000-000000000003',
    'Unusual outbound DNS activity',
    'Multiple endpoints generated abnormal DNS request volumes.',
    'medium',
    'resolved',
    'NDR',
    '00000000-0000-0000-0000-000000000001',
    '00000000-0000-0000-0000-000000000002',
    'L1',
    NOW() - INTERVAL '2 hours'
);

-- ============================================================
-- SAMPLE CASE-ASSET MAPPING
-- ============================================================

INSERT INTO soc.case_assets (
    case_id,
    asset_id,
    impact_description
)
SELECT
    '10000000-0000-0000-0000-000000000001',
    asset_id,
    'Potential identity infrastructure exposure'
FROM soc.assets
WHERE asset_tag = 'AST-001';

INSERT INTO soc.case_assets (
    case_id,
    asset_id,
    impact_description
)
SELECT
    '10000000-0000-0000-0000-000000000002',
    asset_id,
    'Endpoint exhibiting suspicious encryption activity'
FROM soc.assets
WHERE asset_tag = 'AST-003';

INSERT INTO soc.case_tags(case_id, tag)
VALUES
(
    '10000000-0000-0000-0000-000000000001',
    'credential-compromise'
),
(
    '10000000-0000-0000-0000-000000000001',
    'identity'
),
(
    '10000000-0000-0000-0000-000000000002',
    'ransomware'
),
(
    '10000000-0000-0000-0000-000000000003',
    'dns'
);

-- ============================================================
-- SAMPLE NOTES
-- ============================================================

INSERT INTO soc.analyst_notes (
    case_id,
    author_id,
    content,
    classification
)
VALUES
(
    '10000000-0000-0000-0000-000000000001',
    '00000000-0000-0000-0000-000000000001',
    'Authentication failures preceded an unusual administrator login.',
    'internal'
),
(
    '10000000-0000-0000-0000-000000000002',
    '00000000-0000-0000-0000-000000000002',
    'Affected endpoint isolated for forensic examination.',
    'restricted'
);

-- ============================================================
-- SAMPLE EVIDENCE
-- ============================================================

INSERT INTO soc.evidence (
    evidence_id,
    case_id,
    evidence_type,
    filename,
    sha256,
    storage_reference,
    collected_by
)
VALUES
(
    '20000000-0000-0000-0000-000000000001',
    '10000000-0000-0000-0000-000000000001',
    'log',
    'authentication.log',
    repeat('a', 64),
    'evidence://soc/authentication-001',
    '00000000-0000-0000-0000-000000000001'
),
(
    '20000000-0000-0000-0000-000000000002',
    '10000000-0000-0000-0000-000000000002',
    'network_capture',
    'endpoint-traffic.pcap',
    repeat('b', 64),
    'evidence://soc/endpoint-traffic-001',
    '00000000-0000-0000-0000-000000000002'
);

-- ============================================================
-- SAMPLE CUSTODY TRANSFER
-- ============================================================

INSERT INTO soc.evidence_custody (
    evidence_id,
    action,
    actor_id,
    recipient_id,
    integrity_hash,
    details
)
VALUES (
    '20000000-0000-0000-0000-000000000001',
    'transferred',
    '00000000-0000-0000-0000-000000000002',
    '00000000-0000-0000-0000-000000000001',
    repeat('a', 64),
    '{"reason":"Forensic examination"}'::JSONB
);

-- ============================================================
-- SAMPLE ESCALATION
-- ============================================================

INSERT INTO soc.escalations (
    case_id,
    previous_level,
    new_level,
    reason,
    escalated_by,
    assigned_to
)
VALUES (
    '10000000-0000-0000-0000-000000000002',
    'L1',
    'L2',
    'Potential ransomware activity requires senior investigation.',
    '00000000-0000-0000-0000-000000000002',
    '00000000-0000-0000-0000-000000000003'
);

UPDATE soc.cases
SET escalation = 'L2',
    assigned_to = '00000000-0000-0000-0000-000000000003'
WHERE case_id = '10000000-0000-0000-0000-000000000002';

-- ============================================================
-- SAMPLE COMMUNICATION
-- ============================================================

INSERT INTO soc.communications (
    case_id,
    sender_id,
    recipient,
    channel,
    subject,
    message,
    delivery_status
)
VALUES (
    '10000000-0000-0000-0000-000000000002',
    '00000000-0000-0000-0000-000000000003',
    'security-team@example.org',
    'secure_message',
    'Endpoint containment',
    'Affected endpoint isolated. Preserve forensic artifacts.',
    'recorded'
);

INSERT INTO soc.case_timeline (
    case_id,
    event_type,
    description,
    actor_id
)
VALUES (
    '10000000-0000-0000-0000-000000000002',
    'escalated',
    'L1 -> L2: Potential ransomware activity',
    '00000000-0000-0000-0000-000000000002'
);

-- ============================================================
-- RETRIEVAL QUERY
-- ============================================================

SELECT
    case_number,
    title,
    severity,
    status,
    escalation,
    created_at
FROM soc.cases
ORDER BY created_at DESC;

-- ============================================================
-- CASE DETAILS WITH ASSETS
-- ============================================================

SELECT
    c.case_number,
    c.title,
    c.severity,
    c.status,
    a.asset_tag,
    a.hostname,
    ca.impact_description

FROM soc.cases c

LEFT JOIN soc.case_assets ca
    ON ca.case_id = c.case_id

LEFT JOIN soc.assets a
    ON a.asset_id = ca.asset_id

ORDER BY c.case_number;

-- ============================================================
-- SLA EVALUATION
-- ============================================================

SELECT
    case_number,
    title,
    severity,
    status,
    sla_deadline,
    sla_state,
    remaining_seconds
FROM soc.v_case_sla
ORDER BY
    CASE sla_state
        WHEN 'breached' THEN 1
        WHEN 'approaching_deadline' THEN 2
        ELSE 3
    END,
    sla_deadline;

-- ============================================================
-- EVIDENCE INTEGRITY AND CUSTODY REPORT
-- ============================================================

SELECT
    e.evidence_id,
    e.filename,
    e.sha256,
    e.collected_at,
    u.username AS collected_by,
    COUNT(c.custody_id) AS custody_events,
    MAX(c.occurred_at) AS last_custody_event

FROM soc.evidence e

JOIN soc.users u
    ON u.user_id = e.collected_by

LEFT JOIN soc.evidence_custody c
    ON c.evidence_id = e.evidence_id

GROUP BY
    e.evidence_id,
    e.filename,
    e.sha256,
    e.collected_at,
    u.username;

-- ============================================================
-- TIMELINE RETRIEVAL
-- ============================================================

SELECT
    t.occurred_at,
    t.event_type,
    t.description,
    u.username AS actor,
    t.metadata

FROM soc.case_timeline t

LEFT JOIN soc.users u
    ON u.user_id = t.actor_id

WHERE t.case_id =
    '10000000-0000-0000-0000-000000000002'

ORDER BY t.occurred_at, t.event_id;

-- ============================================================
-- OPERATIONAL AGGREGATION
-- ============================================================

SELECT
    severity,
    status,
    SUM(case_count) AS total_cases,
    ROUND(
        AVG(average_update_age_hours)::NUMERIC,
        2
    ) AS average_update_age_hours

FROM soc.v_operational_metrics

GROUP BY severity, status

ORDER BY severity, status;

-- ============================================================
-- JSONB INVESTIGATION SEARCH
-- ============================================================

SELECT
    event_id,
    case_id,
    description,
    metadata
FROM soc.case_timeline
WHERE metadata @> '{"sha256":"' || repeat('a', 64) || '"}'::JSONB;

-- ============================================================
-- WORKFLOW PROCESSING EXAMPLE
-- ============================================================

DO $$
DECLARE
    v_case UUID :=
        '10000000-0000-0000-0000-000000000001';

    v_version BIGINT;
BEGIN
    SELECT version
    INTO v_version
    FROM soc.cases
    WHERE case_id = v_case;

    CALL soc.change_case_status(
        v_case,
        '00000000-0000-0000-0000-000000000001',
        'triaged',
        v_version
    );
END;
$$;

-- ============================================================
-- TRANSACTIONAL ESCALATION EXAMPLE
-- ============================================================

BEGIN;

CALL soc.escalate_case(
    '10000000-0000-0000-0000-000000000001',
    '00000000-0000-0000-0000-000000000002',
    'L2',
    'Privileged account compromise requires senior investigation.',
    '00000000-0000-0000-0000-000000000003'
);

COMMIT;

-- ============================================================
-- COMMUNICATION WORKFLOW EXAMPLE
-- ============================================================

SELECT soc.record_communication(
    '10000000-0000-0000-0000-000000000001',
    '00000000-0000-0000-0000-000000000002',
    'security-team@example.org',
    'secure_message',
    'Preserve authentication records and review administrator access.'
);

-- ============================================================
-- ELIGIBILITY AND ASSIGNMENT VALIDATION
-- ============================================================

SELECT
    c.case_number,
    c.title,
    c.severity,
    c.status,
    u.username AS assignee,
    u.role AS assignee_role,

    CASE
        WHEN u.active = FALSE THEN 'INELIGIBLE_INACTIVE'
        WHEN u.role = 'auditor' THEN 'INELIGIBLE_ROLE'
        WHEN u.user_id IS NULL THEN 'UNASSIGNED'
        ELSE 'ELIGIBLE'
    END AS assignment_eligibility

FROM soc.cases c

LEFT JOIN soc.users u
    ON u.user_id = c.assigned_to;

-- ============================================================
-- INCIDENT MANAGEMENT DASHBOARD
-- ============================================================

SELECT *
FROM soc.v_case_dashboard
ORDER BY
    CASE severity
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        WHEN 'low' THEN 4
    END,
    created_at DESC;

-- ============================================================
-- REPORTING: OPEN CASES BY ESCALATION
-- ============================================================

SELECT
    escalation,
    severity,
    COUNT(*) AS open_cases
FROM soc.cases
WHERE status NOT IN ('resolved', 'closed')
GROUP BY escalation, severity
ORDER BY escalation, severity;

-- ============================================================
-- REPORTING: EVIDENCE VOLUME
-- ============================================================

SELECT
    evidence_type,
    COUNT(*) AS evidence_count,
    COUNT(DISTINCT case_id) AS affected_cases
FROM soc.evidence
GROUP BY evidence_type
ORDER BY evidence_count DESC;

-- ============================================================
-- VALIDATION: UNASSIGNED OPEN CASES
-- ============================================================

SELECT
    case_id,
    case_number,
    title,
    severity,
    status
FROM soc.cases
WHERE assigned_to IS NULL
  AND status NOT IN ('resolved', 'closed');

-- ============================================================
-- VALIDATION: MISSING EVIDENCE CUSTODY RECORDS
-- ============================================================

SELECT
    e.evidence_id,
    e.filename
FROM soc.evidence e
WHERE NOT EXISTS (
    SELECT 1
    FROM soc.evidence_custody c
    WHERE c.evidence_id = e.evidence_id
      AND c.action = 'collected'
);

-- ============================================================
-- SECURITY HARDENING EXAMPLE
-- ============================================================

-- Application roles must be created by a database administrator.
-- The application should use a restricted database identity.
-- The following statements are optional and require appropriate
-- privileges. Do not run them using the application login.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'soc_readonly'
    ) THEN
        CREATE ROLE soc_readonly NOLOGIN;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'soc_operator'
    ) THEN
        CREATE ROLE soc_operator NOLOGIN;
    END IF;
END;
$$;

GRANT USAGE ON SCHEMA soc TO soc_readonly, soc_operator;

GRANT SELECT ON ALL TABLES IN SCHEMA soc TO soc_readonly;

GRANT SELECT, INSERT ON
    soc.analyst_notes,
    soc.evidence,
    soc.evidence_custody,
    soc.communications
TO soc_operator;

GRANT SELECT ON
    soc.cases,
    soc.users,
    soc.assets,
    soc.case_assets,
    soc.case_tags,
    soc.case_timeline,
    soc.escalations,
    soc.sla_policies
TO soc_operator;

GRANT EXECUTE ON FUNCTION soc.create_case(
    UUID, VARCHAR, TEXT, severity_level, VARCHAR
) TO soc_operator;

GRANT EXECUTE ON PROCEDURE soc.change_case_status(
    UUID, UUID, case_status, BIGINT
) TO soc_operator;

GRANT EXECUTE ON PROCEDURE soc.assign_case(
    UUID, UUID, UUID
) TO soc_operator;

GRANT EXECUTE ON PROCEDURE soc.escalate_case(
    UUID, UUID, escalation_level, TEXT, UUID
) TO soc_operator;

GRANT EXECUTE ON FUNCTION soc.record_communication(
    UUID, UUID, VARCHAR, communication_channel, TEXT
) TO soc_operator;

-- Default privileges for objects created by the current owner.
ALTER DEFAULT PRIVILEGES IN SCHEMA soc
GRANT SELECT ON TABLES TO soc_readonly;

COMMIT;
