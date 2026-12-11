-- ============================================================================
-- SECURITY INCIDENT TRIAGE AND ASSESSMENT DATABASE
-- PostgreSQL 15+
--
-- Covers:
--   1. Organizations, users, assets, and accounts.
--   2. Security alert ingestion and validation.
--   3. Alert evidence and indicators.
--   4. Incident correlation and affected-entity scoping.
--   5. Severity and confidence assessment.
--   6. Incident lifecycle and audit history.
--   7. Triage decisions and operational reporting.
--
-- Execute with:
--   psql -v ON_ERROR_STOP=1 -d postgres -f incident_triage.sql
--
-- The schema is designed for a dedicated training database.
-- ============================================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS incident_ops;

SET search_path TO incident_ops, public;

-- ============================================================================
-- ENUMERATIONS
-- ============================================================================

CREATE TYPE severity_level AS ENUM (
    'INFORMATIONAL',
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE confidence_level AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH'
);

CREATE TYPE alert_status AS ENUM (
    'NEW',
    'VALIDATED',
    'INVALID',
    'CORRELATED',
    'CLOSED'
);

CREATE TYPE incident_status AS ENUM (
    'OPEN',
    'INVESTIGATING',
    'CONTAINED',
    'RESOLVED',
    'FALSE_POSITIVE'
);

CREATE TYPE criticality_level AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE account_type AS ENUM (
    'HUMAN',
    'SERVICE',
    'SYSTEM',
    'EXTERNAL'
);

CREATE TYPE triage_decision AS ENUM (
    'ESCALATE',
    'INVESTIGATE',
    'MONITOR',
    'CLOSE'
);

CREATE TYPE evidence_type AS ENUM (
    'AUTHENTICATION',
    'ENDPOINT',
    'NETWORK',
    'IDENTITY',
    'MALWARE',
    'PROCESS',
    'OTHER'
);

-- ============================================================================
-- ORGANIZATIONAL INVENTORY
-- ============================================================================

CREATE TABLE business_units (
    business_unit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit_code VARCHAR(50) NOT NULL UNIQUE,
    unit_name VARCHAR(150) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT business_unit_code_not_blank
        CHECK (BTRIM(unit_code) <> ''),

    CONSTRAINT business_unit_name_not_blank
        CHECK (BTRIM(unit_name) <> '')
);

CREATE TABLE analysts (
    analyst_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    display_name VARCHAR(150) NOT NULL,
    role_name VARCHAR(50) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT analyst_username_not_blank
        CHECK (BTRIM(username) <> ''),

    CONSTRAINT analyst_role_valid
        CHECK (
            role_name IN (
                'SOC_TIER_1',
                'SOC_TIER_2',
                'SOC_MANAGER',
                'SECURITY_ADMIN',
                'AUDITOR'
            )
        )
);

CREATE TABLE hosts (
    host_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_tag VARCHAR(100) NOT NULL UNIQUE,
    hostname VARCHAR(255) NOT NULL,
    criticality criticality_level NOT NULL,
    environment VARCHAR(30) NOT NULL,
    business_unit_id BIGINT NOT NULL
        REFERENCES business_units(business_unit_id),
    internet_exposed BOOLEAN NOT NULL DEFAULT FALSE,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    last_inventory_update TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT host_environment_valid
        CHECK (
            environment IN (
                'PRODUCTION',
                'STAGING',
                'DEVELOPMENT',
                'CORPORATE',
                'TEST'
            )
        ),

    CONSTRAINT host_hostname_not_blank
        CHECK (BTRIM(hostname) <> '')
);

CREATE TABLE accounts (
    account_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    external_account_id VARCHAR(150) NOT NULL UNIQUE,
    account_name VARCHAR(150) NOT NULL,
    account_category account_type NOT NULL,
    privilege_level SMALLINT NOT NULL DEFAULT 0,
    privileged BOOLEAN NOT NULL DEFAULT FALSE,
    service_account BOOLEAN NOT NULL DEFAULT FALSE,
    business_unit_id BIGINT NOT NULL
        REFERENCES business_units(business_unit_id),
    active BOOLEAN NOT NULL DEFAULT TRUE,

    CONSTRAINT account_privilege_range
        CHECK (privilege_level BETWEEN 0 AND 10),

    CONSTRAINT account_category_consistency
        CHECK (
            NOT service_account
            OR account_category = 'SERVICE'
        )
);

-- ============================================================================
-- DETECTION AND ALERT INGESTION
-- ============================================================================

CREATE TABLE detection_rules (
    rule_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_code VARCHAR(100) NOT NULL UNIQUE,
    rule_name VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    default_severity severity_level NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT detection_rule_code_not_blank
        CHECK (BTRIM(rule_code) <> '')
);

CREATE TABLE security_alerts (
    alert_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    external_alert_id VARCHAR(150) NOT NULL UNIQUE,

    rule_id BIGINT NOT NULL
        REFERENCES detection_rules(rule_id),

    title VARCHAR(300) NOT NULL,
    source_system VARCHAR(100) NOT NULL,

    observed_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    raw_severity severity_level NOT NULL,
    confidence confidence_level NOT NULL,

    status alert_status NOT NULL DEFAULT 'NEW',

    validation_errors JSONB NOT NULL DEFAULT '[]'::JSONB,

    raw_payload JSONB NOT NULL DEFAULT '{}'::JSONB,

    ingestion_key VARCHAR(200),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT alert_title_not_blank
        CHECK (BTRIM(title) <> ''),

    CONSTRAINT alert_source_not_blank
        CHECK (BTRIM(source_system) <> ''),

    CONSTRAINT alert_payload_object
        CHECK (JSONB_TYPEOF(raw_payload) = 'object'),

    CONSTRAINT alert_validation_array
        CHECK (JSONB_TYPEOF(validation_errors) = 'array'),

    CONSTRAINT alert_future_tolerance
        CHECK (observed_at <= received_at + INTERVAL '5 minutes')
);

CREATE UNIQUE INDEX uq_alert_ingestion_key
ON security_alerts(ingestion_key)
WHERE ingestion_key IS NOT NULL;

CREATE INDEX idx_alert_status_received
ON security_alerts(status, received_at DESC);

CREATE INDEX idx_alert_observed
ON security_alerts(observed_at DESC);

CREATE INDEX idx_alert_rule_observed
ON security_alerts(rule_id, observed_at DESC);

CREATE INDEX idx_alert_raw_payload
ON security_alerts USING GIN(raw_payload);

-- ============================================================================
-- ALERT RELATIONSHIPS
-- ============================================================================

CREATE TABLE alert_hosts (
    alert_id BIGINT NOT NULL
        REFERENCES security_alerts(alert_id) ON DELETE CASCADE,

    host_id BIGINT NOT NULL
        REFERENCES hosts(host_id),

    relationship_type VARCHAR(30) NOT NULL DEFAULT 'AFFECTED',

    PRIMARY KEY(alert_id, host_id),

    CONSTRAINT alert_host_relationship_valid
        CHECK (
            relationship_type IN (
                'AFFECTED',
                'OBSERVED',
                'SOURCE',
                'DESTINATION'
            )
        )
);

CREATE TABLE alert_accounts (
    alert_id BIGINT NOT NULL
        REFERENCES security_alerts(alert_id) ON DELETE CASCADE,

    account_id BIGINT NOT NULL
        REFERENCES accounts(account_id),

    relationship_type VARCHAR(30) NOT NULL DEFAULT 'AFFECTED',

    PRIMARY KEY(alert_id, account_id),

    CONSTRAINT alert_account_relationship_valid
        CHECK (
            relationship_type IN (
                'AFFECTED',
                'OBSERVED',
                'SOURCE',
                'TARGET'
            )
        )
);

CREATE TABLE alert_indicators (
    indicator_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    alert_id BIGINT NOT NULL
        REFERENCES security_alerts(alert_id) ON DELETE CASCADE,

    indicator_type VARCHAR(50) NOT NULL,
    indicator_value VARCHAR(500) NOT NULL,
    normalized_value VARCHAR(500) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT indicator_value_not_blank
        CHECK (BTRIM(indicator_value) <> ''),

    CONSTRAINT indicator_type_not_blank
        CHECK (BTRIM(indicator_type) <> ''),

    UNIQUE(alert_id, indicator_type, normalized_value)
);

CREATE INDEX idx_alert_hosts_host
ON alert_hosts(host_id, alert_id);

CREATE INDEX idx_alert_accounts_account
ON alert_accounts(account_id, alert_id);

CREATE INDEX idx_alert_indicators_normalized
ON alert_indicators(normalized_value, alert_id);

CREATE INDEX idx_alert_indicators_type
ON alert_indicators(indicator_type, normalized_value);

-- ============================================================================
-- EVIDENCE MANAGEMENT
-- ============================================================================

CREATE TABLE alert_evidence (
    evidence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    alert_id BIGINT NOT NULL
        REFERENCES security_alerts(alert_id) ON DELETE CASCADE,

    evidence_category evidence_type NOT NULL,
    description TEXT NOT NULL,
    evidence_source VARCHAR(150) NOT NULL,
    evidence_reference VARCHAR(500),

    observed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    integrity_hash VARCHAR(128),

    CONSTRAINT evidence_description_not_blank
        CHECK (BTRIM(description) <> ''),

    CONSTRAINT evidence_source_not_blank
        CHECK (BTRIM(evidence_source) <> '')
);

CREATE INDEX idx_evidence_alert
ON alert_evidence(alert_id, observed_at);

-- ============================================================================
-- INCIDENTS
-- ============================================================================

CREATE TABLE incidents (
    incident_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_reference VARCHAR(50) NOT NULL UNIQUE,

    title VARCHAR(300) NOT NULL,

    severity severity_level NOT NULL,
    risk_score SMALLINT NOT NULL,

    confidence confidence_level NOT NULL,

    status incident_status NOT NULL DEFAULT 'OPEN',

    assigned_analyst_id BIGINT
        REFERENCES analysts(analyst_id),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,

    root_cause TEXT,

    CONSTRAINT incident_risk_score_range
        CHECK (risk_score BETWEEN 0 AND 100),

    CONSTRAINT incident_title_not_blank
        CHECK (BTRIM(title) <> ''),

    CONSTRAINT incident_resolved_consistency
        CHECK (
            (status = 'RESOLVED' AND resolved_at IS NOT NULL)
            OR
            (status <> 'RESOLVED' AND resolved_at IS NULL)
        )
);

CREATE TABLE incident_alerts (
    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE CASCADE,

    alert_id BIGINT NOT NULL
        REFERENCES security_alerts(alert_id),

    correlation_reason VARCHAR(100) NOT NULL,

    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY(incident_id, alert_id),

    UNIQUE(alert_id)
);

CREATE TABLE incident_hosts (
    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE CASCADE,

    host_id BIGINT NOT NULL
        REFERENCES hosts(host_id),

    first_observed_at TIMESTAMPTZ NOT NULL,
    last_observed_at TIMESTAMPTZ NOT NULL,

    PRIMARY KEY(incident_id, host_id),

    CONSTRAINT host_observation_order
        CHECK (last_observed_at >= first_observed_at)
);

CREATE TABLE incident_accounts (
    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE CASCADE,

    account_id BIGINT NOT NULL
        REFERENCES accounts(account_id),

    first_observed_at TIMESTAMPTZ NOT NULL,
    last_observed_at TIMESTAMPTZ NOT NULL,

    PRIMARY KEY(incident_id, account_id),

    CONSTRAINT account_observation_order
        CHECK (last_observed_at >= first_observed_at)
);

CREATE INDEX idx_incident_severity_status
ON incidents(severity, status, created_at DESC);

CREATE INDEX idx_incident_assignment
ON incidents(assigned_analyst_id, status);

CREATE INDEX idx_incident_alert_alert
ON incident_alerts(alert_id);

CREATE INDEX idx_incident_host_host
ON incident_hosts(host_id, incident_id);

CREATE INDEX idx_incident_account_account
ON incident_accounts(account_id, incident_id);

-- ============================================================================
-- INCIDENT SCORING RATIONALE
-- ============================================================================

CREATE TABLE incident_assessments (
    assessment_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE CASCADE,

    assessment_version INTEGER NOT NULL,

    risk_score SMALLINT NOT NULL,
    calculated_severity severity_level NOT NULL,
    confidence confidence_level NOT NULL,

    scoring_model VARCHAR(100) NOT NULL,

    rationale JSONB NOT NULL DEFAULT '[]'::JSONB,

    assessed_by BIGINT
        REFERENCES analysts(analyst_id),

    assessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(incident_id, assessment_version),

    CHECK (risk_score BETWEEN 0 AND 100),
    CHECK (assessment_version > 0),
    CHECK (JSONB_TYPEOF(rationale) = 'array')
);

-- ============================================================================
-- TRIAGE DECISIONS
-- ============================================================================

CREATE TABLE triage_decisions (
    decision_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE CASCADE,

    analyst_id BIGINT
        REFERENCES analysts(analyst_id),

    decision triage_decision NOT NULL,

    reason TEXT NOT NULL,

    automated BOOLEAN NOT NULL DEFAULT FALSE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT decision_reason_not_blank
        CHECK (BTRIM(reason) <> '')
);

CREATE INDEX idx_decision_incident
ON triage_decisions(incident_id, created_at DESC);

-- ============================================================================
-- INCIDENT AUDIT TIMELINE
-- ============================================================================

CREATE TABLE incident_timeline (
    timeline_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    incident_id BIGINT NOT NULL
        REFERENCES incidents(incident_id) ON DELETE CASCADE,

    event_type VARCHAR(60) NOT NULL,

    previous_status incident_status,
    new_status incident_status,

    actor_id BIGINT REFERENCES analysts(analyst_id),

    description TEXT NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_timeline_incident_time
ON incident_timeline(incident_id, created_at);

-- ============================================================================
-- VALIDATION FUNCTION
-- ============================================================================

CREATE OR REPLACE FUNCTION validate_alert(
    p_alert_id BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_host_count INTEGER;
    v_account_count INTEGER;
    v_observed_at TIMESTAMPTZ;
    v_received_at TIMESTAMPTZ;
    v_errors JSONB := '[]'::JSONB;
BEGIN
    SELECT observed_at, received_at
    INTO v_observed_at, v_received_at
    FROM security_alerts
    WHERE alert_id = p_alert_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Alert % does not exist', p_alert_id;
    END IF;

    SELECT COUNT(*)
    INTO v_host_count
    FROM alert_hosts
    WHERE alert_id = p_alert_id
      AND relationship_type = 'AFFECTED';

    SELECT COUNT(*)
    INTO v_account_count
    FROM alert_accounts
    WHERE alert_id = p_alert_id
      AND relationship_type = 'AFFECTED';

    IF v_host_count = 0 AND v_account_count = 0 THEN
        v_errors := v_errors ||
            JSONB_BUILD_ARRAY('No affected host or account');
    END IF;

    IF v_observed_at > v_received_at + INTERVAL '5 minutes' THEN
        v_errors := v_errors ||
            JSONB_BUILD_ARRAY('Invalid observation timestamp');
    END IF;

    IF JSONB_ARRAY_LENGTH(v_errors) > 0 THEN
        UPDATE security_alerts
        SET status = 'INVALID',
            validation_errors = v_errors
        WHERE alert_id = p_alert_id;

        RETURN FALSE;
    END IF;

    UPDATE security_alerts
    SET status = 'VALIDATED',
        validation_errors = '[]'::JSONB
    WHERE alert_id = p_alert_id;

    RETURN TRUE;
END;
$$;

-- ============================================================================
-- INCIDENT SEVERITY ASSESSMENT
-- ============================================================================

CREATE OR REPLACE FUNCTION assess_incident(
    p_incident_id BIGINT
)
RETURNS TABLE (
    calculated_score INTEGER,
    calculated_severity severity_level,
    rationale JSONB
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_max_severity INTEGER;
    v_high_confidence BOOLEAN;
    v_medium_confidence BOOLEAN;

    v_critical_hosts INTEGER;
    v_exposed_hosts INTEGER;
    v_privileged_accounts INTEGER;

    v_unknown_hosts INTEGER;
    v_unknown_accounts INTEGER;

    v_alert_count INTEGER;
    v_host_count INTEGER;

    v_score INTEGER := 0;
    v_rationale JSONB := '[]'::JSONB;
    v_severity severity_level;
BEGIN
    SELECT
        MAX(
            CASE a.raw_severity
                WHEN 'INFORMATIONAL' THEN 1
                WHEN 'LOW' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'HIGH' THEN 4
                WHEN 'CRITICAL' THEN 5
            END
        ),
        BOOL_OR(a.confidence = 'HIGH'),
        BOOL_OR(a.confidence = 'MEDIUM'),
        COUNT(*)
    INTO
        v_max_severity,
        v_high_confidence,
        v_medium_confidence,
        v_alert_count
    FROM incident_alerts ia
    JOIN security_alerts a ON a.alert_id = ia.alert_id
    WHERE ia.incident_id = p_incident_id;

    IF v_alert_count IS NULL OR v_alert_count = 0 THEN
        RAISE EXCEPTION 'Incident has no linked alerts';
    END IF;

    SELECT
        COUNT(*) FILTER (
            WHERE h.criticality = 'CRITICAL'
        ),
        COUNT(*) FILTER (
            WHERE h.internet_exposed
        )
    INTO v_critical_hosts, v_exposed_hosts
    FROM incident_hosts ih
    JOIN hosts h ON h.host_id = ih.host_id
    WHERE ih.incident_id = p_incident_id;

    SELECT
        COUNT(*) FILTER (
            WHERE a.privileged
        )
    INTO v_privileged_accounts
    FROM incident_accounts ia
    JOIN accounts a ON a.account_id = ia.account_id
    WHERE ia.incident_id = p_incident_id;

    SELECT COUNT(*)
    INTO v_host_count
    FROM incident_hosts
    WHERE incident_id = p_incident_id;

    -- Base detection severity.
    v_score := v_max_severity * 12;

    v_rationale := v_rationale ||
        JSONB_BUILD_ARRAY(
            JSONB_BUILD_OBJECT(
                'factor', 'maximum_alert_severity',
                'points', v_score
            )
        );

    IF COALESCE(v_high_confidence, FALSE) THEN
        v_score := v_score + 15;
        v_rationale := v_rationale ||
            JSONB_BUILD_ARRAY('High confidence: +15');
    ELSIF COALESCE(v_medium_confidence, FALSE) THEN
        v_score := v_score + 8;
        v_rationale := v_rationale ||
            JSONB_BUILD_ARRAY('Medium confidence: +8');
    END IF;

    IF v_critical_hosts > 0 THEN
        v_score := v_score + 20;
        v_rationale := v_rationale ||
            JSONB_BUILD_ARRAY('Critical infrastructure: +20');
    END IF;

    IF v_exposed_hosts > 0 THEN
        v_score := v_score + 10;
        v_rationale := v_rationale ||
            JSONB_BUILD_ARRAY('Internet exposure: +10');
    END IF;

    IF v_privileged_accounts > 0 THEN
        v_score := v_score + 20;
        v_rationale := v_rationale ||
            JSONB_BUILD_ARRAY('Privileged account: +20');
    END IF;

    -- Unregistered entities remain a scoping concern.
    SELECT COUNT(*)
    INTO v_unknown_hosts
    FROM security_alerts sa
    JOIN incident_alerts ia ON ia.alert_id = sa.alert_id
    WHERE ia.incident_id = p_incident_id
      AND NOT EXISTS (
          SELECT 1
          FROM alert_hosts ah
          JOIN hosts h ON h.host_id = ah.host_id
          WHERE ah.alert_id = sa.alert_id
      );

    SELECT COUNT(*)
    INTO v_unknown_accounts
    FROM security_alerts sa
    JOIN incident_alerts ia ON ia.alert_id = sa.alert_id
    WHERE ia.incident_id = p_incident_id
      AND NOT EXISTS (
          SELECT 1
          FROM alert_accounts aa
          JOIN accounts a ON a.account_id = aa.account_id
          WHERE aa.alert_id = sa.alert_id
      );

    IF v_unknown_hosts > 0 OR v_unknown_accounts > 0 THEN
        v_score := v_score + 10;
        v_rationale := v_rationale ||
            JSONB_BUILD_ARRAY('Inventory attribution concern: +10');
    END IF;

    IF v_alert_count >= 5 THEN
        v_score := v_score + 10;
        v_rationale := v_rationale ||
            JSONB_BUILD_ARRAY('Multiple alerts: +10');
    END IF;

    IF v_host_count >= 5 THEN
        v_score := v_score + 5;
        v_rationale := v_rationale ||
            JSONB_BUILD_ARRAY('Broad host scope: +5');
    END IF;

    v_score := LEAST(v_score, 100);

    v_severity := CASE
        WHEN v_score >= 100 THEN 'CRITICAL'::severity_level
        WHEN v_score >= 80 THEN 'HIGH'::severity_level
        WHEN v_score >= 55 THEN 'MEDIUM'::severity_level
        WHEN v_score >= 30 THEN 'LOW'::severity_level
        ELSE 'INFORMATIONAL'::severity_level
    END;

    RETURN QUERY
    SELECT v_score, v_severity, v_rationale;
END;
$$;

-- ============================================================================
-- AUTOMATED TRIAGE POLICY
-- ============================================================================

CREATE OR REPLACE FUNCTION evaluate_triage_policy(
    p_incident_id BIGINT
)
RETURNS triage_decision
LANGUAGE plpgsql
AS $$
DECLARE
    v_severity severity_level;
    v_confidence confidence_level;

    v_critical_hosts INTEGER;
    v_privileged_accounts INTEGER;
BEGIN
    SELECT severity, confidence
    INTO v_severity, v_confidence
    FROM incidents
    WHERE incident_id = p_incident_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Incident not found';
    END IF;

    SELECT COUNT(*)
    INTO v_critical_hosts
    FROM incident_hosts ih
    JOIN hosts h ON h.host_id = ih.host_id
    WHERE ih.incident_id = p_incident_id
      AND h.criticality = 'CRITICAL';

    SELECT COUNT(*)
    INTO v_privileged_accounts
    FROM incident_accounts ia
    JOIN accounts a ON a.account_id = ia.account_id
    WHERE ia.incident_id = p_incident_id
      AND a.privileged;

    IF v_severity = 'CRITICAL' THEN
        RETURN 'ESCALATE';
    END IF;

    IF v_severity = 'HIGH' AND v_confidence <> 'LOW' THEN
        RETURN 'ESCALATE';
    END IF;

    IF v_critical_hosts > 0 OR v_privileged_accounts > 0 THEN
        RETURN 'ESCALATE';
    END IF;

    IF v_severity IN ('HIGH', 'MEDIUM') THEN
        RETURN 'INVESTIGATE';
    END IF;

    IF v_confidence = 'LOW' THEN
        RETURN 'MONITOR';
    END IF;

    IF v_severity = 'LOW' THEN
        RETURN 'MONITOR';
    END IF;

    RETURN 'CLOSE';
END;
$$;

-- ============================================================================
-- INCIDENT STATUS TRANSITION VALIDATION
-- ============================================================================

CREATE OR REPLACE FUNCTION enforce_incident_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_allowed BOOLEAN := FALSE;
BEGIN
    IF NEW.status = OLD.status THEN
        NEW.updated_at := NOW();
        RETURN NEW;
    END IF;

    v_allowed := CASE OLD.status
        WHEN 'OPEN' THEN
            NEW.status IN (
                'INVESTIGATING',
                'CONTAINED',
                'FALSE_POSITIVE'
            )
        WHEN 'INVESTIGATING' THEN
            NEW.status IN (
                'CONTAINED',
                'RESOLVED',
                'FALSE_POSITIVE'
            )
        WHEN 'CONTAINED' THEN
            NEW.status IN (
                'INVESTIGATING',
                'RESOLVED'
            )
        WHEN 'RESOLVED' THEN
            NEW.status = 'INVESTIGATING'
        WHEN 'FALSE_POSITIVE' THEN
            FALSE
        ELSE FALSE
    END;

    IF NOT v_allowed THEN
        RAISE EXCEPTION
            'Invalid incident transition: % -> %',
            OLD.status,
            NEW.status;
    END IF;

    IF NEW.status = 'RESOLVED' THEN
        NEW.resolved_at := NOW();
    ELSE
        NEW.resolved_at := NULL;
    END IF;

    NEW.updated_at := NOW();

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_incident_transition
BEFORE UPDATE OF status ON incidents
FOR EACH ROW
EXECUTE FUNCTION enforce_incident_transition();

-- ============================================================================
-- INCIDENT AUDIT TRIGGER
-- ============================================================================

CREATE OR REPLACE FUNCTION record_incident_status_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        INSERT INTO incident_timeline (
            incident_id,
            event_type,
            previous_status,
            new_status,
            description
        )
        VALUES (
            NEW.incident_id,
            'STATUS_CHANGED',
            OLD.status,
            NEW.status,
            'Incident status changed.'
        );
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_incident_audit
AFTER UPDATE OF status ON incidents
FOR EACH ROW
EXECUTE FUNCTION record_incident_status_change();

-- ============================================================================
-- REPORTING VIEW
-- ============================================================================

CREATE OR REPLACE VIEW incident_triage_overview AS
SELECT
    i.incident_id,
    i.incident_reference,
    i.title,
    i.severity,
    i.risk_score,
    i.confidence,
    i.status,
    i.created_at,
    i.updated_at,

    COUNT(DISTINCT ia.alert_id) AS alert_count,
    COUNT(DISTINCT ih.host_id) AS affected_host_count,
    COUNT(DISTINCT iac.account_id) AS affected_account_count,

    COUNT(DISTINCT ih.host_id) FILTER (
        WHERE h.criticality = 'CRITICAL'
    ) AS critical_host_count,

    COUNT(DISTINCT iac.account_id) FILTER (
        WHERE a.privileged
    ) AS privileged_account_count

FROM incidents i

LEFT JOIN incident_alerts ia
    ON ia.incident_id = i.incident_id

LEFT JOIN incident_hosts ih
    ON ih.incident_id = i.incident_id

LEFT JOIN hosts h
    ON h.host_id = ih.host_id

LEFT JOIN incident_accounts iac
    ON iac.incident_id = i.incident_id

LEFT JOIN accounts a
    ON a.account_id = iac.account_id

GROUP BY i.incident_id;

-- ============================================================================
-- SAMPLE DATA
-- ============================================================================

INSERT INTO business_units(unit_code, unit_name)
VALUES
    ('FINANCE', 'Finance Operations'),
    ('APPLICATIONS', 'Application Engineering'),
    ('OPERATIONS', 'Corporate Operations');

INSERT INTO analysts(username, display_name, role_name)
VALUES
    ('soc.tier1', 'SOC Tier 1 Analyst', 'SOC_TIER_1'),
    ('soc.tier2', 'SOC Tier 2 Analyst', 'SOC_TIER_2'),
    ('soc.manager', 'SOC Manager', 'SOC_MANAGER'),
    ('security.admin', 'Security Administrator', 'SECURITY_ADMIN'),
    ('audit.user', 'Security Auditor', 'AUDITOR');

INSERT INTO hosts (
    asset_tag,
    hostname,
    criticality,
    environment,
    business_unit_id,
    internet_exposed
)
VALUES
    (
        'ASSET-001',
        'finance-db-01',
        'CRITICAL',
        'PRODUCTION',
        (SELECT business_unit_id FROM business_units
         WHERE unit_code = 'FINANCE'),
        TRUE
    ),
    (
        'ASSET-002',
        'web-server-01',
        'HIGH',
        'PRODUCTION',
        (SELECT business_unit_id FROM business_units
         WHERE unit_code = 'APPLICATIONS'),
        TRUE
    ),
    (
        'ASSET-003',
        'workstation-01',
        'MEDIUM',
        'CORPORATE',
        (SELECT business_unit_id FROM business_units
         WHERE unit_code = 'OPERATIONS'),
        FALSE
    );

INSERT INTO accounts (
    external_account_id,
    account_name,
    account_category,
    privilege_level,
    privileged,
    service_account,
    business_unit_id
)
VALUES
    (
        'ACC-001',
        'finance-admin',
        'HUMAN',
        10,
        TRUE,
        FALSE,
        (SELECT business_unit_id FROM business_units
         WHERE unit_code = 'FINANCE')
    ),
    (
        'ACC-002',
        'application-service',
        'SERVICE',
        8,
        TRUE,
        TRUE,
        (SELECT business_unit_id FROM business_units
         WHERE unit_code = 'APPLICATIONS')
    ),
    (
        'ACC-003',
        'operations-user',
        'HUMAN',
        2,
        FALSE,
        FALSE,
        (SELECT business_unit_id FROM business_units
         WHERE unit_code = 'OPERATIONS')
    );

INSERT INTO detection_rules (
    rule_code,
    rule_name,
    description,
    default_severity
)
VALUES
    (
        'DET-AUTH-001',
        'Privileged login anomaly',
        'Detects anomalous privileged account authentication.',
        'HIGH'
    ),
    (
        'DET-ENDPOINT-002',
        'Suspicious process execution',
        'Detects suspicious endpoint process execution.',
        'HIGH'
    ),
    (
        'DET-NETWORK-003',
        'Suspicious outbound traffic',
        'Detects suspicious outbound network activity.',
        'MEDIUM'
    ),
    (
        'DET-INVALID-004',
        'Unattributed event',
        'Represents an event without an attributable entity.',
        'LOW'
    );

INSERT INTO security_alerts (
    external_alert_id,
    rule_id,
    title,
    source_system,
    observed_at,
    received_at,
    raw_severity,
    confidence,
    raw_payload
)
VALUES
    (
        'ALT-001',
        (SELECT rule_id FROM detection_rules
         WHERE rule_code = 'DET-AUTH-001'),
        'Privileged account anomalous login',
        'IDENTITY_MONITOR',
        NOW() - INTERVAL '8 minutes',
        NOW(),
        'HIGH',
        'HIGH',
        '{"location":"unexpected_region","risk":"credential_abuse"}'
    ),
    (
        'ALT-002',
        (SELECT rule_id FROM detection_rules
         WHERE rule_code = 'DET-ENDPOINT-002'),
        'Suspicious process execution',
        'ENDPOINT_DETECTION',
        NOW() - INTERVAL '5 minutes',
        NOW(),
        'HIGH',
        'HIGH',
        '{"process":"unknown_process","indicator":"abc123"}'
    ),
    (
        'ALT-003',
        (SELECT rule_id FROM detection_rules
         WHERE rule_code = 'DET-NETWORK-003'),
        'Suspicious outbound connection',
        'NETWORK_MONITOR',
        NOW() - INTERVAL '3 minutes',
        NOW(),
        'MEDIUM',
        'MEDIUM',
        '{"destination":"198.51.100.20"}'
    ),
    (
        'ALT-004',
        (SELECT rule_id FROM detection_rules
         WHERE rule_code = 'DET-INVALID-004'),
        'Unattributed security event',
        'UNKNOWN_SENSOR',
        NOW(),
        NOW(),
        'LOW',
        'LOW',
        '{"event":"unattributed"}'
    );

-- Associate valid alerts with affected hosts.
INSERT INTO alert_hosts(alert_id, host_id)
SELECT sa.alert_id, h.host_id
FROM security_alerts sa
JOIN hosts h ON
    (sa.external_alert_id = 'ALT-001'
     AND h.asset_tag = 'ASSET-001')
    OR
    (sa.external_alert_id = 'ALT-002'
     AND h.asset_tag IN ('ASSET-001', 'ASSET-002'))
    OR
    (sa.external_alert_id = 'ALT-003'
     AND h.asset_tag = 'ASSET-002');

-- Associate valid alerts with affected accounts.
INSERT INTO alert_accounts(alert_id, account_id)
SELECT sa.alert_id, a.account_id
FROM security_alerts sa
JOIN accounts a ON
    (sa.external_alert_id = 'ALT-001'
     AND a.external_account_id = 'ACC-001')
    OR
    (sa.external_alert_id = 'ALT-002'
     AND a.external_account_id = 'ACC-002')
    OR
    (sa.external_alert_id = 'ALT-003'
     AND a.external_account_id = 'ACC-002');

INSERT INTO alert_indicators (
    alert_id,
    indicator_type,
    indicator_value,
    normalized_value
)
SELECT
    alert_id,
    'IP',
    '198.51.100.20',
    '198.51.100.20'
FROM security_alerts
WHERE external_alert_id IN ('ALT-001', 'ALT-002', 'ALT-003');

INSERT INTO alert_indicators (
    alert_id,
    indicator_type,
    indicator_value,
    normalized_value
)
SELECT
    alert_id,
    'HASH',
    'abc123',
    'abc123'
FROM security_alerts
WHERE external_alert_id = 'ALT-002';

INSERT INTO alert_evidence (
    alert_id,
    evidence_category,
    description,
    evidence_source,
    observed_at
)
SELECT
    alert_id,
    'AUTHENTICATION',
    'Privileged login from an unusual location.',
    'IDENTITY_MONITOR',
    observed_at
FROM security_alerts
WHERE external_alert_id = 'ALT-001';

INSERT INTO alert_evidence (
    alert_id,
    evidence_category,
    description,
    evidence_source,
    observed_at
)
SELECT
    alert_id,
    'ENDPOINT',
    'Suspicious process execution on production infrastructure.',
    'ENDPOINT_DETECTION',
    observed_at
FROM security_alerts
WHERE external_alert_id = 'ALT-002';

INSERT INTO alert_evidence (
    alert_id,
    evidence_category,
    description,
    evidence_source,
    observed_at
)
SELECT
    alert_id,
    'NETWORK',
    'Unexpected outbound network connection.',
    'NETWORK_MONITOR',
    observed_at
FROM security_alerts
WHERE external_alert_id = 'ALT-003';

-- ============================================================================
-- ALERT VALIDATION
-- ============================================================================

DO $$
DECLARE
    v_alert RECORD;
BEGIN
    FOR v_alert IN
        SELECT alert_id
        FROM security_alerts
        ORDER BY alert_id
    LOOP
        PERFORM validate_alert(v_alert.alert_id);
    END LOOP;
END;
$$;

-- ============================================================================
-- INCIDENT CORRELATION AND CREATION
-- ============================================================================

DO $$
DECLARE
    v_incident_id BIGINT;
    v_incident_reference TEXT;

    v_alert_ids BIGINT[];
    v_host_ids BIGINT[];
    v_account_ids BIGINT[];

    v_alert_count INTEGER;
    v_score INTEGER;
    v_severity severity_level;
    v_confidence confidence_level;

    v_rationale JSONB;
    v_decision triage_decision;

    v_now TIMESTAMPTZ := NOW();
BEGIN
    -- This demonstration groups alerts sharing the normalized indicator
    -- within a 60-minute observation window.
    SELECT ARRAY_AGG(DISTINCT sa.alert_id ORDER BY sa.alert_id)
    INTO v_alert_ids
    FROM security_alerts sa
    JOIN alert_indicators ai ON ai.alert_id = sa.alert_id
    WHERE sa.status = 'VALIDATED'
      AND ai.normalized_value = '198.51.100.20'
      AND sa.observed_at >= v_now - INTERVAL '60 minutes';

    IF v_alert_ids IS NULL OR ARRAY_LENGTH(v_alert_ids, 1) = 0 THEN
        RAISE EXCEPTION 'No correlated alerts found';
    END IF;

    SELECT
        ARRAY_AGG(DISTINCT ah.host_id ORDER BY ah.host_id)
    INTO v_host_ids
    FROM alert_hosts ah
    WHERE ah.alert_id = ANY(v_alert_ids)
      AND ah.relationship_type = 'AFFECTED';

    SELECT
        ARRAY_AGG(DISTINCT aa.account_id ORDER BY aa.account_id)
    INTO v_account_ids
    FROM alert_accounts aa
    WHERE aa.alert_id = ANY(v_alert_ids)
      AND aa.relationship_type = 'AFFECTED';

    INSERT INTO incidents (
        incident_reference,
        title,
        severity,
        risk_score,
        confidence,
        status
    )
    VALUES (
        'INC-DEMO-001',
        'Correlated privileged access and suspicious execution',
        'HIGH',
        0,
        'HIGH',
        'OPEN'
    )
    RETURNING incident_id INTO v_incident_id;

    -- Link each source alert to exactly one incident.
    INSERT INTO incident_alerts (
        incident_id,
        alert_id,
        correlation_reason
    )
    SELECT
        v_incident_id,
        alert_id,
        'SHARED_INDICATOR_AND_TIME_WINDOW'
    FROM UNNEST(v_alert_ids) AS alert_id;

    INSERT INTO incident_hosts (
        incident_id,
        host_id,
        first_observed_at,
        last_observed_at
    )
    SELECT
        v_incident_id,
        ah.host_id,
        MIN(sa.observed_at),
        MAX(sa.observed_at)
    FROM alert_hosts ah
    JOIN security_alerts sa ON sa.alert_id = ah.alert_id
    WHERE ah.alert_id = ANY(v_alert_ids)
      AND ah.relationship_type = 'AFFECTED'
    GROUP BY ah.host_id;

    INSERT INTO incident_accounts (
        incident_id,
        account_id,
        first_observed_at,
        last_observed_at
    )
    SELECT
        v_incident_id,
        aa.account_id,
        MIN(sa.observed_at),
        MAX(sa.observed_at)
    FROM alert_accounts aa
    JOIN security_alerts sa ON sa.alert_id = aa.alert_id
    WHERE aa.alert_id = ANY(v_alert_ids)
      AND aa.relationship_type = 'AFFECTED'
    GROUP BY aa.account_id;

    -- Derive incident confidence from all linked alerts.
    SELECT
        CASE
            WHEN BOOL_OR(confidence = 'HIGH') THEN 'HIGH'
            WHEN BOOL_OR(confidence = 'MEDIUM') THEN 'MEDIUM'
            ELSE 'LOW'
        END::confidence_level
    INTO v_confidence
    FROM security_alerts
    WHERE alert_id = ANY(v_alert_ids);

    UPDATE incidents
    SET confidence = v_confidence
    WHERE incident_id = v_incident_id;

    -- Calculate severity after entity scoping is populated.
    SELECT
        a.calculated_score,
        a.calculated_severity,
        a.rationale
    INTO
        v_score,
        v_severity,
        v_rationale
    FROM assess_incident(v_incident_id) AS a;

    UPDATE incidents
    SET risk_score = v_score,
        severity = v_severity
    WHERE incident_id = v_incident_id;

    INSERT INTO incident_assessments (
        incident_id,
        assessment_version,
        risk_score,
        calculated_severity,
        confidence,
        scoring_model,
        rationale
    )
    VALUES (
        v_incident_id,
        1,
        v_score,
        v_severity,
        v_confidence,
        'ADDITIVE_RISK_V1',
        v_rationale
    );

    v_decision := evaluate_triage_policy(v_incident_id);

    INSERT INTO triage_decisions (
        incident_id,
        analyst_id,
        decision,
        reason,
        automated
    )
    VALUES (
        v_incident_id,
        (SELECT analyst_id FROM analysts
         WHERE username = 'soc.tier1'),
        v_decision,
        'Automated alert validation, entity scoping, and risk assessment.',
        TRUE
    );

    INSERT INTO incident_timeline (
        incident_id,
        event_type,
        description
    )
    VALUES (
        v_incident_id,
        'INCIDENT_CREATED',
        'Incident created from correlated security alerts.'
    );

    IF v_decision = 'ESCALATE' THEN
        UPDATE incidents
        SET status = 'INVESTIGATING',
            assigned_analyst_id = (
                SELECT analyst_id
                FROM analysts
                WHERE username = 'soc.tier2'
            )
        WHERE incident_id = v_incident_id;
    END IF;

    RAISE NOTICE
        'Incident % created. Risk score %, severity %, decision %',
        v_incident_id,
        v_score,
        v_severity,
        v_decision;
END;
$$;

COMMIT;

-- ============================================================================
-- RETRIEVAL: VALIDATION RESULTS
-- ============================================================================

SELECT
    external_alert_id,
    title,
    source_system,
    status,
    validation_errors
FROM incident_ops.security_alerts
ORDER BY alert_id;

-- ============================================================================
-- RETRIEVAL: INCIDENT AND AFFECTED ENTITIES
-- ============================================================================

SELECT
    i.incident_reference,
    i.title,
    i.severity,
    i.risk_score,
    i.confidence,
    i.status,
    h.hostname,
    h.criticality,
    a.account_name,
    a.privileged
FROM incident_ops.incidents i
LEFT JOIN incident_ops.incident_hosts ih
    ON ih.incident_id = i.incident_id
LEFT JOIN incident_ops.hosts h
    ON h.host_id = ih.host_id
LEFT JOIN incident_ops.incident_accounts ia
    ON ia.incident_id = i.incident_id
LEFT JOIN incident_ops.accounts a
    ON a.account_id = ia.account_id
ORDER BY i.incident_id, h.hostname, a.account_name;

-- ============================================================================
-- AGGREGATION: SEVERITY DISTRIBUTION
-- ============================================================================

SELECT
    severity,
    COUNT(*) AS incident_count,
    ROUND(AVG(risk_score), 2) AS average_risk_score,
    MAX(risk_score) AS maximum_risk_score
FROM incident_ops.incidents
GROUP BY severity
ORDER BY MAX(risk_score) DESC;

-- ============================================================================
-- AGGREGATION: AFFECTED BUSINESS UNITS
-- ============================================================================

SELECT
    bu.unit_code,
    bu.unit_name,
    COUNT(DISTINCT ih.incident_id) AS incident_count,
    COUNT(DISTINCT ih.host_id) AS affected_hosts
FROM incident_ops.business_units bu
JOIN incident_ops.hosts h
    ON h.business_unit_id = bu.business_unit_id
JOIN incident_ops.incident_hosts ih
    ON ih.host_id = h.host_id
GROUP BY bu.business_unit_id, bu.unit_code, bu.unit_name
ORDER BY incident_count DESC;

-- ============================================================================
-- EVALUATION: INCIDENT PRIORITY
-- ============================================================================

SELECT
    incident_reference,
    severity,
    risk_score,
    confidence,
    CASE
        WHEN severity = 'CRITICAL' THEN 'IMMEDIATE ESCALATION'
        WHEN severity = 'HIGH' AND confidence <> 'LOW'
            THEN 'PRIORITY ESCALATION'
        WHEN risk_score >= 55 THEN 'ACTIVE INVESTIGATION'
        ELSE 'MONITOR'
    END AS operational_priority
FROM incident_ops.incidents
ORDER BY risk_score DESC;

-- ============================================================================
-- REPORTING: OVERVIEW
-- ============================================================================

SELECT *
FROM incident_ops.incident_triage_overview
ORDER BY risk_score DESC, created_at DESC;

-- ============================================================================
-- WORKFLOW: RECALCULATE TRIAGE DECISIONS
-- ============================================================================

WITH latest_assessment AS (
    SELECT DISTINCT ON (incident_id)
        incident_id,
        risk_score,
        calculated_severity,
        confidence,
        rationale,
        assessed_at
    FROM incident_ops.incident_assessments
    ORDER BY incident_id, assessment_version DESC
)
SELECT
    i.incident_reference,
    la.risk_score,
    la.calculated_severity,
    la.confidence,
    d.decision,
    d.reason
FROM incident_ops.incidents i
JOIN latest_assessment la
    ON la.incident_id = i.incident_id
LEFT JOIN incident_ops.triage_decisions d
    ON d.incident_id = i.incident_id
ORDER BY la.risk_score DESC;

-- ============================================================================
-- ELIGIBILITY: IDENTIFY INCIDENTS REQUIRING ESCALATION
-- ============================================================================

SELECT
    i.incident_reference,
    i.severity,
    i.risk_score,
    i.status,
    i.assigned_analyst_id
FROM incident_ops.incidents i
WHERE
    i.severity IN ('HIGH', 'CRITICAL')
    OR EXISTS (
        SELECT 1
        FROM incident_hosts ih
        JOIN hosts h ON h.host_id = ih.host_id
        WHERE ih.incident_id = i.incident_id
          AND h.criticality = 'CRITICAL'
    )
    OR EXISTS (
        SELECT 1
        FROM incident_accounts ia
        JOIN accounts a ON a.account_id = ia.account_id
        WHERE ia.incident_id = i.incident_id
          AND a.privileged
    )
ORDER BY i.risk_score DESC;

-- ============================================================================
-- FAILURE CASE: DISPLAY INVALID ALERTS
-- ============================================================================

SELECT
    external_alert_id,
    title,
    validation_errors
FROM incident_ops.security_alerts
WHERE status = 'INVALID';

-- ============================================================================
-- AUDIT: INCIDENT STATUS HISTORY
-- ============================================================================

SELECT
    i.incident_reference,
    t.event_type,
    t.previous_status,
    t.new_status,
    t.description,
    t.created_at
FROM incident_ops.incidents i
JOIN incident_ops.incident_timeline t
    ON t.incident_id = i.incident_id
ORDER BY t.created_at;

-- ============================================================================
-- PERFORMANCE INSPECTION
-- ============================================================================

EXPLAIN
SELECT
    i.incident_reference,
    i.severity,
    i.risk_score
FROM incident_ops.incidents i
WHERE i.status IN ('OPEN', 'INVESTIGATING')
ORDER BY i.created_at DESC;

-- ============================================================================
-- EXAMPLE CONTROLLED STATUS TRANSITION
-- Execute separately when operationally appropriate.
--
-- UPDATE incident_ops.incidents
-- SET status = 'CONTAINED'
-- WHERE incident_reference = 'INC-DEMO-001';
--
-- Invalid transitions are rejected by the database trigger.
-- ============================================================================
