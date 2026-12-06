/*
 * PostgreSQL IDS/IPS Network Security Monitoring Database
 *
 * Compatible with PostgreSQL 15+
 *
 * Domain:
 * Networks -> Sensors -> Network Events
 * Networks -> Detection Rules -> Rule Versions
 * Events -> Detection Results -> Alerts
 * Alerts -> Correlations -> Prevention Actions
 * Rules -> Rule Management and Audit
 *
 * Includes:
 * - Relational integrity
 * - Signature and anomaly detection records
 * - Sensor registration
 * - Rule lifecycle management
 * - Alert severity and response
 * - Prevention blocklists
 * - Reviewable audit records
 * - Reporting and eligibility functions
 * - Transactional event processing
 */

BEGIN;

CREATE SCHEMA IF NOT EXISTS security_monitoring;

SET search_path TO security_monitoring, public;

-- Remove dependent objects when the demonstration is rerun.
DROP VIEW IF EXISTS v_sensor_health CASCADE;
DROP VIEW IF EXISTS v_alert_summary CASCADE;
DROP VIEW IF EXISTS v_detection_performance CASCADE;

DROP TABLE IF EXISTS prevention_actions CASCADE;
DROP TABLE IF EXISTS blocked_addresses CASCADE;
DROP TABLE IF EXISTS alert_correlations CASCADE;
DROP TABLE IF EXISTS alerts CASCADE;
DROP TABLE IF EXISTS detection_results CASCADE;
DROP TABLE IF EXISTS network_events CASCADE;
DROP TABLE IF EXISTS rule_audit CASCADE;
DROP TABLE IF EXISTS detection_rules CASCADE;
DROP TABLE IF EXISTS sensors CASCADE;
DROP TABLE IF EXISTS networks CASCADE;
DROP TABLE IF EXISTS security_operators CASCADE;

DROP TYPE IF EXISTS severity_level CASCADE;
DROP TYPE IF EXISTS detection_type CASCADE;
DROP TYPE IF EXISTS response_action CASCADE;
DROP TYPE IF EXISTS sensor_state CASCADE;
DROP TYPE IF EXISTS rule_state CASCADE;
DROP TYPE IF EXISTS check_state CASCADE;

CREATE TYPE severity_level AS ENUM (
    'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
);

CREATE TYPE detection_type AS ENUM (
    'SIGNATURE', 'ANOMALY', 'POLICY'
);

CREATE TYPE response_action AS ENUM (
    'LOG', 'ALERT', 'BLOCK'
);

CREATE TYPE sensor_state AS ENUM (
    'ACTIVE', 'DISABLED', 'MAINTENANCE'
);

CREATE TYPE rule_state AS ENUM (
    'DRAFT', 'ACTIVE', 'DISABLED', 'RETIRED'
);

CREATE TYPE check_state AS ENUM (
    'PENDING', 'PASSED', 'FAILED', 'ERROR'
);

-- Security operators and their management permissions.
CREATE TABLE security_operators (
    operator_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    role_name VARCHAR(30) NOT NULL
        CHECK (role_name IN (
            'ADMIN', 'ANALYST', 'OPERATOR', 'AUDITOR'
        )),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Network ownership and approved CIDR boundaries.
CREATE TABLE networks (
    network_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    network_name VARCHAR(150) NOT NULL UNIQUE,
    cidr CIDR NOT NULL,
    environment VARCHAR(30) NOT NULL
        CHECK (environment IN (
            'PRODUCTION', 'STAGING', 'DEVELOPMENT'
        )),
    active BOOLEAN NOT NULL DEFAULT TRUE
);

-- Sensors collect network events.
CREATE TABLE sensors (
    sensor_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sensor_name VARCHAR(150) NOT NULL UNIQUE,
    network_id BIGINT NOT NULL REFERENCES networks(network_id),
    sensor_type VARCHAR(30) NOT NULL
        CHECK (sensor_type IN (
            'NETWORK', 'HOST', 'CLOUD', 'EDGE'
        )),
    management_ip INET NOT NULL UNIQUE,
    state sensor_state NOT NULL DEFAULT 'ACTIVE',
    last_heartbeat TIMESTAMPTZ,
    events_processed BIGINT NOT NULL DEFAULT 0
        CHECK (events_processed >= 0),
    registered_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Detection rules support both signatures and policy indicators.
CREATE TABLE detection_rules (
    rule_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    external_rule_id VARCHAR(100) NOT NULL UNIQUE,
    rule_name VARCHAR(200) NOT NULL,
    detection_type detection_type NOT NULL,
    pattern TEXT,
    severity severity_level NOT NULL,
    action response_action NOT NULL DEFAULT 'ALERT',
    state rule_state NOT NULL DEFAULT 'DRAFT',
    confidence NUMERIC(5,2)
        CHECK (confidence BETWEEN 0 AND 100),
    description TEXT NOT NULL,
    created_by BIGINT NOT NULL
        REFERENCES security_operators(operator_id),
    updated_by BIGINT REFERENCES security_operators(operator_id),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CHECK (
        detection_type <> 'SIGNATURE'
        OR pattern IS NOT NULL
    )
);

CREATE INDEX idx_rules_active_type
    ON detection_rules(detection_type, severity)
    WHERE state = 'ACTIVE';

CREATE INDEX idx_rules_external_id
    ON detection_rules(external_rule_id);

-- Immutable rule-change history.
CREATE TABLE rule_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id BIGINT NOT NULL REFERENCES detection_rules(rule_id),
    operator_id BIGINT NOT NULL
        REFERENCES security_operators(operator_id),
    operation VARCHAR(30) NOT NULL
        CHECK (operation IN (
            'CREATE', 'UPDATE', 'ENABLE', 'DISABLE', 'RETIRE'
        )),
    old_version INTEGER,
    new_version INTEGER NOT NULL,
    change_description TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Raw network telemetry.
CREATE TABLE network_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sensor_id BIGINT NOT NULL REFERENCES sensors(sensor_id),
    source_ip INET NOT NULL,
    destination_ip INET NOT NULL,
    source_port INTEGER NOT NULL
        CHECK (source_port BETWEEN 0 AND 65535),
    destination_port INTEGER NOT NULL
        CHECK (destination_port BETWEEN 0 AND 65535),
    protocol VARCHAR(10) NOT NULL
        CHECK (protocol IN ('TCP', 'UDP', 'ICMP')),
    payload TEXT NOT NULL DEFAULT '',
    bytes_transferred BIGINT NOT NULL
        CHECK (bytes_transferred >= 0),
    packets BIGINT NOT NULL DEFAULT 1
        CHECK (packets >= 0),
    occurred_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_events_source_time
    ON network_events(source_ip, occurred_at DESC);

CREATE INDEX idx_events_sensor_time
    ON network_events(sensor_id, occurred_at DESC);

CREATE INDEX idx_events_destination_port
    ON network_events(destination_port, occurred_at DESC);

-- Detection results preserve which rules were evaluated.
CREATE TABLE detection_results (
    result_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id BIGINT NOT NULL REFERENCES network_events(event_id),
    rule_id BIGINT REFERENCES detection_rules(rule_id),
    detection_type detection_type NOT NULL,
    matched BOOLEAN NOT NULL,
    score NUMERIC(12,4),
    details TEXT NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_results_event
    ON detection_results(event_id);

CREATE INDEX idx_results_rule_time
    ON detection_results(rule_id, evaluated_at DESC);

-- Security alerts are separate from raw network events.
CREATE TABLE alerts (
    alert_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id BIGINT NOT NULL REFERENCES network_events(event_id),
    rule_id BIGINT REFERENCES detection_rules(rule_id),
    detection_type detection_type NOT NULL,
    severity severity_level NOT NULL,
    recommended_action response_action NOT NULL,
    alert_status VARCHAR(20) NOT NULL DEFAULT 'OPEN'
        CHECK (alert_status IN (
            'OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'
        )),
    description TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMPTZ,
    assigned_to BIGINT REFERENCES security_operators(operator_id),

    CHECK (
        resolved_at IS NULL
        OR resolved_at >= created_at
    )
);

CREATE INDEX idx_alerts_open_severity
    ON alerts(severity, created_at DESC)
    WHERE alert_status IN ('OPEN', 'INVESTIGATING');

CREATE INDEX idx_alerts_event
    ON alerts(event_id);

-- Repeated findings can be grouped into incidents.
CREATE TABLE alert_correlations (
    correlation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    correlation_key VARCHAR(300) NOT NULL UNIQUE,
    source_ip INET NOT NULL,
    rule_id BIGINT REFERENCES detection_rules(rule_id),
    occurrence_count INTEGER NOT NULL DEFAULT 1
        CHECK (occurrence_count > 0),
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    CHECK (last_seen >= first_seen)
);

-- IPS blocklist. An address is blocked independently of alert status.
CREATE TABLE blocked_addresses (
    block_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ip_address INET NOT NULL UNIQUE,
    reason TEXT NOT NULL,
    originating_alert BIGINT REFERENCES alerts(alert_id),
    blocked_by BIGINT REFERENCES security_operators(operator_id),
    blocked_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    CHECK (
        expires_at IS NULL
        OR expires_at > blocked_at
    )
);

CREATE INDEX idx_blocked_active
    ON blocked_addresses(ip_address)
    WHERE active = TRUE;

-- Each IPS response is recorded independently.
CREATE TABLE prevention_actions (
    action_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id BIGINT NOT NULL REFERENCES alerts(alert_id),
    action response_action NOT NULL,
    target_ip INET NOT NULL,
    success BOOLEAN NOT NULL,
    response_details TEXT NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Automatic rule versioning and audit.
CREATE OR REPLACE FUNCTION audit_rule_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    actor_id BIGINT;
    operation_name VARCHAR(30);
BEGIN
    IF TG_OP = 'INSERT' THEN
        operation_name := 'CREATE';

        INSERT INTO rule_audit (
            rule_id, operator_id, operation,
            old_version, new_version, change_description
        )
        VALUES (
            NEW.rule_id, NEW.created_by, operation_name,
            NULL, NEW.version, 'Detection rule created'
        );

        RETURN NEW;
    END IF;

    IF NEW.version <= OLD.version THEN
        NEW.version := OLD.version + 1;
    END IF;

    NEW.updated_at := CURRENT_TIMESTAMP;

    actor_id := COALESCE(NEW.updated_by, OLD.created_by);

    operation_name := CASE
        WHEN NEW.state = 'RETIRED' THEN 'RETIRE'
        WHEN NEW.state = 'DISABLED' THEN 'DISABLE'
        WHEN NEW.state = 'ACTIVE' AND OLD.state <> 'ACTIVE' THEN 'ENABLE'
        ELSE 'UPDATE'
    END;

    INSERT INTO rule_audit (
        rule_id, operator_id, operation,
        old_version, new_version, change_description
    )
    VALUES (
        NEW.rule_id, actor_id, operation_name,
        OLD.version, NEW.version,
        'Rule configuration or lifecycle changed'
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_rule_audit
BEFORE INSERT OR UPDATE ON detection_rules
FOR EACH ROW
EXECUTE FUNCTION audit_rule_change();

-- Sensor event counters are updated in the same transaction.
CREATE OR REPLACE FUNCTION increment_sensor_event_count()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE sensors
    SET events_processed = events_processed + 1
    WHERE sensor_id = NEW.sensor_id
      AND state = 'ACTIVE';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Sensor is not active';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_sensor_event_count
BEFORE INSERT ON network_events
FOR EACH ROW
EXECUTE FUNCTION increment_sensor_event_count();

-- Operational view: sensor availability and telemetry.
CREATE VIEW v_sensor_health AS
SELECT
    s.sensor_id,
    s.sensor_name,
    n.network_name,
    s.state,
    s.events_processed,
    s.last_heartbeat,
    CASE
        WHEN s.state <> 'ACTIVE' THEN 'UNAVAILABLE'
        WHEN s.last_heartbeat IS NULL THEN 'UNKNOWN'
        WHEN s.last_heartbeat < CURRENT_TIMESTAMP - INTERVAL '5 minutes'
            THEN 'STALE'
        ELSE 'HEALTHY'
    END AS health_status
FROM sensors s
JOIN networks n ON n.network_id = s.network_id;

-- Alert reporting view.
CREATE VIEW v_alert_summary AS
SELECT
    a.severity,
    a.detection_type,
    a.alert_status,
    COUNT(*) AS alert_count,
    COUNT(*) FILTER (
        WHERE a.recommended_action = 'BLOCK'
    ) AS block_recommended_count
FROM alerts a
GROUP BY a.severity, a.detection_type, a.alert_status;

-- Rule effectiveness and detection statistics.
CREATE VIEW v_detection_performance AS
SELECT
    r.external_rule_id,
    r.rule_name,
    r.detection_type,
    r.state,
    COUNT(dr.result_id) AS evaluations,
    COUNT(dr.result_id) FILTER (
        WHERE dr.matched
    ) AS matches,
    ROUND(
        100.0 * COUNT(dr.result_id) FILTER (WHERE dr.matched)
        / NULLIF(COUNT(dr.result_id), 0),
        2
    ) AS match_percentage
FROM detection_rules r
LEFT JOIN detection_results dr ON dr.rule_id = r.rule_id
GROUP BY
    r.rule_id,
    r.external_rule_id,
    r.rule_name,
    r.detection_type,
    r.state;

-- Determine whether an IP is currently blocked.
CREATE OR REPLACE FUNCTION is_ip_blocked(target INET)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM blocked_addresses
        WHERE ip_address = target
          AND active = TRUE
          AND (
              expires_at IS NULL
              OR expires_at > CURRENT_TIMESTAMP
          )
    );
$$;

-- Determine whether a signature is enabled for evaluation.
CREATE OR REPLACE FUNCTION is_rule_eligible(target_rule BIGINT)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM detection_rules
        WHERE rule_id = target_rule
          AND state = 'ACTIVE'
    );
$$;

-- Register a detection result and create an alert when matched.
CREATE OR REPLACE PROCEDURE record_detection(
    p_event_id BIGINT,
    p_rule_id BIGINT,
    p_matched BOOLEAN,
    p_score NUMERIC,
    p_details TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    rule_record detection_rules%ROWTYPE;
    event_record network_events%ROWTYPE;
    new_alert_id BIGINT;
BEGIN
    SELECT *
    INTO event_record
    FROM network_events
    WHERE event_id = p_event_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Network event not found';
    END IF;

    SELECT *
    INTO rule_record
    FROM detection_rules
    WHERE rule_id = p_rule_id
    FOR SHARE;

    IF NOT FOUND OR rule_record.state <> 'ACTIVE' THEN
        RAISE EXCEPTION 'Detection rule is not active';
    END IF;

    INSERT INTO detection_results (
        event_id,
        rule_id,
        detection_type,
        matched,
        score,
        details
    )
    VALUES (
        p_event_id,
        p_rule_id,
        rule_record.detection_type,
        p_matched,
        p_score,
        p_details
    );

    IF NOT p_matched THEN
        RETURN;
    END IF;

    INSERT INTO alerts (
        event_id,
        rule_id,
        detection_type,
        severity,
        recommended_action,
        description
    )
    VALUES (
        p_event_id,
        p_rule_id,
        rule_record.detection_type,
        rule_record.severity,
        rule_record.action,
        p_details
    )
    RETURNING alert_id INTO new_alert_id;

    -- Correlate repeated events from the same source and rule.
    INSERT INTO alert_correlations (
        correlation_key,
        source_ip,
        rule_id,
        occurrence_count,
        first_seen,
        last_seen
    )
    VALUES (
        event_record.source_ip::TEXT || ':' || p_rule_id,
        event_record.source_ip,
        p_rule_id,
        1,
        event_record.occurred_at,
        event_record.occurred_at
    )
    ON CONFLICT (correlation_key)
    DO UPDATE SET
        occurrence_count =
            alert_correlations.occurrence_count + 1,
        last_seen = EXCLUDED.last_seen;

    IF rule_record.action = 'BLOCK' THEN

        INSERT INTO blocked_addresses (
            ip_address,
            reason,
            originating_alert
        )
        VALUES (
            event_record.source_ip,
            p_details,
            new_alert_id
        )
        ON CONFLICT (ip_address)
        DO UPDATE SET
            active = TRUE,
            reason = EXCLUDED.reason,
            originating_alert = EXCLUDED.originating_alert;

        INSERT INTO prevention_actions (
            alert_id,
            action,
            target_ip,
            success,
            response_details
        )
        VALUES (
            new_alert_id,
            'BLOCK',
            event_record.source_ip,
            TRUE,
            'Blocklist entry created successfully'
        );
    ELSE
        INSERT INTO prevention_actions (
            alert_id,
            action,
            target_ip,
            success,
            response_details
        )
        VALUES (
            new_alert_id,
            rule_record.action,
            event_record.source_ip,
            TRUE,
            'Detection response recorded'
        );
    END IF;
END;
$$;

-- Sample security operators.
INSERT INTO security_operators (
    username, role_name
)
VALUES
    ('security_admin', 'ADMIN'),
    ('network_analyst', 'ANALYST'),
    ('incident_operator', 'OPERATOR'),
    ('security_auditor', 'AUDITOR');

-- Network environments.
INSERT INTO networks (
    network_name, cidr, environment
)
VALUES
    ('Corporate Production', '10.0.0.0/24', 'PRODUCTION'),
    ('Application Staging', '10.0.1.0/24', 'STAGING'),
    ('Development Network', '10.0.2.0/24', 'DEVELOPMENT');

-- Network sensors.
INSERT INTO sensors (
    sensor_name, network_id, sensor_type,
    management_ip, state, last_heartbeat
)
VALUES
    (
        'Corporate IDS Sensor',
        1,
        'NETWORK',
        '10.0.0.250',
        'ACTIVE',
        CURRENT_TIMESTAMP
    ),
    (
        'Staging IDS Sensor',
        2,
        'EDGE',
        '10.0.1.250',
        'ACTIVE',
        CURRENT_TIMESTAMP
    ),
    (
        'Development Sensor',
        3,
        'HOST',
        '10.0.2.250',
        'DISABLED',
        CURRENT_TIMESTAMP
    );

-- Signature and policy rules.
INSERT INTO detection_rules (
    external_rule_id,
    rule_name,
    detection_type,
    pattern,
    severity,
    action,
    state,
    confidence,
    description,
    created_by
)
VALUES
(
    'SIG-001',
    'SQL Injection Indicator',
    'SIGNATURE',
    'union\s+select|or\s+1\s*=\s*1',
    'CRITICAL',
    'BLOCK',
    'ACTIVE',
    98.50,
    'Detects common SQL injection payload indicators',
    1
),
(
    'SIG-002',
    'Directory Traversal Indicator',
    'SIGNATURE',
    '\.\./',
    'HIGH',
    'ALERT',
    'ACTIVE',
    94.00,
    'Detects directory traversal patterns',
    1
),
(
    'SIG-003',
    'Command Injection Indicator',
    'SIGNATURE',
    ';\s*(cat|wget|curl)',
    'HIGH',
    'ALERT',
    'ACTIVE',
    92.00,
    'Detects suspicious command execution indicators',
    1
),
(
    'ANOM-001',
    'Unusual Traffic Volume',
    'ANOMALY',
    NULL,
    'HIGH',
    'ALERT',
    'ACTIVE',
    85.00,
    'Statistical traffic-volume deviation',
    1
),
(
    'SIG-004',
    'Retired Legacy Rule',
    'SIGNATURE',
    'legacy_pattern',
    'LOW',
    'LOG',
    'RETIRED',
    50.00,
    'Historical rule retained for audit',
    1
);

-- Network event samples.
INSERT INTO network_events (
    sensor_id,
    source_ip,
    destination_ip,
    source_port,
    destination_port,
    protocol,
    payload,
    bytes_transferred,
    packets,
    occurred_at
)
VALUES
(
    1,
    '10.0.0.10',
    '10.0.0.20',
    51000,
    443,
    'TCP',
    'GET /health HTTP/1.1',
    500,
    5,
    CURRENT_TIMESTAMP - INTERVAL '5 minutes'
),
(
    1,
    '10.0.0.20',
    '10.0.0.30',
    51001,
    443,
    'TCP',
    'GET /dashboard HTTP/1.1',
    650,
    7,
    CURRENT_TIMESTAMP - INTERVAL '4 minutes'
),
(
    1,
    '10.0.0.40',
    '10.0.0.20',
    52000,
    443,
    'TCP',
    ''' OR 1=1 UNION SELECT password',
    1200,
    12,
    CURRENT_TIMESTAMP - INTERVAL '2 minutes'
),
(
    2,
    '10.0.1.15',
    '10.0.1.30',
    53000,
    8080,
    'TCP',
    '../../etc/passwd',
    900,
    8,
    CURRENT_TIMESTAMP - INTERVAL '1 minute'
);

-- Detection processing is transactional.
DO $$
BEGIN
    CALL record_detection(
        1, 1, FALSE, NULL,
        'Normal application traffic'
    );

    CALL record_detection(
        2, 2, FALSE, NULL,
        'No traversal signature detected'
    );

    CALL record_detection(
        3, 1, TRUE, 99.50,
        'SQL injection signature matched'
    );

    CALL record_detection(
        4, 2, TRUE, 96.00,
        'Directory traversal signature matched'
    );
END;
$$;

-- A policy-management change creates a versioned audit entry.
UPDATE detection_rules
SET
    action = 'BLOCK',
    updated_by = 1,
    description = 'Directory traversal detected and blocked'
WHERE external_rule_id = 'SIG-002';

COMMIT;

-- =========================================================
-- RETRIEVAL: Current active rules.
-- =========================================================

SELECT
    external_rule_id,
    rule_name,
    detection_type,
    severity,
    action,
    version
FROM security_monitoring.detection_rules
WHERE state = 'ACTIVE'
ORDER BY severity DESC, rule_name;

-- =========================================================
-- RETRIEVAL: Recent network telemetry.
-- =========================================================

SELECT
    event_id,
    source_ip,
    destination_ip,
    protocol,
    destination_port,
    bytes_transferred,
    occurred_at
FROM security_monitoring.network_events
ORDER BY occurred_at DESC;

-- =========================================================
-- VALIDATION: Detect sources currently blocked.
-- =========================================================

SELECT
    e.source_ip,
    e.event_id,
    security_monitoring.is_ip_blocked(e.source_ip) AS blocked
FROM security_monitoring.network_events e
ORDER BY e.event_id;

-- =========================================================
-- AGGREGATION: Severity and detection type distribution.
-- =========================================================

SELECT
    severity,
    detection_type,
    COUNT(*) AS total_alerts
FROM security_monitoring.alerts
GROUP BY severity, detection_type
ORDER BY severity DESC;

-- =========================================================
-- EVALUATION: Rule detection performance.
-- =========================================================

SELECT *
FROM security_monitoring.v_detection_performance
ORDER BY evaluations DESC;

-- =========================================================
-- REPORTING: Sensor health.
-- =========================================================

SELECT *
FROM security_monitoring.v_sensor_health
ORDER BY sensor_name;

-- =========================================================
-- REPORTING: Alert summary.
-- =========================================================

SELECT *
FROM security_monitoring.v_alert_summary
ORDER BY severity DESC;

-- =========================================================
-- WORKFLOW: Review unresolved alerts.
-- =========================================================

SELECT
    a.alert_id,
    e.source_ip,
    e.destination_ip,
    r.external_rule_id,
    a.severity,
    a.recommended_action,
    a.alert_status,
    a.created_at
FROM security_monitoring.alerts a
JOIN security_monitoring.network_events e
    ON e.event_id = a.event_id
LEFT JOIN security_monitoring.detection_rules r
    ON r.rule_id = a.rule_id
WHERE a.alert_status IN ('OPEN', 'INVESTIGATING')
ORDER BY a.created_at DESC;

-- =========================================================
-- ELIGIBILITY: Determine whether a rule can execute.
-- =========================================================

SELECT
    external_rule_id,
    rule_name,
    state,
    security_monitoring.is_rule_eligible(rule_id) AS eligible
FROM security_monitoring.detection_rules
ORDER BY external_rule_id;

-- =========================================================
-- AUDIT: Rule configuration history.
-- =========================================================

SELECT
    ra.audit_id,
    r.external_rule_id,
    o.username,
    ra.operation,
    ra.old_version,
    ra.new_version,
    ra.change_description,
    ra.changed_at
FROM security_monitoring.rule_audit ra
JOIN security_monitoring.detection_rules r
    ON r.rule_id = ra.rule_id
JOIN security_monitoring.security_operators o
    ON o.operator_id = ra.operator_id
ORDER BY ra.changed_at DESC;

-- =========================================================
-- CORRELATION: Repeated security findings.
-- =========================================================

SELECT
    correlation_key,
    source_ip,
    occurrence_count,
    first_seen,
    last_seen
FROM security_monitoring.alert_correlations
ORDER BY occurrence_count DESC;

-- =========================================================
-- PREVENTION: Active IP blocklist.
-- =========================================================

SELECT
    ip_address,
    reason,
    blocked_at,
    expires_at,
    active
FROM security_monitoring.blocked_addresses
WHERE active
  AND (
      expires_at IS NULL
      OR expires_at > CURRENT_TIMESTAMP
  )
ORDER BY blocked_at DESC;

-- =========================================================
-- TRANSACTION EXAMPLE: Resolve a false-positive alert.
-- =========================================================

BEGIN;

UPDATE security_monitoring.alerts
SET
    alert_status = 'FALSE_POSITIVE',
    resolved_at = CURRENT_TIMESTAMP
WHERE alert_id = (
    SELECT alert_id
    FROM security_monitoring.alerts
    WHERE alert_status = 'OPEN'
    ORDER BY created_at
    LIMIT 1
);

COMMIT;

-- =========================================================
-- PERFORMANCE: Useful index inspection.
-- =========================================================

SELECT
    schemaname,
    tablename,
    indexname,
    indexdef
FROM pg_indexes
WHERE schemaname = 'security_monitoring'
ORDER BY tablename, indexname;
