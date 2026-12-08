-- ============================================================
-- THREAT HUNTING AND BEHAVIORAL INVESTIGATION DATABASE
-- PostgreSQL 15+
--
-- Models:
--   Security telemetry
--   Hypothesis-driven hunting
--   Historical behavioral baselines
--   Anomaly detection
--   Detection correlation
--   Analyst investigations
--   Evidence management
--   Investigation state transitions
--   Risk reporting
--
-- All timestamps use TIMESTAMPTZ.
-- Raw telemetry and analytical findings are separate entities.
-- ============================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS threat_hunting;

SET search_path TO threat_hunting, public;

-- ------------------------------------------------------------
-- 1. Domain types
-- ------------------------------------------------------------

CREATE TYPE event_category AS ENUM (
    'authentication',
    'network',
    'process',
    'file',
    'privilege'
);

CREATE TYPE threat_severity AS ENUM (
    'low',
    'medium',
    'high',
    'critical'
);

CREATE TYPE investigation_status AS ENUM (
    'created',
    'investigating',
    'confirmed',
    'benign',
    'inconclusive',
    'closed'
);

CREATE TYPE hypothesis_status AS ENUM (
    'draft',
    'active',
    'suspended',
    'retired'
);

CREATE TYPE detection_status AS ENUM (
    'new',
    'triaged',
    'investigating',
    'resolved',
    'dismissed'
);

-- ------------------------------------------------------------
-- 2. Analysts and monitored assets
-- ------------------------------------------------------------

CREATE TABLE analysts (
    analyst_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    display_name VARCHAR(200) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE monitored_assets (
    asset_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hostname VARCHAR(255) NOT NULL UNIQUE,
    asset_type VARCHAR(50) NOT NULL,
    criticality SMALLINT NOT NULL DEFAULT 3
        CHECK (criticality BETWEEN 1 AND 5),
    environment VARCHAR(30) NOT NULL DEFAULT 'production'
        CHECK (
            environment IN (
                'production',
                'staging',
                'development',
                'testing'
            )
        ),
    owner VARCHAR(100),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ------------------------------------------------------------
-- 3. Hypothesis definitions
-- ------------------------------------------------------------

CREATE TABLE hunting_hypotheses (
    hypothesis_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hypothesis_code VARCHAR(50) NOT NULL UNIQUE,
    title VARCHAR(250) NOT NULL,
    description TEXT NOT NULL,
    rationale TEXT NOT NULL,
    category event_category NOT NULL,
    expected_behavior TEXT NOT NULL,
    investigation_method TEXT NOT NULL,
    threshold NUMERIC(5,2) NOT NULL
        CHECK (threshold BETWEEN 0 AND 100),
    investigation_window_minutes INTEGER NOT NULL DEFAULT 60
        CHECK (
            investigation_window_minutes BETWEEN 1 AND 10080
        ),
    severity threat_severity NOT NULL DEFAULT 'medium',
    status hypothesis_status NOT NULL DEFAULT 'draft',
    created_by BIGINT REFERENCES analysts(analyst_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    activated_at TIMESTAMPTZ
);

CREATE INDEX idx_hypotheses_active
    ON hunting_hypotheses(category, status)
    WHERE status = 'active';

-- ------------------------------------------------------------
-- 4. Raw security telemetry
-- ------------------------------------------------------------

CREATE TABLE security_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    external_event_id VARCHAR(150) NOT NULL UNIQUE,
    event_time TIMESTAMPTZ NOT NULL,
    ingestion_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    category event_category NOT NULL,

    asset_id BIGINT REFERENCES monitored_assets(asset_id),

    hostname VARCHAR(255) NOT NULL,
    username VARCHAR(150) NOT NULL,

    action VARCHAR(150) NOT NULL,
    source_ip INET,
    destination_ip INET,
    destination_port INTEGER
        CHECK (
            destination_port IS NULL OR
            destination_port BETWEEN 1 AND 65535
        ),

    process_name VARCHAR(255),
    parent_process VARCHAR(255),

    success BOOLEAN NOT NULL DEFAULT TRUE,

    bytes_sent BIGINT NOT NULL DEFAULT 0
        CHECK (bytes_sent >= 0),

    attributes JSONB NOT NULL DEFAULT '{}'::JSONB,

    raw_event_hash VARCHAR(64),

    CHECK (jsonb_typeof(attributes) = 'object'),

    CHECK (
        event_time <= ingestion_time + INTERVAL '1 day'
    )
);

CREATE INDEX idx_events_time
    ON security_events(event_time DESC);

CREATE INDEX idx_events_category_time
    ON security_events(category, event_time DESC);

CREATE INDEX idx_events_user_time
    ON security_events(username, event_time DESC);

CREATE INDEX idx_events_host_time
    ON security_events(hostname, event_time DESC);

CREATE INDEX idx_events_source_ip
    ON security_events(source_ip);

CREATE INDEX idx_events_attributes
    ON security_events USING GIN(attributes);

CREATE INDEX idx_events_network_egress
    ON security_events(event_time DESC, bytes_sent DESC)
    WHERE category = 'network';

-- ------------------------------------------------------------
-- 5. Behavioral baselines
-- ------------------------------------------------------------

CREATE TABLE behavioral_baselines (
    baseline_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    username VARCHAR(150) NOT NULL,
    hostname VARCHAR(255) NOT NULL,
    action VARCHAR(150) NOT NULL,
    category event_category NOT NULL,

    measurement_name VARCHAR(100) NOT NULL,

    sample_count INTEGER NOT NULL
        CHECK (sample_count >= 0),

    mean_value NUMERIC(18,4) NOT NULL
        CHECK (mean_value >= 0),

    standard_deviation NUMERIC(18,4) NOT NULL
        CHECK (standard_deviation >= 0),

    minimum_value NUMERIC(18,4),
    maximum_value NUMERIC(18,4),

    training_start TIMESTAMPTZ NOT NULL,
    training_end TIMESTAMPTZ NOT NULL,

    model_version VARCHAR(50) NOT NULL,

    trained_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (
        username,
        hostname,
        action,
        measurement_name,
        model_version
    ),

    CHECK (training_start < training_end),

    CHECK (
        minimum_value IS NULL OR
        minimum_value <= mean_value
    ),

    CHECK (
        maximum_value IS NULL OR
        maximum_value >= mean_value
    )
);

CREATE INDEX idx_baselines_lookup
    ON behavioral_baselines(
        username,
        hostname,
        action,
        measurement_name
    );

-- ------------------------------------------------------------
-- 6. Hunting executions
-- ------------------------------------------------------------

CREATE TABLE hunting_runs (
    run_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    hypothesis_id BIGINT NOT NULL
        REFERENCES hunting_hypotheses(hypothesis_id),

    analyst_id BIGINT REFERENCES analysts(analyst_id),

    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,

    search_start TIMESTAMPTZ NOT NULL,
    search_end TIMESTAMPTZ NOT NULL,

    events_examined BIGINT NOT NULL DEFAULT 0
        CHECK (events_examined >= 0),

    detections_created INTEGER NOT NULL DEFAULT 0
        CHECK (detections_created >= 0),

    execution_status VARCHAR(20) NOT NULL DEFAULT 'running'
        CHECK (
            execution_status IN (
                'running',
                'completed',
                'failed',
                'cancelled'
            )
        ),

    error_message TEXT,

    CHECK (search_start < search_end),

    CHECK (
        completed_at IS NULL OR
        completed_at >= started_at
    )
);

CREATE INDEX idx_hunting_runs_hypothesis
    ON hunting_runs(hypothesis_id, started_at DESC);

-- ------------------------------------------------------------
-- 7. Detections
-- ------------------------------------------------------------

CREATE TABLE detections (
    detection_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    run_id BIGINT NOT NULL REFERENCES hunting_runs(run_id),

    hypothesis_id BIGINT NOT NULL
        REFERENCES hunting_hypotheses(hypothesis_id),

    detection_fingerprint VARCHAR(64) NOT NULL UNIQUE,

    username VARCHAR(150) NOT NULL,
    hostname VARCHAR(255) NOT NULL,

    risk_score NUMERIC(5,2) NOT NULL
        CHECK (risk_score BETWEEN 0 AND 100),

    severity threat_severity NOT NULL,

    status detection_status NOT NULL DEFAULT 'new',

    rationale JSONB NOT NULL DEFAULT '[]'::JSONB,

    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    assigned_analyst BIGINT REFERENCES analysts(analyst_id),

    CHECK (jsonb_typeof(rationale) = 'array')
);

CREATE INDEX idx_detections_severity_time
    ON detections(severity, detected_at DESC);

CREATE INDEX idx_detections_status
    ON detections(status, detected_at DESC);

CREATE INDEX idx_detections_hypothesis
    ON detections(hypothesis_id, detected_at DESC);

-- ------------------------------------------------------------
-- 8. Detection-event correlation
-- ------------------------------------------------------------

CREATE TABLE detection_events (
    detection_id BIGINT NOT NULL
        REFERENCES detections(detection_id) ON DELETE CASCADE,

    event_id BIGINT NOT NULL
        REFERENCES security_events(event_id),

    contribution_score NUMERIC(5,2) NOT NULL DEFAULT 0
        CHECK (contribution_score BETWEEN 0 AND 100),

    correlation_reason TEXT NOT NULL,

    PRIMARY KEY (detection_id, event_id)
);

CREATE INDEX idx_detection_events_event
    ON detection_events(event_id);

-- ------------------------------------------------------------
-- 9. Investigations
-- ------------------------------------------------------------

CREATE TABLE investigations (
    investigation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    detection_id BIGINT NOT NULL UNIQUE
        REFERENCES detections(detection_id),

    analyst_id BIGINT NOT NULL
        REFERENCES analysts(analyst_id),

    status investigation_status NOT NULL DEFAULT 'created',

    conclusion TEXT,

    confidence NUMERIC(5,2)
        CHECK (confidence BETWEEN 0 AND 100),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    closed_at TIMESTAMPTZ,

    CHECK (
        closed_at IS NULL OR
        closed_at >= created_at
    ),

    CHECK (
        status NOT IN (
            'confirmed',
            'benign',
            'inconclusive'
        )
        OR (
            conclusion IS NOT NULL AND
            LENGTH(TRIM(conclusion)) > 0
        )
    )
);

CREATE INDEX idx_investigations_analyst_status
    ON investigations(analyst_id, status);

CREATE INDEX idx_investigations_updated
    ON investigations(updated_at DESC);

-- ------------------------------------------------------------
-- 10. Evidence
-- ------------------------------------------------------------

CREATE TABLE investigation_evidence (
    evidence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    investigation_id BIGINT NOT NULL
        REFERENCES investigations(investigation_id),

    event_id BIGINT REFERENCES security_events(event_id),

    evidence_type VARCHAR(50) NOT NULL,

    description TEXT NOT NULL,

    integrity_hash VARCHAR(64),

    source_reference VARCHAR(500),

    collected_by BIGINT NOT NULL REFERENCES analysts(analyst_id),

    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB
);

CREATE INDEX idx_evidence_investigation
    ON investigation_evidence(investigation_id, collected_at);

-- ------------------------------------------------------------
-- 11. Investigation history
-- ------------------------------------------------------------

CREATE TABLE investigation_history (
    history_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    investigation_id BIGINT NOT NULL
        REFERENCES investigations(investigation_id),

    previous_status investigation_status,
    new_status investigation_status NOT NULL,

    changed_by BIGINT NOT NULL REFERENCES analysts(analyst_id),

    notes TEXT,

    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_history_investigation
    ON investigation_history(
        investigation_id,
        changed_at DESC
    );

-- ------------------------------------------------------------
-- 12. State transition validation
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_investigation_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status = OLD.status THEN
        RETURN NEW;
    END IF;

    IF OLD.status = 'created'
       AND NEW.status IN ('investigating', 'closed') THEN
        NULL;

    ELSIF OLD.status = 'investigating'
       AND NEW.status IN (
           'confirmed',
           'benign',
           'inconclusive'
       ) THEN
        NULL;

    ELSIF OLD.status IN ('confirmed', 'benign')
       AND NEW.status = 'closed' THEN
        NULL;

    ELSIF OLD.status = 'inconclusive'
       AND NEW.status IN ('investigating', 'closed') THEN
        NULL;

    ELSE
        RAISE EXCEPTION
            'Invalid investigation transition: % -> %',
            OLD.status,
            NEW.status;
    END IF;

    IF NEW.status IN (
        'confirmed',
        'benign',
        'inconclusive'
    ) AND (
        NEW.conclusion IS NULL OR
        LENGTH(TRIM(NEW.conclusion)) = 0
    ) THEN
        RAISE EXCEPTION
            'A conclusion is mandatory for terminal findings';
    END IF;

    NEW.updated_at = NOW();

    IF NEW.status = 'closed' THEN
        NEW.closed_at = NOW();
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_investigation_transition
BEFORE UPDATE OF status
ON investigations
FOR EACH ROW
EXECUTE FUNCTION validate_investigation_transition();

-- ------------------------------------------------------------
-- 13. Automatic investigation history
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION record_investigation_history()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    actor_id BIGINT;
BEGIN
    actor_id := COALESCE(
        NULLIF(current_setting('app.analyst_id', TRUE), '')::BIGINT,
        NEW.analyst_id
    );

    IF TG_OP = 'INSERT' THEN
        INSERT INTO investigation_history (
            investigation_id,
            previous_status,
            new_status,
            changed_by,
            notes
        )
        VALUES (
            NEW.investigation_id,
            NULL,
            NEW.status,
            actor_id,
            'Investigation created'
        );

        RETURN NEW;
    END IF;

    IF NEW.status IS DISTINCT FROM OLD.status THEN
        INSERT INTO investigation_history (
            investigation_id,
            previous_status,
            new_status,
            changed_by,
            notes
        )
        VALUES (
            NEW.investigation_id,
            OLD.status,
            NEW.status,
            actor_id,
            'Investigation status changed'
        );
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_investigation_history
AFTER INSERT OR UPDATE OF status
ON investigations
FOR EACH ROW
EXECUTE FUNCTION record_investigation_history();

-- ------------------------------------------------------------
-- 14. Severity classification
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION classify_risk(
    p_score NUMERIC
)
RETURNS threat_severity
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
BEGIN
    IF p_score >= 80 THEN
        RETURN 'critical';
    ELSIF p_score >= 60 THEN
        RETURN 'high';
    ELSIF p_score >= 35 THEN
        RETURN 'medium';
    END IF;

    RETURN 'low';
END;
$$;

-- ------------------------------------------------------------
-- 15. Behavioral anomaly evaluation
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION calculate_anomaly_zscore(
    p_observed NUMERIC,
    p_mean NUMERIC,
    p_stddev NUMERIC,
    p_minimum_samples INTEGER
)
RETURNS NUMERIC
LANGUAGE plpgsql
IMMUTABLE
AS $$
BEGIN
    IF p_observed IS NULL OR
       p_mean IS NULL OR
       p_stddev IS NULL THEN
        RAISE EXCEPTION 'Anomaly inputs cannot be NULL';
    END IF;

    IF p_minimum_samples < 3 THEN
        RETURN NULL;
    END IF;

    IF p_stddev < 0 THEN
        RAISE EXCEPTION 'Standard deviation cannot be negative';
    END IF;

    RETURN ROUND(
        (p_observed - p_mean) /
        GREATEST(p_stddev, 1),
        3
    );
END;
$$;

-- ------------------------------------------------------------
-- 16. Detection and event association procedure
-- ------------------------------------------------------------

CREATE OR REPLACE PROCEDURE associate_detection_event(
    p_detection_id BIGINT,
    p_event_id BIGINT,
    p_contribution NUMERIC,
    p_reason TEXT
)
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM detections
        WHERE detection_id = p_detection_id
    ) THEN
        RAISE EXCEPTION 'Detection does not exist';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM security_events
        WHERE event_id = p_event_id
    ) THEN
        RAISE EXCEPTION 'Security event does not exist';
    END IF;

    INSERT INTO detection_events (
        detection_id,
        event_id,
        contribution_score,
        correlation_reason
    )
    VALUES (
        p_detection_id,
        p_event_id,
        p_contribution,
        p_reason
    )
    ON CONFLICT (detection_id, event_id)
    DO UPDATE SET
        contribution_score = EXCLUDED.contribution_score,
        correlation_reason = EXCLUDED.correlation_reason;
END;
$$;

-- ------------------------------------------------------------
-- 17. Operational views
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW v_detection_overview AS
SELECT
    d.detection_id,
    d.detection_fingerprint,
    h.hypothesis_code,
    h.title AS hypothesis_title,
    d.username,
    d.hostname,
    d.risk_score,
    d.severity,
    d.status,
    d.detected_at,
    a.username AS assigned_analyst,
    COUNT(DISTINCT de.event_id) AS correlated_events
FROM detections d
JOIN hunting_hypotheses h
    ON h.hypothesis_id = d.hypothesis_id
LEFT JOIN analysts a
    ON a.analyst_id = d.assigned_analyst
LEFT JOIN detection_events de
    ON de.detection_id = d.detection_id
GROUP BY
    d.detection_id,
    d.detection_fingerprint,
    h.hypothesis_code,
    h.title,
    d.username,
    d.hostname,
    d.risk_score,
    d.severity,
    d.status,
    d.detected_at,
    a.username;

CREATE OR REPLACE VIEW v_investigation_overview AS
SELECT
    i.investigation_id,
    i.status,
    i.conclusion,
    i.confidence,
    i.created_at,
    i.updated_at,
    d.detection_id,
    d.severity,
    d.risk_score,
    d.username AS affected_user,
    d.hostname AS affected_host,
    a.username AS analyst,
    COUNT(e.evidence_id) AS evidence_count
FROM investigations i
JOIN detections d
    ON d.detection_id = i.detection_id
JOIN analysts a
    ON a.analyst_id = i.analyst_id
LEFT JOIN investigation_evidence e
    ON e.investigation_id = i.investigation_id
GROUP BY
    i.investigation_id,
    d.detection_id,
    d.severity,
    d.risk_score,
    d.username,
    d.hostname,
    a.username;

-- ------------------------------------------------------------
-- 18. Hypothesis effectiveness report
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW v_hypothesis_effectiveness AS
SELECT
    h.hypothesis_code,
    h.title,
    h.category,
    COUNT(DISTINCT r.run_id) AS total_runs,
    COALESCE(SUM(r.events_examined), 0) AS events_examined,
    COUNT(DISTINCT d.detection_id) AS total_detections,

    COUNT(DISTINCT i.investigation_id)
        FILTER (
            WHERE i.status = 'confirmed'
        ) AS confirmed_findings,

    COUNT(DISTINCT i.investigation_id)
        FILTER (
            WHERE i.status = 'benign'
        ) AS benign_findings,

    ROUND(
        AVG(d.risk_score),
        2
    ) AS average_risk_score

FROM hunting_hypotheses h
LEFT JOIN hunting_runs r
    ON r.hypothesis_id = h.hypothesis_id
LEFT JOIN detections d
    ON d.run_id = r.run_id
LEFT JOIN investigations i
    ON i.detection_id = d.detection_id

GROUP BY
    h.hypothesis_id,
    h.hypothesis_code,
    h.title,
    h.category;

-- ------------------------------------------------------------
-- 19. Reusable risk evaluation query
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION evaluate_authentication_event(
    p_event_id BIGINT
)
RETURNS TABLE (
    evaluated_event_id BIGINT,
    risk_score NUMERIC,
    severity threat_severity,
    detection_reasons JSONB
)
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    event_record RECORD;
    score NUMERIC := 0;
    reasons JSONB := '[]'::JSONB;
BEGIN
    SELECT *
    INTO event_record
    FROM security_events
    WHERE event_id = p_event_id
      AND category = 'authentication';

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Authentication event % not found',
            p_event_id;
    END IF;

    IF NOT event_record.success THEN
        score := score + 20;
        reasons := reasons || '["Failed authentication"]'::JSONB;
    END IF;

    IF COALESCE(
        (event_record.attributes ->> 'failure_count')::INTEGER,
        0
    ) >= 5 THEN
        score := score + 25;
        reasons := reasons ||
            '["Repeated authentication failures"]'::JSONB;
    END IF;

    IF COALESCE(
        (event_record.attributes ->> 'unusual_location')::BOOLEAN,
        FALSE
    ) THEN
        score := score + 20;
        reasons := reasons ||
            '["Unusual login location"]'::JSONB;
    END IF;

    IF COALESCE(
        (event_record.attributes ->> 'privileged_account')::BOOLEAN,
        FALSE
    ) THEN
        score := score + 15;
        reasons := reasons ||
            '["Privileged account activity"]'::JSONB;
    END IF;

    score := LEAST(score, 100);

    RETURN QUERY
    SELECT
        p_event_id,
        score,
        classify_risk(score),
        reasons;
END;
$$;

-- ------------------------------------------------------------
-- 20. Sample analysts and assets
-- ------------------------------------------------------------

INSERT INTO analysts(username, display_name)
VALUES
    ('analyst01', 'Security Analyst One'),
    ('analyst02', 'Security Analyst Two'),
    ('soc_lead', 'SOC Investigation Lead');

INSERT INTO monitored_assets(
    hostname,
    asset_type,
    criticality,
    environment,
    owner
)
VALUES
    ('workstation-01', 'workstation', 3, 'production', 'Operations'),
    ('server-01', 'server', 5, 'production', 'Infrastructure'),
    ('server-02', 'server', 4, 'production', 'Security');

-- ------------------------------------------------------------
-- 21. Sample hypotheses
-- ------------------------------------------------------------

INSERT INTO hunting_hypotheses(
    hypothesis_code,
    title,
    description,
    rationale,
    category,
    expected_behavior,
    investigation_method,
    threshold,
    investigation_window_minutes,
    severity,
    status,
    created_by,
    activated_at
)
VALUES
(
    'TH-001',
    'Potential account compromise',
    'Detect unusual authentication behavior.',
    'Compromised credentials may produce unusual access patterns.',
    'authentication',
    'Repeated authentication failures followed by unusual login activity.',
    'Correlate login failures, success events and behavioral baselines.',
    50,
    60,
    'high',
    'active',
    1,
    NOW()
),
(
    'TH-002',
    'Suspicious outbound network activity',
    'Identify rare destinations and abnormal outbound data.',
    'Unexpected egress may indicate unauthorized data transfer.',
    'network',
    'Unusual destination combined with high outbound traffic.',
    'Correlate destination frequency and outbound volume.',
    50,
    120,
    'high',
    'active',
    2,
    NOW()
),
(
    'TH-003',
    'Unusual process execution',
    'Investigate suspicious process ancestry and command execution.',
    'Unusual execution chains may indicate malicious activity.',
    'process',
    'Encoded command or unusual parent-child process relationships.',
    'Inspect process telemetry and related authentication events.',
    50,
    60,
    'high',
    'active',
    1,
    NOW()
);

-- ------------------------------------------------------------
-- 22. Sample security events
-- ------------------------------------------------------------

INSERT INTO security_events(
    external_event_id,
    event_time,
    category,
    asset_id,
    hostname,
    username,
    action,
    source_ip,
    success,
    attributes
)
VALUES
(
    'AUTH-001',
    NOW() - INTERVAL '20 minutes',
    'authentication',
    1,
    'workstation-01',
    'analyst01',
    'login',
    '192.0.2.10',
    FALSE,
    '{
        "failure_count": 8,
        "unusual_location": true,
        "privileged_account": true
    }'::JSONB
),
(
    'AUTH-002',
    NOW() - INTERVAL '18 minutes',
    'authentication',
    1,
    'workstation-01',
    'analyst01',
    'login',
    '192.0.2.10',
    TRUE,
    '{
        "failure_count": 8,
        "unusual_location": true
    }'::JSONB
),
(
    'PROCESS-001',
    NOW() - INTERVAL '15 minutes',
    'process',
    2,
    'server-01',
    'service01',
    'process_start',
    '192.0.2.20',
    TRUE,
    '{
        "encoded_command": true,
        "suspicious_parent": true,
        "unsigned_binary": true
    }'::JSONB
),
(
    'NETWORK-001',
    NOW() - INTERVAL '10 minutes',
    'network',
    3,
    'server-02',
    'service02',
    'outbound_connection',
    '192.0.2.30',
    TRUE,
    '{
        "rare_destination": true,
        "high_egress": true,
        "bytes_sent": 500000000
    }'::JSONB
),
(
    'AUTH-BENIGN-001',
    NOW() - INTERVAL '5 minutes',
    'authentication',
    1,
    'workstation-01',
    'employee01',
    'login',
    '192.0.2.40',
    TRUE,
    '{
        "failure_count": 0,
        "unusual_location": false
    }'::JSONB
);

-- ------------------------------------------------------------
-- 23. Historical behavioral baseline
-- ------------------------------------------------------------

INSERT INTO behavioral_baselines(
    username,
    hostname,
    action,
    category,
    measurement_name,
    sample_count,
    mean_value,
    standard_deviation,
    minimum_value,
    maximum_value,
    training_start,
    training_end,
    model_version
)
VALUES
(
    'analyst01',
    'workstation-01',
    'login',
    'authentication',
    'daily_login_count',
    30,
    4.0,
    1.2,
    1,
    8,
    NOW() - INTERVAL '30 days',
    NOW() - INTERVAL '1 day',
    'baseline-v1'
),
(
    'service02',
    'server-02',
    'outbound_connection',
    'network',
    'daily_egress_events',
    30,
    2.0,
    0.8,
    0,
    5,
    NOW() - INTERVAL '30 days',
    NOW() - INTERVAL '1 day',
    'baseline-v1'
);

-- ------------------------------------------------------------
-- 24. Execute an example hunting run
-- ------------------------------------------------------------

INSERT INTO hunting_runs(
    hypothesis_id,
    analyst_id,
    search_start,
    search_end,
    events_examined,
    detections_created,
    execution_status,
    completed_at
)
SELECT
    hypothesis_id,
    1,
    NOW() - INTERVAL '1 hour',
    NOW(),
    5,
    2,
    'completed',
    NOW()
FROM hunting_hypotheses
WHERE hypothesis_code = 'TH-001';

-- ------------------------------------------------------------
-- 25. Create sample detections
-- ------------------------------------------------------------

INSERT INTO detections(
    run_id,
    hypothesis_id,
    detection_fingerprint,
    username,
    hostname,
    risk_score,
    severity,
    rationale,
    detected_at,
    assigned_analyst
)
SELECT
    r.run_id,
    h.hypothesis_id,
    'TH001-AUTH-COMPROMISE-001',
    'analyst01',
    'workstation-01',
    80,
    'critical',
    '[
        "Failed authentication",
        "Repeated authentication failures",
        "Unusual login location",
        "Privileged account activity"
    ]'::JSONB,
    NOW(),
    1
FROM hunting_runs r
JOIN hunting_hypotheses h
    ON h.hypothesis_id = r.hypothesis_id
WHERE h.hypothesis_code = 'TH-001'
ORDER BY r.run_id DESC
LIMIT 1;

INSERT INTO detections(
    run_id,
    hypothesis_id,
    detection_fingerprint,
    username,
    hostname,
    risk_score,
    severity,
    rationale,
    assigned_analyst
)
SELECT
    r.run_id,
    h.hypothesis_id,
    'TH001-AUTH-REVIEW-002',
    'employee01',
    'workstation-01',
    20,
    'low',
    '["Routine authentication event"]'::JSONB,
    1
FROM hunting_runs r
JOIN hunting_hypotheses h
    ON h.hypothesis_id = r.hypothesis_id
WHERE h.hypothesis_code = 'TH-001'
ORDER BY r.run_id DESC
LIMIT 1;

-- ------------------------------------------------------------
-- 26. Correlate detections with source events
-- ------------------------------------------------------------

INSERT INTO detection_events(
    detection_id,
    event_id,
    contribution_score,
    correlation_reason
)
SELECT
    d.detection_id,
    e.event_id,
    80,
    'Authentication failure and unusual login behavior'
FROM detections d
JOIN security_events e
    ON e.hostname = d.hostname
   AND e.username = d.username
WHERE d.detection_fingerprint = 'TH001-AUTH-COMPROMISE-001'
  AND e.external_event_id IN ('AUTH-001', 'AUTH-002')
ON CONFLICT DO NOTHING;

-- ------------------------------------------------------------
-- 27. Create investigations
-- ------------------------------------------------------------

INSERT INTO investigations(
    detection_id,
    analyst_id,
    status
)
SELECT
    detection_id,
    1,
    'created'
FROM detections
WHERE detection_fingerprint = 'TH001-AUTH-COMPROMISE-001'
ON CONFLICT (detection_id) DO NOTHING;

-- ------------------------------------------------------------
-- 28. Start investigation and preserve evidence
-- ------------------------------------------------------------

UPDATE investigations
SET status = 'investigating'
WHERE detection_id = (
    SELECT detection_id
    FROM detections
    WHERE detection_fingerprint =
        'TH001-AUTH-COMPROMISE-001'
);

INSERT INTO investigation_evidence(
    investigation_id,
    event_id,
    evidence_type,
    description,
    integrity_hash,
    collected_by,
    metadata
)
SELECT
    i.investigation_id,
    e.event_id,
    'security_event',
    'Authentication event correlated with the hunting hypothesis.',
    MD5(e.external_event_id || e.event_time::TEXT),
    1,
    jsonb_build_object(
        'source',
        'authentication telemetry',
        'event_reference',
        e.external_event_id
    )
FROM investigations i
JOIN detections d
    ON d.detection_id = i.detection_id
JOIN detection_events de
    ON de.detection_id = d.detection_id
JOIN security_events e
    ON e.event_id = de.event_id
WHERE d.detection_fingerprint =
    'TH001-AUTH-COMPROMISE-001';

-- ------------------------------------------------------------
-- 29. Example anomaly calculation
-- ------------------------------------------------------------

SELECT
    username,
    hostname,
    mean_value,
    standard_deviation,
    calculate_anomaly_zscore(
        12,
        mean_value,
        standard_deviation,
        sample_count
    ) AS z_score
FROM behavioral_baselines
WHERE measurement_name = 'daily_login_count';

-- ------------------------------------------------------------
-- 30. Authentication risk evaluation
-- ------------------------------------------------------------

SELECT *
FROM evaluate_authentication_event(
    (
        SELECT event_id
        FROM security_events
        WHERE external_event_id = 'AUTH-001'
    )
);

-- ------------------------------------------------------------
-- 31. Retrieval: correlated security events
-- ------------------------------------------------------------

SELECT
    d.detection_id,
    d.severity,
    d.risk_score,
    e.external_event_id,
    e.event_time,
    e.category,
    e.hostname,
    e.username,
    e.source_ip,
    de.correlation_reason
FROM detections d
JOIN detection_events de
    ON de.detection_id = d.detection_id
JOIN security_events e
    ON e.event_id = de.event_id
ORDER BY d.risk_score DESC, e.event_time;

-- ------------------------------------------------------------
-- 32. Validation: active hypotheses
-- ------------------------------------------------------------

SELECT
    hypothesis_code,
    title,
    category,
    threshold,
    investigation_window_minutes
FROM hunting_hypotheses
WHERE status = 'active'
ORDER BY severity DESC, hypothesis_code;

-- ------------------------------------------------------------
-- 33. Aggregation: telemetry volume
-- ------------------------------------------------------------

SELECT
    category,
    DATE_TRUNC('hour', event_time) AS event_hour,
    COUNT(*) AS total_events,
    COUNT(*) FILTER (WHERE NOT success) AS failed_events
FROM security_events
WHERE event_time >= NOW() - INTERVAL '24 hours'
GROUP BY category, DATE_TRUNC('hour', event_time)
ORDER BY event_hour DESC, category;

-- ------------------------------------------------------------
-- 34. Aggregation: detection severity
-- ------------------------------------------------------------

SELECT
    severity,
    COUNT(*) AS detection_count,
    ROUND(AVG(risk_score), 2) AS average_risk,
    MAX(risk_score) AS highest_risk
FROM detections
GROUP BY severity
ORDER BY
    CASE severity
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        WHEN 'low' THEN 4
    END;

-- ------------------------------------------------------------
-- 35. Evaluation: unusual activity against baseline
-- ------------------------------------------------------------

WITH observed AS (
    SELECT
        username,
        hostname,
        action,
        COUNT(*)::NUMERIC AS observed_count
    FROM security_events
    WHERE event_time >= NOW() - INTERVAL '1 day'
    GROUP BY username, hostname, action
)
SELECT
    o.username,
    o.hostname,
    o.action,
    o.observed_count,
    b.mean_value,
    b.standard_deviation,
    calculate_anomaly_zscore(
        o.observed_count,
        b.mean_value,
        b.standard_deviation,
        b.sample_count
    ) AS z_score,
    CASE
        WHEN b.sample_count < 3 THEN 'insufficient_baseline'
        WHEN calculate_anomaly_zscore(
            o.observed_count,
            b.mean_value,
            b.standard_deviation,
            b.sample_count
        ) >= 3 THEN 'anomalous'
        ELSE 'within_baseline'
    END AS behavioral_result
FROM observed o
JOIN behavioral_baselines b
    ON b.username = o.username
   AND b.hostname = o.hostname
   AND b.action = o.action;

-- ------------------------------------------------------------
-- 36. Reporting: investigation workload
-- ------------------------------------------------------------

SELECT
    analyst,
    status,
    COUNT(*) AS investigation_count,
    COUNT(*) FILTER (
        WHERE updated_at < NOW() - INTERVAL '24 hours'
          AND status NOT IN ('closed')
    ) AS stale_investigations
FROM v_investigation_overview
GROUP BY analyst, status
ORDER BY analyst, status;

-- ------------------------------------------------------------
-- 37. Reporting: hypothesis effectiveness
-- ------------------------------------------------------------

SELECT *
FROM v_hypothesis_effectiveness
ORDER BY total_detections DESC, average_risk_score DESC NULLS LAST;

-- ------------------------------------------------------------
-- 38. Reporting: investigation evidence
-- ------------------------------------------------------------

SELECT
    i.investigation_id,
    i.status,
    i.conclusion,
    e.evidence_type,
    e.description,
    e.integrity_hash,
    e.collected_at
FROM investigations i
LEFT JOIN investigation_evidence e
    ON e.investigation_id = i.investigation_id
ORDER BY i.investigation_id, e.collected_at;

-- ------------------------------------------------------------
-- 39. Demonstrate transaction rollback on invalid transition
-- ------------------------------------------------------------

SAVEPOINT invalid_transition_test;

DO $$
BEGIN
    BEGIN
        UPDATE investigations
        SET status = 'confirmed',
            conclusion = NULL
        WHERE detection_id = (
            SELECT detection_id
            FROM detections
            WHERE detection_fingerprint =
                'TH001-AUTH-COMPROMISE-001'
        );

    EXCEPTION WHEN OTHERS THEN
        RAISE NOTICE
            'Expected transition rejection: %',
            SQLERRM;
    END;
END;
$$;

ROLLBACK TO SAVEPOINT invalid_transition_test;

RELEASE SAVEPOINT invalid_transition_test;

-- ------------------------------------------------------------
-- 40. Close investigation with documented conclusion
-- ------------------------------------------------------------

UPDATE investigations
SET status = 'confirmed',
    conclusion =
        'Authentication behavior requires confirmed security response.',
    confidence = 90
WHERE detection_id = (
    SELECT detection_id
    FROM detections
    WHERE detection_fingerprint =
        'TH001-AUTH-COMPROMISE-001'
);

UPDATE investigations
SET status = 'closed'
WHERE detection_id = (
    SELECT detection_id
    FROM detections
    WHERE detection_fingerprint =
        'TH001-AUTH-COMPROMISE-001'
);

COMMIT;

-- ------------------------------------------------------------
-- 41. Final operational queries
-- ------------------------------------------------------------

SELECT *
FROM v_detection_overview
ORDER BY risk_score DESC;

SELECT *
FROM v_investigation_overview
ORDER BY updated_at DESC;

SELECT
    new_status,
    COUNT(*) AS transition_count
FROM investigation_history
GROUP BY new_status
ORDER BY new_status;
