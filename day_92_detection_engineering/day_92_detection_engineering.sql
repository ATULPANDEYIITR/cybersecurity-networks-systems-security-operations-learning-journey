-- ============================================================
-- DETECTION ENGINEERING
-- PostgreSQL 15+
--
-- Domain:
--   Security events
--   Detection rules
--   Behavioral baselines
--   Detection results
--   Ground-truth labels
--   Detection evaluation
--   Precision, recall and false-positive analysis
--
-- This script recreates its dedicated schema.
-- Run using a database role permitted to create schemas.
-- ============================================================

DROP SCHEMA IF EXISTS detection_lab CASCADE;

CREATE SCHEMA detection_lab;

SET search_path TO detection_lab, public;

-- ============================================================
-- 1. ENUMERATED DOMAIN TYPES
-- ============================================================

CREATE TYPE severity_level AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE detection_type AS ENUM (
    'SIGNATURE',
    'THRESHOLD',
    'BEHAVIORAL'
);

CREATE TYPE event_processing_status AS ENUM (
    'RECEIVED',
    'VALIDATED',
    'EVALUATED',
    'DETECTED',
    'PROCESSED',
    'FAILED'
);

CREATE TYPE ground_truth_label AS ENUM (
    'MALICIOUS',
    'BENIGN'
);

-- ============================================================
-- 2. USERS AND SECURITY EVENTS
-- ============================================================

CREATE TABLE security_users (
    user_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    username VARCHAR(100) NOT NULL UNIQUE,

    department VARCHAR(100),

    privilege_level VARCHAR(30) NOT NULL
        DEFAULT 'STANDARD',

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_privilege_level CHECK (
        privilege_level IN (
            'STANDARD',
            'PRIVILEGED',
            'ADMINISTRATOR'
        )
    )
);

CREATE TABLE security_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    external_event_id VARCHAR(100) NOT NULL UNIQUE,

    user_id BIGINT REFERENCES security_users(user_id),

    source_ip INET NOT NULL,

    event_type VARCHAR(100) NOT NULL,

    event_timestamp TIMESTAMPTZ NOT NULL,

    numeric_features JSONB NOT NULL DEFAULT '{}'::jsonb,

    boolean_features JSONB NOT NULL DEFAULT '{}'::jsonb,

    processing_status event_processing_status
        NOT NULL DEFAULT 'RECEIVED',

    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_event_type CHECK (
        length(trim(event_type)) > 0
    ),

    CONSTRAINT numeric_features_object CHECK (
        jsonb_typeof(numeric_features) = 'object'
    ),

    CONSTRAINT boolean_features_object CHECK (
        jsonb_typeof(boolean_features) = 'object'
    )
);

CREATE INDEX idx_events_timestamp
ON security_events(event_timestamp DESC);

CREATE INDEX idx_events_type_timestamp
ON security_events(event_type, event_timestamp DESC);

CREATE INDEX idx_events_user_timestamp
ON security_events(user_id, event_timestamp DESC);

CREATE INDEX idx_events_source_timestamp
ON security_events(source_ip, event_timestamp DESC);

CREATE INDEX idx_events_numeric_features
ON security_events
USING GIN(numeric_features);

-- ============================================================
-- 3. DETECTION RULES
-- ============================================================

CREATE TABLE detection_rules (
    rule_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    rule_code VARCHAR(100) NOT NULL UNIQUE,

    rule_name VARCHAR(200) NOT NULL,

    description TEXT NOT NULL,

    detection_category detection_type NOT NULL,

    severity severity_level NOT NULL,

    confidence NUMERIC(5,4) NOT NULL,

    threshold_value NUMERIC(18,4),

    window_seconds INTEGER,

    rule_definition JSONB NOT NULL DEFAULT '{}'::jsonb,

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    rule_version INTEGER NOT NULL DEFAULT 1,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_confidence CHECK (
        confidence BETWEEN 0 AND 1
    ),

    CONSTRAINT valid_threshold CHECK (
        threshold_value IS NULL OR threshold_value >= 0
    ),

    CONSTRAINT valid_window CHECK (
        window_seconds IS NULL OR window_seconds > 0
    ),

    CONSTRAINT valid_rule_version CHECK (
        rule_version > 0
    )
);

CREATE INDEX idx_enabled_rules
ON detection_rules(detection_category, severity)
WHERE enabled = TRUE;

-- ============================================================
-- 4. BEHAVIORAL BASELINES
-- ============================================================

CREATE TABLE behavioral_baselines (
    baseline_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    user_id BIGINT NOT NULL REFERENCES security_users(user_id),

    event_type VARCHAR(100) NOT NULL,

    feature_name VARCHAR(100) NOT NULL,

    sample_count INTEGER NOT NULL,

    mean_value NUMERIC(18,4) NOT NULL,

    standard_deviation NUMERIC(18,4) NOT NULL,

    anomaly_threshold NUMERIC(8,4) NOT NULL DEFAULT 2.5,

    trained_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_behavior_profile UNIQUE (
        user_id,
        event_type,
        feature_name
    ),

    CONSTRAINT valid_sample_count CHECK (
        sample_count >= 2
    ),

    CONSTRAINT valid_mean CHECK (
        mean_value >= 0
    ),

    CONSTRAINT valid_deviation CHECK (
        standard_deviation >= 0
    ),

    CONSTRAINT valid_anomaly_threshold CHECK (
        anomaly_threshold > 0
    )
);

CREATE INDEX idx_behavior_user
ON behavioral_baselines(user_id, event_type);

-- ============================================================
-- 5. GROUND-TRUTH LABELS
-- ============================================================

CREATE TABLE event_labels (
    label_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    event_id BIGINT NOT NULL UNIQUE
        REFERENCES security_events(event_id),

    label ground_truth_label NOT NULL,

    labeling_source VARCHAR(100) NOT NULL,

    confidence NUMERIC(5,4) NOT NULL,

    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_label_confidence CHECK (
        confidence BETWEEN 0 AND 1
    )
);

CREATE INDEX idx_event_labels_category
ON event_labels(label);

-- ============================================================
-- 6. DETECTION RESULTS
-- ============================================================

CREATE TABLE detections (
    detection_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    event_id BIGINT NOT NULL
        REFERENCES security_events(event_id),

    rule_id BIGINT NOT NULL
        REFERENCES detection_rules(rule_id),

    detection_type detection_type NOT NULL,

    severity severity_level NOT NULL,

    confidence NUMERIC(5,4) NOT NULL,

    reason TEXT NOT NULL,

    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    acknowledged BOOLEAN NOT NULL DEFAULT FALSE,

    CONSTRAINT unique_event_rule UNIQUE(event_id, rule_id),

    CONSTRAINT valid_detection_confidence CHECK (
        confidence BETWEEN 0 AND 1
    )
);

CREATE INDEX idx_detections_timestamp
ON detections(detected_at DESC);

CREATE INDEX idx_detections_rule
ON detections(rule_id, detected_at DESC);

CREATE INDEX idx_detections_severity
ON detections(severity, detected_at DESC);

-- ============================================================
-- 7. EVENT STATE HISTORY
-- ============================================================

CREATE TABLE event_state_history (
    history_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    event_id BIGINT NOT NULL
        REFERENCES security_events(event_id),

    previous_status event_processing_status,

    new_status event_processing_status NOT NULL,

    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- 8. STATE TRANSITION TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION validate_event_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    allowed BOOLEAN := FALSE;
BEGIN
    IF NEW.processing_status = OLD.processing_status THEN
        RETURN NEW;
    END IF;

    allowed := CASE OLD.processing_status
        WHEN 'RECEIVED' THEN
            NEW.processing_status IN ('VALIDATED', 'FAILED')

        WHEN 'VALIDATED' THEN
            NEW.processing_status IN ('EVALUATED', 'FAILED')

        WHEN 'EVALUATED' THEN
            NEW.processing_status IN (
                'DETECTED',
                'PROCESSED',
                'FAILED'
            )

        WHEN 'DETECTED' THEN
            NEW.processing_status IN ('PROCESSED', 'FAILED')

        ELSE FALSE
    END;

    IF NOT allowed THEN
        RAISE EXCEPTION
            'Invalid event state transition: % -> %',
            OLD.processing_status,
            NEW.processing_status;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_event_transition
BEFORE UPDATE OF processing_status
ON security_events
FOR EACH ROW
EXECUTE FUNCTION validate_event_transition();

-- ============================================================
-- 9. EVENT AUDIT TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION audit_event_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.processing_status IS DISTINCT FROM OLD.processing_status THEN

        INSERT INTO event_state_history (
            event_id,
            previous_status,
            new_status
        )
        VALUES (
            NEW.event_id,
            OLD.processing_status,
            NEW.processing_status
        );

    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_event_transition
AFTER UPDATE OF processing_status
ON security_events
FOR EACH ROW
EXECUTE FUNCTION audit_event_transition();

-- ============================================================
-- 10. DETECTION RECORDING FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION record_detection(
    p_event_id BIGINT,
    p_rule_id BIGINT,
    p_confidence NUMERIC,
    p_reason TEXT
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_detection_id BIGINT;
    v_rule detection_rules%ROWTYPE;
BEGIN
    IF p_confidence IS NULL OR
       p_confidence < 0 OR
       p_confidence > 1 THEN

        RAISE EXCEPTION 'Invalid confidence value';
    END IF;

    IF p_reason IS NULL OR length(trim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'Detection reason is required';
    END IF;

    SELECT *
    INTO v_rule
    FROM detection_rules
    WHERE rule_id = p_rule_id
      AND enabled = TRUE;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Detection rule % does not exist or is disabled',
            p_rule_id;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM security_events
        WHERE event_id = p_event_id
    ) THEN
        RAISE EXCEPTION 'Unknown event %', p_event_id;
    END IF;

    INSERT INTO detections (
        event_id,
        rule_id,
        detection_type,
        severity,
        confidence,
        reason
    )
    VALUES (
        p_event_id,
        p_rule_id,
        v_rule.detection_category,
        v_rule.severity,
        p_confidence,
        p_reason
    )
    ON CONFLICT (event_id, rule_id) DO NOTHING
    RETURNING detection_id INTO v_detection_id;

    UPDATE security_events
    SET processing_status = 'DETECTED'
    WHERE event_id = p_event_id
      AND processing_status = 'EVALUATED';

    RETURN v_detection_id;
END;
$$;

-- ============================================================
-- 11. BEHAVIORAL ANOMALY FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION calculate_behavioral_score(
    p_user_id BIGINT,
    p_event_type VARCHAR,
    p_feature_name VARCHAR,
    p_observed_value NUMERIC
)
RETURNS NUMERIC
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    v_mean NUMERIC;
    v_deviation NUMERIC;
BEGIN
    IF p_observed_value IS NULL OR p_observed_value < 0 THEN
        RAISE EXCEPTION 'Invalid observed feature value';
    END IF;

    SELECT mean_value, standard_deviation
    INTO v_mean, v_deviation
    FROM behavioral_baselines
    WHERE user_id = p_user_id
      AND event_type = p_event_type
      AND feature_name = p_feature_name;

    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    IF v_deviation = 0 THEN
        IF p_observed_value = v_mean THEN
            RETURN 0;
        END IF;

        RETURN CASE
            WHEN p_observed_value > v_mean THEN
                1000000::NUMERIC
            ELSE
                -1000000::NUMERIC
        END;
    END IF;

    RETURN (p_observed_value - v_mean) / v_deviation;
END;
$$;

-- ============================================================
-- 12. EVENT-LEVEL EVALUATION VIEW
-- ============================================================

CREATE OR REPLACE VIEW event_detection_outcomes AS
SELECT
    e.event_id,
    e.external_event_id,
    e.event_type,
    e.event_timestamp,

    l.label,

    EXISTS (
        SELECT 1
        FROM detections d
        WHERE d.event_id = e.event_id
    ) AS predicted_malicious,

    CASE
        WHEN l.label = 'MALICIOUS'
         AND EXISTS (
             SELECT 1
             FROM detections d
             WHERE d.event_id = e.event_id
         )
        THEN 'TRUE_POSITIVE'

        WHEN l.label = 'BENIGN'
         AND EXISTS (
             SELECT 1
             FROM detections d
             WHERE d.event_id = e.event_id
         )
        THEN 'FALSE_POSITIVE'

        WHEN l.label = 'MALICIOUS'
        THEN 'FALSE_NEGATIVE'

        WHEN l.label = 'BENIGN'
        THEN 'TRUE_NEGATIVE'

        ELSE 'UNLABELED'
    END AS outcome

FROM security_events e
LEFT JOIN event_labels l
    ON l.event_id = e.event_id;

-- ============================================================
-- 13. PERFORMANCE EVALUATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION evaluate_detection_performance()
RETURNS TABLE (
    true_positive BIGINT,
    false_positive BIGINT,
    false_negative BIGINT,
    true_negative BIGINT,
    precision_value NUMERIC,
    recall_value NUMERIC,
    f1_score NUMERIC,
    false_positive_rate NUMERIC
)
LANGUAGE sql
STABLE
AS $$
    WITH counts AS (
        SELECT
            COUNT(*) FILTER (
                WHERE outcome = 'TRUE_POSITIVE'
            ) AS tp,

            COUNT(*) FILTER (
                WHERE outcome = 'FALSE_POSITIVE'
            ) AS fp,

            COUNT(*) FILTER (
                WHERE outcome = 'FALSE_NEGATIVE'
            ) AS fn,

            COUNT(*) FILTER (
                WHERE outcome = 'TRUE_NEGATIVE'
            ) AS tn

        FROM event_detection_outcomes
        WHERE outcome <> 'UNLABELED'
    ),

    ratios AS (
        SELECT
            tp,
            fp,
            fn,
            tn,

            COALESCE(
                tp::NUMERIC / NULLIF(tp + fp, 0),
                0
            ) AS precision,

            COALESCE(
                tp::NUMERIC / NULLIF(tp + fn, 0),
                0
            ) AS recall,

            COALESCE(
                fp::NUMERIC / NULLIF(fp + tn, 0),
                0
            ) AS fpr

        FROM counts
    )

    SELECT
        tp,
        fp,
        fn,
        tn,
        precision,
        recall,

        COALESCE(
            2 * precision * recall /
            NULLIF(precision + recall, 0),
            0
        ),

        fpr

    FROM ratios;
$$;

-- ============================================================
-- 14. RULE-LEVEL REPORTING VIEW
-- ============================================================

CREATE OR REPLACE VIEW rule_performance AS
SELECT
    r.rule_code,
    r.rule_name,
    r.detection_category,
    r.severity,

    COUNT(d.detection_id) AS total_alerts,

    COUNT(*) FILTER (
        WHERE l.label = 'MALICIOUS'
    ) AS alerts_on_malicious_events,

    COUNT(*) FILTER (
        WHERE l.label = 'BENIGN'
    ) AS alerts_on_benign_events,

    ROUND(
        AVG(d.confidence),
        4
    ) AS average_confidence

FROM detection_rules r

LEFT JOIN detections d
    ON d.rule_id = r.rule_id

LEFT JOIN event_labels l
    ON l.event_id = d.event_id

GROUP BY
    r.rule_id,
    r.rule_code,
    r.rule_name,
    r.detection_category,
    r.severity;

-- ============================================================
-- 15. OPERATIONAL REPORTING VIEW
-- ============================================================

CREATE OR REPLACE VIEW daily_detection_summary AS
SELECT
    DATE_TRUNC('day', detected_at) AS detection_day,
    severity,
    detection_type,

    COUNT(*) AS detection_count,

    ROUND(AVG(confidence), 4) AS average_confidence

FROM detections

GROUP BY
    DATE_TRUNC('day', detected_at),
    severity,
    detection_type;

-- ============================================================
-- 16. SAMPLE SECURITY USERS
-- ============================================================

INSERT INTO security_users (
    username,
    department,
    privilege_level
)
VALUES
    ('admin01', 'IT', 'ADMINISTRATOR'),
    ('admin02', 'IT', 'ADMINISTRATOR'),
    ('analyst01', 'Security', 'PRIVILEGED'),
    ('user01', 'Finance', 'STANDARD'),
    ('user02', 'Operations', 'STANDARD'),
    ('user03', 'Operations', 'STANDARD'),
    ('unknown_user', 'External', 'STANDARD'),
    ('user04', 'Finance', 'STANDARD');

-- ============================================================
-- 17. SAMPLE DETECTION RULES
-- ============================================================

INSERT INTO detection_rules (
    rule_code,
    rule_name,
    description,
    detection_category,
    severity,
    confidence,
    threshold_value,
    window_seconds,
    rule_definition
)
VALUES
(
    'PRIV-001',
    'Unmanaged privileged access',
    'Privileged access originating from an unmanaged device',
    'SIGNATURE',
    'HIGH',
    0.9800,
    NULL,
    NULL,
    '{"feature":"managed_device","expected":false}'::jsonb
),
(
    'MALWARE-001',
    'Known malicious file execution',
    'Execution of a file with a known malicious hash',
    'SIGNATURE',
    'CRITICAL',
    0.9990,
    NULL,
    NULL,
    '{"feature":"malicious_hash","expected":true}'::jsonb
),
(
    'AUTH-BURST-001',
    'Authentication failure burst',
    'Repeated authentication failures from a source IP',
    'THRESHOLD',
    'HIGH',
    0.9500,
    5,
    300,
    '{"aggregation":"source_ip","count":5}'::jsonb
),
(
    'BEHAVIOR-EXFIL-001',
    'Unusual outbound transfer',
    'Outbound data transfer significantly above user baseline',
    'BEHAVIORAL',
    'CRITICAL',
    0.9000,
    2.5,
    NULL,
    '{"feature":"bytes_out","score":"z"}'::jsonb
),
(
    'DISABLED-001',
    'Disabled demonstration rule',
    'Demonstrates disabled detection rules',
    'SIGNATURE',
    'LOW',
    0.5000,
    NULL,
    NULL,
    '{}'::jsonb
);

UPDATE detection_rules
SET enabled = FALSE
WHERE rule_code = 'DISABLED-001';

-- ============================================================
-- 18. SAMPLE EVENTS
-- ============================================================

INSERT INTO security_events (
    external_event_id,
    user_id,
    source_ip,
    event_type,
    event_timestamp,
    numeric_features,
    boolean_features
)
SELECT
    sample.external_id,
    u.user_id,
    sample.source_ip::INET,
    sample.event_type,
    sample.event_time,
    sample.numeric_features::jsonb,
    sample.boolean_features::jsonb

FROM (
    VALUES
    (
        'EVT-001',
        'admin01',
        '10.0.0.5',
        'privileged_access',
        '2026-12-01 08:00:00+00'::timestamptz,
        '{}',
        '{"managed_device":true}'
    ),
    (
        'EVT-002',
        'admin02',
        '10.0.0.9',
        'privileged_access',
        '2026-12-01 08:01:00+00'::timestamptz,
        '{}',
        '{"managed_device":false}'
    ),
    (
        'EVT-003',
        'analyst01',
        '10.0.0.12',
        'data_transfer',
        '2026-12-01 08:02:00+00'::timestamptz,
        '{"bytes_out":108}',
        '{}'
    ),
    (
        'EVT-004',
        'analyst01',
        '10.0.0.12',
        'data_transfer',
        '2026-12-01 08:03:00+00'::timestamptz,
        '{"bytes_out":500}',
        '{}'
    ),
    (
        'EVT-005',
        'user01',
        '192.0.2.10',
        'authentication_success',
        '2026-12-01 08:04:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-006',
        'user02',
        '198.51.100.20',
        'file_execution',
        '2026-12-01 08:05:00+00'::timestamptz,
        '{}',
        '{"malicious_hash":true}'
    ),
    (
        'EVT-007',
        'user03',
        '203.0.113.10',
        'file_execution',
        '2026-12-01 08:06:00+00'::timestamptz,
        '{}',
        '{"malicious_hash":false}'
    ),
    (
        'EVT-008',
        'unknown_user',
        '203.0.113.55',
        'authentication_failure',
        '2026-12-01 08:10:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-009',
        'unknown_user',
        '203.0.113.55',
        'authentication_failure',
        '2026-12-01 08:11:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-010',
        'unknown_user',
        '203.0.113.55',
        'authentication_failure',
        '2026-12-01 08:12:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-011',
        'unknown_user',
        '203.0.113.55',
        'authentication_failure',
        '2026-12-01 08:13:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-012',
        'unknown_user',
        '203.0.113.55',
        'authentication_failure',
        '2026-12-01 08:14:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-013',
        'unknown_user',
        '203.0.113.55',
        'authentication_failure',
        '2026-12-01 08:15:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-014',
        'unknown_user',
        '203.0.113.55',
        'authentication_failure',
        '2026-12-01 08:16:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-015',
        'unknown_user',
        '203.0.113.55',
        'authentication_failure',
        '2026-12-01 08:17:00+00'::timestamptz,
        '{}',
        '{}'
    ),
    (
        'EVT-016',
        'user04',
        '192.0.2.50',
        'authentication_success',
        '2026-12-01 08:25:00+00'::timestamptz,
        '{}',
        '{}'
    )
) AS sample(
    external_id,
    username,
    source_ip,
    event_type,
    event_time,
    numeric_features,
    boolean_features
)

JOIN security_users u
    ON u.username = sample.username;

-- ============================================================
-- 19. GROUND-TRUTH LABELS
-- ============================================================

INSERT INTO event_labels (
    event_id,
    label,
    labeling_source,
    confidence
)
SELECT
    e.event_id,
    sample.label::ground_truth_label,
    'SECURITY_INVESTIGATION',
    sample.confidence

FROM (
    VALUES
        ('EVT-001', 'BENIGN', 0.99),
        ('EVT-002', 'MALICIOUS', 0.99),
        ('EVT-003', 'BENIGN', 0.99),
        ('EVT-004', 'MALICIOUS', 0.95),
        ('EVT-005', 'BENIGN', 0.99),
        ('EVT-006', 'MALICIOUS', 0.99),
        ('EVT-007', 'BENIGN', 0.99),
        ('EVT-008', 'BENIGN', 0.99),
        ('EVT-009', 'BENIGN', 0.99),
        ('EVT-010', 'MALICIOUS', 0.90),
        ('EVT-011', 'BENIGN', 0.99),
        ('EVT-012', 'BENIGN', 0.99),
        ('EVT-013', 'BENIGN', 0.99),
        ('EVT-014', 'BENIGN', 0.99),
        ('EVT-015', 'BENIGN', 0.99),
        ('EVT-016', 'BENIGN', 0.99)
) AS sample(external_id, label, confidence)

JOIN security_events e
    ON e.external_event_id = sample.external_id;

-- ============================================================
-- 20. BEHAVIORAL BASELINE SAMPLE
-- ============================================================

INSERT INTO behavioral_baselines (
    user_id,
    event_type,
    feature_name,
    sample_count,
    mean_value,
    standard_deviation,
    anomaly_threshold
)
SELECT
    u.user_id,
    'data_transfer',
    'bytes_out',
    10,
    104.5,
    7.5,
    2.5

FROM security_users u

WHERE u.username = 'analyst01';

-- ============================================================
-- 21. EVENT VALIDATION AND PROCESSING
-- ============================================================

UPDATE security_events
SET processing_status = 'VALIDATED'
WHERE processing_status = 'RECEIVED';

UPDATE security_events
SET processing_status = 'EVALUATED'
WHERE processing_status = 'VALIDATED';

-- ============================================================
-- 22. DETECTION WORKFLOW
-- ============================================================

-- Signature detection: unmanaged privileged access.
SELECT record_detection(
    e.event_id,
    r.rule_id,
    0.98,
    'Privileged access from unmanaged device'
)
FROM security_events e
JOIN detection_rules r
    ON r.rule_code = 'PRIV-001'
WHERE e.external_event_id = 'EVT-002'
  AND e.boolean_features ->> 'managed_device' = 'false';

-- Signature detection: malicious file execution.
SELECT record_detection(
    e.event_id,
    r.rule_id,
    0.999,
    'Known malicious file hash executed'
)
FROM security_events e
JOIN detection_rules r
    ON r.rule_code = 'MALWARE-001'
WHERE e.external_event_id = 'EVT-006'
  AND e.boolean_features ->> 'malicious_hash' = 'true';

-- Behavioral detection using a user-specific baseline.
WITH scored AS (
    SELECT
        e.event_id,
        e.external_event_id,

        calculate_behavioral_score(
            e.user_id,
            e.event_type,
            'bytes_out',
            (e.numeric_features ->> 'bytes_out')::NUMERIC
        ) AS z_score

    FROM security_events e

    WHERE e.event_type = 'data_transfer'
)

INSERT INTO detections (
    event_id,
    rule_id,
    detection_type,
    severity,
    confidence,
    reason
)
SELECT
    s.event_id,
    r.rule_id,
    'BEHAVIORAL',
    r.severity,

    LEAST(
        0.99,
        0.70 + GREATEST(0, s.z_score) * 0.05
    ),

    'Outbound transfer anomaly, z-score=' || s.z_score

FROM scored s

JOIN detection_rules r
    ON r.rule_code = 'BEHAVIOR-EXFIL-001'
   AND r.enabled = TRUE

WHERE s.z_score >= 2.5

ON CONFLICT (event_id, rule_id) DO NOTHING;

UPDATE security_events e
SET processing_status = 'DETECTED'
WHERE e.processing_status = 'EVALUATED'
  AND EXISTS (
      SELECT 1
      FROM detections d
      WHERE d.event_id = e.event_id
  );

-- ============================================================
-- 23. THRESHOLD DETECTION WITH A CTE
-- ============================================================

-- Identify sources with at least five failures in a rolling
-- five-minute interval. Each event is evaluated as a window end.

WITH failure_windows AS (
    SELECT
        event_id,
        source_ip,
        event_timestamp,

        COUNT(*) OVER (
            PARTITION BY source_ip
            ORDER BY event_timestamp
            RANGE BETWEEN INTERVAL '5 minutes' PRECEDING
                  AND CURRENT ROW
        ) AS failure_count

    FROM security_events

    WHERE event_type = 'authentication_failure'
),

qualifying_events AS (
    SELECT
        event_id,
        failure_count

    FROM failure_windows

    WHERE failure_count >= 5
)

INSERT INTO detections (
    event_id,
    rule_id,
    detection_type,
    severity,
    confidence,
    reason
)
SELECT
    q.event_id,
    r.rule_id,
    'THRESHOLD',
    r.severity,
    0.95,

    'Authentication failure count in five-minute window: '
        || q.failure_count

FROM qualifying_events q

JOIN detection_rules r
    ON r.rule_code = 'AUTH-BURST-001'
   AND r.enabled = TRUE

ON CONFLICT (event_id, rule_id) DO NOTHING;

UPDATE security_events e
SET processing_status = 'DETECTED'
WHERE e.processing_status = 'EVALUATED'
  AND EXISTS (
      SELECT 1
      FROM detections d
      WHERE d.event_id = e.event_id
  );

-- ============================================================
-- 24. COMPLETE PROCESSED EVENTS
-- ============================================================

UPDATE security_events
SET processing_status = 'PROCESSED'
WHERE processing_status IN ('EVALUATED', 'DETECTED');

-- ============================================================
-- 25. DETECTION RETRIEVAL
-- ============================================================

SELECT
    e.external_event_id,
    e.event_type,
    e.source_ip,
    d.rule_id,
    r.rule_code,
    d.severity,
    d.confidence,
    d.reason,
    d.detected_at

FROM detections d

JOIN security_events e
    ON e.event_id = d.event_id

JOIN detection_rules r
    ON r.rule_id = d.rule_id

ORDER BY d.detected_at, e.external_event_id;

-- ============================================================
-- 26. PRECISION, RECALL AND FALSE-POSITIVE REPORT
-- ============================================================

SELECT *
FROM evaluate_detection_performance();

-- ============================================================
-- 27. EVENT-LEVEL CONFUSION MATRIX
-- ============================================================

SELECT
    outcome,
    COUNT(*) AS event_count

FROM event_detection_outcomes

GROUP BY outcome

ORDER BY outcome;

-- ============================================================
-- 28. FALSE-POSITIVE INVESTIGATION
-- ============================================================

SELECT
    external_event_id,
    event_type,
    event_timestamp,
    source_ip,
    outcome

FROM event_detection_outcomes

WHERE outcome = 'FALSE_POSITIVE'

ORDER BY event_timestamp DESC;

-- ============================================================
-- 29. FALSE-NEGATIVE INVESTIGATION
-- ============================================================

SELECT
    external_event_id,
    event_type,
    event_timestamp,
    source_ip,
    outcome

FROM event_detection_outcomes

WHERE outcome = 'FALSE_NEGATIVE'

ORDER BY event_timestamp DESC;

-- ============================================================
-- 30. RULE-LEVEL PERFORMANCE
-- ============================================================

SELECT *
FROM rule_performance
ORDER BY total_alerts DESC, rule_code;

-- ============================================================
-- 31. SEVERITY AGGREGATION
-- ============================================================

SELECT
    severity,
    COUNT(*) AS alert_count,
    ROUND(AVG(confidence), 4) AS average_confidence

FROM detections

GROUP BY severity

ORDER BY alert_count DESC;

-- ============================================================
-- 32. BEHAVIORAL SCORE RETRIEVAL
-- ============================================================

SELECT
    e.external_event_id,
    u.username,
    b.feature_name,
    b.mean_value,
    b.standard_deviation,

    calculate_behavioral_score(
        e.user_id,
        e.event_type,
        b.feature_name,
        (e.numeric_features ->> b.feature_name)::NUMERIC
    ) AS behavioral_z_score

FROM security_events e

JOIN security_users u
    ON u.user_id = e.user_id

JOIN behavioral_baselines b
    ON b.user_id = e.user_id
   AND b.event_type = e.event_type

WHERE e.event_type = 'data_transfer';

-- ============================================================
-- 33. DAILY OPERATIONAL REPORT
-- ============================================================

SELECT *
FROM daily_detection_summary
ORDER BY detection_day DESC, severity;

-- ============================================================
-- 34. VALIDATION: UNLABELED EVENTS
-- ============================================================

SELECT
    e.external_event_id,
    e.event_type,
    e.event_timestamp

FROM security_events e

LEFT JOIN event_labels l
    ON l.event_id = e.event_id

WHERE l.label_id IS NULL;

-- Unlabeled events are excluded from precision and recall.
-- They must not automatically be classified as benign.

-- ============================================================
-- 35. VALIDATION: DISABLED RULES
-- ============================================================

SELECT
    rule_code,
    rule_name,
    enabled,
    rule_version

FROM detection_rules

WHERE enabled = FALSE;

-- ============================================================
-- 36. TRANSACTIONAL FAILURE-HANDLING EXAMPLE
-- ============================================================

-- This transaction demonstrates rollback when a duplicate
-- event/rule detection is attempted.

BEGIN;

DO $$
DECLARE
    v_event_id BIGINT;
    v_rule_id BIGINT;
BEGIN
    SELECT event_id
    INTO v_event_id
    FROM security_events
    WHERE external_event_id = 'EVT-002';

    SELECT rule_id
    INTO v_rule_id
    FROM detection_rules
    WHERE rule_code = 'PRIV-001';

    INSERT INTO detections (
        event_id,
        rule_id,
        detection_type,
        severity,
        confidence,
        reason
    )
    VALUES (
        v_event_id,
        v_rule_id,
        'SIGNATURE',
        'HIGH',
        0.98,
        'Demonstration of duplicate detection handling'
    );

EXCEPTION
    WHEN unique_violation THEN
        RAISE NOTICE
            'Duplicate event/rule detection rejected';
END;
$$;

ROLLBACK;

-- ============================================================
-- 37. OPERATIONAL INDEX INSPECTION
-- ============================================================

SELECT
    schemaname,
    tablename,
    indexname,
    indexdef

FROM pg_indexes

WHERE schemaname = 'detection_lab'

ORDER BY tablename, indexname;

-- ============================================================
-- 38. FINAL WORKFLOW STATUS
-- ============================================================

SELECT
    processing_status,
    COUNT(*) AS event_count

FROM security_events

GROUP BY processing_status

ORDER BY processing_status;

SELECT
    COUNT(*) AS total_events
FROM security_events;

SELECT
    COUNT(*) AS total_detections
FROM detections;

SELECT
    COUNT(*) AS labeled_events
FROM event_labels;
