-- ============================================================
-- SIGMA RULE MANAGEMENT AND DETECTION DATABASE
-- PostgreSQL 14+
--
-- Models:
--   Sigma rules
--   Rule metadata and status
--   Log sources
--   Detection selections
--   Selection fields and values
--   Detection conditions
--   Raw security events
--   Normalized events
--   Detection executions
--   Detection matches
--   Rule conversion targets
--   Conversion history
--   Validation and reporting
--
-- ============================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS sigma;

SET search_path TO sigma, public;

-- ============================================================
-- 1. ENUMERATIONS
-- ============================================================

CREATE TYPE rule_severity AS ENUM (
    'informational',
    'low',
    'medium',
    'high',
    'critical'
);

CREATE TYPE rule_status AS ENUM (
    'experimental',
    'test',
    'stable',
    'deprecated'
);

CREATE TYPE log_category AS ENUM (
    'process_creation',
    'network_connection',
    'authentication',
    'file_access',
    'dns_query'
);

CREATE TYPE conversion_target AS ENUM (
    'splunk',
    'elasticsearch',
    'sentinel',
    'qradar',
    'humio'
);

CREATE TYPE execution_status AS ENUM (
    'pending',
    'running',
    'completed',
    'failed'
);

-- ============================================================
-- 2. LOG SOURCE CATALOG
-- ============================================================

CREATE TABLE log_sources (
    source_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    category log_category NOT NULL,

    product VARCHAR(100) NOT NULL,

    service VARCHAR(100),

    description TEXT,

    UNIQUE (category, product, service)
);

INSERT INTO log_sources (
    category,
    product,
    service,
    description
)
VALUES
(
    'process_creation',
    'windows',
    NULL,
    'Windows process creation telemetry'
),
(
    'authentication',
    'windows',
    NULL,
    'Windows authentication telemetry'
),
(
    'network_connection',
    'windows',
    NULL,
    'Windows network connection telemetry'
),
(
    'dns_query',
    'windows',
    NULL,
    'Windows DNS query telemetry'
),
(
    'process_creation',
    'linux',
    NULL,
    'Linux process execution telemetry'
);

-- ============================================================
-- 3. SIGMA RULES
-- ============================================================

CREATE TABLE sigma_rules (
    rule_id UUID PRIMARY KEY,

    title VARCHAR(255) NOT NULL,

    description TEXT NOT NULL,

    author VARCHAR(150) NOT NULL,

    status rule_status NOT NULL DEFAULT 'test',

    level rule_severity NOT NULL,

    source_id BIGINT NOT NULL REFERENCES log_sources(source_id),

    detection_condition TEXT NOT NULL,

    date_created DATE NOT NULL DEFAULT CURRENT_DATE,

    date_modified TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    falsepositives TEXT[] NOT NULL DEFAULT '{}',

    tags TEXT[] NOT NULL DEFAULT '{}',

    version INTEGER NOT NULL DEFAULT 1
        CHECK (version > 0),

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    CONSTRAINT valid_rule_title
        CHECK (length(trim(title)) > 0),

    CONSTRAINT valid_rule_description
        CHECK (length(trim(description)) > 0),

    CONSTRAINT valid_rule_condition
        CHECK (length(trim(detection_condition)) > 0)
);

CREATE INDEX idx_rules_severity
    ON sigma_rules(level);

CREATE INDEX idx_rules_status
    ON sigma_rules(status);

CREATE INDEX idx_rules_enabled
    ON sigma_rules(enabled)
    WHERE enabled = TRUE;

CREATE INDEX idx_rules_tags
    ON sigma_rules USING GIN(tags);

-- ============================================================
-- 4. DETECTION SELECTIONS
-- ============================================================

CREATE TABLE selections (
    selection_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    rule_id UUID NOT NULL
        REFERENCES sigma_rules(rule_id)
        ON DELETE CASCADE,

    selection_name VARCHAR(150) NOT NULL,

    description TEXT,

    CONSTRAINT unique_rule_selection
        UNIQUE(rule_id, selection_name),

    CONSTRAINT valid_selection_name
        CHECK (length(trim(selection_name)) > 0)
);

CREATE INDEX idx_selections_rule
    ON selections(rule_id);

-- ============================================================
-- 5. SELECTION FIELDS
-- ============================================================

CREATE TABLE selection_fields (
    field_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    selection_id BIGINT NOT NULL
        REFERENCES selections(selection_id)
        ON DELETE CASCADE,

    field_name VARCHAR(255) NOT NULL,

    modifier VARCHAR(50) NOT NULL DEFAULT 'exact',

    CONSTRAINT valid_field_name
        CHECK (length(trim(field_name)) > 0),

    CONSTRAINT valid_modifier
        CHECK (
            modifier IN (
                'exact',
                'contains',
                'startswith',
                'endswith',
                're',
                'all',
                'base64'
            )
        ),

    UNIQUE(selection_id, field_name, modifier)
);

CREATE INDEX idx_selection_fields_name
    ON selection_fields(field_name);

-- ============================================================
-- 6. SELECTION VALUES
-- ============================================================

CREATE TABLE selection_values (
    value_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    field_id BIGINT NOT NULL
        REFERENCES selection_fields(field_id)
        ON DELETE CASCADE,

    expected_value TEXT NOT NULL,

    CONSTRAINT nonempty_expected_value
        CHECK (length(expected_value) > 0),

    UNIQUE(field_id, expected_value)
);

CREATE INDEX idx_selection_values_field
    ON selection_values(field_id);

-- ============================================================
-- 7. CONVERSION TARGETS
-- ============================================================

CREATE TABLE rule_conversions (
    conversion_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    rule_id UUID NOT NULL
        REFERENCES sigma_rules(rule_id)
        ON DELETE CASCADE,

    target conversion_target NOT NULL,

    generated_query TEXT NOT NULL,

    converter_version VARCHAR(50) NOT NULL,

    converted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    conversion_success BOOLEAN NOT NULL DEFAULT TRUE,

    error_message TEXT,

    CHECK (
        conversion_success = TRUE
        OR error_message IS NOT NULL
    )
);

CREATE INDEX idx_conversions_rule
    ON rule_conversions(rule_id, converted_at DESC);

-- ============================================================
-- 8. SECURITY EVENTS
-- ============================================================

CREATE TABLE security_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    event_timestamp TIMESTAMPTZ NOT NULL,

    source_id BIGINT NOT NULL
        REFERENCES log_sources(source_id),

    event_data JSONB NOT NULL,

    normalized_data JSONB NOT NULL DEFAULT '{}'::jsonb,

    ingestion_timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    event_hash VARCHAR(128),

    CHECK (jsonb_typeof(event_data) = 'object'),

    CHECK (jsonb_typeof(normalized_data) = 'object')
);

CREATE INDEX idx_events_timestamp
    ON security_events(event_timestamp DESC);

CREATE INDEX idx_events_source_timestamp
    ON security_events(source_id, event_timestamp DESC);

CREATE INDEX idx_events_data
    ON security_events USING GIN(event_data);

CREATE INDEX idx_events_normalized
    ON security_events USING GIN(normalized_data);

-- ============================================================
-- 9. DETECTION EXECUTIONS
-- ============================================================

CREATE TABLE detection_executions (
    execution_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    rule_id UUID NOT NULL
        REFERENCES sigma_rules(rule_id),

    status execution_status NOT NULL DEFAULT 'pending',

    started_at TIMESTAMPTZ,

    completed_at TIMESTAMPTZ,

    events_processed BIGINT NOT NULL DEFAULT 0
        CHECK (events_processed >= 0),

    detections_count BIGINT NOT NULL DEFAULT 0
        CHECK (detections_count >= 0),

    error_message TEXT,

    CHECK (
        completed_at IS NULL
        OR started_at IS NULL
        OR completed_at >= started_at
    ),

    CHECK (
        detections_count <= events_processed
    )
);

CREATE INDEX idx_executions_rule
    ON detection_executions(rule_id, started_at DESC);

CREATE INDEX idx_executions_status
    ON detection_executions(status);

-- ============================================================
-- 10. DETECTION MATCHES
-- ============================================================

CREATE TABLE detection_matches (
    match_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    execution_id BIGINT NOT NULL
        REFERENCES detection_executions(execution_id)
        ON DELETE CASCADE,

    event_id BIGINT NOT NULL
        REFERENCES security_events(event_id),

    rule_id UUID NOT NULL
        REFERENCES sigma_rules(rule_id),

    matched_selections TEXT[] NOT NULL DEFAULT '{}',

    matched_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    severity rule_severity NOT NULL,

    UNIQUE(execution_id, event_id, rule_id)
);

CREATE INDEX idx_matches_rule_time
    ON detection_matches(rule_id, matched_at DESC);

CREATE INDEX idx_matches_severity
    ON detection_matches(severity);

-- ============================================================
-- 11. RULE MODIFICATION TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION update_rule_modified_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.date_modified = CURRENT_TIMESTAMP;

    IF NEW.version <= OLD.version THEN
        NEW.version = OLD.version + 1;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_rule_modified
BEFORE UPDATE ON sigma_rules
FOR EACH ROW
EXECUTE FUNCTION update_rule_modified_at();

-- ============================================================
-- 12. EXECUTION INTEGRITY TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION validate_execution_state()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status = 'running' AND NEW.started_at IS NULL THEN
        NEW.started_at = CURRENT_TIMESTAMP;
    END IF;

    IF NEW.status IN ('completed', 'failed') THEN

        IF NEW.started_at IS NULL THEN
            RAISE EXCEPTION
                'An execution must have a start timestamp.';
        END IF;

        NEW.completed_at = COALESCE(
            NEW.completed_at,
            CURRENT_TIMESTAMP
        );
    END IF;

    IF NEW.status = 'failed'
       AND NEW.error_message IS NULL THEN
        RAISE EXCEPTION
            'Failed execution requires an error message.';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_execution_state
BEFORE INSERT OR UPDATE ON detection_executions
FOR EACH ROW
EXECUTE FUNCTION validate_execution_state();

-- ============================================================
-- 13. RULE VALIDATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_sigma_rule(
    p_rule_id UUID
)
RETURNS TABLE (
    valid BOOLEAN,
    validation_message TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_rule sigma_rules%ROWTYPE;
    v_selection_count BIGINT;
    v_field_count BIGINT;
    v_value_count BIGINT;
BEGIN
    SELECT *
    INTO v_rule
    FROM sigma_rules
    WHERE rule_id = p_rule_id;

    IF NOT FOUND THEN
        RETURN QUERY
        SELECT FALSE, 'Rule does not exist'::TEXT;
        RETURN;
    END IF;

    SELECT COUNT(*)
    INTO v_selection_count
    FROM selections
    WHERE rule_id = p_rule_id;

    IF v_selection_count = 0 THEN
        RETURN QUERY
        SELECT FALSE, 'Rule contains no selections'::TEXT;
        RETURN;
    END IF;

    SELECT COUNT(*)
    INTO v_field_count
    FROM selection_fields sf
    JOIN selections s
        ON s.selection_id = sf.selection_id
    WHERE s.rule_id = p_rule_id;

    IF v_field_count = 0 THEN
        RETURN QUERY
        SELECT FALSE, 'Rule contains no detection fields'::TEXT;
        RETURN;
    END IF;

    SELECT COUNT(*)
    INTO v_value_count
    FROM selection_values sv
    JOIN selection_fields sf
        ON sf.field_id = sv.field_id
    JOIN selections s
        ON s.selection_id = sf.selection_id
    WHERE s.rule_id = p_rule_id;

    IF v_value_count = 0 THEN
        RETURN QUERY
        SELECT FALSE, 'Rule contains no expected values'::TEXT;
        RETURN;
    END IF;

    RETURN QUERY
    SELECT TRUE, 'Rule structure is valid'::TEXT;
END;
$$;

-- ============================================================
-- 14. RULE ELIGIBILITY VIEW
-- ============================================================

CREATE VIEW rule_validation_report AS
SELECT
    r.rule_id,
    r.title,
    r.status,
    r.level,
    ls.category,
    ls.product,
    COUNT(DISTINCT s.selection_id) AS selection_count,
    COUNT(DISTINCT sf.field_id) AS field_count,
    COUNT(DISTINCT sv.value_id) AS value_count,
    (
        COUNT(DISTINCT s.selection_id) > 0
        AND COUNT(DISTINCT sf.field_id) > 0
        AND COUNT(DISTINCT sv.value_id) > 0
    ) AS structurally_valid
FROM sigma_rules r
JOIN log_sources ls
    ON ls.source_id = r.source_id
LEFT JOIN selections s
    ON s.rule_id = r.rule_id
LEFT JOIN selection_fields sf
    ON sf.selection_id = s.selection_id
LEFT JOIN selection_values sv
    ON sv.field_id = sf.field_id
GROUP BY
    r.rule_id,
    r.title,
    r.status,
    r.level,
    ls.category,
    ls.product;

-- ============================================================
-- 15. DETECTION REPORTING VIEW
-- ============================================================

CREATE VIEW detection_summary AS
SELECT
    r.rule_id,
    r.title,
    r.level,
    COUNT(DISTINCT dm.match_id) AS total_detections,
    COUNT(DISTINCT dm.event_id) AS affected_events,
    MAX(dm.matched_at) AS last_detection
FROM sigma_rules r
LEFT JOIN detection_matches dm
    ON dm.rule_id = r.rule_id
GROUP BY
    r.rule_id,
    r.title,
    r.level;

-- ============================================================
-- 16. SAMPLE SIGMA RULE
-- ============================================================

INSERT INTO sigma_rules (
    rule_id,
    title,
    description,
    author,
    status,
    level,
    source_id,
    detection_condition,
    falsepositives,
    tags
)
SELECT
    'a1b2c3d4-e5f6-4789-8123-abcdef123456'::UUID,
    'Suspicious PowerShell Download Activity',
    'Detects suspicious PowerShell download-related commands.',
    'Security Detection Engineering',
    'stable',
    'high',
    source_id,
    'selection_process AND selection_download',
    ARRAY[
        'Authorized administrative scripts'
    ],
    ARRAY[
        'attack.execution',
        'attack.t1059.001'
    ]
FROM log_sources
WHERE category = 'process_creation'
  AND product = 'windows'
  AND service IS NULL;

INSERT INTO selections (
    rule_id,
    selection_name,
    description
)
VALUES
(
    'a1b2c3d4-e5f6-4789-8123-abcdef123456',
    'selection_process',
    'Identifies PowerShell executable activity'
),
(
    'a1b2c3d4-e5f6-4789-8123-abcdef123456',
    'selection_download',
    'Identifies download-related command patterns'
);

INSERT INTO selection_fields (
    selection_id,
    field_name,
    modifier
)
SELECT
    selection_id,
    'process.executable',
    'endswith'
FROM selections
WHERE selection_name = 'selection_process'
AND rule_id = 'a1b2c3d4-e5f6-4789-8123-abcdef123456';

INSERT INTO selection_fields (
    selection_id,
    field_name,
    modifier
)
SELECT
    selection_id,
    'process.command_line',
    'contains'
FROM selections
WHERE selection_name = 'selection_download'
AND rule_id = 'a1b2c3d4-e5f6-4789-8123-abcdef123456';

INSERT INTO selection_values (
    field_id,
    expected_value
)
SELECT
    field_id,
    'powershell.exe'
FROM selection_fields
WHERE field_name = 'process.executable';

INSERT INTO selection_values (
    field_id,
    expected_value
)
SELECT
    field_id,
    value
FROM selection_fields sf
CROSS JOIN (
    VALUES
        ('DownloadString'),
        ('Invoke-WebRequest')
) AS expected(value)
WHERE sf.field_name = 'process.command_line';

-- ============================================================
-- 17. ADDITIONAL SAMPLE RULE
-- ============================================================

INSERT INTO sigma_rules (
    rule_id,
    title,
    description,
    author,
    status,
    level,
    source_id,
    detection_condition,
    tags
)
SELECT
    'b1b2c3d4-e5f6-4789-8123-abcdef123456'::UUID,
    'Suspicious Authentication Activity',
    'Demonstrates authentication event monitoring.',
    'Security Detection Engineering',
    'test',
    'medium',
    source_id,
    'selection_failed',
    ARRAY['attack.credential_access']
FROM log_sources
WHERE category = 'authentication'
  AND product = 'windows'
  AND service IS NULL;

INSERT INTO selections (
    rule_id,
    selection_name
)
VALUES (
    'b1b2c3d4-e5f6-4789-8123-abcdef123456',
    'selection_failed'
);

INSERT INTO selection_fields (
    selection_id,
    field_name,
    modifier
)
SELECT
    selection_id,
    'event.outcome',
    'exact'
FROM selections
WHERE rule_id = 'b1b2c3d4-e5f6-4789-8123-abcdef123456';

INSERT INTO selection_values (
    field_id,
    expected_value
)
SELECT
    field_id,
    'failure'
FROM selection_fields
WHERE field_name = 'event.outcome';

-- ============================================================
-- 18. SAMPLE SECURITY EVENTS
-- ============================================================

INSERT INTO security_events (
    event_timestamp,
    source_id,
    event_data,
    normalized_data
)
SELECT
    CURRENT_TIMESTAMP,
    ls.source_id,
    '{
        "Image": "C:\\Windows\\System32\\powershell.exe",
        "CommandLine": "powershell.exe Invoke-WebRequest https://example.invalid/file"
    }'::JSONB,
    '{
        "process.executable": "C:\\Windows\\System32\\powershell.exe",
        "process.command_line": "powershell.exe Invoke-WebRequest https://example.invalid/file"
    }'::JSONB
FROM log_sources ls
WHERE ls.category = 'process_creation'
  AND ls.product = 'windows'
  AND ls.service IS NULL;

INSERT INTO security_events (
    event_timestamp,
    source_id,
    event_data,
    normalized_data
)
SELECT
    CURRENT_TIMESTAMP,
    ls.source_id,
    '{
        "Image": "C:\\Windows\\System32\\notepad.exe",
        "CommandLine": "notepad.exe"
    }'::JSONB,
    '{
        "process.executable": "C:\\Windows\\System32\\notepad.exe",
        "process.command_line": "notepad.exe"
    }'::JSONB
FROM log_sources ls
WHERE ls.category = 'process_creation'
  AND ls.product = 'windows'
  AND ls.service IS NULL;

INSERT INTO security_events (
    event_timestamp,
    source_id,
    event_data,
    normalized_data
)
SELECT
    CURRENT_TIMESTAMP,
    ls.source_id,
    '{"event.outcome":"failure","user.name":"administrator"}'::JSONB,
    '{"event.outcome":"failure","user.name":"administrator"}'::JSONB
FROM log_sources ls
WHERE ls.category = 'authentication'
  AND ls.product = 'windows'
  AND ls.service IS NULL;

-- ============================================================
-- 19. DETECTION EXECUTION WORKFLOW
-- ============================================================

INSERT INTO detection_executions (
    rule_id,
    status,
    started_at,
    events_processed,
    detections_count
)
VALUES (
    'a1b2c3d4-e5f6-4789-8123-abcdef123456',
    'completed',
    CURRENT_TIMESTAMP - INTERVAL '2 minutes',
    2,
    1
);

INSERT INTO detection_matches (
    execution_id,
    event_id,
    rule_id,
    matched_selections,
    severity
)
SELECT
    de.execution_id,
    se.event_id,
    de.rule_id,
    ARRAY[
        'selection_process',
        'selection_download'
    ],
    'high'
FROM detection_executions de
CROSS JOIN security_events se
WHERE de.rule_id =
    'a1b2c3d4-e5f6-4789-8123-abcdef123456'
AND se.normalized_data ->> 'process.command_line'
    ILIKE '%Invoke-WebRequest%'
AND de.status = 'completed';

-- ============================================================
-- 20. RETRIEVAL QUERIES
-- ============================================================

-- Retrieve all active rules.

SELECT
    rule_id,
    title,
    level,
    status,
    tags
FROM sigma_rules
WHERE enabled = TRUE
ORDER BY
    CASE level
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        WHEN 'low' THEN 4
        ELSE 5
    END,
    title;

-- Retrieve a rule and its selections.

SELECT
    r.title,
    s.selection_name,
    sf.field_name,
    sf.modifier,
    sv.expected_value
FROM sigma_rules r
JOIN selections s
    ON s.rule_id = r.rule_id
JOIN selection_fields sf
    ON sf.selection_id = s.selection_id
JOIN selection_values sv
    ON sv.field_id = sf.field_id
WHERE r.rule_id =
    'a1b2c3d4-e5f6-4789-8123-abcdef123456'
ORDER BY
    s.selection_name,
    sf.field_name;

-- ============================================================
-- 21. VALIDATION QUERIES
-- ============================================================

SELECT *
FROM validate_sigma_rule(
    'a1b2c3d4-e5f6-4789-8123-abcdef123456'
);

SELECT *
FROM rule_validation_report
ORDER BY title;

-- Find fields with no expected values.

SELECT
    sf.field_id,
    sf.field_name,
    s.selection_name
FROM selection_fields sf
JOIN selections s
    ON s.selection_id = sf.selection_id
LEFT JOIN selection_values sv
    ON sv.field_id = sf.field_id
WHERE sv.value_id IS NULL;

-- ============================================================
-- 22. AGGREGATION AND REPORTING
-- ============================================================

SELECT
    level,
    COUNT(*) AS total_rules,
    COUNT(*) FILTER (
        WHERE enabled
    ) AS enabled_rules
FROM sigma_rules
GROUP BY level
ORDER BY level;

SELECT *
FROM detection_summary
ORDER BY total_detections DESC;

SELECT
    DATE_TRUNC('hour', matched_at) AS detection_hour,
    severity,
    COUNT(*) AS detection_count
FROM detection_matches
GROUP BY
    DATE_TRUNC('hour', matched_at),
    severity
ORDER BY detection_hour DESC;

-- ============================================================
-- 23. LOG SOURCE ANALYSIS
-- ============================================================

SELECT
    ls.category,
    ls.product,
    COUNT(se.event_id) AS total_events
FROM log_sources ls
LEFT JOIN security_events se
    ON se.source_id = ls.source_id
GROUP BY
    ls.category,
    ls.product
ORDER BY total_events DESC;

-- ============================================================
-- 24. JSONB FIELD EXTRACTION
-- ============================================================

SELECT
    event_id,
    event_timestamp,
    normalized_data ->> 'process.executable'
        AS executable,
    normalized_data ->> 'process.command_line'
        AS command_line
FROM security_events
WHERE normalized_data ? 'process.executable';

-- ============================================================
-- 25. DETECTION ELIGIBILITY QUERY
-- ============================================================

-- This query identifies structurally valid, enabled rules.
-- Actual runtime condition evaluation belongs to the detection engine.

WITH validation AS (
    SELECT
        r.rule_id,
        r.title,
        r.enabled,
        r.status,
        COUNT(DISTINCT s.selection_id) AS selections,
        COUNT(DISTINCT sf.field_id) AS fields,
        COUNT(DISTINCT sv.value_id) AS values
    FROM sigma_rules r
    LEFT JOIN selections s
        ON s.rule_id = r.rule_id
    LEFT JOIN selection_fields sf
        ON sf.selection_id = s.selection_id
    LEFT JOIN selection_values sv
        ON sv.field_id = sf.field_id
    GROUP BY
        r.rule_id,
        r.title,
        r.enabled,
        r.status
)
SELECT
    *,
    (
        enabled
        AND selections > 0
        AND fields > 0
        AND values > 0
        AND status <> 'deprecated'
    ) AS eligible_for_execution
FROM validation
ORDER BY title;

-- ============================================================
-- 26. CONVERSION HISTORY
-- ============================================================

INSERT INTO rule_conversions (
    rule_id,
    target,
    generated_query,
    converter_version,
    conversion_success
)
VALUES
(
    'a1b2c3d4-e5f6-4789-8123-abcdef123456',
    'splunk',
    'search category="process_creation" AND product="windows"',
    '1.0.0',
    TRUE
),
(
    'a1b2c3d4-e5f6-4789-8123-abcdef123456',
    'elasticsearch',
    '{"query":{"bool":{"filter":[]}}}',
    '1.0.0',
    TRUE
),
(
    'a1b2c3d4-e5f6-4789-8123-abcdef123456',
    'sentinel',
    '',
    '1.0.0',
    FALSE
)
ON CONFLICT DO NOTHING;

SELECT
    r.title,
    rc.target,
    rc.converter_version,
    rc.conversion_success,
    rc.error_message,
    rc.converted_at
FROM rule_conversions rc
JOIN sigma_rules r
    ON r.rule_id = rc.rule_id
ORDER BY rc.converted_at DESC;

-- ============================================================
-- 27. FAILURE HANDLING DEMONSTRATION
-- ============================================================

-- Failed execution requires an explicit error message.

INSERT INTO detection_executions (
    rule_id,
    status,
    started_at,
    error_message
)
VALUES (
    'b1b2c3d4-e5f6-4789-8123-abcdef123456',
    'failed',
    CURRENT_TIMESTAMP,
    'Source connector returned malformed event records.'
);

-- Disabled and deprecated rules are excluded from execution.

SELECT
    rule_id,
    title,
    status,
    enabled
FROM sigma_rules
WHERE enabled = FALSE
   OR status = 'deprecated';

-- ============================================================
-- 28. TRANSACTIONAL RULE UPDATE
-- ============================================================

SAVEPOINT before_rule_update;

UPDATE sigma_rules
SET
    description =
        'Detects suspicious PowerShell download activity using normalized process telemetry.',
    version = version + 1
WHERE rule_id =
    'a1b2c3d4-e5f6-4789-8123-abcdef123456';

-- The trigger guarantees an updated modification timestamp
-- and a monotonically increasing version.

SELECT
    title,
    version,
    date_modified
FROM sigma_rules
WHERE rule_id =
    'a1b2c3d4-e5f6-4789-8123-abcdef123456';

RELEASE SAVEPOINT before_rule_update;

COMMIT;

-- ============================================================
-- 29. OPERATIONAL QUERY EXAMPLES
-- ============================================================

-- Recent high and critical detections.

SELECT
    dm.match_id,
    r.title,
    dm.severity,
    dm.matched_at,
    dm.matched_selections
FROM detection_matches dm
JOIN sigma_rules r
    ON r.rule_id = dm.rule_id
WHERE dm.severity IN ('high', 'critical')
ORDER BY dm.matched_at DESC
LIMIT 100;

-- Execution failure monitoring.

SELECT
    rule_id,
    COUNT(*) AS failed_executions,
    MAX(completed_at) AS latest_failure
FROM detection_executions
WHERE status = 'failed'
GROUP BY rule_id
ORDER BY failed_executions DESC;

-- Rule conversion success rates.

SELECT
    target,
    COUNT(*) AS attempts,
    COUNT(*) FILTER (
        WHERE conversion_success
    ) AS successful,
    ROUND(
        100.0 * COUNT(*) FILTER (
            WHERE conversion_success
        ) / NULLIF(COUNT(*), 0),
        2
    ) AS success_percentage
FROM rule_conversions
GROUP BY target
ORDER BY target;
