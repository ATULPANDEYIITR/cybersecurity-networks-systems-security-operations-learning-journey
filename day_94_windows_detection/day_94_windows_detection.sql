-- ============================================================
-- WINDOWS DETECTION AND SECURITY MONITORING
-- PostgreSQL 14+
--
-- Domain:
-- Process monitoring, PowerShell inspection,
-- encoded command indicators, persistence assessment,
-- detection triage, and security reporting.
--
-- All records are illustrative security telemetry.
-- ============================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS windows_security;

SET search_path TO windows_security, public;

-- ------------------------------------------------------------
-- ENUMERATIONS
-- ------------------------------------------------------------

CREATE TYPE severity_level AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE detection_status AS ENUM (
    'OPEN',
    'INVESTIGATING',
    'CONFIRMED',
    'FALSE_POSITIVE',
    'RESOLVED'
);

CREATE TYPE detection_category AS ENUM (
    'SUSPICIOUS_PROCESS',
    'ENCODED_POWERSHELL',
    'SUSPICIOUS_ARGUMENT',
    'PERSISTENCE',
    'UNUSUAL_EXECUTION',
    'OFFICE_CHILD_PROCESS'
);

CREATE TYPE persistence_category AS ENUM (
    'RUN_KEY',
    'RUNONCE_KEY',
    'SCHEDULED_TASK',
    'STARTUP_FOLDER',
    'SERVICE',
    'WMI_SUBSCRIPTION',
    'WINLOGON',
    'APPINIT_DLL'
);

CREATE TYPE review_decision AS ENUM (
    'CONFIRMED',
    'FALSE_POSITIVE',
    'NEEDS_MORE_INFORMATION'
);

-- ------------------------------------------------------------
-- CORE TABLES
-- ------------------------------------------------------------

CREATE TABLE security_hosts (
    host_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hostname VARCHAR(255) NOT NULL UNIQUE,
    operating_system VARCHAR(100) NOT NULL,
    domain_name VARCHAR(255),
    criticality SMALLINT NOT NULL DEFAULT 2,
    last_seen TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_host_criticality
        CHECK (criticality BETWEEN 1 AND 5)
);

CREATE TABLE security_users (
    user_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(255) NOT NULL UNIQUE,
    account_type VARCHAR(30) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_account_type
        CHECK (account_type IN (
            'STANDARD',
            'ADMINISTRATOR',
            'SYSTEM',
            'SERVICE'
        ))
);

CREATE TABLE monitored_processes (
    process_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id BIGINT NOT NULL REFERENCES security_hosts(host_id),
    pid INTEGER NOT NULL,
    parent_pid INTEGER,
    username_id BIGINT REFERENCES security_users(user_id),
    process_name VARCHAR(260) NOT NULL,
    executable_path TEXT,
    command_line TEXT,
    parent_process_name VARCHAR(260),
    started_at TIMESTAMPTZ,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    command_sha256 CHAR(64),

    CONSTRAINT valid_process_pid CHECK (pid > 0),
    CONSTRAINT valid_parent_pid CHECK (
        parent_pid IS NULL OR parent_pid > 0
    ),
    CONSTRAINT valid_command_hash CHECK (
        command_sha256 IS NULL OR
        command_sha256 ~ '^[0-9a-f]{64}$'
    )
);

CREATE TABLE persistence_records (
    persistence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id BIGINT NOT NULL REFERENCES security_hosts(host_id),
    category persistence_category NOT NULL,
    entry_name VARCHAR(500) NOT NULL,
    location TEXT NOT NULL,
    command TEXT,
    writable_by_user BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source VARCHAR(100) NOT NULL DEFAULT 'MANUAL',

    CONSTRAINT unique_persistence_observation
        UNIQUE (host_id, category, entry_name, location)
);

CREATE TABLE detections (
    detection_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id BIGINT NOT NULL REFERENCES security_hosts(host_id),
    process_id BIGINT REFERENCES monitored_processes(process_id),
    persistence_id BIGINT REFERENCES persistence_records(persistence_id),
    category detection_category NOT NULL,
    severity severity_level NOT NULL,
    title VARCHAR(300) NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT,
    status detection_status NOT NULL DEFAULT 'OPEN',
    risk_score NUMERIC(5,2) NOT NULL DEFAULT 0,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    occurrence_count INTEGER NOT NULL DEFAULT 1,

    CONSTRAINT valid_detection_reference
        CHECK (
            process_id IS NOT NULL OR persistence_id IS NOT NULL
        ),

    CONSTRAINT valid_risk_score
        CHECK (risk_score BETWEEN 0 AND 100),

    CONSTRAINT valid_occurrences
        CHECK (occurrence_count > 0)
);

CREATE TABLE detection_indicators (
    indicator_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    detection_id BIGINT NOT NULL
        REFERENCES detections(detection_id) ON DELETE CASCADE,
    indicator_name VARCHAR(200) NOT NULL,
    indicator_value TEXT,
    confidence NUMERIC(5,2) NOT NULL DEFAULT 50,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_indicator_confidence
        CHECK (confidence BETWEEN 0 AND 100),

    CONSTRAINT unique_detection_indicator
        UNIQUE (detection_id, indicator_name, indicator_value)
);

CREATE TABLE security_analysts (
    analyst_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(255) NOT NULL UNIQUE,
    role VARCHAR(30) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,

    CONSTRAINT valid_analyst_role
        CHECK (role IN (
            'ANALYST',
            'SENIOR_ANALYST',
            'SECURITY_ADMIN',
            'AUDITOR'
        ))
);

CREATE TABLE detection_reviews (
    review_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    detection_id BIGINT NOT NULL
        REFERENCES detections(detection_id),
    analyst_id BIGINT NOT NULL
        REFERENCES security_analysts(analyst_id),
    decision review_decision NOT NULL,
    comments TEXT NOT NULL,
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_detection_analyst
        UNIQUE (detection_id, analyst_id)
);

CREATE TABLE security_policies (
    policy_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_name VARCHAR(200) NOT NULL UNIQUE,
    minimum_severity severity_level NOT NULL,
    required_reviews INTEGER NOT NULL DEFAULT 1,
    require_persistence_review BOOLEAN NOT NULL DEFAULT TRUE,
    block_unresolved_high_risk BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_required_reviews
        CHECK (required_reviews BETWEEN 0 AND 20)
);

CREATE TABLE policy_evaluations (
    evaluation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_id BIGINT NOT NULL REFERENCES security_policies(policy_id),
    host_id BIGINT NOT NULL REFERENCES security_hosts(host_id),
    eligible BOOLEAN NOT NULL,
    unresolved_findings INTEGER NOT NULL,
    completed_reviews INTEGER NOT NULL,
    violations JSONB NOT NULL DEFAULT '[]'::jsonb,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_evaluation_counts
        CHECK (
            unresolved_findings >= 0
            AND completed_reviews >= 0
        )
);

CREATE TABLE audit_events (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor VARCHAR(255) NOT NULL,
    action VARCHAR(100) NOT NULL,
    entity_type VARCHAR(100) NOT NULL,
    entity_id BIGINT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ------------------------------------------------------------
-- PERFORMANCE INDEXES
-- ------------------------------------------------------------

CREATE INDEX idx_process_host_observed
    ON monitored_processes(host_id, observed_at DESC);

CREATE INDEX idx_process_name
    ON monitored_processes(lower(process_name));

CREATE INDEX idx_process_pid
    ON monitored_processes(host_id, pid);

CREATE INDEX idx_detection_host_status
    ON detections(host_id, status, severity);

CREATE INDEX idx_detection_created
    ON detections(first_seen DESC);

CREATE INDEX idx_detection_risk
    ON detections(risk_score DESC)
    WHERE status IN ('OPEN', 'INVESTIGATING');

CREATE INDEX idx_persistence_host_category
    ON persistence_records(host_id, category);

CREATE INDEX idx_review_detection
    ON detection_reviews(detection_id, reviewed_at DESC);

CREATE INDEX idx_indicator_name
    ON detection_indicators(indicator_name);

CREATE INDEX idx_audit_created
    ON audit_events(created_at DESC);

CREATE INDEX idx_detection_evidence
    ON detections USING GIN (
        to_tsvector('english', coalesce(evidence, ''))
    );

-- ------------------------------------------------------------
-- AUTOMATIC AUDIT TRIGGER
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION audit_detection_changes()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO audit_events (
        actor,
        action,
        entity_type,
        entity_id,
        details
    )
    VALUES (
        current_user,
        TG_OP,
        TG_TABLE_NAME,
        CASE
            WHEN TG_OP = 'DELETE' THEN OLD.detection_id
            ELSE NEW.detection_id
        END,
        CASE
            WHEN TG_OP = 'DELETE' THEN
                jsonb_build_object(
                    'old_status', OLD.status,
                    'old_severity', OLD.severity
                )
            WHEN TG_OP = 'UPDATE' THEN
                jsonb_build_object(
                    'old_status', OLD.status,
                    'new_status', NEW.status,
                    'old_severity', OLD.severity,
                    'new_severity', NEW.severity
                )
            ELSE
                jsonb_build_object(
                    'status', NEW.status,
                    'severity', NEW.severity,
                    'category', NEW.category
                )
        END
    );

    RETURN CASE
        WHEN TG_OP = 'DELETE' THEN OLD
        ELSE NEW
    END;
END;
$$;

CREATE TRIGGER trg_detection_audit
AFTER INSERT OR UPDATE OR DELETE
ON detections
FOR EACH ROW
EXECUTE FUNCTION audit_detection_changes();

-- ------------------------------------------------------------
-- REVIEW INTEGRITY
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_detection_review()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    analyst_active BOOLEAN;
    analyst_role VARCHAR(30);
BEGIN
    SELECT active, role
    INTO analyst_active, analyst_role
    FROM security_analysts
    WHERE analyst_id = NEW.analyst_id;

    IF NOT FOUND OR analyst_active IS NOT TRUE THEN
        RAISE EXCEPTION 'Inactive or unknown analyst.';
    END IF;

    IF analyst_role = 'AUDITOR' THEN
        RAISE EXCEPTION 'Auditors cannot make detection decisions.';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_review
BEFORE INSERT OR UPDATE
ON detection_reviews
FOR EACH ROW
EXECUTE FUNCTION validate_detection_review();

-- ------------------------------------------------------------
-- AUTOMATIC RISK SCORING
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION calculate_detection_risk(
    p_severity severity_level,
    p_writable BOOLEAN,
    p_encoded BOOLEAN,
    p_office_child BOOLEAN
)
RETURNS NUMERIC
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    score NUMERIC := 0;
BEGIN
    score := CASE p_severity
        WHEN 'LOW' THEN 15
        WHEN 'MEDIUM' THEN 35
        WHEN 'HIGH' THEN 65
        WHEN 'CRITICAL' THEN 90
    END;

    IF p_writable THEN
        score := score + 10;
    END IF;

    IF p_encoded THEN
        score := score + 10;
    END IF;

    IF p_office_child THEN
        score := score + 10;
    END IF;

    RETURN LEAST(score, 100);
END;
$$;

-- ------------------------------------------------------------
-- REVIEW WORKFLOW FUNCTION
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION submit_detection_review(
    p_detection_id BIGINT,
    p_analyst_id BIGINT,
    p_decision review_decision,
    p_comments TEXT
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    result_id BIGINT;
    current_status detection_status;
BEGIN
    IF p_comments IS NULL OR length(trim(p_comments)) < 5 THEN
        RAISE EXCEPTION 'Review comments must contain at least 5 characters.';
    END IF;

    SELECT status
    INTO current_status
    FROM detections
    WHERE detection_id = p_detection_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Detection does not exist.';
    END IF;

    IF current_status IN ('RESOLVED', 'FALSE_POSITIVE') THEN
        RAISE EXCEPTION 'Cannot review a closed detection.';
    END IF;

    INSERT INTO detection_reviews (
        detection_id,
        analyst_id,
        decision,
        comments
    )
    VALUES (
        p_detection_id,
        p_analyst_id,
        p_decision,
        p_comments
    )
    ON CONFLICT (detection_id, analyst_id)
    DO UPDATE SET
        decision = EXCLUDED.decision,
        comments = EXCLUDED.comments,
        reviewed_at = NOW()
    RETURNING review_id INTO result_id;

    IF p_decision = 'FALSE_POSITIVE' THEN
        UPDATE detections
        SET status = 'FALSE_POSITIVE'
        WHERE detection_id = p_detection_id;
    ELSIF p_decision = 'CONFIRMED' THEN
        UPDATE detections
        SET status = 'CONFIRMED'
        WHERE detection_id = p_detection_id;
    ELSE
        UPDATE detections
        SET status = 'INVESTIGATING'
        WHERE detection_id = p_detection_id;
    END IF;

    RETURN result_id;
END;
$$;

-- ------------------------------------------------------------
-- POLICY EVALUATION FUNCTION
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION evaluate_host_policy(
    p_host_id BIGINT,
    p_policy_id BIGINT
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    policy_record security_policies%ROWTYPE;
    unresolved INTEGER;
    completed INTEGER;
    eligible_result BOOLEAN;
    violations JSONB := '[]'::jsonb;
    result_id BIGINT;
BEGIN
    SELECT *
    INTO policy_record
    FROM security_policies
    WHERE policy_id = p_policy_id
      AND enabled = TRUE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Enabled policy not found.';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM security_hosts WHERE host_id = p_host_id
    ) THEN
        RAISE EXCEPTION 'Host does not exist.';
    END IF;

    SELECT COUNT(*)
    INTO unresolved
    FROM detections d
    WHERE d.host_id = p_host_id
      AND d.status IN ('OPEN', 'INVESTIGATING', 'CONFIRMED')
      AND (
          CASE d.severity
              WHEN 'LOW' THEN 1
              WHEN 'MEDIUM' THEN 2
              WHEN 'HIGH' THEN 3
              WHEN 'CRITICAL' THEN 4
          END
      ) >= (
          CASE policy_record.minimum_severity
              WHEN 'LOW' THEN 1
              WHEN 'MEDIUM' THEN 2
              WHEN 'HIGH' THEN 3
              WHEN 'CRITICAL' THEN 4
          END
      );

    SELECT COUNT(DISTINCT dr.analyst_id)
    INTO completed
    FROM detection_reviews dr
    JOIN detections d
      ON d.detection_id = dr.detection_id
    JOIN security_analysts sa
      ON sa.analyst_id = dr.analyst_id
    WHERE d.host_id = p_host_id
      AND sa.active = TRUE
      AND sa.role <> 'AUDITOR';

    IF completed < policy_record.required_reviews THEN
        violations := violations || jsonb_build_array(
            'Required analyst reviews are incomplete.'
        );
    END IF;

    IF policy_record.block_unresolved_high_risk
       AND EXISTS (
           SELECT 1
           FROM detections d
           WHERE d.host_id = p_host_id
             AND d.status IN ('OPEN', 'INVESTIGATING')
             AND d.severity IN ('HIGH', 'CRITICAL')
       )
    THEN
        violations := violations || jsonb_build_array(
            'Unresolved high-risk findings exist.'
        );
    END IF;

    IF policy_record.require_persistence_review
       AND EXISTS (
           SELECT 1
           FROM persistence_records pr
           WHERE pr.host_id = p_host_id
             AND pr.enabled = TRUE
             AND NOT EXISTS (
                 SELECT 1
                 FROM detections d
                 WHERE d.persistence_id = pr.persistence_id
             )
       )
    THEN
        violations := violations || jsonb_build_array(
            'Persistence records require assessment.'
        );
    END IF;

    eligible_result := jsonb_array_length(violations) = 0;

    INSERT INTO policy_evaluations (
        policy_id,
        host_id,
        eligible,
        unresolved_findings,
        completed_reviews,
        violations
    )
    VALUES (
        p_policy_id,
        p_host_id,
        eligible_result,
        unresolved,
        completed,
        violations
    )
    RETURNING evaluation_id INTO result_id;

    RETURN result_id;
END;
$$;

-- ------------------------------------------------------------
-- REPORTING VIEWS
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW v_detection_dashboard AS
SELECT
    h.hostname,
    h.criticality AS host_criticality,
    d.category,
    d.severity,
    d.status,
    COUNT(*) AS detection_count,
    ROUND(AVG(d.risk_score), 2) AS average_risk,
    MAX(d.last_seen) AS most_recent
FROM detections d
JOIN security_hosts h
    ON h.host_id = d.host_id
GROUP BY
    h.hostname,
    h.criticality,
    d.category,
    d.severity,
    d.status;

CREATE OR REPLACE VIEW v_powershell_findings AS
SELECT
    d.detection_id,
    h.hostname,
    mp.process_name,
    mp.pid,
    mp.command_line,
    d.severity,
    d.status,
    d.risk_score,
    d.first_seen
FROM detections d
JOIN monitored_processes mp
    ON mp.process_id = d.process_id
JOIN security_hosts h
    ON h.host_id = d.host_id
WHERE d.category IN (
    'ENCODED_POWERSHELL',
    'SUSPICIOUS_ARGUMENT'
);

CREATE OR REPLACE VIEW v_persistence_exposure AS
SELECT
    h.hostname,
    pr.category,
    pr.entry_name,
    pr.location,
    pr.command,
    pr.writable_by_user,
    COUNT(d.detection_id) AS related_detections,
    MAX(d.risk_score) AS highest_risk
FROM persistence_records pr
JOIN security_hosts h
    ON h.host_id = pr.host_id
LEFT JOIN detections d
    ON d.persistence_id = pr.persistence_id
GROUP BY
    h.hostname,
    pr.category,
    pr.entry_name,
    pr.location,
    pr.command,
    pr.writable_by_user;

-- ------------------------------------------------------------
-- SAMPLE HOSTS AND IDENTITIES
-- ------------------------------------------------------------

INSERT INTO security_hosts (
    hostname,
    operating_system,
    domain_name,
    criticality,
    last_seen
)
VALUES
(
    'WIN-SEC-001',
    'Windows 11 Enterprise',
    'CORP.LOCAL',
    5,
    NOW()
),
(
    'WIN-USER-002',
    'Windows 10 Enterprise',
    'CORP.LOCAL',
    3,
    NOW()
);

INSERT INTO security_users (
    username,
    account_type
)
VALUES
('SYSTEM', 'SYSTEM'),
('analyst.user', 'STANDARD'),
('admin.user', 'ADMINISTRATOR'),
('service.backup', 'SERVICE');

INSERT INTO security_analysts (
    username,
    role
)
VALUES
('analyst01', 'ANALYST'),
('senior01', 'SENIOR_ANALYST'),
('securityadmin', 'SECURITY_ADMIN'),
('auditor01', 'AUDITOR');

-- ------------------------------------------------------------
-- SAMPLE PROCESS TELEMETRY
-- ------------------------------------------------------------

INSERT INTO monitored_processes (
    host_id,
    pid,
    parent_pid,
    username_id,
    process_name,
    executable_path,
    command_line,
    parent_process_name,
    started_at
)
SELECT
    h.host_id,
    sample.pid,
    sample.parent_pid,
    u.user_id,
    sample.process_name,
    sample.executable_path,
    sample.command_line,
    sample.parent_name,
    NOW()
FROM (
    VALUES
    (
        'WIN-SEC-001',
        100,
        50,
        'SYSTEM',
        'explorer.exe',
        'C:\Windows\explorer.exe',
        'explorer.exe',
        'winlogon.exe'
    ),
    (
        'WIN-SEC-001',
        200,
        150,
        'analyst.user',
        'powershell.exe',
        'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
        'powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAA==',
        'winword.exe'
    ),
    (
        'WIN-SEC-001',
        300,
        100,
        'analyst.user',
        'unknown.exe',
        'C:\Users\Public\unknown.exe',
        'unknown.exe --background',
        'explorer.exe'
    ),
    (
        'WIN-USER-002',
        400,
        100,
        'analyst.user',
        'notepad.exe',
        'C:\Windows\System32\notepad.exe',
        'notepad.exe',
        'explorer.exe'
    )
) AS sample(
    hostname,
    pid,
    parent_pid,
    username,
    process_name,
    executable_path,
    command_line,
    parent_name
)
JOIN security_hosts h
    ON h.hostname = sample.hostname
JOIN security_users u
    ON u.username = sample.username;

-- ------------------------------------------------------------
-- SAMPLE PERSISTENCE TELEMETRY
-- ------------------------------------------------------------

INSERT INTO persistence_records (
    host_id,
    category,
    entry_name,
    location,
    command,
    writable_by_user,
    source
)
SELECT
    h.host_id,
    sample.category::persistence_category,
    sample.entry_name,
    sample.location,
    sample.command,
    sample.writable,
    'WINDOWS_REGISTRY_SCAN'
FROM (
    VALUES
    (
        'WIN-SEC-001',
        'RUN_KEY',
        'Updater',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Run',
        'C:\Users\Public\updater.exe',
        TRUE
    ),
    (
        'WIN-SEC-001',
        'SCHEDULED_TASK',
        'DailyMaintenance',
        '\Microsoft\Windows\DailyMaintenance',
        'maintenance.exe',
        FALSE
    ),
    (
        'WIN-USER-002',
        'RUNONCE_KEY',
        'BrowserUpdater',
        'HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'browser-updater.exe',
        FALSE
    )
) AS sample(
    hostname,
    category,
    entry_name,
    location,
    command,
    writable
)
JOIN security_hosts h
    ON h.hostname = sample.hostname;

-- ------------------------------------------------------------
-- SAMPLE DETECTIONS
-- ------------------------------------------------------------

INSERT INTO detections (
    host_id,
    process_id,
    category,
    severity,
    title,
    description,
    evidence,
    risk_score
)
SELECT
    h.host_id,
    mp.process_id,
    sample.category::detection_category,
    sample.severity::severity_level,
    sample.title,
    sample.description,
    sample.evidence,
    sample.risk_score
FROM (
    VALUES
    (
        'WIN-SEC-001',
        200,
        'ENCODED_POWERSHELL',
        'HIGH',
        'Encoded PowerShell execution',
        'PowerShell used an encoded command argument.',
        'powershell.exe -EncodedCommand [redacted]',
        85::numeric
    ),
    (
        'WIN-SEC-001',
        300,
        'UNUSUAL_EXECUTION',
        'HIGH',
        'User-writable executable',
        'Process executes from a public user directory.',
        'C:\Users\Public\unknown.exe',
        80::numeric
    ),
    (
        'WIN-SEC-001',
        200,
        'OFFICE_CHILD_PROCESS',
        'HIGH',
        'Office child process',
        'Office application launched PowerShell.',
        'winword.exe -> powershell.exe',
        90::numeric
    )
) AS sample(
    hostname,
    pid,
    category,
    severity,
    title,
    description,
    evidence,
    risk_score
)
JOIN security_hosts h
    ON h.hostname = sample.hostname
JOIN monitored_processes mp
    ON mp.host_id = h.host_id
   AND mp.pid = sample.pid;

INSERT INTO detections (
    host_id,
    persistence_id,
    category,
    severity,
    title,
    description,
    evidence,
    risk_score
)
SELECT
    h.host_id,
    pr.persistence_id,
    'PERSISTENCE',
    'HIGH',
    'User-writable startup entry',
    'Startup entry points to a writable directory.',
    pr.command,
    80
FROM security_hosts h
JOIN persistence_records pr
    ON pr.host_id = h.host_id
WHERE h.hostname = 'WIN-SEC-001'
  AND pr.entry_name = 'Updater';

-- ------------------------------------------------------------
-- SAMPLE INDICATORS
-- ------------------------------------------------------------

INSERT INTO detection_indicators (
    detection_id,
    indicator_name,
    indicator_value,
    confidence
)
SELECT
    d.detection_id,
    sample.indicator_name,
    sample.indicator_value,
    sample.confidence
FROM (
    VALUES
    (
        'Encoded PowerShell execution',
        'Encoded argument',
        '-EncodedCommand',
        90::numeric
    ),
    (
        'Encoded PowerShell execution',
        'Suspicious parent',
        'winword.exe',
        85::numeric
    ),
    (
        'User-writable executable',
        'Writable directory',
        'C:\Users\Public',
        95::numeric
    ),
    (
        'User-writable startup entry',
        'Persistence location',
        'HKCU Run',
        90::numeric
    )
) AS sample(
    title,
    indicator_name,
    indicator_value,
    confidence
)
JOIN detections d
    ON d.title = sample.title;

-- ------------------------------------------------------------
-- SAMPLE SECURITY POLICIES
-- ------------------------------------------------------------

INSERT INTO security_policies (
    policy_name,
    minimum_severity,
    required_reviews,
    require_persistence_review,
    block_unresolved_high_risk
)
VALUES
(
    'Enterprise Windows Security Baseline',
    'HIGH',
    2,
    TRUE,
    TRUE
),
(
    'Standard Endpoint Assessment',
    'MEDIUM',
    1,
    TRUE,
    TRUE
);

-- ------------------------------------------------------------
-- SAMPLE REVIEW WORKFLOW
-- ------------------------------------------------------------

INSERT INTO detection_reviews (
    detection_id,
    analyst_id,
    decision,
    comments
)
SELECT
    d.detection_id,
    a.analyst_id,
    'NEEDS_MORE_INFORMATION',
    'Investigate process ancestry and validate execution context.'
FROM detections d
JOIN security_hosts h
    ON h.host_id = d.host_id
JOIN security_analysts a
    ON a.username = 'analyst01'
WHERE h.hostname = 'WIN-SEC-001'
  AND d.title = 'Encoded PowerShell execution';

-- ------------------------------------------------------------
-- RETRIEVAL QUERIES
-- ------------------------------------------------------------

-- All processes observed on monitored endpoints.
SELECT
    h.hostname,
    mp.pid,
    mp.process_name,
    mp.executable_path,
    mp.parent_process_name,
    mp.username_id,
    mp.observed_at
FROM monitored_processes mp
JOIN security_hosts h
    ON h.host_id = mp.host_id
ORDER BY h.hostname, mp.pid;

-- PowerShell processes with encoded command arguments.
SELECT
    h.hostname,
    mp.pid,
    mp.process_name,
    mp.command_line
FROM monitored_processes mp
JOIN security_hosts h
    ON h.host_id = mp.host_id
WHERE lower(mp.process_name) IN (
    'powershell.exe',
    'pwsh.exe'
)
AND mp.command_line ~* '(^|[[:space:]])-(enc|encodedcommand|ec)([[:space:]]|$)';

-- ------------------------------------------------------------
-- VALIDATION QUERIES
-- ------------------------------------------------------------

-- Detect processes with suspicious parent-child relationships.
SELECT
    child.pid,
    child.process_name,
    child.parent_process_name,
    h.hostname
FROM monitored_processes child
JOIN security_hosts h
    ON h.host_id = child.host_id
WHERE lower(child.parent_process_name) IN (
    'winword.exe',
    'excel.exe',
    'outlook.exe',
    'powerpnt.exe'
);

-- Persistence entries located in writable directories.
SELECT
    h.hostname,
    pr.category,
    pr.entry_name,
    pr.command,
    pr.writable_by_user
FROM persistence_records pr
JOIN security_hosts h
    ON h.host_id = pr.host_id
WHERE pr.writable_by_user = TRUE
   OR lower(coalesce(pr.command, '')) LIKE '%\users\public\%'
   OR lower(coalesce(pr.command, '')) LIKE '%\appdata\%';

-- ------------------------------------------------------------
-- AGGREGATION QUERIES
-- ------------------------------------------------------------

-- Severity distribution by endpoint.
SELECT
    h.hostname,
    d.severity,
    COUNT(*) AS total_findings,
    ROUND(AVG(d.risk_score), 2) AS average_risk
FROM detections d
JOIN security_hosts h
    ON h.host_id = d.host_id
GROUP BY h.hostname, d.severity
ORDER BY h.hostname, d.severity;

-- Detection categories and status distribution.
SELECT
    category,
    status,
    COUNT(*) AS total,
    ROUND(AVG(risk_score), 2) AS average_risk
FROM detections
GROUP BY category, status
ORDER BY category, status;

-- ------------------------------------------------------------
-- CTE: HIGH-RISK ENDPOINTS
-- ------------------------------------------------------------

WITH endpoint_risk AS (
    SELECT
        h.host_id,
        h.hostname,
        COUNT(d.detection_id) AS total_detections,
        COUNT(*) FILTER (
            WHERE d.severity IN ('HIGH', 'CRITICAL')
              AND d.status IN ('OPEN', 'INVESTIGATING')
        ) AS unresolved_high_risk,
        MAX(d.risk_score) AS maximum_risk
    FROM security_hosts h
    LEFT JOIN detections d
        ON d.host_id = h.host_id
    GROUP BY h.host_id, h.hostname
)
SELECT *
FROM endpoint_risk
WHERE unresolved_high_risk > 0
ORDER BY maximum_risk DESC NULLS LAST;

-- ------------------------------------------------------------
-- REPORTING: PERSISTENCE EXPOSURE
-- ------------------------------------------------------------

SELECT *
FROM v_persistence_exposure
ORDER BY highest_risk DESC NULLS LAST;

-- ------------------------------------------------------------
-- REPORTING: POWERSHELL ACTIVITY
-- ------------------------------------------------------------

SELECT *
FROM v_powershell_findings
ORDER BY risk_score DESC, first_seen DESC;

-- ------------------------------------------------------------
-- ELIGIBILITY EVALUATION
-- ------------------------------------------------------------

SELECT evaluate_host_policy(
    (SELECT host_id
     FROM security_hosts
     WHERE hostname = 'WIN-SEC-001'),
    (SELECT policy_id
     FROM security_policies
     WHERE policy_name = 'Enterprise Windows Security Baseline')
) AS evaluation_id;

SELECT
    h.hostname,
    sp.policy_name,
    pe.eligible,
    pe.unresolved_findings,
    pe.completed_reviews,
    pe.violations,
    pe.evaluated_at
FROM policy_evaluations pe
JOIN security_hosts h
    ON h.host_id = pe.host_id
JOIN security_policies sp
    ON sp.policy_id = pe.policy_id
ORDER BY pe.evaluated_at DESC;

-- ------------------------------------------------------------
-- WORKFLOW PROCESSING
-- ------------------------------------------------------------

-- Example review:
-- The review operation updates the finding status and records
-- an audit event in the same transaction.

DO $$
DECLARE
    target_detection BIGINT;
    target_analyst BIGINT;
BEGIN
    SELECT detection_id
    INTO target_detection
    FROM detections
    WHERE title = 'Encoded PowerShell execution'
    LIMIT 1;

    SELECT analyst_id
    INTO target_analyst
    FROM security_analysts
    WHERE username = 'senior01';

    IF target_detection IS NULL OR target_analyst IS NULL THEN
        RAISE EXCEPTION 'Sample review references are missing.';
    END IF;

    PERFORM submit_detection_review(
        target_detection,
        target_analyst,
        'CONFIRMED',
        'Suspicious encoded execution requires incident investigation.'
    );
END;
$$;

-- ------------------------------------------------------------
-- AUDIT REPORT
-- ------------------------------------------------------------

SELECT
    audit_id,
    actor,
    action,
    entity_type,
    entity_id,
    details,
    created_at
FROM audit_events
ORDER BY created_at DESC;

-- ------------------------------------------------------------
-- SAFE TRANSACTION EXAMPLE
-- ------------------------------------------------------------

SAVEPOINT before_status_update;

UPDATE detections
SET
    status = 'INVESTIGATING',
    last_seen = NOW(),
    occurrence_count = occurrence_count + 1
WHERE title = 'User-writable executable'
  AND status = 'OPEN';

-- Retain the update if validation succeeds.
RELEASE SAVEPOINT before_status_update;

COMMIT;

-- ------------------------------------------------------------
-- OPERATIONAL SECURITY NOTES
-- ------------------------------------------------------------
--
-- 1. Do not store passwords, access tokens, or complete secrets
--    in command-line evidence.
--
-- 2. Restrict SELECT access to process command lines because
--    arguments can contain confidential information.
--
-- 3. Separate ingestion, analyst, auditor, and administration roles.
--
-- 4. Use parameterized queries in application integrations.
--
-- 5. Configure retention, backups, encryption, and audit exports.
--
-- 6. Detection rules identify suspicious characteristics rather
--    than establishing malicious intent.
--
-- 7. A persistence record is not automatically malicious.
--
-- 8. Production ingestion should use an idempotent event identifier
--    to prevent duplicate telemetry.
--
-- 9. Apply row-level security when endpoints belong to different
--    organizational units.
--
-- 10. Database policy evaluation is not a substitute for Windows
--     endpoint enforcement or centralized access controls.
-- ============================================================
