-- ============================================================
-- LINUX SECURITY DETECTION AND MONITORING DATABASE
-- PostgreSQL 15+
--
-- Domain:
--   Process monitoring
--   SSH authentication
--   Privilege escalation
--   Persistence monitoring
--   Detection correlation
--   Investigation and audit workflow
-- ============================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS linux_security;

SET search_path TO linux_security, public;

-- ============================================================
-- 1. ENUMERATIONS
-- ============================================================

CREATE TYPE event_category AS ENUM (
    'PROCESS',
    'SSH',
    'PRIVILEGE',
    'PERSISTENCE'
);

CREATE TYPE severity_level AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE investigation_state AS ENUM (
    'NEW',
    'INVESTIGATING',
    'CONFIRMED',
    'FALSE_POSITIVE',
    'RESOLVED'
);

CREATE TYPE authentication_result AS ENUM (
    'SUCCESS',
    'FAILED'
);

-- ============================================================
-- 2. HOSTS
-- ============================================================

CREATE TABLE monitored_hosts (
    host_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    hostname VARCHAR(255) NOT NULL UNIQUE,

    operating_system VARCHAR(100) NOT NULL DEFAULT 'Linux',

    kernel_version VARCHAR(100),

    environment VARCHAR(30) NOT NULL DEFAULT 'PRODUCTION',

    last_seen TIMESTAMPTZ,

    active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_environment CHECK (
        environment IN (
            'PRODUCTION',
            'STAGING',
            'DEVELOPMENT',
            'TEST'
        )
    )
);

-- ============================================================
-- 3. SECURITY USERS
-- ============================================================

CREATE TABLE monitored_users (
    user_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    username VARCHAR(64) NOT NULL UNIQUE,

    uid INTEGER NOT NULL UNIQUE,

    account_type VARCHAR(20) NOT NULL,

    privileged BOOLEAN NOT NULL DEFAULT FALSE,

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_uid CHECK (uid >= 0),

    CONSTRAINT valid_account_type CHECK (
        account_type IN (
            'SYSTEM',
            'SERVICE',
            'HUMAN',
            'ADMINISTRATOR'
        )
    )
);

-- ============================================================
-- 4. SECURITY EVENTS
-- ============================================================

CREATE TABLE security_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    host_id BIGINT NOT NULL REFERENCES monitored_hosts(host_id),

    user_id BIGINT REFERENCES monitored_users(user_id),

    category event_category NOT NULL,

    severity severity_level NOT NULL DEFAULT 'LOW',

    event_timestamp TIMESTAMPTZ NOT NULL,

    source VARCHAR(100) NOT NULL,

    description TEXT NOT NULL,

    source_ip INET,

    process_id INTEGER,

    attributes JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT positive_process_id CHECK (
        process_id IS NULL OR process_id > 0
    ),

    CONSTRAINT nonempty_description CHECK (
        LENGTH(TRIM(description)) > 0
    ),

    CONSTRAINT attributes_object CHECK (
        jsonb_typeof(attributes) = 'object'
    )
);

CREATE INDEX idx_security_events_timestamp
    ON security_events(event_timestamp DESC);

CREATE INDEX idx_security_events_host_category
    ON security_events(host_id, category, event_timestamp DESC);

CREATE INDEX idx_security_events_severity
    ON security_events(severity, event_timestamp DESC);

CREATE INDEX idx_security_events_source_ip
    ON security_events(source_ip)
    WHERE source_ip IS NOT NULL;

CREATE INDEX idx_security_events_attributes
    ON security_events USING GIN(attributes);

-- ============================================================
-- 5. PROCESS INVENTORY
-- ============================================================

CREATE TABLE process_inventory (
    process_record_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    host_id BIGINT NOT NULL REFERENCES monitored_hosts(host_id),

    process_id INTEGER NOT NULL,

    parent_process_id INTEGER,

    process_name VARCHAR(255) NOT NULL,

    executable_path TEXT,

    command_line TEXT,

    real_uid INTEGER,

    effective_uid INTEGER,

    executable_deleted BOOLEAN NOT NULL DEFAULT FALSE,

    writable_location BOOLEAN NOT NULL DEFAULT FALSE,

    observation_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_pid CHECK (process_id > 0),

    CONSTRAINT valid_parent_pid CHECK (
        parent_process_id IS NULL OR parent_process_id > 0
    ),

    CONSTRAINT valid_process_uids CHECK (
        (real_uid IS NULL OR real_uid >= 0)
        AND
        (effective_uid IS NULL OR effective_uid >= 0)
    )
);

CREATE INDEX idx_process_inventory_host_pid
    ON process_inventory(host_id, process_id, observation_time DESC);

CREATE INDEX idx_process_inventory_name
    ON process_inventory(process_name);

-- ============================================================
-- 6. SSH AUTHENTICATION RECORDS
-- ============================================================

CREATE TABLE ssh_authentication (
    authentication_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    host_id BIGINT NOT NULL REFERENCES monitored_hosts(host_id),

    user_id BIGINT REFERENCES monitored_users(user_id),

    attempted_username VARCHAR(64) NOT NULL,

    source_ip INET NOT NULL,

    authentication_method VARCHAR(50),

    result authentication_result NOT NULL,

    event_timestamp TIMESTAMPTZ NOT NULL,

    source_port INTEGER,

    CONSTRAINT valid_source_port CHECK (
        source_port IS NULL OR source_port BETWEEN 1 AND 65535
    )
);

CREATE INDEX idx_ssh_source_time
    ON ssh_authentication(source_ip, event_timestamp DESC);

CREATE INDEX idx_ssh_user_time
    ON ssh_authentication(attempted_username, event_timestamp DESC);

CREATE INDEX idx_ssh_failed_time
    ON ssh_authentication(event_timestamp DESC)
    WHERE result = 'FAILED';

-- ============================================================
-- 7. PRIVILEGE EVENTS
-- ============================================================

CREATE TABLE privilege_events (
    privilege_event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    security_event_id BIGINT NOT NULL UNIQUE
        REFERENCES security_events(event_id),

    actor_uid INTEGER NOT NULL,

    original_uid INTEGER,

    effective_uid INTEGER,

    operation VARCHAR(100) NOT NULL,

    target_path TEXT,

    privilege_change BOOLEAN NOT NULL DEFAULT FALSE,

    event_timestamp TIMESTAMPTZ NOT NULL,

    CONSTRAINT valid_privilege_uids CHECK (
        actor_uid >= 0
        AND (original_uid IS NULL OR original_uid >= 0)
        AND (effective_uid IS NULL OR effective_uid >= 0)
    )
);

-- ============================================================
-- 8. PERSISTENCE MONITORING
-- ============================================================

CREATE TABLE persistence_changes (
    persistence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    host_id BIGINT NOT NULL REFERENCES monitored_hosts(host_id),

    security_event_id BIGINT REFERENCES security_events(event_id),

    file_path TEXT NOT NULL,

    mechanism VARCHAR(40) NOT NULL,

    file_owner_uid INTEGER,

    file_hash VARCHAR(128),

    previous_hash VARCHAR(128),

    modified BOOLEAN NOT NULL DEFAULT TRUE,

    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_persistence_mechanism CHECK (
        mechanism IN (
            'SYSTEMD',
            'CRON',
            'RC_LOCAL',
            'INIT',
            'SSH_AUTHORIZED_KEYS',
            'SHELL_PROFILE',
            'OTHER'
        )
    ),

    CONSTRAINT valid_file_owner CHECK (
        file_owner_uid IS NULL OR file_owner_uid >= 0
    )
);

CREATE INDEX idx_persistence_host_time
    ON persistence_changes(host_id, detected_at DESC);

CREATE INDEX idx_persistence_path
    ON persistence_changes(file_path);

-- ============================================================
-- 9. DETECTION RULES
-- ============================================================

CREATE TABLE detection_rules (
    rule_id VARCHAR(30) PRIMARY KEY,

    category event_category NOT NULL,

    rule_name VARCHAR(150) NOT NULL,

    description TEXT NOT NULL,

    severity severity_level NOT NULL,

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    configuration JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT rule_configuration_object CHECK (
        jsonb_typeof(configuration) = 'object'
    )
);

INSERT INTO detection_rules (
    rule_id,
    category,
    rule_name,
    description,
    severity,
    configuration
)
VALUES
(
    'PROC-001',
    'PROCESS',
    'Suspicious Process Execution',
    'Detects suspicious process identities and command patterns.',
    'HIGH',
    '{"names":["xmrig","kinsing","kdevtmpfsi","cryptominer"]}'
),
(
    'PROC-002',
    'PROCESS',
    'Writable Directory Execution',
    'Detects execution from temporary or writable locations.',
    'MEDIUM',
    '{"directories":["/tmp","/dev/shm"]}'
),
(
    'PROC-003',
    'PROCESS',
    'Deleted Executable',
    'Detects processes executing deleted binaries.',
    'HIGH',
    '{}'
),
(
    'SSH-001',
    'SSH',
    'SSH Authentication Failure Burst',
    'Detects repeated failed SSH authentication.',
    'HIGH',
    '{"threshold":5,"window_seconds":600}'
),
(
    'SSH-002',
    'SSH',
    'Repeated Successful SSH Authentication',
    'Detects repeated successful sessions.',
    'MEDIUM',
    '{"threshold":3,"window_seconds":600}'
),
(
    'PRIV-001',
    'PRIVILEGE',
    'Suspicious Privilege Modification',
    'Detects suspicious privilege operations.',
    'CRITICAL',
    '{"sensitive_operations":["chmod u+s","chmod 4755","setcap"]}'
),
(
    'PERSIST-001',
    'PERSISTENCE',
    'Persistence Configuration Change',
    'Detects modifications to startup configuration.',
    'HIGH',
    '{}'
)
ON CONFLICT (rule_id) DO NOTHING;

-- ============================================================
-- 10. SECURITY DETECTIONS
-- ============================================================

CREATE TABLE detections (
    detection_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    rule_id VARCHAR(30) NOT NULL
        REFERENCES detection_rules(rule_id),

    host_id BIGINT NOT NULL REFERENCES monitored_hosts(host_id),

    primary_event_id BIGINT REFERENCES security_events(event_id),

    severity severity_level NOT NULL,

    title VARCHAR(200) NOT NULL,

    description TEXT NOT NULL,

    evidence JSONB NOT NULL DEFAULT '[]'::JSONB,

    state investigation_state NOT NULL DEFAULT 'NEW',

    first_detected TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    last_detected TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    occurrence_count INTEGER NOT NULL DEFAULT 1,

    CONSTRAINT positive_occurrences CHECK (
        occurrence_count >= 1
    ),

    CONSTRAINT valid_evidence_array CHECK (
        jsonb_typeof(evidence) = 'array'
    ),

    CONSTRAINT valid_detection_time CHECK (
        last_detected >= first_detected
    )
);

CREATE INDEX idx_detections_host_state
    ON detections(host_id, state, severity);

CREATE INDEX idx_detections_recent
    ON detections(first_detected DESC);

-- ============================================================
-- 11. DETECTION EVENT CORRELATION
-- ============================================================

CREATE TABLE detection_event_links (
    detection_id BIGINT NOT NULL
        REFERENCES detections(detection_id) ON DELETE CASCADE,

    event_id BIGINT NOT NULL
        REFERENCES security_events(event_id) ON DELETE CASCADE,

    PRIMARY KEY (detection_id, event_id)
);

-- ============================================================
-- 12. INVESTIGATION AUDIT
-- ============================================================

CREATE TABLE investigation_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    detection_id BIGINT NOT NULL
        REFERENCES detections(detection_id),

    previous_state investigation_state,

    new_state investigation_state NOT NULL,

    actor VARCHAR(64) NOT NULL,

    comment TEXT,

    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- 13. BRUTE-FORCE DETECTION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION detect_ssh_bruteforce(
    p_host_id BIGINT,
    p_threshold INTEGER DEFAULT 5,
    p_window_seconds INTEGER DEFAULT 600
)
RETURNS TABLE (
    source_address INET,
    failed_attempts BIGINT,
    first_attempt TIMESTAMPTZ,
    last_attempt TIMESTAMPTZ
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN

    IF p_threshold < 1 OR p_window_seconds <= 0 THEN
        RAISE EXCEPTION 'Invalid SSH detection parameters';
    END IF;

    RETURN QUERY

    SELECT
        ssh.source_ip,
        COUNT(*) AS failed_attempts,
        MIN(ssh.event_timestamp),
        MAX(ssh.event_timestamp)

    FROM ssh_authentication ssh

    WHERE ssh.host_id = p_host_id

      AND ssh.result = 'FAILED'

      AND ssh.event_timestamp >=
          NOW() - make_interval(secs => p_window_seconds)

    GROUP BY ssh.source_ip

    HAVING COUNT(*) >= p_threshold;

END;
$$;

-- ============================================================
-- 14. PROCESS DETECTION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION detect_suspicious_processes(
    p_host_id BIGINT
)
RETURNS TABLE (
    detected_pid INTEGER,
    detected_name VARCHAR,
    detected_executable TEXT,
    reason TEXT
)
LANGUAGE sql
STABLE
AS $$
    SELECT
        p.process_id,
        p.process_name,
        p.executable_path,

        CASE

            WHEN LOWER(p.process_name) IN (
                'xmrig',
                'kinsing',
                'kdevtmpfsi',
                'cryptominer'
            )
            THEN 'Known suspicious process name'

            WHEN p.writable_location
            THEN 'Execution from writable location'

            WHEN p.executable_deleted
            THEN 'Deleted executable still running'

            ELSE 'Suspicious command pattern'

        END AS reason

    FROM process_inventory p

    WHERE p.host_id = p_host_id

      AND (
          LOWER(p.process_name) IN (
              'xmrig',
              'kinsing',
              'kdevtmpfsi',
              'cryptominer'
          )

          OR p.writable_location = TRUE

          OR p.executable_deleted = TRUE

          OR p.command_line ~* 'curl[[:space:]].*[|][[:space:]]*(sh|bash)'

          OR p.command_line ~* 'wget[[:space:]].*[|][[:space:]]*(sh|bash)'
      );
$$;

-- ============================================================
-- 15. PRIVILEGE ESCALATION VIEW
-- ============================================================

CREATE OR REPLACE VIEW privilege_escalation_candidates AS

SELECT
    pe.privilege_event_id,
    se.host_id,
    pe.actor_uid,
    pe.original_uid,
    pe.effective_uid,
    pe.operation,
    pe.target_path,
    pe.event_timestamp,

    CASE

        WHEN pe.original_uid <> 0
         AND pe.effective_uid = 0
        THEN 'UNEXPECTED_ROOT_TRANSITION'

        WHEN pe.operation ILIKE '%chmod%'
        THEN 'PERMISSION_MODIFICATION'

        WHEN pe.operation ILIKE '%setcap%'
        THEN 'CAPABILITY_MODIFICATION'

        ELSE 'PRIVILEGE_ACTIVITY'

    END AS detection_reason

FROM privilege_events pe

JOIN security_events se
    ON se.event_id = pe.security_event_id;

-- ============================================================
-- 16. PERSISTENCE DETECTION VIEW
-- ============================================================

CREATE OR REPLACE VIEW monitored_persistence_changes AS

SELECT
    pc.persistence_id,
    h.hostname,
    pc.file_path,
    pc.mechanism,
    pc.file_owner_uid,
    pc.file_hash,
    pc.previous_hash,
    pc.detected_at,

    CASE
        WHEN pc.file_owner_uid <> 0
        THEN 'UNEXPECTED_FILE_OWNER'

        WHEN pc.file_hash IS DISTINCT FROM pc.previous_hash
        THEN 'FILE_CONTENT_CHANGED'

        ELSE 'PERSISTENCE_CHANGE'
    END AS detection_reason

FROM persistence_changes pc

JOIN monitored_hosts h
    ON h.host_id = pc.host_id

WHERE pc.modified = TRUE;

-- ============================================================
-- 17. SECURITY REPORTING VIEW
-- ============================================================

CREATE OR REPLACE VIEW security_detection_summary AS

SELECT
    h.hostname,
    d.rule_id,
    d.title,
    d.severity,
    d.state,
    COUNT(*) AS detection_records,
    SUM(d.occurrence_count) AS total_occurrences,
    MAX(d.last_detected) AS last_detected

FROM detections d

JOIN monitored_hosts h
    ON h.host_id = d.host_id

GROUP BY
    h.hostname,
    d.rule_id,
    d.title,
    d.severity,
    d.state;

-- ============================================================
-- 18. INVESTIGATION STATE TRANSITION TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION audit_detection_state_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN

    IF NEW.state IS DISTINCT FROM OLD.state THEN

        INSERT INTO investigation_audit (
            detection_id,
            previous_state,
            new_state,
            actor,
            comment
        )
        VALUES (
            NEW.detection_id,
            OLD.state,
            NEW.state,
            COALESCE(
                NULLIF(current_setting('app.security_actor', TRUE), ''),
                CURRENT_USER
            ),
            'Automatic state transition audit'
        );

    END IF;

    RETURN NEW;

END;
$$;

CREATE TRIGGER trg_detection_state_audit

AFTER UPDATE OF state
ON detections

FOR EACH ROW

EXECUTE FUNCTION audit_detection_state_change();

-- ============================================================
-- 19. DETECTION STATE VALIDATION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_detection_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN

    IF NEW.state = OLD.state THEN
        RETURN NEW;
    END IF;

    IF OLD.state = 'NEW'
       AND NEW.state = 'INVESTIGATING'
    THEN
        RETURN NEW;
    END IF;

    IF OLD.state = 'INVESTIGATING'
       AND NEW.state IN (
           'CONFIRMED',
           'FALSE_POSITIVE',
           'RESOLVED'
       )
    THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION
        'Invalid detection transition: % -> %',
        OLD.state,
        NEW.state;

END;
$$;

CREATE TRIGGER trg_detection_transition_validation

BEFORE UPDATE OF state
ON detections

FOR EACH ROW

EXECUTE FUNCTION validate_detection_transition();

-- ============================================================
-- 20. MERGEABLE DETECTION OCCURRENCE FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION register_detection(
    p_rule_id VARCHAR,
    p_host_id BIGINT,
    p_event_id BIGINT,
    p_title VARCHAR,
    p_description TEXT,
    p_severity severity_level,
    p_evidence JSONB
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_detection_id BIGINT;
BEGIN

    IF NOT EXISTS (
        SELECT 1
        FROM detection_rules
        WHERE rule_id = p_rule_id
          AND enabled = TRUE
    ) THEN
        RAISE EXCEPTION 'Unknown or disabled detection rule';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM monitored_hosts
        WHERE host_id = p_host_id
          AND active = TRUE
    ) THEN
        RAISE EXCEPTION 'Host is unavailable';
    END IF;

    IF p_evidence IS NULL
       OR jsonb_typeof(p_evidence) <> 'array'
    THEN
        RAISE EXCEPTION 'Evidence must be a JSON array';
    END IF;

    INSERT INTO detections (
        rule_id,
        host_id,
        primary_event_id,
        title,
        description,
        severity,
        evidence
    )
    VALUES (
        p_rule_id,
        p_host_id,
        p_event_id,
        p_title,
        p_description,
        p_severity,
        p_evidence
    )
    RETURNING detection_id INTO v_detection_id;

    IF p_event_id IS NOT NULL THEN

        INSERT INTO detection_event_links (
            detection_id,
            event_id
        )
        VALUES (
            v_detection_id,
            p_event_id
        );

    END IF;

    RETURN v_detection_id;

END;
$$;

-- ============================================================
-- 21. INVESTIGATION PROCEDURE
-- ============================================================

CREATE OR REPLACE PROCEDURE transition_detection(
    p_detection_id BIGINT,
    p_new_state investigation_state,
    p_actor VARCHAR,
    p_comment TEXT DEFAULT NULL
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_current investigation_state;
BEGIN

    IF p_actor IS NULL OR LENGTH(TRIM(p_actor)) = 0 THEN
        RAISE EXCEPTION 'Investigation actor is required';
    END IF;

    PERFORM set_config('app.security_actor', p_actor, TRUE);

    SELECT state
    INTO v_current
    FROM detections
    WHERE detection_id = p_detection_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Detection not found';
    END IF;

    UPDATE detections
    SET state = p_new_state
    WHERE detection_id = p_detection_id;

    INSERT INTO investigation_audit (
        detection_id,
        previous_state,
        new_state,
        actor,
        comment
    )
    VALUES (
        p_detection_id,
        v_current,
        p_new_state,
        p_actor,
        p_comment
    );

END;
$$;

-- ============================================================
-- 22. SAMPLE DATA
-- ============================================================

INSERT INTO monitored_hosts (
    hostname,
    operating_system,
    kernel_version,
    environment,
    last_seen
)
VALUES
(
    'linux-prod-01',
    'Ubuntu Linux',
    '6.8.0',
    'PRODUCTION',
    NOW()
),
(
    'linux-stage-01',
    'Debian Linux',
    '6.1.0',
    'STAGING',
    NOW()
);

INSERT INTO monitored_users (
    username,
    uid,
    account_type,
    privileged
)
VALUES
('root', 0, 'ADMINISTRATOR', TRUE),
('admin', 1001, 'ADMINISTRATOR', TRUE),
('developer', 1002, 'HUMAN', FALSE),
('www-data', 33, 'SERVICE', FALSE),
('backup', 1003, 'SERVICE', FALSE);

INSERT INTO security_events (
    host_id,
    user_id,
    category,
    severity,
    event_timestamp,
    source,
    description,
    source_ip,
    process_id,
    attributes
)
VALUES
(
    1,
    1,
    'PROCESS',
    'HIGH',
    NOW(),
    'proc-monitor',
    'Suspicious process detected',
    NULL,
    4100,
    '{"name":"xmrig","command":"/tmp/xmrig --config config.json"}'
),
(
    1,
    3,
    'PRIVILEGE',
    'CRITICAL',
    NOW(),
    'audit',
    'Unexpected privilege transition',
    NULL,
    4200,
    '{"command":"chmod u+s /usr/local/bin/application","original_uid":1002,"effective_uid":0}'
),
(
    1,
    2,
    'SSH',
    'HIGH',
    NOW(),
    'sshd',
    'Multiple failed SSH authentication attempts',
    '203.0.113.45',
    NULL,
    '{"result":"failed"}'
),
(
    1,
    1,
    'PERSISTENCE',
    'HIGH',
    NOW(),
    'file-monitor',
    'Scheduled task configuration changed',
    NULL,
    NULL,
    '{"file_path":"/etc/cron.d/unknown-job","modified":true}'
),
(
    2,
    4,
    'PROCESS',
    'LOW',
    NOW(),
    'proc-monitor',
    'Normal service process',
    NULL,
    5000,
    '{"name":"nginx","command":"/usr/sbin/nginx"}'
);

INSERT INTO process_inventory (
    host_id,
    process_id,
    parent_process_id,
    process_name,
    executable_path,
    command_line,
    real_uid,
    effective_uid,
    executable_deleted,
    writable_location
)
VALUES
(
    1,
    4100,
    1,
    'xmrig',
    '/tmp/xmrig',
    '/tmp/xmrig --config config.json',
    1002,
    1002,
    FALSE,
    TRUE
),
(
    1,
    4200,
    1,
    'application',
    '/usr/local/bin/application',
    '/usr/local/bin/application',
    1002,
    0,
    FALSE,
    FALSE
),
(
    2,
    5000,
    1,
    'nginx',
    '/usr/sbin/nginx',
    '/usr/sbin/nginx',
    33,
    33,
    FALSE,
    FALSE
);

-- Seven failed SSH attempts from one address.

INSERT INTO ssh_authentication (
    host_id,
    user_id,
    attempted_username,
    source_ip,
    authentication_method,
    result,
    event_timestamp
)
SELECT
    1,
    2,
    'admin',
    '203.0.113.45',
    'password',
    'FAILED',
    NOW() - make_interval(mins => sequence_number)
FROM generate_series(0, 6) AS sequence_number;

-- A successful login from a separate source.

INSERT INTO ssh_authentication (
    host_id,
    user_id,
    attempted_username,
    source_ip,
    authentication_method,
    result,
    event_timestamp
)
VALUES (
    1,
    2,
    'admin',
    '198.51.100.20',
    'publickey',
    'SUCCESS',
    NOW()
);

INSERT INTO privilege_events (
    security_event_id,
    actor_uid,
    original_uid,
    effective_uid,
    operation,
    target_path,
    privilege_change,
    event_timestamp
)
VALUES (
    2,
    1002,
    1002,
    0,
    'chmod u+s',
    '/usr/local/bin/application',
    TRUE,
    NOW()
);

INSERT INTO persistence_changes (
    host_id,
    security_event_id,
    file_path,
    mechanism,
    file_owner_uid,
    file_hash,
    previous_hash,
    modified
)
VALUES
(
    1,
    4,
    '/etc/cron.d/unknown-job',
    'CRON',
    1002,
    'newhash123',
    'oldhash456',
    TRUE
),
(
    1,
    NULL,
    '/etc/systemd/system/example.service',
    'SYSTEMD',
    0,
    'servicehash123',
    'servicehash123',
    FALSE
);

-- ============================================================
-- 23. SAMPLE DETECTIONS
-- ============================================================

SELECT register_detection(
    'PROC-001',
    1,
    1,
    'Suspicious process execution',
    'Known suspicious process executing from temporary storage.',
    'HIGH',
    '["Process name: xmrig","Executable: /tmp/xmrig"]'::JSONB
);

SELECT register_detection(
    'SSH-001',
    1,
    3,
    'Possible SSH brute-force activity',
    'Repeated failed authentication from one source address.',
    'HIGH',
    '["Source: 203.0.113.45","Failed attempts: 7"]'::JSONB
);

SELECT register_detection(
    'PRIV-001',
    1,
    2,
    'Suspicious privilege modification',
    'A non-root user acquired effective root privileges.',
    'CRITICAL',
    '["Original UID: 1002","Effective UID: 0"]'::JSONB
);

SELECT register_detection(
    'PERSIST-001',
    1,
    4,
    'Persistence configuration modification',
    'Unexpected modification to scheduled task configuration.',
    'HIGH',
    '["File: /etc/cron.d/unknown-job","Owner UID: 1002"]'::JSONB
);

-- ============================================================
-- 24. QUERY: SSH BRUTE-FORCE EVALUATION
-- ============================================================

SELECT *
FROM detect_ssh_bruteforce(
    1,
    5,
    600
);

-- ============================================================
-- 25. QUERY: SUSPICIOUS PROCESS INVENTORY
-- ============================================================

SELECT *
FROM detect_suspicious_processes(1);

-- ============================================================
-- 26. QUERY: PRIVILEGE ESCALATION CANDIDATES
-- ============================================================

SELECT *
FROM privilege_escalation_candidates
ORDER BY event_timestamp DESC;

-- ============================================================
-- 27. QUERY: PERSISTENCE CHANGES
-- ============================================================

SELECT *
FROM monitored_persistence_changes
ORDER BY detected_at DESC;

-- ============================================================
-- 28. QUERY: SECURITY EVENT AGGREGATION
-- ============================================================

SELECT
    h.hostname,
    se.category,
    se.severity,
    COUNT(*) AS event_count,
    MAX(se.event_timestamp) AS most_recent_event

FROM security_events se

JOIN monitored_hosts h
    ON h.host_id = se.host_id

GROUP BY
    h.hostname,
    se.category,
    se.severity

ORDER BY
    h.hostname,
    event_count DESC;

-- ============================================================
-- 29. QUERY: DETECTION SUMMARY
-- ============================================================

SELECT *
FROM security_detection_summary
ORDER BY last_detected DESC;

-- ============================================================
-- 30. QUERY: UNRESOLVED CRITICAL DETECTIONS
-- ============================================================

SELECT
    d.detection_id,
    h.hostname,
    d.rule_id,
    d.title,
    d.severity,
    d.state,
    d.first_detected

FROM detections d

JOIN monitored_hosts h
    ON h.host_id = d.host_id

WHERE d.severity = 'CRITICAL'

AND d.state IN ('NEW', 'INVESTIGATING')

ORDER BY d.first_detected DESC;

-- ============================================================
-- 31. QUERY: CORRELATED SECURITY EVENTS
-- ============================================================

SELECT
    d.detection_id,
    d.title,
    d.rule_id,
    se.event_id,
    se.category,
    se.description,
    se.event_timestamp

FROM detections d

JOIN detection_event_links link
    ON link.detection_id = d.detection_id

JOIN security_events se
    ON se.event_id = link.event_id

ORDER BY d.detection_id, se.event_timestamp;

-- ============================================================
-- 32. QUERY: TEMPORAL SSH CORRELATION USING CTE
-- ============================================================

WITH recent_failures AS (

    SELECT
        host_id,
        source_ip,
        attempted_username,
        COUNT(*) AS failures,
        MIN(event_timestamp) AS first_attempt,
        MAX(event_timestamp) AS last_attempt

    FROM ssh_authentication

    WHERE result = 'FAILED'

      AND event_timestamp >= NOW() - INTERVAL '10 minutes'

    GROUP BY
        host_id,
        source_ip,
        attempted_username
)

SELECT
    h.hostname,
    rf.source_ip,
    rf.attempted_username,
    rf.failures,
    rf.first_attempt,
    rf.last_attempt

FROM recent_failures rf

JOIN monitored_hosts h
    ON h.host_id = rf.host_id

WHERE rf.failures >= 5

ORDER BY rf.failures DESC;

-- ============================================================
-- 33. QUERY: PRIVILEGE MODIFICATION ANALYSIS
-- ============================================================

SELECT
    h.hostname,
    u.username,
    pe.actor_uid,
    pe.original_uid,
    pe.effective_uid,
    pe.operation,
    pe.target_path,

    CASE
        WHEN pe.original_uid <> 0
         AND pe.effective_uid = 0
        THEN TRUE
        ELSE FALSE
    END AS unexpected_root_transition

FROM privilege_events pe

JOIN security_events se
    ON se.event_id = pe.security_event_id

JOIN monitored_hosts h
    ON h.host_id = se.host_id

LEFT JOIN monitored_users u
    ON u.uid = pe.actor_uid

ORDER BY pe.event_timestamp DESC;

-- ============================================================
-- 34. QUERY: PROCESS UID MISMATCH
-- ============================================================

SELECT
    h.hostname,
    p.process_id,
    p.process_name,
    p.real_uid,
    p.effective_uid,
    p.executable_path

FROM process_inventory p

JOIN monitored_hosts h
    ON h.host_id = p.host_id

WHERE p.real_uid IS DISTINCT FROM p.effective_uid;

-- ============================================================
-- 35. TRANSACTIONAL INVESTIGATION
-- ============================================================

BEGIN;

SELECT set_config(
    'app.security_actor',
    'security_analyst',
    TRUE
);

CALL transition_detection(
    3,
    'INVESTIGATING',
    'security_analyst',
    'Investigating unexpected root privilege transition'
);

COMMIT;

-- ============================================================
-- 36. INVESTIGATION AUDIT REPORT
-- ============================================================

SELECT
    a.audit_id,
    d.detection_id,
    d.title,
    a.previous_state,
    a.new_state,
    a.actor,
    a.comment,
    a.changed_at

FROM investigation_audit a

JOIN detections d
    ON d.detection_id = a.detection_id

ORDER BY a.changed_at DESC;

-- ============================================================
-- 37. VALIDATION EXAMPLE: INVALID PROCESS IDENTIFIER
-- ============================================================

DO $$
BEGIN

    BEGIN

        INSERT INTO process_inventory (
            host_id,
            process_id,
            process_name
        )
        VALUES (
            1,
            -100,
            'invalid-process'
        );

    EXCEPTION
        WHEN check_violation THEN
            RAISE NOTICE
                'Expected validation: negative process ID rejected';
    END;

END;
$$;

-- ============================================================
-- 38. VALIDATION EXAMPLE: INVALID STATE TRANSITION
-- ============================================================

DO $$
BEGIN

    BEGIN

        UPDATE detections
        SET state = 'RESOLVED'
        WHERE detection_id = 1;

    EXCEPTION
        WHEN raise_exception THEN
            RAISE NOTICE
                'Expected validation: invalid state transition rejected';
    END;

END;
$$;

-- ============================================================
-- 39. RETENTION REPORT
-- ============================================================

SELECT
    DATE_TRUNC('day', event_timestamp) AS event_day,
    category,
    COUNT(*) AS total_events

FROM security_events

WHERE event_timestamp >= NOW() - INTERVAL '30 days'

GROUP BY
    DATE_TRUNC('day', event_timestamp),
    category

ORDER BY event_day DESC, category;

COMMIT;

-- ============================================================
-- DATABASE IMPLEMENTATION NOTES
--
-- 1. Event records are immutable historical observations.
-- 2. Detection records represent rule evaluation results.
-- 3. Investigation state changes have an audit trail.
-- 4. SSH correlation operates on time-windowed records.
-- 5. Process inventory stores observed process attributes.
-- 6. Persistence records track monitored startup changes.
-- 7. JSONB supports flexible security-event attributes.
-- 8. INET validates and indexes network addresses.
-- 9. Database roles and grants must be configured separately.
-- 10. Production ingestion should use parameterized queries.
-- ============================================================
