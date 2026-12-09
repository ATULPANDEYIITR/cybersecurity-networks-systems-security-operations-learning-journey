BEGIN;

CREATE SCHEMA IF NOT EXISTS threat_hunting;

SET search_path TO threat_hunting, public;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Controlled event classification.
CREATE TYPE event_type AS ENUM (
    'PROCESS',
    'AUTHENTICATION',
    'NETWORK',
    'FILE',
    'SERVICE',
    'SCHEDULED_TASK',
    'REMOTE_ACCESS'
);

CREATE TYPE severity AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE finding_status AS ENUM (
    'OPEN',
    'INVESTIGATING',
    'CONFIRMED',
    'FALSE_POSITIVE',
    'CLOSED'
);

CREATE TYPE rule_status AS ENUM (
    'ACTIVE',
    'DISABLED'
);

CREATE TABLE organizations (
    organization_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_name VARCHAR(200) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE hosts (
    host_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL
        REFERENCES organizations(organization_id),
    hostname VARCHAR(255) NOT NULL,
    environment VARCHAR(30) NOT NULL
        CHECK (environment IN ('PRODUCTION', 'TEST', 'DEVELOPMENT')),
    criticality SMALLINT NOT NULL DEFAULT 2
        CHECK (criticality BETWEEN 1 AND 5),
    owner_team VARCHAR(100) NOT NULL,
    last_seen TIMESTAMPTZ,
    UNIQUE (organization_id, hostname)
);

CREATE TABLE users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL
        REFERENCES organizations(organization_id),
    username VARCHAR(150) NOT NULL,
    privilege_level VARCHAR(20) NOT NULL
        CHECK (privilege_level IN ('STANDARD', 'PRIVILEGED', 'SERVICE')),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE (organization_id, username)
);

CREATE TABLE security_events (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL
        REFERENCES organizations(organization_id),
    host_id UUID NOT NULL REFERENCES hosts(host_id),
    user_id UUID REFERENCES users(user_id),
    event_timestamp TIMESTAMPTZ NOT NULL,
    event_category event_type NOT NULL,
    process_name VARCHAR(255),
    parent_process VARCHAR(255),
    command_line TEXT,
    source_ip INET,
    destination_ip INET,
    destination_host VARCHAR(255),
    success BOOLEAN NOT NULL DEFAULT TRUE,
    privileged BOOLEAN NOT NULL DEFAULT FALSE,
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (jsonb_typeof(metadata) = 'object'),
    CHECK (
        command_line IS NULL OR
        length(command_line) <= 16000
    ),
    CHECK (
        process_name IS NULL OR
        length(process_name) <= 255
    )
);

CREATE TABLE detection_rules (
    rule_id VARCHAR(20) PRIMARY KEY,
    rule_name VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    rule_severity severity NOT NULL,
    status rule_status NOT NULL DEFAULT 'ACTIVE',
    configuration JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (jsonb_typeof(configuration) = 'object')
);

CREATE TABLE threat_findings (
    finding_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id VARCHAR(20) NOT NULL
        REFERENCES detection_rules(rule_id),
    organization_id UUID NOT NULL
        REFERENCES organizations(organization_id),
    severity_level severity NOT NULL,
    status finding_status NOT NULL DEFAULT 'OPEN',
    title VARCHAR(255) NOT NULL,
    explanation TEXT NOT NULL,
    confidence NUMERIC(4,3) NOT NULL
        CHECK (confidence BETWEEN 0 AND 1),
    first_observed TIMESTAMPTZ NOT NULL,
    last_observed TIMESTAMPTZ NOT NULL,
    assigned_to UUID REFERENCES users(user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (last_observed >= first_observed)
);

CREATE TABLE finding_events (
    finding_id UUID NOT NULL
        REFERENCES threat_findings(finding_id) ON DELETE CASCADE,
    event_id UUID NOT NULL
        REFERENCES security_events(event_id),
    PRIMARY KEY (finding_id, event_id)
);

CREATE TABLE finding_indicators (
    indicator_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id UUID NOT NULL
        REFERENCES threat_findings(finding_id) ON DELETE CASCADE,
    indicator_type VARCHAR(60) NOT NULL,
    indicator_value TEXT NOT NULL,
    UNIQUE (finding_id, indicator_type, indicator_value)
);

CREATE TABLE investigation_notes (
    note_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id UUID NOT NULL
        REFERENCES threat_findings(finding_id),
    author_id UUID NOT NULL REFERENCES users(user_id),
    note TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE finding_status_history (
    history_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id UUID NOT NULL
        REFERENCES threat_findings(finding_id),
    previous_status finding_status,
    new_status finding_status NOT NULL,
    changed_by UUID REFERENCES users(user_id),
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes support time-based, host-based and rule-based hunting.
CREATE INDEX idx_events_timestamp
    ON security_events(event_timestamp DESC);

CREATE INDEX idx_events_host_time
    ON security_events(host_id, event_timestamp DESC);

CREATE INDEX idx_events_category_time
    ON security_events(event_category, event_timestamp DESC);

CREATE INDEX idx_events_source_ip
    ON security_events(source_ip)
    WHERE source_ip IS NOT NULL;

CREATE INDEX idx_events_process
    ON security_events(lower(process_name))
    WHERE process_name IS NOT NULL;

CREATE INDEX idx_events_metadata
    ON security_events USING GIN(metadata);

CREATE INDEX idx_findings_open
    ON threat_findings(severity_level, created_at DESC)
    WHERE status IN ('OPEN', 'INVESTIGATING');

CREATE INDEX idx_findings_rule
    ON threat_findings(rule_id, first_observed DESC);

CREATE INDEX idx_finding_events_event
    ON finding_events(event_id);

-- Maintain status history.
CREATE OR REPLACE FUNCTION record_finding_status()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        INSERT INTO finding_status_history (
            finding_id,
            previous_status,
            new_status
        )
        VALUES (
            NEW.finding_id,
            OLD.status,
            NEW.status
        );
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_finding_status_history
AFTER UPDATE OF status ON threat_findings
FOR EACH ROW
EXECUTE FUNCTION record_finding_status();

-- Reject events whose organization does not own the referenced host.
CREATE OR REPLACE FUNCTION validate_event_ownership()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    host_organization UUID;
    user_organization UUID;
BEGIN
    SELECT organization_id
    INTO host_organization
    FROM hosts
    WHERE host_id = NEW.host_id;

    IF host_organization IS DISTINCT FROM NEW.organization_id THEN
        RAISE EXCEPTION 'Host organization mismatch';
    END IF;

    IF NEW.user_id IS NOT NULL THEN
        SELECT organization_id
        INTO user_organization
        FROM users
        WHERE user_id = NEW.user_id;

        IF user_organization IS DISTINCT FROM NEW.organization_id THEN
            RAISE EXCEPTION 'User organization mismatch';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_event_ownership
BEFORE INSERT OR UPDATE ON security_events
FOR EACH ROW
EXECUTE FUNCTION validate_event_ownership();

-- A reusable query for identifying suspicious native utilities.
CREATE VIEW suspicious_lotl_events AS
SELECT
    e.event_id,
    o.organization_name,
    h.hostname,
    u.username,
    e.event_timestamp,
    e.process_name,
    e.parent_process,
    e.command_line,
    e.source_ip,
    CASE
        WHEN lower(COALESCE(e.command_line, ''))
            LIKE '%-encodedcommand%' THEN 'ENCODED_COMMAND'
        WHEN lower(COALESCE(e.command_line, ''))
            LIKE '%downloadstring%' THEN 'REMOTE_CONTENT_RETRIEVAL'
        WHEN lower(COALESCE(e.command_line, ''))
            LIKE '%invoke-expression%' THEN 'DYNAMIC_EXECUTION'
        ELSE 'NATIVE_UTILITY'
    END AS indicator
FROM security_events e
JOIN organizations o USING (organization_id)
JOIN hosts h USING (host_id)
LEFT JOIN users u USING (user_id)
WHERE e.event_category = 'PROCESS'
AND lower(COALESCE(e.process_name, '')) IN (
    'powershell.exe',
    'pwsh.exe',
    'certutil.exe',
    'mshta.exe',
    'rundll32.exe',
    'wmic.exe',
    'regsvr32.exe',
    'bitsadmin.exe'
)
AND (
    lower(COALESCE(e.command_line, '')) LIKE '%-encodedcommand%'
    OR lower(COALESCE(e.command_line, '')) LIKE '%downloadstring%'
    OR lower(COALESCE(e.command_line, '')) LIKE '%frombase64string%'
    OR lower(COALESCE(e.command_line, '')) LIKE '%invoke-expression%'
    OR lower(COALESCE(e.command_line, '')) LIKE '%http://%'
    OR lower(COALESCE(e.command_line, '')) LIKE '%https://%'
);

-- Identify authentication failure bursts using a time-window query.
CREATE OR REPLACE FUNCTION detect_authentication_bursts(
    p_organization UUID,
    p_window INTERVAL DEFAULT INTERVAL '10 minutes',
    p_threshold INTEGER DEFAULT 5
)
RETURNS TABLE (
    host_name VARCHAR,
    account_name VARCHAR,
    source_address INET,
    failure_count BIGINT,
    first_failure TIMESTAMPTZ,
    last_failure TIMESTAMPTZ
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    IF p_window <= INTERVAL '0 seconds' OR p_threshold < 2 THEN
        RAISE EXCEPTION 'Invalid detection parameters';
    END IF;

    RETURN QUERY
    SELECT
        h.hostname,
        u.username,
        e.source_ip,
        COUNT(*) AS failures,
        MIN(e.event_timestamp),
        MAX(e.event_timestamp)
    FROM security_events e
    JOIN hosts h USING (host_id)
    JOIN users u USING (user_id)
    WHERE e.organization_id = p_organization
      AND e.event_category = 'AUTHENTICATION'
      AND e.success = FALSE
      AND e.event_timestamp >= NOW() - INTERVAL '24 hours'
    GROUP BY h.hostname, u.username, e.source_ip
    HAVING COUNT(*) >= p_threshold
       AND MAX(e.event_timestamp) - MIN(e.event_timestamp) <= p_window;
END;
$$;

-- Identify rare process execution within an organization.
CREATE OR REPLACE FUNCTION detect_rare_processes(
    p_organization UUID,
    p_maximum_frequency INTEGER DEFAULT 3
)
RETURNS TABLE (
    executable TEXT,
    execution_count BIGINT,
    affected_hosts BIGINT
)
LANGUAGE sql
STABLE
AS $$
    SELECT
        lower(e.process_name),
        COUNT(*),
        COUNT(DISTINCT e.host_id)
    FROM security_events e
    WHERE e.organization_id = p_organization
      AND e.event_category = 'PROCESS'
      AND e.process_name IS NOT NULL
      AND e.event_timestamp >= NOW() - INTERVAL '7 days'
    GROUP BY lower(e.process_name)
    HAVING COUNT(*) <= p_maximum_frequency
    ORDER BY COUNT(*) ASC;
$$;

-- Identify possible lateral movement activity.
CREATE OR REPLACE FUNCTION detect_lateral_movement(
    p_organization UUID
)
RETURNS TABLE (
    event_identifier UUID,
    hostname VARCHAR,
    username VARCHAR,
    executable VARCHAR,
    destination VARCHAR,
    observed_at TIMESTAMPTZ
)
LANGUAGE sql
STABLE
AS $$
    SELECT
        e.event_id,
        h.hostname,
        u.username,
        e.process_name,
        e.destination_host,
        e.event_timestamp
    FROM security_events e
    JOIN hosts h USING (host_id)
    LEFT JOIN users u USING (user_id)
    WHERE e.organization_id = p_organization
      AND e.event_category IN (
          'PROCESS',
          'NETWORK',
          'REMOTE_ACCESS'
      )
      AND (
          lower(COALESCE(e.process_name, '')) IN (
              'psexec.exe',
              'wmic.exe',
              'winrs.exe',
              'ssh',
              'powershell.exe'
          )
          OR lower(COALESCE(e.command_line, ''))
              LIKE '%invoke-command%'
          OR lower(COALESCE(e.command_line, ''))
              LIKE '%enter-pssession%'
      );
$$;

-- Create a finding and associate supporting events atomically.
CREATE OR REPLACE PROCEDURE register_finding(
    p_rule_id VARCHAR,
    p_organization UUID,
    p_severity severity,
    p_title VARCHAR,
    p_explanation TEXT,
    p_confidence NUMERIC,
    p_event_ids UUID[],
    p_indicators JSONB
)
LANGUAGE plpgsql
AS $$
DECLARE
    new_finding UUID;
    first_time TIMESTAMPTZ;
    last_time TIMESTAMPTZ;
    event_count INTEGER;
BEGIN
    IF p_confidence < 0 OR p_confidence > 1 THEN
        RAISE EXCEPTION 'Confidence must be between zero and one';
    END IF;

    IF p_event_ids IS NULL OR cardinality(p_event_ids) = 0 THEN
        RAISE EXCEPTION 'At least one evidence event is required';
    END IF;

    IF jsonb_typeof(p_indicators) <> 'array' THEN
        RAISE EXCEPTION 'Indicators must be a JSON array';
    END IF;

    SELECT
        MIN(event_timestamp),
        MAX(event_timestamp),
        COUNT(*)
    INTO first_time, last_time, event_count
    FROM security_events
    WHERE event_id = ANY(p_event_ids)
      AND organization_id = p_organization;

    IF event_count <> cardinality(p_event_ids) THEN
        RAISE EXCEPTION
            'One or more evidence events are missing or unauthorized';
    END IF;

    INSERT INTO threat_findings (
        rule_id,
        organization_id,
        severity_level,
        title,
        explanation,
        confidence,
        first_observed,
        last_observed
    )
    VALUES (
        p_rule_id,
        p_organization,
        p_severity,
        p_title,
        p_explanation,
        p_confidence,
        first_time,
        last_time
    )
    RETURNING finding_id INTO new_finding;

    INSERT INTO finding_events (finding_id, event_id)
    SELECT new_finding, unnest(p_event_ids);

    INSERT INTO finding_indicators (
        finding_id,
        indicator_type,
        indicator_value
    )
    SELECT
        new_finding,
        'DETECTION_INDICATOR',
        jsonb_array_elements_text(p_indicators);

    RAISE NOTICE 'Created finding %', new_finding;
END;
$$;

-- Seed organization and asset inventory.
INSERT INTO organizations (organization_name)
VALUES ('Enterprise Security Lab')
ON CONFLICT DO NOTHING;

INSERT INTO hosts (
    organization_id,
    hostname,
    environment,
    criticality,
    owner_team
)
SELECT
    organization_id,
    'WS-101',
    'PRODUCTION',
    3,
    'ENDPOINT_SECURITY'
FROM organizations
WHERE organization_name = 'Enterprise Security Lab'
ON CONFLICT DO NOTHING;

INSERT INTO hosts (
    organization_id,
    hostname,
    environment,
    criticality,
    owner_team
)
SELECT
    organization_id,
    'VPN-01',
    'PRODUCTION',
    5,
    'NETWORK_SECURITY'
FROM organizations
WHERE organization_name = 'Enterprise Security Lab'
ON CONFLICT DO NOTHING;

INSERT INTO hosts (
    organization_id,
    hostname,
    environment,
    criticality,
    owner_team
)
SELECT
    organization_id,
    'SRV-01',
    'PRODUCTION',
    5,
    'INFRASTRUCTURE'
FROM organizations
WHERE organization_name = 'Enterprise Security Lab'
ON CONFLICT DO NOTHING;

INSERT INTO users (
    organization_id,
    username,
    privilege_level
)
SELECT organization_id, 'analyst', 'STANDARD'
FROM organizations
WHERE organization_name = 'Enterprise Security Lab'
ON CONFLICT DO NOTHING;

INSERT INTO users (
    organization_id,
    username,
    privilege_level
)
SELECT organization_id, 'administrator', 'PRIVILEGED'
FROM organizations
WHERE organization_name = 'Enterprise Security Lab'
ON CONFLICT DO NOTHING;

-- Register detection rules.
INSERT INTO detection_rules (
    rule_id,
    rule_name,
    description,
    rule_severity
)
VALUES
(
    'TH-001',
    'Living-off-the-land execution',
    'Detect suspicious use of native system utilities.',
    'HIGH'
),
(
    'TH-002',
    'Persistence modification',
    'Identify startup, service and scheduled execution changes.',
    'HIGH'
),
(
    'TH-003',
    'Authentication failure burst',
    'Detect repeated authentication failures.',
    'MEDIUM'
),
(
    'TH-004',
    'Lateral movement',
    'Identify suspicious remote administration patterns.',
    'HIGH'
),
(
    'TH-005',
    'Rare process execution',
    'Identify low-frequency process execution.',
    'MEDIUM'
)
ON CONFLICT (rule_id) DO NOTHING;

-- Insert representative defensive telemetry.
INSERT INTO security_events (
    organization_id,
    host_id,
    user_id,
    event_timestamp,
    event_category,
    process_name,
    parent_process,
    command_line,
    source_ip,
    success,
    privileged
)
SELECT
    o.organization_id,
    h.host_id,
    u.user_id,
    NOW() - INTERVAL '2 minutes',
    'PROCESS',
    'powershell.exe',
    'winword.exe',
    'powershell.exe -EncodedCommand QUJD',
    '192.0.2.10',
    TRUE,
    FALSE
FROM organizations o
JOIN hosts h
    ON h.organization_id = o.organization_id
JOIN users u
    ON u.organization_id = o.organization_id
WHERE o.organization_name = 'Enterprise Security Lab'
  AND h.hostname = 'WS-101'
  AND u.username = 'analyst';

-- Generate repeated failed authentication records.
INSERT INTO security_events (
    organization_id,
    host_id,
    user_id,
    event_timestamp,
    event_category,
    source_ip,
    success
)
SELECT
    o.organization_id,
    h.host_id,
    u.user_id,
    NOW() - make_interval(secs => i * 30),
    'AUTHENTICATION',
    '198.51.100.25',
    FALSE
FROM organizations o
JOIN hosts h
    ON h.organization_id = o.organization_id
JOIN users u
    ON u.organization_id = o.organization_id
CROSS JOIN generate_series(1, 6) AS i
WHERE o.organization_name = 'Enterprise Security Lab'
  AND h.hostname = 'VPN-01'
  AND u.username = 'administrator';

-- Insert a legitimate administrative event for comparison.
INSERT INTO security_events (
    organization_id,
    host_id,
    user_id,
    event_timestamp,
    event_category,
    process_name,
    command_line,
    success,
    privileged,
    metadata
)
SELECT
    o.organization_id,
    h.host_id,
    u.user_id,
    NOW(),
    'PROCESS',
    'powershell.exe',
    'Get-Service',
    TRUE,
    TRUE,
    '{"change_ticket":"CHG-1001","approved":true}'::JSONB
FROM organizations o
JOIN hosts h
    ON h.organization_id = o.organization_id
JOIN users u
    ON u.organization_id = o.organization_id
WHERE o.organization_name = 'Enterprise Security Lab'
  AND h.hostname = 'SRV-01'
  AND u.username = 'administrator';

-- Retrieval: suspicious living-off-the-land activity.
SELECT *
FROM suspicious_lotl_events
ORDER BY event_timestamp DESC;

-- Aggregation: failed authentication by host and source.
SELECT
    h.hostname,
    e.source_ip,
    COUNT(*) AS failed_attempts,
    COUNT(DISTINCT e.user_id) AS targeted_accounts,
    MIN(e.event_timestamp) AS first_seen,
    MAX(e.event_timestamp) AS last_seen
FROM security_events e
JOIN hosts h USING (host_id)
WHERE e.event_category = 'AUTHENTICATION'
  AND e.success = FALSE
GROUP BY h.hostname, e.source_ip
ORDER BY failed_attempts DESC;

-- Evaluation: authentication bursts.
SELECT *
FROM detect_authentication_bursts(
    (
        SELECT organization_id
        FROM organizations
        WHERE organization_name = 'Enterprise Security Lab'
    ),
    INTERVAL '10 minutes',
    5
);

-- Evaluation: rare processes.
SELECT *
FROM detect_rare_processes(
    (
        SELECT organization_id
        FROM organizations
        WHERE organization_name = 'Enterprise Security Lab'
    ),
    3
);

-- Evaluation: possible lateral movement.
SELECT *
FROM detect_lateral_movement(
    (
        SELECT organization_id
        FROM organizations
        WHERE organization_name = 'Enterprise Security Lab'
    )
);

-- Reporting: event volume by category.
SELECT
    event_category,
    COUNT(*) AS event_count,
    COUNT(DISTINCT host_id) AS affected_hosts,
    MAX(event_timestamp) AS most_recent_event
FROM security_events
GROUP BY event_category
ORDER BY event_count DESC;

-- Reporting: finding distribution.
SELECT
    severity_level,
    status,
    COUNT(*) AS finding_count,
    ROUND(AVG(confidence), 3) AS average_confidence
FROM threat_findings
GROUP BY severity_level, status
ORDER BY severity_level DESC;

-- Workflow: update an investigation state.
-- The trigger automatically records the transition.
DO $$
DECLARE
    target_finding UUID;
BEGIN
    SELECT finding_id
    INTO target_finding
    FROM threat_findings
    WHERE status = 'OPEN'
    ORDER BY created_at
    LIMIT 1;

    IF target_finding IS NOT NULL THEN
        UPDATE threat_findings
        SET status = 'INVESTIGATING'
        WHERE finding_id = target_finding;
    END IF;
END;
$$;

-- Data quality: identify events with incomplete process context.
SELECT event_id, host_id, event_timestamp, process_name
FROM security_events
WHERE event_category = 'PROCESS'
  AND (
      process_name IS NULL
      OR parent_process IS NULL
  );

-- Audit trail.
SELECT
    finding_id,
    previous_status,
    new_status,
    changed_at
FROM finding_status_history
ORDER BY changed_at DESC;

-- Invalid sample: a host cannot be assigned to another organization.
-- The following statement is intentionally not executed because the
-- ownership trigger rejects the mismatch.

COMMIT;
