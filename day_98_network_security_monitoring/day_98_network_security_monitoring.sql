-- ============================================================
-- NETWORK SECURITY MONITORING DATABASE
-- PostgreSQL 15+
--
-- Domains:
-- Connections, DNS, HTTP, TLS metadata, file observations,
-- protocol behavior, threat indicators, and security alerts.
--
-- Execute:
--   psql -U postgres -d network_monitor -f network_monitor.sql
--
-- The script recreates its dedicated schema.
-- ============================================================

BEGIN;

DROP SCHEMA IF EXISTS network_monitor CASCADE;

CREATE SCHEMA network_monitor;

SET search_path TO network_monitor, public;

-- ============================================================
-- ENUMERATED DOMAIN TYPES
-- ============================================================

CREATE TYPE event_type AS ENUM (
    'CONNECTION',
    'DNS',
    'HTTP',
    'TLS',
    'FILE',
    'PROTOCOL'
);

CREATE TYPE network_protocol AS ENUM (
    'TCP',
    'UDP',
    'ICMP'
);

CREATE TYPE severity AS ENUM (
    'INFO',
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE alert_status AS ENUM (
    'OPEN',
    'INVESTIGATING',
    'RESOLVED',
    'FALSE_POSITIVE'
);

-- ============================================================
-- SENSOR INVENTORY
-- ============================================================

CREATE TABLE sensors (
    sensor_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sensor_name VARCHAR(100) NOT NULL UNIQUE,
    location VARCHAR(150) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- NETWORK ASSETS
-- ============================================================

CREATE TABLE network_assets (
    asset_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hostname VARCHAR(150) NOT NULL UNIQUE,
    ip_address INET NOT NULL,
    asset_type VARCHAR(40) NOT NULL,
    environment VARCHAR(30) NOT NULL DEFAULT 'PRODUCTION',
    criticality SMALLINT NOT NULL DEFAULT 3
        CHECK (criticality BETWEEN 1 AND 5),
    owner_team VARCHAR(100) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_assets_ip
ON network_assets(ip_address);

-- ============================================================
-- THREAT INTELLIGENCE
-- ============================================================

CREATE TABLE threat_indicators (
    indicator_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    indicator_type VARCHAR(20) NOT NULL
        CHECK (
            indicator_type IN ('IP', 'DOMAIN', 'SHA256')
        ),
    indicator_value VARCHAR(253) NOT NULL,
    severity severity NOT NULL DEFAULT 'HIGH',
    source_name VARCHAR(100) NOT NULL,
    confidence NUMERIC(5,2) NOT NULL
        CHECK (confidence BETWEEN 0 AND 100),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    UNIQUE (indicator_type, indicator_value),
    CHECK (
        expires_at IS NULL OR expires_at > first_seen
    )
);

CREATE INDEX idx_active_indicators
ON threat_indicators(indicator_type, indicator_value)
WHERE active = TRUE;

-- ============================================================
-- NETWORK EVENTS
-- ============================================================

CREATE TABLE network_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    external_event_id VARCHAR(120) NOT NULL UNIQUE,
    sensor_id BIGINT NOT NULL REFERENCES sensors(sensor_id),
    event_time TIMESTAMPTZ NOT NULL,
    event_type event_type NOT NULL,
    source_ip INET NOT NULL,
    destination_ip INET NOT NULL,
    source_port INTEGER NOT NULL DEFAULT 0
        CHECK (source_port BETWEEN 0 AND 65535),
    destination_port INTEGER NOT NULL DEFAULT 0
        CHECK (destination_port BETWEEN 0 AND 65535),
    protocol network_protocol NOT NULL,
    bytes_sent BIGINT NOT NULL DEFAULT 0
        CHECK (bytes_sent >= 0),
    bytes_received BIGINT NOT NULL DEFAULT 0
        CHECK (bytes_received >= 0),
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_events_time
ON network_events(event_time DESC);

CREATE INDEX idx_events_source_time
ON network_events(source_ip, event_time DESC);

CREATE INDEX idx_events_destination_time
ON network_events(destination_ip, event_time DESC);

CREATE INDEX idx_events_type_time
ON network_events(event_type, event_time DESC);

CREATE INDEX idx_events_metadata
ON network_events USING GIN(metadata);

CREATE INDEX idx_events_protocol_destination
ON network_events(protocol, destination_port);

-- ============================================================
-- SPECIALIZED TELEMETRY TABLES
-- ============================================================

CREATE TABLE dns_observations (
    event_id BIGINT PRIMARY KEY
        REFERENCES network_events(event_id) ON DELETE CASCADE,
    query_name VARCHAR(253) NOT NULL,
    query_type VARCHAR(15) NOT NULL,
    response_code VARCHAR(20) NOT NULL,
    resolved_addresses INET[] NOT NULL DEFAULT '{}',
    query_length SMALLINT GENERATED ALWAYS AS
        (LENGTH(query_name)::SMALLINT) STORED
);

CREATE INDEX idx_dns_query_name
ON dns_observations(query_name);

CREATE INDEX idx_dns_query_event
ON dns_observations(event_id);

CREATE TABLE http_observations (
    event_id BIGINT PRIMARY KEY
        REFERENCES network_events(event_id) ON DELETE CASCADE,
    method VARCHAR(10) NOT NULL,
    host VARCHAR(253),
    uri_path TEXT,
    status_code SMALLINT
        CHECK (status_code BETWEEN 100 AND 599),
    user_agent TEXT,
    content_type VARCHAR(150),
    request_bytes BIGINT NOT NULL DEFAULT 0
        CHECK (request_bytes >= 0),
    response_bytes BIGINT NOT NULL DEFAULT 0
        CHECK (response_bytes >= 0),
    CHECK (
        method IN (
            'GET', 'POST', 'PUT', 'DELETE',
            'PATCH', 'HEAD', 'OPTIONS',
            'CONNECT', 'TRACE'
        )
    )
);

CREATE INDEX idx_http_host
ON http_observations(host);

CREATE INDEX idx_http_status
ON http_observations(status_code);

CREATE TABLE tls_observations (
    event_id BIGINT PRIMARY KEY
        REFERENCES network_events(event_id) ON DELETE CASCADE,
    server_name VARCHAR(253),
    tls_version VARCHAR(20) NOT NULL,
    cipher_suite VARCHAR(150),
    certificate_sha256 CHAR(64),
    certificate_valid BOOLEAN,
    ja3_fingerprint VARCHAR(64),
    ja4_fingerprint VARCHAR(64)
);

CREATE INDEX idx_tls_server_name
ON tls_observations(server_name);

CREATE INDEX idx_tls_version
ON tls_observations(tls_version);

CREATE INDEX idx_tls_ja3
ON tls_observations(ja3_fingerprint)
WHERE ja3_fingerprint IS NOT NULL;

CREATE TABLE file_observations (
    event_id BIGINT PRIMARY KEY
        REFERENCES network_events(event_id) ON DELETE CASCADE,
    filename TEXT,
    sha256 CHAR(64) NOT NULL
        CHECK (sha256 ~ '^[a-fA-F0-9]{64}$'),
    file_size BIGINT NOT NULL
        CHECK (file_size >= 0),
    mime_type VARCHAR(150),
    transferred BOOLEAN NOT NULL DEFAULT TRUE,
    source_location TEXT
);

CREATE INDEX idx_file_sha256
ON file_observations(sha256);

CREATE TABLE protocol_observations (
    event_id BIGINT PRIMARY KEY
        REFERENCES network_events(event_id) ON DELETE CASCADE,
    tcp_flags TEXT[] NOT NULL DEFAULT '{}',
    packet_count BIGINT NOT NULL DEFAULT 1
        CHECK (packet_count >= 1),
    retransmissions BIGINT NOT NULL DEFAULT 0
        CHECK (retransmissions >= 0),
    connection_state VARCHAR(30),
    CHECK (
        tcp_flags <@ ARRAY[
            'SYN', 'ACK', 'FIN', 'RST', 'PSH', 'URG', 'ECE', 'CWR'
        ]::TEXT[]
    )
);

CREATE INDEX idx_protocol_state
ON protocol_observations(connection_state);

-- ============================================================
-- ALERTS AND INCIDENT MANAGEMENT
-- ============================================================

CREATE TABLE security_alerts (
    alert_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id BIGINT REFERENCES network_events(event_id),
    category VARCHAR(100) NOT NULL,
    severity severity NOT NULL,
    source_ip INET NOT NULL,
    destination_ip INET NOT NULL,
    description TEXT NOT NULL,
    evidence JSONB NOT NULL DEFAULT '{}'::JSONB,
    status alert_status NOT NULL DEFAULT 'OPEN',
    assigned_to VARCHAR(100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    CHECK (
        (status = 'RESOLVED' AND resolved_at IS NOT NULL)
        OR
        (status <> 'RESOLVED' AND resolved_at IS NULL)
    )
);

CREATE INDEX idx_alerts_status_severity
ON security_alerts(status, severity, created_at DESC);

CREATE INDEX idx_alerts_source
ON security_alerts(source_ip, created_at DESC);

CREATE INDEX idx_alerts_evidence
ON security_alerts USING GIN(evidence);

-- ============================================================
-- ALERT STATUS AUDIT
-- ============================================================

CREATE TABLE alert_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id BIGINT NOT NULL
        REFERENCES security_alerts(alert_id),
    old_status alert_status,
    new_status alert_status NOT NULL,
    changed_by VARCHAR(100) NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    remarks TEXT
);

CREATE OR REPLACE FUNCTION audit_alert_status()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status IS DISTINCT FROM NEW.status THEN
        INSERT INTO alert_audit (
            alert_id,
            old_status,
            new_status,
            changed_by,
            remarks
        )
        VALUES (
            NEW.alert_id,
            OLD.status,
            NEW.status,
            COALESCE(
                current_setting('app.user', TRUE),
                CURRENT_USER
            ),
            'Alert status transition'
        );
    END IF;

    NEW.updated_at := NOW();

    IF NEW.status = 'RESOLVED' THEN
        NEW.resolved_at := COALESCE(NEW.resolved_at, NOW());
    ELSE
        NEW.resolved_at := NULL;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_alert_status_audit
BEFORE UPDATE OF status ON security_alerts
FOR EACH ROW
EXECUTE FUNCTION audit_alert_status();

-- ============================================================
-- EVENT INGESTION VALIDATION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_event_metadata()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    domain_name TEXT;
    file_hash TEXT;
    http_status INTEGER;
BEGIN
    IF jsonb_typeof(NEW.metadata) <> 'object' THEN
        RAISE EXCEPTION 'Event metadata must be a JSON object';
    END IF;

    IF NEW.event_type = 'DNS' THEN
        domain_name := LOWER(
            COALESCE(NEW.metadata->>'query', '')
        );

        IF domain_name = '' OR LENGTH(domain_name) > 253 THEN
            RAISE EXCEPTION 'Invalid DNS query name';
        END IF;

        IF domain_name !~
            '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$'
        THEN
            RAISE EXCEPTION 'Invalid DNS domain format';
        END IF;
    END IF;

    IF NEW.event_type = 'FILE' THEN
        file_hash := NEW.metadata->>'sha256';

        IF file_hash IS NULL OR file_hash !~ '^[a-fA-F0-9]{64}$' THEN
            RAISE EXCEPTION 'Invalid SHA-256 hash';
        END IF;
    END IF;

    IF NEW.event_type = 'HTTP' THEN
        IF NEW.metadata->>'method' NOT IN (
            'GET', 'POST', 'PUT', 'DELETE',
            'PATCH', 'HEAD', 'OPTIONS',
            'CONNECT', 'TRACE'
        ) THEN
            RAISE EXCEPTION 'Unsupported HTTP method';
        END IF;

        IF NEW.metadata ? 'status' THEN
            IF NEW.metadata->>'status' !~ '^[0-9]{3}$' THEN
                RAISE EXCEPTION 'Invalid HTTP status';
            END IF;

            http_status := (NEW.metadata->>'status')::INTEGER;

            IF http_status NOT BETWEEN 100 AND 599 THEN
                RAISE EXCEPTION 'HTTP status outside valid range';
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_event
BEFORE INSERT ON network_events
FOR EACH ROW
EXECUTE FUNCTION validate_event_metadata();

-- ============================================================
-- SECURITY ALERT GENERATION
-- ============================================================

CREATE OR REPLACE FUNCTION generate_security_alert(
    p_event_id BIGINT,
    p_category VARCHAR,
    p_severity severity,
    p_description TEXT,
    p_evidence JSONB DEFAULT '{}'::JSONB
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    generated_id BIGINT;
BEGIN
    INSERT INTO security_alerts (
        event_id,
        category,
        severity,
        source_ip,
        destination_ip,
        description,
        evidence
    )
    SELECT
        event_id,
        p_category,
        p_severity,
        source_ip,
        destination_ip,
        p_description,
        p_evidence
    FROM network_events
    WHERE event_id = p_event_id
    RETURNING alert_id INTO generated_id;

    IF generated_id IS NULL THEN
        RAISE EXCEPTION 'Unknown event ID: %', p_event_id;
    END IF;

    RETURN generated_id;
END;
$$;

CREATE OR REPLACE FUNCTION inspect_network_event()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    indicator RECORD;
    domain_name TEXT;
    tls_version TEXT;
    file_hash TEXT;
    connection_count BIGINT;
BEGIN
    -- Destination IP intelligence.
    FOR indicator IN
        SELECT *
        FROM threat_indicators
        WHERE indicator_type = 'IP'
          AND indicator_value = HOST(NEW.destination_ip)
          AND active = TRUE
          AND (expires_at IS NULL OR expires_at > NOW())
    LOOP
        PERFORM generate_security_alert(
            NEW.event_id,
            'THREAT_INTELLIGENCE_IP',
            indicator.severity,
            'Destination IP matched threat intelligence',
            jsonb_build_object(
                'indicator', indicator.indicator_value,
                'confidence', indicator.confidence
            )
        );
    END LOOP;

    -- Connection frequency monitoring.
    IF NEW.event_type = 'CONNECTION' THEN
        SELECT COUNT(*)
        INTO connection_count
        FROM network_events
        WHERE source_ip = NEW.source_ip
          AND event_type = 'CONNECTION'
          AND event_time BETWEEN
              NEW.event_time - INTERVAL '60 seconds'
              AND NEW.event_time;

        IF connection_count >= 5 THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'CONNECTION_BURST',
                'MEDIUM',
                'High connection frequency detected',
                jsonb_build_object(
                    'connection_count', connection_count
                )
            );
        END IF;

        IF NEW.destination_port IN (4444, 5555, 6667, 31337) THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'SUSPICIOUS_PORT',
                'HIGH',
                'Connection to monitored destination port',
                jsonb_build_object(
                    'port', NEW.destination_port
                )
            );
        END IF;

        IF NEW.bytes_sent > 10000000 THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'HIGH_OUTBOUND_VOLUME',
                'MEDIUM',
                'Large outbound transfer detected',
                jsonb_build_object(
                    'bytes_sent', NEW.bytes_sent
                )
            );
        END IF;
    END IF;

    -- DNS monitoring.
    IF NEW.event_type = 'DNS' THEN
        domain_name := LOWER(NEW.metadata->>'query');

        IF EXISTS (
            SELECT 1
            FROM threat_indicators
            WHERE indicator_type = 'DOMAIN'
              AND indicator_value = domain_name
              AND active = TRUE
              AND (expires_at IS NULL OR expires_at > NOW())
        ) THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'SUSPICIOUS_DNS',
                'CRITICAL',
                'DNS query matched a threat indicator',
                jsonb_build_object('domain', domain_name)
            );
        END IF;

        IF LENGTH(domain_name) > 100
           OR LENGTH(SPLIT_PART(domain_name, '.', 1)) >= 45
        THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'DNS_TUNNELING_INDICATOR',
                'HIGH',
                'Unusually long DNS label detected',
                jsonb_build_object('domain', domain_name)
            );
        END IF;
    END IF;

    -- HTTP monitoring.
    IF NEW.event_type = 'HTTP' THEN
        IF NEW.metadata->>'method' IN ('CONNECT', 'TRACE') THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'HTTP_METHOD_ANOMALY',
                'MEDIUM',
                'HTTP method requires policy verification',
                jsonb_build_object(
                    'method', NEW.metadata->>'method'
                )
            );
        END IF;

        IF COALESCE(
            (NEW.metadata->>'status')::INTEGER,
            200
        ) >= 500 THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'HTTP_SERVER_ERROR',
                'LOW',
                'HTTP server error observed',
                jsonb_build_object(
                    'status', NEW.metadata->>'status'
                )
            );
        END IF;
    END IF;

    -- TLS monitoring.
    IF NEW.event_type = 'TLS' THEN
        tls_version := NEW.metadata->>'version';

        IF tls_version IN (
            'SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1'
        ) THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'WEAK_TLS_VERSION',
                'HIGH',
                'Deprecated TLS version observed',
                jsonb_build_object('version', tls_version)
            );
        END IF;
    END IF;

    -- File hash monitoring.
    IF NEW.event_type = 'FILE' THEN
        file_hash := LOWER(NEW.metadata->>'sha256');

        IF EXISTS (
            SELECT 1
            FROM threat_indicators
            WHERE indicator_type = 'SHA256'
              AND LOWER(indicator_value) = file_hash
              AND active = TRUE
              AND (expires_at IS NULL OR expires_at > NOW())
        ) THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'MALICIOUS_FILE_HASH',
                'CRITICAL',
                'File hash matched a threat indicator',
                jsonb_build_object('sha256', file_hash)
            );
        END IF;
    END IF;

    -- Protocol behavior.
    IF NEW.event_type = 'PROTOCOL' THEN
        IF (
            NEW.metadata->'flags' @> '["SYN","FIN"]'::JSONB
        ) THEN
            PERFORM generate_security_alert(
                NEW.event_id,
                'TCP_FLAG_ANOMALY',
                'HIGH',
                'TCP SYN and FIN flags observed together',
                jsonb_build_object(
                    'flags', NEW.metadata->'flags'
                )
            );
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_inspect_network_event
AFTER INSERT ON network_events
FOR EACH ROW
EXECUTE FUNCTION inspect_network_event();

-- ============================================================
-- VIEWS
-- ============================================================

CREATE OR REPLACE VIEW v_network_event_summary AS
SELECT
    event_type,
    protocol,
    COUNT(*) AS event_count,
    SUM(bytes_sent) AS total_bytes_sent,
    SUM(bytes_received) AS total_bytes_received,
    COUNT(DISTINCT source_ip) AS unique_sources,
    COUNT(DISTINCT destination_ip) AS unique_destinations,
    MIN(event_time) AS first_observed,
    MAX(event_time) AS last_observed
FROM network_events
GROUP BY event_type, protocol;

CREATE OR REPLACE VIEW v_security_dashboard AS
SELECT
    severity,
    status,
    COUNT(*) AS alert_count,
    COUNT(DISTINCT source_ip) AS affected_sources,
    COUNT(DISTINCT destination_ip) AS affected_destinations
FROM security_alerts
GROUP BY severity, status;

CREATE OR REPLACE VIEW v_open_security_alerts AS
SELECT
    alert_id,
    category,
    severity,
    source_ip,
    destination_ip,
    description,
    status,
    created_at
FROM security_alerts
WHERE status IN ('OPEN', 'INVESTIGATING');

CREATE OR REPLACE VIEW v_dns_analysis AS
SELECT
    d.query_name,
    COUNT(*) AS query_count,
    COUNT(DISTINCT e.source_ip) AS unique_clients,
    MIN(e.event_time) AS first_seen,
    MAX(e.event_time) AS last_seen
FROM dns_observations d
JOIN network_events e USING (event_id)
GROUP BY d.query_name;

CREATE OR REPLACE VIEW v_tls_security AS
SELECT
    tls_version,
    COUNT(*) AS connection_count,
    COUNT(*) FILTER (
        WHERE certificate_valid = FALSE
    ) AS invalid_certificates,
    COUNT(*) FILTER (
        WHERE tls_version IN (
            'SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1'
        )
    ) AS deprecated_connections
FROM tls_observations
GROUP BY tls_version;

-- ============================================================
-- PROCEDURE: UPDATE ALERT STATUS
-- ============================================================

CREATE OR REPLACE PROCEDURE update_alert_status(
    p_alert_id BIGINT,
    p_status alert_status,
    p_user VARCHAR,
    p_remarks TEXT DEFAULT NULL
)
LANGUAGE plpgsql
AS $$
BEGIN
    IF p_user IS NULL OR LENGTH(TRIM(p_user)) = 0 THEN
        RAISE EXCEPTION 'Operator identity is required';
    END IF;

    PERFORM set_config('app.user', p_user, TRUE);

    UPDATE security_alerts
    SET
        status = p_status,
        resolved_at = CASE
            WHEN p_status = 'RESOLVED' THEN NOW()
            ELSE NULL
        END
    WHERE alert_id = p_alert_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Alert % does not exist', p_alert_id;
    END IF;

    UPDATE alert_audit
    SET remarks = p_remarks
    WHERE audit_id = (
        SELECT MAX(audit_id)
        FROM alert_audit
        WHERE alert_id = p_alert_id
    );
END;
$$;

-- ============================================================
-- SAMPLE SENSORS
-- ============================================================

INSERT INTO sensors (
    sensor_name,
    location
)
VALUES
    ('SOC-GATEWAY-01', 'Network perimeter'),
    ('SOC-DNS-01', 'Internal DNS segment'),
    ('SOC-DC-01', 'Data centre');

-- ============================================================
-- SAMPLE NETWORK ASSETS
-- ============================================================

INSERT INTO network_assets (
    hostname,
    ip_address,
    asset_type,
    environment,
    criticality,
    owner_team
)
VALUES
    (
        'web-server-01',
        '10.0.0.10',
        'WEB_SERVER',
        'PRODUCTION',
        5,
        'Infrastructure'
    ),
    (
        'dns-server-01',
        '10.0.0.53',
        'DNS_SERVER',
        'PRODUCTION',
        5,
        'Network Operations'
    ),
    (
        'employee-workstation-01',
        '10.0.0.11',
        'WORKSTATION',
        'PRODUCTION',
        3,
        'Endpoint Security'
    );

-- ============================================================
-- SAMPLE THREAT INDICATORS
-- Documentation IP ranges are used for simulation.
-- ============================================================

INSERT INTO threat_indicators (
    indicator_type,
    indicator_value,
    severity,
    source_name,
    confidence
)
VALUES
    (
        'IP',
        '198.51.100.66',
        'CRITICAL',
        'LOCAL-SOC-FEED',
        99.00
    ),
    (
        'DOMAIN',
        'malware.example',
        'CRITICAL',
        'LOCAL-SOC-FEED',
        98.00
    ),
    (
        'SHA256',
        REPEAT('a', 64),
        'CRITICAL',
        'FILE-INTELLIGENCE',
        99.00
    );

-- ============================================================
-- SAMPLE EVENT INGESTION
-- Triggers automatically inspect and generate alerts.
-- ============================================================

INSERT INTO network_events (
    external_event_id,
    sensor_id,
    event_time,
    event_type,
    source_ip,
    destination_ip,
    source_port,
    destination_port,
    protocol,
    bytes_sent,
    bytes_received,
    metadata
)
VALUES
    (
        'SQL-001',
        1,
        NOW() - INTERVAL '50 seconds',
        'CONNECTION',
        '10.0.0.10',
        '203.0.113.20',
        50001,
        443,
        'TCP',
        500,
        1000,
        '{"state":"ESTABLISHED"}'
    ),
    (
        'SQL-002',
        2,
        NOW() - INTERVAL '45 seconds',
        'DNS',
        '10.0.0.10',
        '10.0.0.53',
        53001,
        53,
        'UDP',
        100,
        200,
        '{"query":"example.com","type":"A"}'
    ),
    (
        'SQL-003',
        1,
        NOW() - INTERVAL '40 seconds',
        'HTTP',
        '10.0.0.10',
        '203.0.113.20',
        50002,
        80,
        'TCP',
        500,
        1000,
        '{"method":"GET","host":"example.com","status":"200"}'
    ),
    (
        'SQL-004',
        1,
        NOW() - INTERVAL '35 seconds',
        'TLS',
        '10.0.0.10',
        '203.0.113.20',
        50003,
        443,
        'TCP',
        100,
        200,
        '{"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}'
    ),
    (
        'SQL-005',
        1,
        NOW() - INTERVAL '30 seconds',
        'FILE',
        '10.0.0.10',
        '203.0.113.20',
        50004,
        443,
        'TCP',
        500,
        1000,
        jsonb_build_object(
            'sha256', REPEAT('a', 64),
            'size', 1024
        )
    ),
    (
        'SQL-006',
        1,
        NOW() - INTERVAL '25 seconds',
        'CONNECTION',
        '10.0.0.11',
        '198.51.100.66',
        50100,
        4444,
        'TCP',
        500,
        1000,
        '{"state":"ESTABLISHED"}'
    ),
    (
        'SQL-007',
        2,
        NOW() - INTERVAL '20 seconds',
        'DNS',
        '10.0.0.12',
        '10.0.0.53',
        53002,
        53,
        'UDP',
        100,
        200,
        '{"query":"malware.example","type":"A"}'
    ),
    (
        'SQL-008',
        1,
        NOW() - INTERVAL '15 seconds',
        'TLS',
        '10.0.0.13',
        '203.0.113.25',
        50101,
        443,
        'TCP',
        100,
        200,
        '{"version":"TLSv1.0","cipher":"UNKNOWN"}'
    ),
    (
        'SQL-009',
        1,
        NOW() - INTERVAL '10 seconds',
        'HTTP',
        '10.0.0.14',
        '203.0.113.30',
        50102,
        80,
        'TCP',
        500,
        1000,
        '{"method":"POST","host":"example.com","status":"503"}'
    ),
    (
        'SQL-010',
        1,
        NOW() - INTERVAL '5 seconds',
        'PROTOCOL',
        '10.0.0.15',
        '203.0.113.40',
        50103,
        443,
        'TCP',
        100,
        200,
        '{"flags":["SYN","FIN"]}'
    );

-- ============================================================
-- SPECIALIZED OBSERVATION INSERTION
-- ============================================================

INSERT INTO dns_observations (
    event_id,
    query_name,
    query_type,
    response_code
)
SELECT
    event_id,
    metadata->>'query',
    'A',
    'NOERROR'
FROM network_events
WHERE external_event_id = 'SQL-002';

INSERT INTO http_observations (
    event_id,
    method,
    host,
    uri_path,
    status_code
)
SELECT
    event_id,
    metadata->>'method',
    metadata->>'host',
    '/',
    (metadata->>'status')::SMALLINT
FROM network_events
WHERE external_event_id = 'SQL-003';

INSERT INTO http_observations (
    event_id,
    method,
    host,
    uri_path,
    status_code
)
SELECT
    event_id,
    metadata->>'method',
    metadata->>'host',
    '/',
    (metadata->>'status')::SMALLINT
FROM network_events
WHERE external_event_id = 'SQL-009';

INSERT INTO tls_observations (
    event_id,
    server_name,
    tls_version,
    cipher_suite
)
SELECT
    event_id,
    'example.com',
    metadata->>'version',
    metadata->>'cipher'
FROM network_events
WHERE event_type = 'TLS';

INSERT INTO file_observations (
    event_id,
    filename,
    sha256,
    file_size
)
SELECT
    event_id,
    'sample.bin',
    metadata->>'sha256',
    (metadata->>'size')::BIGINT
FROM network_events
WHERE event_type = 'FILE';

INSERT INTO protocol_observations (
    event_id,
    tcp_flags,
    connection_state
)
SELECT
    event_id,
    ARRAY(
        SELECT jsonb_array_elements_text(metadata->'flags')
    ),
    'ANOMALOUS'
FROM network_events
WHERE event_type = 'PROTOCOL';

-- ============================================================
-- QUERY 1: EVENT RETRIEVAL
-- ============================================================

SELECT
    external_event_id,
    event_time,
    event_type,
    source_ip,
    destination_ip,
    protocol,
    destination_port
FROM network_events
ORDER BY event_time DESC;

-- ============================================================
-- QUERY 2: SECURITY ALERT RETRIEVAL
-- ============================================================

SELECT
    alert_id,
    category,
    severity,
    source_ip,
    destination_ip,
    status,
    description
FROM security_alerts
ORDER BY created_at DESC;

-- ============================================================
-- QUERY 3: EVENT AGGREGATION
-- ============================================================

SELECT *
FROM v_network_event_summary
ORDER BY event_count DESC;

-- ============================================================
-- QUERY 4: DNS ANALYSIS
-- ============================================================

SELECT
    query_name,
    query_count,
    unique_clients,
    first_seen,
    last_seen
FROM v_dns_analysis
ORDER BY query_count DESC;

-- ============================================================
-- QUERY 5: TLS POSTURE
-- ============================================================

SELECT *
FROM v_tls_security
ORDER BY connection_count DESC;

-- ============================================================
-- QUERY 6: SOURCE IP ACTIVITY
-- ============================================================

SELECT
    source_ip,
    COUNT(*) AS event_count,
    SUM(bytes_sent) AS total_outbound,
    SUM(bytes_received) AS total_inbound,
    COUNT(DISTINCT destination_ip) AS unique_destinations
FROM network_events
GROUP BY source_ip
ORDER BY event_count DESC;

-- ============================================================
-- QUERY 7: THREAT INTELLIGENCE CORRELATION
-- ============================================================

SELECT
    e.external_event_id,
    e.source_ip,
    e.destination_ip,
    i.indicator_type,
    i.indicator_value,
    i.severity,
    i.confidence
FROM network_events e
JOIN threat_indicators i
    ON (
        i.indicator_type = 'IP'
        AND i.indicator_value = HOST(e.destination_ip)
    )
    OR (
        i.indicator_type = 'DOMAIN'
        AND i.indicator_value = LOWER(e.metadata->>'query')
        AND e.event_type = 'DNS'
    )
WHERE i.active = TRUE
  AND (i.expires_at IS NULL OR i.expires_at > NOW());

-- ============================================================
-- QUERY 8: ALERT SEVERITY DISTRIBUTION
-- ============================================================

SELECT
    severity,
    COUNT(*) AS total_alerts,
    COUNT(*) FILTER (
        WHERE status = 'OPEN'
    ) AS open_alerts,
    COUNT(*) FILTER (
        WHERE status = 'RESOLVED'
    ) AS resolved_alerts
FROM security_alerts
GROUP BY severity
ORDER BY total_alerts DESC;

-- ============================================================
-- QUERY 9: CONNECTION FREQUENCY USING A WINDOW
-- ============================================================

WITH connection_windows AS (
    SELECT
        event_id,
        external_event_id,
        source_ip,
        event_time,
        COUNT(*) OVER (
            PARTITION BY source_ip
            ORDER BY event_time
            RANGE BETWEEN INTERVAL '60 seconds' PRECEDING
                      AND CURRENT ROW
        ) AS connection_count
    FROM network_events
    WHERE event_type = 'CONNECTION'
)
SELECT *
FROM connection_windows
WHERE connection_count >= 2
ORDER BY event_time DESC;

-- ============================================================
-- QUERY 10: LONG DNS LABEL ANALYSIS
-- ============================================================

SELECT
    event_id,
    query_name,
    LENGTH(query_name) AS domain_length,
    SPLIT_PART(query_name, '.', 1) AS first_label,
    LENGTH(SPLIT_PART(query_name, '.', 1)) AS first_label_length
FROM dns_observations
WHERE LENGTH(query_name) > 100
   OR LENGTH(SPLIT_PART(query_name, '.', 1)) >= 45;

-- ============================================================
-- QUERY 11: PROTOCOL ANOMALIES
-- ============================================================

SELECT
    e.external_event_id,
    e.source_ip,
    e.destination_ip,
    p.tcp_flags,
    p.connection_state
FROM protocol_observations p
JOIN network_events e USING (event_id)
WHERE p.tcp_flags @> ARRAY['SYN', 'FIN']::TEXT[]
   OR p.tcp_flags @> ARRAY['SYN', 'RST']::TEXT[];

-- ============================================================
-- QUERY 12: INCIDENT WORKLOAD
-- ============================================================

SELECT
    COALESCE(assigned_to, 'UNASSIGNED') AS analyst,
    COUNT(*) AS assigned_alerts,
    COUNT(*) FILTER (
        WHERE severity IN ('HIGH', 'CRITICAL')
    ) AS priority_alerts
FROM security_alerts
WHERE status IN ('OPEN', 'INVESTIGATING')
GROUP BY assigned_to
ORDER BY priority_alerts DESC;

-- ============================================================
-- QUERY 13: ASSET CONTEXT
-- ============================================================

SELECT
    a.hostname,
    a.asset_type,
    a.criticality,
    COUNT(e.event_id) AS observed_events,
    COUNT(s.alert_id) AS generated_alerts
FROM network_assets a
LEFT JOIN network_events e
    ON e.source_ip = a.ip_address
LEFT JOIN security_alerts s
    ON s.event_id = e.event_id
GROUP BY
    a.asset_id,
    a.hostname,
    a.asset_type,
    a.criticality
ORDER BY a.criticality DESC;

-- ============================================================
-- TRANSACTIONAL ALERT WORKFLOW
-- ============================================================

DO $$
DECLARE
    target_alert BIGINT;
BEGIN
    SELECT alert_id
    INTO target_alert
    FROM security_alerts
    WHERE status = 'OPEN'
    ORDER BY
        CASE severity
            WHEN 'CRITICAL' THEN 1
            WHEN 'HIGH' THEN 2
            WHEN 'MEDIUM' THEN 3
            ELSE 4
        END,
        created_at
    LIMIT 1;

    IF target_alert IS NOT NULL THEN
        CALL update_alert_status(
            target_alert,
            'INVESTIGATING',
            'soc-analyst-01',
            'Initial triage started'
        );
    END IF;
END;
$$;

-- ============================================================
-- FAILURE CASES
--
-- The following examples are deliberately commented out.
-- Execute individually to observe constraint and trigger errors.
-- ============================================================

-- Invalid source port:
-- INSERT INTO network_events (
--     external_event_id, sensor_id, event_time, event_type,
--     source_ip, destination_ip, source_port,
--     destination_port, protocol
-- )
-- VALUES (
--     'BAD-PORT', 1, NOW(), 'CONNECTION',
--     '10.0.0.10', '203.0.113.20',
--     70000, 443, 'TCP'
-- );

-- Invalid DNS:
-- INSERT INTO network_events (
--     external_event_id, sensor_id, event_time, event_type,
--     source_ip, destination_ip, protocol, metadata
-- )
-- VALUES (
--     'BAD-DNS', 2, NOW(), 'DNS',
--     '10.0.0.10', '10.0.0.53',
--     'UDP', '{"query":"invalid domain"}'
-- );

-- Invalid file hash:
-- INSERT INTO network_events (
--     external_event_id, sensor_id, event_time, event_type,
--     source_ip, destination_ip, protocol, metadata
-- )
-- VALUES (
--     'BAD-FILE', 1, NOW(), 'FILE',
--     '10.0.0.10', '203.0.113.20',
--     'TCP', '{"sha256":"bad"}'
-- );

-- ============================================================
-- DATABASE INTEGRITY CHECKS
-- ============================================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM network_events
        WHERE external_event_id = 'SQL-001'
    ) THEN
        RAISE EXCEPTION 'Sample event ingestion failed';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM security_alerts
        WHERE category = 'THREAT_INTELLIGENCE_IP'
    ) THEN
        RAISE EXCEPTION 'Threat intelligence detection failed';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM security_alerts
        WHERE category = 'WEAK_TLS_VERSION'
    ) THEN
        RAISE EXCEPTION 'TLS detection failed';
    END IF;
END;
$$;

COMMIT;

-- ============================================================
-- END OF NETWORK SECURITY MONITORING DATABASE
-- ============================================================
