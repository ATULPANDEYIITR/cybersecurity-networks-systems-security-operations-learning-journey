-- ============================================================
-- NETWORK DETECTION AND SECURITY MONITORING DATABASE
-- PostgreSQL 15+
--
-- Detection categories:
-- 1. Port scanning
-- 2. Host scanning
-- 3. Beaconing
-- 4. DNS anomalies
-- 5. Unusual protocols
-- 6. Suspicious connections
-- ============================================================

BEGIN;

DROP SCHEMA IF EXISTS network_detection CASCADE;
CREATE SCHEMA network_detection;

SET search_path TO network_detection, public;

-- ============================================================
-- ENUMERATED DOMAIN TYPES
-- ============================================================

CREATE TYPE event_protocol AS ENUM (
    'TCP',
    'UDP',
    'ICMP',
    'DNS',
    'HTTP',
    'HTTPS',
    'SSH',
    'OTHER'
);

CREATE TYPE alert_type AS ENUM (
    'PORT_SCAN',
    'HOST_SCAN',
    'BEACONING',
    'DNS_ANOMALY',
    'UNUSUAL_PROTOCOL',
    'SUSPICIOUS_CONNECTION'
);

CREATE TYPE alert_severity AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);

CREATE TYPE event_disposition AS ENUM (
    'ACCEPTED',
    'REJECTED'
);

-- ============================================================
-- NETWORK SENSOR INVENTORY
-- ============================================================

CREATE TABLE sensors (
    sensor_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sensor_name VARCHAR(100) NOT NULL UNIQUE,
    network_zone VARCHAR(80) NOT NULL,
    location VARCHAR(100),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- NETWORK EVENTS
--
-- An event records an observed connection.
-- It does not automatically represent malicious activity.
-- ============================================================

CREATE TABLE network_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    sensor_id BIGINT NOT NULL
        REFERENCES sensors(sensor_id),

    event_timestamp TIMESTAMPTZ NOT NULL,

    source_ip INET NOT NULL,
    destination_ip INET NOT NULL,

    source_port INTEGER NOT NULL
        CHECK (source_port BETWEEN 1 AND 65535),

    destination_port INTEGER NOT NULL
        CHECK (destination_port BETWEEN 1 AND 65535),

    protocol event_protocol NOT NULL,

    bytes_sent BIGINT NOT NULL DEFAULT 0
        CHECK (bytes_sent >= 0),

    bytes_received BIGINT NOT NULL DEFAULT 0
        CHECK (bytes_received >= 0),

    dns_query VARCHAR(253),

    connection_allowed BOOLEAN NOT NULL DEFAULT TRUE,

    disposition event_disposition NOT NULL DEFAULT 'ACCEPTED',

    ingested_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_events_timestamp
    ON network_events(event_timestamp DESC);

CREATE INDEX idx_events_source_timestamp
    ON network_events(source_ip, event_timestamp DESC);

CREATE INDEX idx_events_destination_timestamp
    ON network_events(destination_ip, event_timestamp DESC);

CREATE INDEX idx_events_source_destination_port
    ON network_events(source_ip, destination_ip, destination_port);

CREATE INDEX idx_events_protocol
    ON network_events(protocol, event_timestamp DESC);

CREATE INDEX idx_events_dns
    ON network_events(dns_query)
    WHERE dns_query IS NOT NULL;

-- ============================================================
-- DETECTION RULE CONFIGURATION
-- ============================================================

CREATE TABLE detection_rules (
    rule_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    rule_name VARCHAR(120) NOT NULL UNIQUE,

    rule_type alert_type NOT NULL,

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    severity alert_severity NOT NULL,

    threshold_value NUMERIC(12, 4),

    window_seconds INTEGER,

    rule_description TEXT NOT NULL,

    CHECK (
        threshold_value IS NULL OR threshold_value > 0
    ),

    CHECK (
        window_seconds IS NULL OR window_seconds > 0
    )
);

INSERT INTO detection_rules (
    rule_name,
    rule_type,
    severity,
    threshold_value,
    window_seconds,
    rule_description
)
VALUES
(
    'PORT_SCAN_THRESHOLD',
    'PORT_SCAN',
    'HIGH',
    10,
    60,
    'Detects multiple destination ports contacted by one source.'
),
(
    'HOST_SCAN_THRESHOLD',
    'HOST_SCAN',
    'HIGH',
    10,
    60,
    'Detects multiple destination hosts contacted by one source.'
),
(
    'BEACONING_INTERVAL',
    'BEACONING',
    'HIGH',
    5,
    300,
    'Evaluates repeated connections and interval consistency.'
),
(
    'DNS_LENGTH_ANOMALY',
    'DNS_ANOMALY',
    'HIGH',
    70,
    NULL,
    'Detects unusually long DNS queries.'
),
(
    'UNUSUAL_PROTOCOL',
    'UNUSUAL_PROTOCOL',
    'MEDIUM',
    NULL,
    NULL,
    'Detects protocols outside the approved protocol inventory.'
),
(
    'SUSPICIOUS_DESTINATION',
    'SUSPICIOUS_CONNECTION',
    'HIGH',
    1,
    NULL,
    'Detects configured suspicious destination ports.'
);

-- ============================================================
-- APPROVED NETWORK PROTOCOLS
-- ============================================================

CREATE TABLE allowed_protocols (
    protocol event_protocol PRIMARY KEY,
    description TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO allowed_protocols(protocol, description)
VALUES
('TCP', 'Transmission Control Protocol'),
('UDP', 'User Datagram Protocol'),
('ICMP', 'Internet Control Message Protocol'),
('DNS', 'Domain Name System'),
('HTTP', 'Hypertext Transfer Protocol'),
('HTTPS', 'Encrypted HTTP'),
('SSH', 'Secure Shell');

-- ============================================================
-- SUSPICIOUS DESTINATION PORT INVENTORY
-- ============================================================

CREATE TABLE suspicious_ports (
    destination_port INTEGER PRIMARY KEY
        CHECK (destination_port BETWEEN 1 AND 65535),

    description TEXT NOT NULL,

    severity alert_severity NOT NULL DEFAULT 'HIGH',

    enabled BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO suspicious_ports (
    destination_port,
    description,
    severity
)
VALUES
(4444, 'Configured high-risk monitoring indicator', 'HIGH'),
(5555, 'Configured high-risk monitoring indicator', 'HIGH'),
(6667, 'Configured high-risk monitoring indicator', 'HIGH'),
(31337, 'Configured high-risk monitoring indicator', 'CRITICAL'),
(12345, 'Configured high-risk monitoring indicator', 'HIGH');

-- ============================================================
-- DETECTION ALERTS
-- ============================================================

CREATE TABLE detection_alerts (
    alert_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    event_id BIGINT
        REFERENCES network_events(event_id),

    rule_id BIGINT
        REFERENCES detection_rules(rule_id),

    alert_type alert_type NOT NULL,

    severity alert_severity NOT NULL,

    source_ip INET NOT NULL,

    destination_ip INET,

    description TEXT NOT NULL,

    evidence JSONB NOT NULL DEFAULT '{}'::JSONB,

    detected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    acknowledged BOOLEAN NOT NULL DEFAULT FALSE,

    resolved_at TIMESTAMPTZ,

    CHECK (
        resolved_at IS NULL OR resolved_at >= detected_at
    )
);

CREATE INDEX idx_alerts_type_severity
    ON detection_alerts(alert_type, severity, detected_at DESC);

CREATE INDEX idx_alerts_source
    ON detection_alerts(source_ip, detected_at DESC);

CREATE INDEX idx_alerts_unacknowledged
    ON detection_alerts(detected_at DESC)
    WHERE acknowledged = FALSE;

CREATE INDEX idx_alerts_evidence
    ON detection_alerts USING GIN(evidence);

-- ============================================================
-- DETECTION PROCESSING AUDIT
-- ============================================================

CREATE TABLE processing_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    event_id BIGINT REFERENCES network_events(event_id),

    operation VARCHAR(80) NOT NULL,

    processing_status VARCHAR(30) NOT NULL,

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- DATA VALIDATION TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION validate_network_event()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.protocol = 'DNS'
       AND NEW.destination_port <> 53 THEN
        RAISE EXCEPTION
            'DNS events must use destination port 53';
    END IF;

    IF NEW.dns_query IS NOT NULL THEN
        IF NEW.protocol <> 'DNS' THEN
            RAISE EXCEPTION
                'DNS query data requires DNS protocol';
        END IF;

        IF length(NEW.dns_query) = 0 THEN
            RAISE EXCEPTION
                'DNS query cannot be empty';
        END IF;
    END IF;

    IF NEW.source_ip = NEW.destination_ip THEN
        RAISE NOTICE 'Self-directed network event observed';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_network_event
BEFORE INSERT OR UPDATE ON network_events
FOR EACH ROW
EXECUTE FUNCTION validate_network_event();

-- ============================================================
-- ALERT AUDIT TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION audit_alert_creation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO processing_audit (
        event_id,
        operation,
        processing_status,
        details
    )
    VALUES (
        NEW.event_id,
        'ALERT_CREATED',
        'SUCCESS',
        jsonb_build_object(
            'alert_type', NEW.alert_type,
            'severity', NEW.severity,
            'source_ip', NEW.source_ip
        )
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_alert
AFTER INSERT ON detection_alerts
FOR EACH ROW
EXECUTE FUNCTION audit_alert_creation();

-- ============================================================
-- SENSOR SAMPLE DATA
-- ============================================================

INSERT INTO sensors (
    sensor_name,
    network_zone,
    location
)
VALUES
('EDGE-SENSOR-01', 'DMZ', 'External gateway'),
('CORE-SENSOR-01', 'INTERNAL', 'Core network'),
('DNS-SENSOR-01', 'DNS', 'DNS infrastructure');

-- ============================================================
-- SAMPLE NETWORK EVENTS
-- ============================================================

INSERT INTO network_events (
    sensor_id,
    event_timestamp,
    source_ip,
    destination_ip,
    source_port,
    destination_port,
    protocol,
    bytes_sent,
    bytes_received,
    dns_query
)
VALUES
(
    1,
    '2026-12-05 10:00:00+00',
    '192.0.2.10',
    '198.51.100.20',
    40000,
    1000,
    'TCP',
    100,
    200,
    NULL
),
(
    1,
    '2026-12-05 10:00:02+00',
    '192.0.2.10',
    '198.51.100.20',
    40001,
    1001,
    'TCP',
    100,
    200,
    NULL
),
(
    1,
    '2026-12-05 10:00:04+00',
    '192.0.2.10',
    '198.51.100.20',
    40002,
    1002,
    'TCP',
    100,
    200,
    NULL
),
(
    2,
    '2026-12-05 10:01:00+00',
    '192.0.2.30',
    '203.0.113.50',
    45000,
    443,
    'HTTPS',
    500,
    1000,
    NULL
),
(
    3,
    '2026-12-05 10:02:00+00',
    '192.0.2.40',
    '198.51.100.53',
    53000,
    53,
    'DNS',
    80,
    120,
    'a8x9k2m4p7q1v6z3b5n8.example.com'
),
(
    1,
    '2026-12-05 10:03:00+00',
    '192.0.2.50',
    '203.0.113.90',
    42000,
    4444,
    'TCP',
    200,
    100,
    NULL
),
(
    1,
    '2026-12-05 10:04:00+00',
    '192.0.2.60',
    '203.0.113.10',
    51000,
    443,
    'HTTPS',
    1000,
    2000,
    NULL
);

-- ============================================================
-- QUERY 1: NETWORK EVENT RETRIEVAL
-- ============================================================

SELECT
    event_id,
    event_timestamp,
    source_ip,
    destination_ip,
    destination_port,
    protocol,
    bytes_sent,
    bytes_received
FROM network_events
ORDER BY event_timestamp DESC;

-- ============================================================
-- QUERY 2: PORT SCANNING DETECTION
-- ============================================================

WITH source_activity AS (
    SELECT
        source_ip,
        date_trunc('minute', event_timestamp) AS time_bucket,
        COUNT(DISTINCT destination_port) AS unique_ports,
        COUNT(*) AS total_connections
    FROM network_events
    WHERE event_timestamp >= CURRENT_TIMESTAMP - INTERVAL '30 days'
    GROUP BY source_ip, date_trunc('minute', event_timestamp)
)
SELECT
    source_ip,
    time_bucket,
    unique_ports,
    total_connections,
    'PORT_SCAN' AS detection
FROM source_activity
WHERE unique_ports >= 10
ORDER BY unique_ports DESC;

-- ============================================================
-- QUERY 3: HOST SCANNING DETECTION
-- ============================================================

WITH host_activity AS (
    SELECT
        source_ip,
        date_trunc('minute', event_timestamp) AS time_bucket,
        COUNT(DISTINCT destination_ip) AS unique_hosts
    FROM network_events
    GROUP BY source_ip, date_trunc('minute', event_timestamp)
)
SELECT
    source_ip,
    time_bucket,
    unique_hosts
FROM host_activity
WHERE unique_hosts >= 10
ORDER BY unique_hosts DESC;

-- ============================================================
-- QUERY 4: BEACONING DETECTION
--
-- LAG calculates the interval between successive connections.
-- Standard deviation identifies regular periodic activity.
-- ============================================================

WITH connection_intervals AS (
    SELECT
        source_ip,
        destination_ip,
        destination_port,
        event_timestamp,

        EXTRACT(
            EPOCH FROM (
                event_timestamp -
                LAG(event_timestamp) OVER (
                    PARTITION BY
                        source_ip,
                        destination_ip,
                        destination_port
                    ORDER BY event_timestamp
                )
            )
        ) AS interval_seconds

    FROM network_events
),
interval_statistics AS (
    SELECT
        source_ip,
        destination_ip,
        destination_port,
        COUNT(interval_seconds) AS observations,
        AVG(interval_seconds) AS average_interval,
        STDDEV_POP(interval_seconds) AS interval_deviation
    FROM connection_intervals
    WHERE interval_seconds > 0
    GROUP BY
        source_ip,
        destination_ip,
        destination_port
)
SELECT
    source_ip,
    destination_ip,
    destination_port,
    observations,
    ROUND(average_interval::NUMERIC, 2) AS average_seconds,
    ROUND(
        (
            interval_deviation /
            NULLIF(average_interval, 0)
        )::NUMERIC,
        4
    ) AS coefficient_of_variation
FROM interval_statistics
WHERE observations >= 4
  AND interval_deviation /
      NULLIF(average_interval, 0) <= 0.20;

-- ============================================================
-- QUERY 5: DNS LENGTH ANOMALIES
-- ============================================================

SELECT
    event_id,
    source_ip,
    dns_query,
    length(dns_query) AS query_length
FROM network_events
WHERE dns_query IS NOT NULL
  AND (
      length(dns_query) > 70
      OR EXISTS (
          SELECT 1
          FROM regexp_split_to_table(dns_query, '\.') AS labels(label)
          WHERE length(label) > 45
      )
  )
ORDER BY query_length DESC;

-- ============================================================
-- QUERY 6: UNUSUAL PROTOCOL DETECTION
-- ============================================================

SELECT
    e.event_id,
    e.source_ip,
    e.destination_ip,
    e.protocol,
    e.event_timestamp
FROM network_events e
LEFT JOIN allowed_protocols p
    ON p.protocol = e.protocol
   AND p.enabled = TRUE
WHERE p.protocol IS NULL;

-- ============================================================
-- QUERY 7: SUSPICIOUS DESTINATION CONNECTIONS
-- ============================================================

SELECT
    e.event_id,
    e.source_ip,
    e.destination_ip,
    e.destination_port,
    s.description,
    s.severity
FROM network_events e
JOIN suspicious_ports s
    ON s.destination_port = e.destination_port
WHERE s.enabled = TRUE;

-- ============================================================
-- QUERY 8: TRAFFIC VOLUME AGGREGATION
-- ============================================================

SELECT
    source_ip,
    protocol,
    COUNT(*) AS connection_count,
    SUM(bytes_sent) AS total_bytes_sent,
    SUM(bytes_received) AS total_bytes_received,
    SUM(bytes_sent + bytes_received) AS total_bytes
FROM network_events
GROUP BY source_ip, protocol
ORDER BY total_bytes DESC;

-- ============================================================
-- FUNCTION: DNS QUERY STRUCTURAL VALIDATION
-- ============================================================

CREATE OR REPLACE FUNCTION is_valid_dns_query(
    query_text TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    label TEXT;
BEGIN
    IF query_text IS NULL OR length(query_text) = 0
       OR length(query_text) > 253 THEN
        RETURN FALSE;
    END IF;

    FOREACH label IN ARRAY string_to_array(
        trim(trailing '.' FROM lower(query_text)),
        '.'
    )
    LOOP
        IF length(label) = 0 OR length(label) > 63 THEN
            RETURN FALSE;
        END IF;

        IF label !~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$' THEN
            RETURN FALSE;
        END IF;
    END LOOP;

    RETURN TRUE;
END;
$$;

-- ============================================================
-- FUNCTION: NETWORK EVENT INGESTION
--
-- Validates input before inserting.
-- The database transaction prevents partial insertion.
-- ============================================================

CREATE OR REPLACE FUNCTION ingest_network_event(
    p_sensor_id BIGINT,
    p_timestamp TIMESTAMPTZ,
    p_source_ip INET,
    p_destination_ip INET,
    p_source_port INTEGER,
    p_destination_port INTEGER,
    p_protocol event_protocol,
    p_bytes_sent BIGINT,
    p_bytes_received BIGINT,
    p_dns_query VARCHAR DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    new_event_id BIGINT;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM sensors
        WHERE sensor_id = p_sensor_id
          AND enabled = TRUE
    ) THEN
        RAISE EXCEPTION 'Sensor is missing or disabled';
    END IF;

    IF p_dns_query IS NOT NULL
       AND NOT is_valid_dns_query(p_dns_query) THEN
        RAISE EXCEPTION 'Invalid DNS query';
    END IF;

    INSERT INTO network_events (
        sensor_id,
        event_timestamp,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        protocol,
        bytes_sent,
        bytes_received,
        dns_query
    )
    VALUES (
        p_sensor_id,
        p_timestamp,
        p_source_ip,
        p_destination_ip,
        p_source_port,
        p_destination_port,
        p_protocol,
        p_bytes_sent,
        p_bytes_received,
        p_dns_query
    )
    RETURNING event_id INTO new_event_id;

    RETURN new_event_id;
END;
$$;

-- ============================================================
-- FUNCTION: ALERT GENERATION FOR A NETWORK EVENT
--
-- Evaluates configured protocol and destination-port rules.
-- Scanning and beaconing are evaluated by analytical queries.
-- ============================================================

CREATE OR REPLACE FUNCTION evaluate_network_event(
    p_event_id BIGINT
)
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    event_record network_events%ROWTYPE;
    rule_record detection_rules%ROWTYPE;
    generated_count INTEGER := 0;
BEGIN
    SELECT *
    INTO event_record
    FROM network_events
    WHERE event_id = p_event_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Network event % not found', p_event_id;
    END IF;

    -- Evaluate protocol allowlist.
    IF NOT EXISTS (
        SELECT 1
        FROM allowed_protocols
        WHERE protocol = event_record.protocol
          AND enabled = TRUE
    ) THEN
        SELECT *
        INTO rule_record
        FROM detection_rules
        WHERE rule_type = 'UNUSUAL_PROTOCOL'
          AND enabled = TRUE
        LIMIT 1;

        IF FOUND THEN
            INSERT INTO detection_alerts (
                event_id,
                rule_id,
                alert_type,
                severity,
                source_ip,
                destination_ip,
                description,
                evidence
            )
            VALUES (
                p_event_id,
                rule_record.rule_id,
                'UNUSUAL_PROTOCOL',
                rule_record.severity,
                event_record.source_ip,
                event_record.destination_ip,
                'Protocol is outside the configured allowlist.',
                jsonb_build_object(
                    'protocol', event_record.protocol
                )
            )
            ON CONFLICT DO NOTHING;

            generated_count := generated_count + 1;
        END IF;
    END IF;

    -- Evaluate suspicious destination ports.
    IF EXISTS (
        SELECT 1
        FROM suspicious_ports
        WHERE destination_port = event_record.destination_port
          AND enabled = TRUE
    ) THEN
        SELECT *
        INTO rule_record
        FROM detection_rules
        WHERE rule_type = 'SUSPICIOUS_CONNECTION'
          AND enabled = TRUE
        LIMIT 1;

        IF FOUND THEN
            INSERT INTO detection_alerts (
                event_id,
                rule_id,
                alert_type,
                severity,
                source_ip,
                destination_ip,
                description,
                evidence
            )
            VALUES (
                p_event_id,
                rule_record.rule_id,
                'SUSPICIOUS_CONNECTION',
                rule_record.severity,
                event_record.source_ip,
                event_record.destination_ip,
                'Connection targets a suspicious destination port.',
                jsonb_build_object(
                    'destination_port',
                    event_record.destination_port
                )
            );

            generated_count := generated_count + 1;
        END IF;
    END IF;

    -- Record a processing outcome.
    INSERT INTO processing_audit (
        event_id,
        operation,
        processing_status,
        details
    )
    VALUES (
        p_event_id,
        'EVENT_EVALUATION',
        'SUCCESS',
        jsonb_build_object(
            'generated_alerts', generated_count
        )
    );

    RETURN generated_count;
END;
$$;

-- ============================================================
-- PROCEDURE: PROCESS UNPROCESSED NETWORK EVENTS
-- ============================================================

CREATE OR REPLACE PROCEDURE process_pending_events()
LANGUAGE plpgsql
AS $$
DECLARE
    current_event RECORD;
BEGIN
    FOR current_event IN
        SELECT event_id
        FROM network_events e
        WHERE NOT EXISTS (
            SELECT 1
            FROM processing_audit a
            WHERE a.event_id = e.event_id
              AND a.operation = 'EVENT_EVALUATION'
              AND a.processing_status = 'SUCCESS'
        )
        ORDER BY event_timestamp
    LOOP
        PERFORM evaluate_network_event(current_event.event_id);
    END LOOP;
END;
$$;

-- ============================================================
-- VIEW: SECURITY OPERATIONS DASHBOARD
-- ============================================================

CREATE OR REPLACE VIEW security_operations_dashboard AS
SELECT
    a.alert_id,
    a.alert_type,
    a.severity,
    a.source_ip,
    a.destination_ip,
    a.description,
    a.detected_at,
    a.acknowledged,
    a.resolved_at,
    r.rule_name,
    s.sensor_name,
    s.network_zone
FROM detection_alerts a
LEFT JOIN detection_rules r
    ON r.rule_id = a.rule_id
LEFT JOIN network_events e
    ON e.event_id = a.event_id
LEFT JOIN sensors s
    ON s.sensor_id = e.sensor_id;

-- ============================================================
-- VIEW: SOURCE IP RISK SUMMARY
-- ============================================================

CREATE OR REPLACE VIEW source_risk_summary AS
SELECT
    source_ip,
    COUNT(*) AS alert_count,

    COUNT(*) FILTER (
        WHERE severity = 'CRITICAL'
    ) AS critical_alerts,

    COUNT(*) FILTER (
        WHERE severity = 'HIGH'
    ) AS high_alerts,

    COUNT(*) FILTER (
        WHERE severity = 'MEDIUM'
    ) AS medium_alerts,

    MAX(detected_at) AS last_detection

FROM detection_alerts
GROUP BY source_ip;

-- ============================================================
-- QUERY 9: ALERT AGGREGATION
-- ============================================================

SELECT
    alert_type,
    severity,
    COUNT(*) AS total_alerts
FROM detection_alerts
GROUP BY alert_type, severity
ORDER BY total_alerts DESC;

-- ============================================================
-- QUERY 10: UNACKNOWLEDGED ALERTS
-- ============================================================

SELECT *
FROM security_operations_dashboard
WHERE acknowledged = FALSE
ORDER BY
    CASE severity
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH' THEN 2
        WHEN 'MEDIUM' THEN 3
        ELSE 4
    END,
    detected_at DESC;

-- ============================================================
-- QUERY 11: SOURCE RISK REPORT
-- ============================================================

SELECT *
FROM source_risk_summary
ORDER BY
    critical_alerts DESC,
    high_alerts DESC,
    alert_count DESC;

-- ============================================================
-- QUERY 12: DNS VALIDATION TESTS
-- ============================================================

SELECT
    is_valid_dns_query('example.com') AS valid_domain,
    is_valid_dns_query('a..example.com') AS invalid_domain,
    is_valid_dns_query('') AS empty_domain;

-- ============================================================
-- TRANSACTIONAL EVENT INGESTION AND EVALUATION
-- ============================================================

DO $$
DECLARE
    inserted_event BIGINT;
BEGIN
    inserted_event := ingest_network_event(
        1,
        '2026-12-05 10:10:00+00',
        '192.0.2.70',
        '203.0.113.70',
        42000,
        4444,
        'TCP',
        250,
        500,
        NULL
    );

    PERFORM evaluate_network_event(inserted_event);

    RAISE NOTICE 'Processed event ID: %', inserted_event;
END;
$$;

-- ============================================================
-- PROCESS ALL REMAINING EVENTS
-- ============================================================

CALL process_pending_events();

-- ============================================================
-- FINAL REPORTING QUERIES
-- ============================================================

SELECT *
FROM security_operations_dashboard
ORDER BY detected_at DESC;

SELECT *
FROM processing_audit
ORDER BY created_at DESC;

-- The transaction makes schema creation and sample loading atomic.
COMMIT;
