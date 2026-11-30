-- ============================================================
-- MITRE ATT&CK MAPPING AND THREAT INTELLIGENCE DATABASE
-- PostgreSQL 15+
--
-- Models:
-- ATT&CK tactics, techniques, sub-techniques, procedures,
-- security evidence, mapping decisions, analysts,
-- data sources, detection coverage and validation.
--
-- ATT&CK identifiers and sample records are illustrative.
-- Validate current technique metadata against the applicable
-- official ATT&CK release before operational deployment.
-- ============================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS attack_intelligence;

SET search_path TO attack_intelligence, public;

-- ------------------------------------------------------------
-- ENUMERATIONS
-- ------------------------------------------------------------

CREATE TYPE mapping_status AS ENUM (
    'proposed',
    'validated',
    'rejected',
    'needs_review'
);

CREATE TYPE evidence_severity AS ENUM (
    'low',
    'medium',
    'high',
    'critical'
);

CREATE TYPE evidence_status AS ENUM (
    'new',
    'analyzed',
    'confirmed',
    'closed'
);

CREATE TYPE review_decision AS ENUM (
    'approved',
    'changes_requested',
    'commented',
    'dismissed'
);

-- ------------------------------------------------------------
-- ANALYSTS
-- ------------------------------------------------------------

CREATE TABLE analysts (
    analyst_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    display_name VARCHAR(200) NOT NULL,
    role VARCHAR(40) NOT NULL CHECK (
        role IN (
            'analyst',
            'senior_analyst',
            'threat_hunter',
            'administrator'
        )
    ),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ------------------------------------------------------------
-- ATT&CK RELEASES
-- ------------------------------------------------------------

CREATE TABLE attack_releases (
    release_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    release_name VARCHAR(40) NOT NULL UNIQUE,
    domain VARCHAR(30) NOT NULL DEFAULT 'enterprise'
        CHECK (domain IN ('enterprise', 'mobile', 'ics')),
    release_date DATE NOT NULL,
    source_reference TEXT,
    imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ------------------------------------------------------------
-- TACTICS
-- ------------------------------------------------------------

CREATE TABLE tactics (
    tactic_id VARCHAR(12) PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    short_name VARCHAR(100) NOT NULL UNIQUE,
    description TEXT NOT NULL
);

-- ------------------------------------------------------------
-- TECHNIQUES AND SUB-TECHNIQUES
-- ------------------------------------------------------------

CREATE TABLE techniques (
    technique_id VARCHAR(20) PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    is_subtechnique BOOLEAN NOT NULL DEFAULT FALSE,
    parent_technique_id VARCHAR(20)
        REFERENCES techniques(technique_id),
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    deprecated BOOLEAN NOT NULL DEFAULT FALSE,
    detection_guidance TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (
        (is_subtechnique = FALSE AND parent_technique_id IS NULL)
        OR
        (is_subtechnique = TRUE AND parent_technique_id IS NOT NULL)
    ),

    CHECK (
        parent_technique_id IS NULL
        OR parent_technique_id <> technique_id
    )
);

CREATE INDEX idx_techniques_parent
ON techniques(parent_technique_id);

CREATE INDEX idx_techniques_name
ON techniques USING GIN (to_tsvector('english', name));

-- ------------------------------------------------------------
-- RELEASE-SPECIFIC TECHNIQUE AVAILABILITY
-- ------------------------------------------------------------

CREATE TABLE release_techniques (
    release_id BIGINT NOT NULL
        REFERENCES attack_releases(release_id),
    technique_id VARCHAR(20) NOT NULL
        REFERENCES techniques(technique_id),
    PRIMARY KEY (release_id, technique_id)
);

-- ------------------------------------------------------------
-- TECHNIQUE-TO-TACTIC RELATIONSHIP
-- A technique can be associated with multiple tactics.
-- ------------------------------------------------------------

CREATE TABLE technique_tactics (
    technique_id VARCHAR(20) NOT NULL
        REFERENCES techniques(technique_id),
    tactic_id VARCHAR(12) NOT NULL
        REFERENCES tactics(tactic_id),
    PRIMARY KEY (technique_id, tactic_id)
);

CREATE INDEX idx_technique_tactics_tactic
ON technique_tactics(tactic_id);

-- ------------------------------------------------------------
-- DATA SOURCES
-- ------------------------------------------------------------

CREATE TABLE data_sources (
    data_source_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_name VARCHAR(150) NOT NULL UNIQUE,
    source_type VARCHAR(60) NOT NULL,
    description TEXT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE
);

-- ------------------------------------------------------------
-- DETECTION DATA COMPONENTS
-- ------------------------------------------------------------

CREATE TABLE data_components (
    component_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    data_source_id BIGINT NOT NULL
        REFERENCES data_sources(data_source_id),
    component_name VARCHAR(150) NOT NULL,
    description TEXT NOT NULL,
    UNIQUE (data_source_id, component_name)
);

-- ------------------------------------------------------------
-- TECHNIQUE DATA COMPONENT RELATIONSHIP
-- ------------------------------------------------------------

CREATE TABLE technique_data_components (
    technique_id VARCHAR(20) NOT NULL
        REFERENCES techniques(technique_id),
    component_id BIGINT NOT NULL
        REFERENCES data_components(component_id),
    PRIMARY KEY (technique_id, component_id)
);

-- ------------------------------------------------------------
-- ADVERSARY PROCEDURES
-- Procedures describe observed or documented behavior.
-- They are not synonymous with technique definitions.
-- ------------------------------------------------------------

CREATE TABLE procedures (
    procedure_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    procedure_reference VARCHAR(150) NOT NULL UNIQUE,
    technique_id VARCHAR(20) NOT NULL
        REFERENCES techniques(technique_id),
    procedure_name VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    threat_actor VARCHAR(150),
    malware_family VARCHAR(150),
    source_reference TEXT,
    observed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_procedures_technique
ON procedures(technique_id);

-- ------------------------------------------------------------
-- SECURITY EVIDENCE
-- ------------------------------------------------------------

CREATE TABLE evidence (
    evidence_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    external_reference VARCHAR(150) NOT NULL UNIQUE,
    event_type VARCHAR(150) NOT NULL,
    description TEXT NOT NULL,
    data_source_id BIGINT NOT NULL
        REFERENCES data_sources(data_source_id),
    severity evidence_severity NOT NULL,
    status evidence_status NOT NULL DEFAULT 'new',
    event_timestamp TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    raw_event JSONB NOT NULL DEFAULT '{}'::JSONB,
    indicators TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    assigned_analyst BIGINT REFERENCES analysts(analyst_id),

    CHECK (jsonb_typeof(raw_event) = 'object')
);

CREATE INDEX idx_evidence_timestamp
ON evidence(event_timestamp DESC);

CREATE INDEX idx_evidence_severity_status
ON evidence(severity, status);

CREATE INDEX idx_evidence_raw_event
ON evidence USING GIN(raw_event);

CREATE INDEX idx_evidence_indicators
ON evidence USING GIN(indicators);

-- ------------------------------------------------------------
-- ATT&CK MAPPING DECISIONS
-- One evidence item can support multiple techniques.
-- ------------------------------------------------------------

CREATE TABLE attack_mappings (
    mapping_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    evidence_id BIGINT NOT NULL
        REFERENCES evidence(evidence_id),
    technique_id VARCHAR(20) NOT NULL
        REFERENCES techniques(technique_id),
    confidence NUMERIC(5,4) NOT NULL
        CHECK (confidence BETWEEN 0 AND 1),
    rationale TEXT NOT NULL,
    status mapping_status NOT NULL DEFAULT 'proposed',
    analyst_id BIGINT NOT NULL
        REFERENCES analysts(analyst_id),
    release_id BIGINT NOT NULL
        REFERENCES attack_releases(release_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    validated_at TIMESTAMPTZ,
    reviewed_at TIMESTAMPTZ,

    UNIQUE (evidence_id, technique_id, release_id),

    CHECK (LENGTH(TRIM(rationale)) > 0),

    CHECK (
        (status = 'validated' AND validated_at IS NOT NULL)
        OR
        (status <> 'validated')
    )
);

CREATE INDEX idx_mappings_technique
ON attack_mappings(technique_id);

CREATE INDEX idx_mappings_status
ON attack_mappings(status);

CREATE INDEX idx_mappings_confidence
ON attack_mappings(confidence DESC);

CREATE INDEX idx_mappings_analyst
ON attack_mappings(analyst_id, created_at DESC);

-- ------------------------------------------------------------
-- MAPPING REVIEW HISTORY
-- ------------------------------------------------------------

CREATE TABLE mapping_reviews (
    review_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mapping_id BIGINT NOT NULL
        REFERENCES attack_mappings(mapping_id),
    reviewer_id BIGINT NOT NULL
        REFERENCES analysts(analyst_id),
    decision review_decision NOT NULL,
    comments TEXT NOT NULL,
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_mapping_reviews_mapping
ON mapping_reviews(mapping_id, reviewed_at DESC);

-- ------------------------------------------------------------
-- AUDIT HISTORY
-- ------------------------------------------------------------

CREATE TABLE mapping_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mapping_id BIGINT NOT NULL,
    previous_status mapping_status,
    new_status mapping_status NOT NULL,
    changed_by BIGINT REFERENCES analysts(analyst_id),
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    change_reason TEXT NOT NULL
);

-- ------------------------------------------------------------
-- VALIDATION TRIGGER
-- Prevent invalid status transitions and preserve audit history.
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_mapping_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status = 'validated' THEN
            IF NEW.validated_at IS NULL THEN
                RAISE EXCEPTION
                    'Validated mapping requires validation timestamp';
            END IF;
        END IF;

        RETURN NEW;
    END IF;

    IF OLD.status = 'rejected'
       AND NEW.status <> 'rejected' THEN
        RAISE EXCEPTION
            'Rejected mappings cannot be reopened directly';
    END IF;

    IF OLD.status = 'proposed'
       AND NEW.status NOT IN (
           'validated',
           'rejected',
           'needs_review'
       ) THEN
        RAISE EXCEPTION 'Invalid proposed mapping transition';
    END IF;

    IF OLD.status = 'needs_review'
       AND NEW.status NOT IN ('validated', 'rejected') THEN
        RAISE EXCEPTION 'Invalid review transition';
    END IF;

    IF OLD.status = 'validated'
       AND NEW.status NOT IN ('needs_review', 'rejected') THEN
        RAISE EXCEPTION 'Invalid validated mapping transition';
    END IF;

    IF NEW.status = 'validated' AND NEW.validated_at IS NULL THEN
        NEW.validated_at := NOW();
    END IF;

    INSERT INTO mapping_audit (
        mapping_id,
        previous_status,
        new_status,
        changed_by,
        change_reason
    )
    VALUES (
        OLD.mapping_id,
        OLD.status,
        NEW.status,
        NEW.analyst_id,
        'Mapping state transition'
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_mapping_transition
BEFORE INSERT OR UPDATE OF status
ON attack_mappings
FOR EACH ROW
EXECUTE FUNCTION validate_mapping_transition();

-- ------------------------------------------------------------
-- BRANCH-STYLE MAPPING VALIDATION SERVICE
-- A mapping is not considered validated solely because
-- an automated classifier proposed it.
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_attack_mapping(
    p_mapping_id BIGINT,
    p_analyst_id BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
    v_mapping attack_mappings%ROWTYPE;
    v_analyst_active BOOLEAN;
BEGIN
    SELECT *
    INTO v_mapping
    FROM attack_mappings
    WHERE mapping_id = p_mapping_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Mapping % not found', p_mapping_id;
    END IF;

    SELECT active
    INTO v_analyst_active
    FROM analysts
    WHERE analyst_id = p_analyst_id;

    IF NOT FOUND OR NOT v_analyst_active THEN
        RAISE EXCEPTION 'Active analyst required';
    END IF;

    IF v_mapping.status NOT IN ('proposed', 'needs_review') THEN
        RAISE EXCEPTION 'Mapping is not eligible for validation';
    END IF;

    UPDATE attack_mappings
    SET status = 'validated',
        analyst_id = p_analyst_id,
        validated_at = NOW(),
        reviewed_at = NOW()
    WHERE mapping_id = p_mapping_id;
END;
$$;

-- ------------------------------------------------------------
-- MAPPING QUALITY VIEW
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW mapping_quality AS
SELECT
    m.mapping_id,
    e.external_reference,
    e.event_type,
    e.severity,
    t.technique_id,
    t.name AS technique_name,
    t.is_subtechnique,
    parent.name AS parent_technique,
    m.confidence,
    m.status,
    a.username AS analyst,
    r.release_name,
    m.created_at,
    m.validated_at
FROM attack_mappings m
JOIN evidence e
    ON e.evidence_id = m.evidence_id
JOIN techniques t
    ON t.technique_id = m.technique_id
LEFT JOIN techniques parent
    ON parent.technique_id = t.parent_technique_id
JOIN analysts a
    ON a.analyst_id = m.analyst_id
JOIN attack_releases r
    ON r.release_id = m.release_id;

-- ------------------------------------------------------------
-- TACTIC COVERAGE VIEW
-- Only validated mappings contribute to validated coverage.
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW tactic_coverage AS
SELECT
    ta.tactic_id,
    ta.name AS tactic_name,
    COUNT(DISTINCT m.technique_id) AS mapped_techniques,
    COUNT(DISTINCT m.evidence_id) AS supporting_evidence
FROM tactics ta
LEFT JOIN technique_tactics tt
    ON tt.tactic_id = ta.tactic_id
LEFT JOIN attack_mappings m
    ON m.technique_id = tt.technique_id
   AND m.status = 'validated'
GROUP BY ta.tactic_id, ta.name;

-- ------------------------------------------------------------
-- SAMPLE RELEASE
-- The release label is illustrative and must be reconciled
-- with the actual imported ATT&CK release in production.
-- ------------------------------------------------------------

INSERT INTO attack_releases (
    release_name,
    domain,
    release_date,
    source_reference
)
VALUES (
    'Enterprise-Reference-2026',
    'enterprise',
    DATE '2026-11-30',
    'Illustrative reference dataset'
);

-- ------------------------------------------------------------
-- SAMPLE TACTICS
-- ------------------------------------------------------------

INSERT INTO tactics VALUES
('TA0043', 'Reconnaissance', 'reconnaissance',
 'Gathering information to plan operations'),
('TA0042', 'Resource Development', 'resource-development',
 'Establishing resources for operations'),
('TA0001', 'Initial Access', 'initial-access',
 'Obtaining initial access to a system'),
('TA0002', 'Execution', 'execution',
 'Running malicious code'),
('TA0003', 'Persistence', 'persistence',
 'Maintaining access'),
('TA0004', 'Privilege Escalation', 'privilege-escalation',
 'Obtaining higher permissions'),
('TA0005', 'Defense Evasion', 'defense-evasion',
 'Avoiding security defenses'),
('TA0006', 'Credential Access', 'credential-access',
 'Obtaining credentials'),
('TA0007', 'Discovery', 'discovery',
 'Understanding the environment'),
('TA0008', 'Lateral Movement', 'lateral-movement',
 'Moving between systems'),
('TA0009', 'Collection', 'collection',
 'Gathering target information'),
('TA0011', 'Command and Control', 'command-and-control',
 'Communicating with compromised systems'),
('TA0010', 'Exfiltration', 'exfiltration',
 'Removing collected information'),
('TA0040', 'Impact', 'impact',
 'Disrupting or manipulating systems and data');

-- ------------------------------------------------------------
-- SAMPLE TECHNIQUES
-- ------------------------------------------------------------

INSERT INTO techniques (
    technique_id,
    name,
    description,
    is_subtechnique,
    parent_technique_id,
    detection_guidance
)
VALUES
(
    'T1059',
    'Command and Scripting Interpreter',
    'Execution using command and scripting interpreters.',
    FALSE, NULL,
    'Monitor command interpreter process activity.'
),
(
    'T1059.001',
    'PowerShell',
    'Execution using PowerShell.',
    TRUE, 'T1059',
    'Monitor PowerShell process and script execution.'
),
(
    'T1003',
    'OS Credential Dumping',
    'Obtaining credentials from operating system stores.',
    FALSE, NULL,
    'Monitor suspicious credential access.'
),
(
    'T1003.001',
    'LSASS Memory',
    'Accessing LSASS memory to obtain credentials.',
    TRUE, 'T1003',
    'Monitor suspicious LSASS process access.'
),
(
    'T1021',
    'Remote Services',
    'Using remote services to access other systems.',
    FALSE, NULL,
    'Monitor remote authentication and session activity.'
),
(
    'T1021.001',
    'Remote Desktop Protocol',
    'Using RDP for remote system access.',
    TRUE, 'T1021',
    'Monitor unusual RDP authentication.'
),
(
    'T1566',
    'Phishing',
    'Using phishing messages for initial access.',
    FALSE, NULL,
    'Analyze email and associated delivery activity.'
),
(
    'T1566.001',
    'Spearphishing Attachment',
    'Using malicious attachments in targeted phishing.',
    TRUE, 'T1566',
    'Inspect attachments and associated process execution.'
),
(
    'T1071',
    'Application Layer Protocol',
    'Using application protocols for C2.',
    FALSE, NULL,
    'Analyze network protocol behavior.'
),
(
    'T1071.001',
    'Web Protocols',
    'Using web protocols for C2.',
    TRUE, 'T1071',
    'Analyze unusual HTTP and HTTPS traffic.'
),
(
    'T1041',
    'Exfiltration Over C2 Channel',
    'Exfiltrating data over an existing C2 channel.',
    FALSE, NULL,
    'Inspect outbound data transfer patterns.'
),
(
    'T1486',
    'Data Encrypted for Impact',
    'Encrypting data to disrupt availability.',
    FALSE, NULL,
    'Monitor mass file modifications and encryption.'
);

INSERT INTO release_techniques (
    release_id,
    technique_id
)
SELECT
    r.release_id,
    t.technique_id
FROM attack_releases r
CROSS JOIN techniques t
WHERE r.release_name = 'Enterprise-Reference-2026';

-- ------------------------------------------------------------
-- TECHNIQUE-TACTIC RELATIONSHIPS
-- ------------------------------------------------------------

INSERT INTO technique_tactics VALUES
('T1059', 'TA0002'),
('T1059.001', 'TA0002'),
('T1003', 'TA0006'),
('T1003.001', 'TA0006'),
('T1021', 'TA0008'),
('T1021.001', 'TA0008'),
('T1566', 'TA0001'),
('T1566.001', 'TA0001'),
('T1071', 'TA0011'),
('T1071.001', 'TA0011'),
('T1041', 'TA0010'),
('T1486', 'TA0040');

-- ------------------------------------------------------------
-- DATA SOURCES AND COMPONENTS
-- ------------------------------------------------------------

INSERT INTO data_sources (
    source_name,
    source_type,
    description
)
VALUES
('Endpoint Detection', 'EDR',
 'Endpoint process and memory telemetry'),
('Windows Security Logs', 'EVENT_LOG',
 'Authentication and system security events'),
('Network IDS', 'NETWORK',
 'Network traffic and protocol telemetry'),
('Email Security Gateway', 'EMAIL',
 'Email delivery and attachment inspection');

INSERT INTO data_components (
    data_source_id,
    component_name,
    description
)
SELECT
    data_source_id,
    'Process Access',
    'Process creation and process memory access'
FROM data_sources
WHERE source_name = 'Endpoint Detection';

INSERT INTO data_components (
    data_source_id,
    component_name,
    description
)
SELECT
    data_source_id,
    'Authentication Events',
    'Remote authentication and session creation'
FROM data_sources
WHERE source_name = 'Windows Security Logs';

INSERT INTO data_components (
    data_source_id,
    component_name,
    description
)
SELECT
    data_source_id,
    'Network Connections',
    'Outbound network connection metadata'
FROM data_sources
WHERE source_name = 'Network IDS';

INSERT INTO data_components (
    data_source_id,
    component_name,
    description
)
SELECT
    data_source_id,
    'Email Attachments',
    'Email attachment and delivery metadata'
FROM data_sources
WHERE source_name = 'Email Security Gateway';

INSERT INTO technique_data_components (
    technique_id,
    component_id
)
SELECT
    t.technique_id,
    dc.component_id
FROM techniques t
JOIN data_components dc
    ON (
        t.technique_id IN ('T1059.001', 'T1003.001')
        AND dc.component_name = 'Process Access'
    )
    OR (
        t.technique_id = 'T1021.001'
        AND dc.component_name = 'Authentication Events'
    )
    OR (
        t.technique_id = 'T1071.001'
        AND dc.component_name = 'Network Connections'
    )
    OR (
        t.technique_id = 'T1566.001'
        AND dc.component_name = 'Email Attachments'
    );

-- ------------------------------------------------------------
-- ANALYST RECORDS
-- ------------------------------------------------------------

INSERT INTO analysts (
    username,
    display_name,
    role
)
VALUES
('analyst01', 'Security Analyst One', 'analyst'),
('senior01', 'Senior Security Analyst', 'senior_analyst'),
('hunter01', 'Threat Hunter', 'threat_hunter'),
('admin01', 'Security Administrator', 'administrator');

-- ------------------------------------------------------------
-- PROCEDURE RECORDS
-- These are illustrative documented behavior records.
-- They are not claims of attribution to a specific actor.
-- ------------------------------------------------------------

INSERT INTO procedures (
    procedure_reference,
    technique_id,
    procedure_name,
    description,
    threat_actor,
    malware_family,
    source_reference
)
VALUES
(
    'PROC-001',
    'T1059.001',
    'Encoded PowerShell execution',
    'Observed execution using an encoded PowerShell command.',
    NULL,
    NULL,
    'Internal investigation EV-001'
),
(
    'PROC-002',
    'T1003.001',
    'Suspicious LSASS memory access',
    'Observed unexpected access to LSASS process memory.',
    NULL,
    NULL,
    'Internal investigation EV-002'
),
(
    'PROC-003',
    'T1021.001',
    'Unusual RDP access',
    'Observed unexpected remote desktop authentication.',
    NULL,
    NULL,
    'Internal investigation EV-003'
);

-- ------------------------------------------------------------
-- EVIDENCE RECORDS
-- ------------------------------------------------------------

INSERT INTO evidence (
    external_reference,
    event_type,
    description,
    data_source_id,
    severity,
    event_timestamp,
    raw_event,
    indicators
)
VALUES
(
    'EV-001',
    'powershell_execution',
    'Unusual encoded PowerShell execution.',
    (SELECT data_source_id FROM data_sources
     WHERE source_name = 'Endpoint Detection'),
    'high',
    '2026-11-30 08:00:00+00',
    '{"process":"powershell.exe","encoded":true}'::JSONB,
    ARRAY['powershell.exe', 'encoded_command']
),
(
    'EV-002',
    'lsass_access',
    'Unexpected LSASS memory access.',
    (SELECT data_source_id FROM data_sources
     WHERE source_name = 'Endpoint Detection'),
    'critical',
    '2026-11-30 08:10:00+00',
    '{"process":"lsass.exe","operation":"memory_access"}'::JSONB,
    ARRAY['lsass.exe', 'process_access']
),
(
    'EV-003',
    'rdp_login',
    'Unusual remote desktop authentication.',
    (SELECT data_source_id FROM data_sources
     WHERE source_name = 'Windows Security Logs'),
    'medium',
    '2026-11-30 08:20:00+00',
    '{"protocol":"RDP","authentication":"success"}'::JSONB,
    ARRAY['remote_login', 'RDP']
),
(
    'EV-004',
    'https_beacon',
    'Periodic outbound HTTPS communication.',
    (SELECT data_source_id FROM data_sources
     WHERE source_name = 'Network IDS'),
    'high',
    '2026-11-30 08:30:00+00',
    '{"protocol":"HTTPS","pattern":"periodic"}'::JSONB,
    ARRAY['periodic_connection', 'HTTPS']
),
(
    'EV-005',
    'phishing_attachment',
    'Suspicious email attachment reported.',
    (SELECT data_source_id FROM data_sources
     WHERE source_name = 'Email Security Gateway'),
    'high',
    '2026-11-30 08:40:00+00',
    '{"attachment":"invoice.docm","classification":"suspicious"}'::JSONB,
    ARRAY['macro_document', 'email_attachment']
);

-- ------------------------------------------------------------
-- PROPOSED MAPPINGS
-- ------------------------------------------------------------

INSERT INTO attack_mappings (
    evidence_id,
    technique_id,
    confidence,
    rationale,
    status,
    analyst_id,
    release_id
)
SELECT
    e.evidence_id,
    x.technique_id,
    x.confidence,
    x.rationale,
    'proposed',
    a.analyst_id,
    r.release_id
FROM (
    VALUES
    (
        'EV-001', 'T1059.001',
        0.9500::NUMERIC,
        'PowerShell execution indicator observed.'
    ),
    (
        'EV-002', 'T1003.001',
        0.9000::NUMERIC,
        'Suspicious LSASS process memory access observed.'
    ),
    (
        'EV-003', 'T1021.001',
        0.8800::NUMERIC,
        'Remote Desktop authentication activity observed.'
    ),
    (
        'EV-004', 'T1071.001',
        0.7500::NUMERIC,
        'Periodic HTTPS communication requires investigation.'
    ),
    (
        'EV-005', 'T1566.001',
        0.9200::NUMERIC,
        'Suspicious phishing attachment observed.'
    )
) AS x(
    external_reference,
    technique_id,
    confidence,
    rationale
)
JOIN evidence e
    ON e.external_reference = x.external_reference
JOIN analysts a
    ON a.username = 'senior01'
JOIN attack_releases r
    ON r.release_name = 'Enterprise-Reference-2026';

-- ------------------------------------------------------------
-- REVIEW DECISIONS
-- ------------------------------------------------------------

INSERT INTO mapping_reviews (
    mapping_id,
    reviewer_id,
    decision,
    comments
)
SELECT
    m.mapping_id,
    a.analyst_id,
    'approved',
    'Evidence and technique relationship reviewed.'
FROM attack_mappings m
CROSS JOIN analysts a
WHERE a.username = 'senior01'
AND m.confidence >= 0.85;

-- ------------------------------------------------------------
-- TRANSACTIONAL VALIDATION
-- Only mappings with sufficient confidence and an active
-- senior analyst are validated in this sample workflow.
-- ------------------------------------------------------------

DO $$
DECLARE
    rec RECORD;
BEGIN
    FOR rec IN
        SELECT mapping_id
        FROM attack_mappings
        WHERE confidence >= 0.85
          AND status = 'proposed'
    LOOP
        PERFORM validate_attack_mapping(
            rec.mapping_id,
            (
                SELECT analyst_id
                FROM analysts
                WHERE username = 'senior01'
            )
        );
    END LOOP;
END;
$$;

COMMIT;

-- ============================================================
-- RETRIEVAL QUERIES
-- ============================================================

-- 1. Full ATT&CK technique hierarchy.

SELECT
    t.technique_id,
    t.name,
    t.is_subtechnique,
    parent.technique_id AS parent_id,
    parent.name AS parent_name
FROM techniques t
LEFT JOIN techniques parent
    ON parent.technique_id = t.parent_technique_id
ORDER BY t.technique_id;

-- 2. Techniques associated with individual tactics.

SELECT
    ta.tactic_id,
    ta.name AS tactic,
    t.technique_id,
    t.name AS technique
FROM technique_tactics tt
JOIN tactics ta
    ON ta.tactic_id = tt.tactic_id
JOIN techniques t
    ON t.technique_id = tt.technique_id
ORDER BY ta.tactic_id, t.technique_id;

-- 3. Complete mapping report.

SELECT *
FROM mapping_quality
ORDER BY confidence DESC;

-- ============================================================
-- VALIDATION QUERIES
-- ============================================================

-- 4. Find low-confidence proposed mappings.

SELECT
    mapping_id,
    technique_id,
    confidence,
    rationale
FROM attack_mappings
WHERE confidence < 0.70
AND status = 'proposed';

-- 5. Find evidence without any ATT&CK mapping.

SELECT
    e.external_reference,
    e.event_type,
    e.severity
FROM evidence e
LEFT JOIN attack_mappings m
    ON m.evidence_id = e.evidence_id
WHERE m.mapping_id IS NULL;

-- 6. Identify techniques not yet associated with detection data.

SELECT
    t.technique_id,
    t.name
FROM techniques t
LEFT JOIN technique_data_components tdc
    ON tdc.technique_id = t.technique_id
WHERE tdc.technique_id IS NULL;

-- ============================================================
-- AGGREGATION AND COVERAGE
-- ============================================================

-- 7. Validated tactic coverage.

SELECT *
FROM tactic_coverage
ORDER BY tactic_id;

-- 8. Technique mapping distribution.

SELECT
    t.technique_id,
    t.name,
    COUNT(m.mapping_id) AS mapping_count,
    ROUND(AVG(m.confidence), 4) AS average_confidence,
    COUNT(*) FILTER (
        WHERE m.status = 'validated'
    ) AS validated_count
FROM techniques t
LEFT JOIN attack_mappings m
    ON m.technique_id = t.technique_id
GROUP BY t.technique_id, t.name
ORDER BY mapping_count DESC, t.technique_id;

-- 9. Evidence severity distribution.

SELECT
    severity,
    COUNT(*) AS evidence_count,
    COUNT(*) FILTER (
        WHERE status = 'confirmed'
    ) AS confirmed_count
FROM evidence
GROUP BY severity
ORDER BY severity;

-- ============================================================
-- EVALUATION QUERIES
-- ============================================================

-- 10. Mapping confidence and analyst evaluation.

SELECT
    m.mapping_id,
    m.confidence,
    m.status,
    a.username,
    CASE
        WHEN m.confidence >= 0.90 THEN 'HIGH CONFIDENCE'
        WHEN m.confidence >= 0.70 THEN 'MEDIUM CONFIDENCE'
        ELSE 'LOW CONFIDENCE'
    END AS confidence_category
FROM attack_mappings m
JOIN analysts a
    ON a.analyst_id = m.analyst_id
ORDER BY m.confidence DESC;

-- 11. Techniques with evidence from multiple data sources.

SELECT
    t.technique_id,
    t.name,
    COUNT(DISTINCT e.data_source_id) AS source_count
FROM techniques t
JOIN attack_mappings m
    ON m.technique_id = t.technique_id
JOIN evidence e
    ON e.evidence_id = m.evidence_id
GROUP BY t.technique_id, t.name
HAVING COUNT(DISTINCT e.data_source_id) > 1;

-- ============================================================
-- WORKFLOW PROCESSING
-- ============================================================

-- 12. Analyst review workload.

SELECT
    a.username,
    a.role,
    COUNT(m.mapping_id) AS total_mappings,
    COUNT(*) FILTER (
        WHERE m.status = 'proposed'
    ) AS pending_mappings,
    COUNT(*) FILTER (
        WHERE m.status = 'validated'
    ) AS validated_mappings,
    COUNT(*) FILTER (
        WHERE m.status = 'needs_review'
    ) AS mappings_needing_review
FROM analysts a
LEFT JOIN attack_mappings m
    ON m.analyst_id = a.analyst_id
GROUP BY a.analyst_id, a.username, a.role
ORDER BY total_mappings DESC;

-- 13. Review history.

SELECT
    m.mapping_id,
    t.technique_id,
    a.username AS reviewer,
    mr.decision,
    mr.comments,
    mr.reviewed_at
FROM mapping_reviews mr
JOIN attack_mappings m
    ON m.mapping_id = mr.mapping_id
JOIN techniques t
    ON t.technique_id = m.technique_id
JOIN analysts a
    ON a.analyst_id = mr.reviewer_id
ORDER BY mr.reviewed_at DESC;

-- 14. Procedure-to-technique correlation.

SELECT
    p.procedure_reference,
    p.procedure_name,
    p.technique_id,
    t.name AS technique_name,
    p.threat_actor,
    p.malware_family
FROM procedures p
JOIN techniques t
    ON t.technique_id = p.technique_id
ORDER BY p.technique_id;

-- 15. Detection component coverage.

SELECT
    t.technique_id,
    t.name,
    COUNT(DISTINCT tdc.component_id) AS component_count,
    STRING_AGG(
        DISTINCT dc.component_name,
        ', '
    ) AS available_components
FROM techniques t
LEFT JOIN technique_data_components tdc
    ON tdc.technique_id = t.technique_id
LEFT JOIN data_components dc
    ON dc.component_id = tdc.component_id
GROUP BY t.technique_id, t.name
ORDER BY t.technique_id;

-- ============================================================
-- REPORTING
-- ============================================================

-- 16. Combined intelligence reporting CTE.

WITH mapping_statistics AS (
    SELECT
        m.technique_id,
        COUNT(*) AS total_mappings,
        COUNT(*) FILTER (
            WHERE m.status = 'validated'
        ) AS validated_mappings,
        ROUND(AVG(m.confidence), 4) AS average_confidence
    FROM attack_mappings m
    GROUP BY m.technique_id
),
evidence_statistics AS (
    SELECT
        m.technique_id,
        COUNT(DISTINCT e.evidence_id) AS evidence_count,
        COUNT(DISTINCT e.data_source_id) AS source_count
    FROM attack_mappings m
    JOIN evidence e
        ON e.evidence_id = m.evidence_id
    GROUP BY m.technique_id
)
SELECT
    t.technique_id,
    t.name,
    COALESCE(ms.total_mappings, 0) AS total_mappings,
    COALESCE(ms.validated_mappings, 0) AS validated_mappings,
    COALESCE(es.evidence_count, 0) AS evidence_count,
    COALESCE(es.source_count, 0) AS source_count,
    ms.average_confidence
FROM techniques t
LEFT JOIN mapping_statistics ms
    ON ms.technique_id = t.technique_id
LEFT JOIN evidence_statistics es
    ON es.technique_id = t.technique_id
ORDER BY validated_mappings DESC, t.technique_id;

-- 17. Sub-technique hierarchy and validation coverage.

SELECT
    parent.technique_id AS parent_id,
    parent.name AS parent_name,
    child.technique_id AS subtechnique_id,
    child.name AS subtechnique_name,
    COUNT(m.mapping_id) FILTER (
        WHERE m.status = 'validated'
    ) AS validated_mappings
FROM techniques parent
JOIN techniques child
    ON child.parent_technique_id = parent.technique_id
LEFT JOIN attack_mappings m
    ON m.technique_id = child.technique_id
GROUP BY
    parent.technique_id,
    parent.name,
    child.technique_id,
    child.name
ORDER BY parent.technique_id, child.technique_id;

-- 18. Release-specific ATT&CK coverage.

SELECT
    r.release_name,
    COUNT(DISTINCT rt.technique_id) AS catalog_techniques,
    COUNT(DISTINCT m.technique_id) FILTER (
        WHERE m.status = 'validated'
    ) AS validated_techniques
FROM attack_releases r
LEFT JOIN release_techniques rt
    ON rt.release_id = r.release_id
LEFT JOIN attack_mappings m
    ON m.release_id = r.release_id
GROUP BY r.release_id, r.release_name;

-- 19. Mapping audit trail.

SELECT
    mapping_id,
    previous_status,
    new_status,
    changed_by,
    changed_at,
    change_reason
FROM mapping_audit
ORDER BY changed_at DESC;

-- ============================================================
-- OPERATIONAL NOTES
--
-- 1. Apply row-level security and least-privilege database roles
--    before connecting this schema to an operational SOC.
--
-- 2. Do not store unrestricted raw secrets or credentials in
--    raw_event JSONB.
--
-- 3. Preserve source-event provenance and original timestamps.
--
-- 4. Import official ATT&CK STIX data for complete catalog
--    coverage and release-aware lifecycle management.
--
-- 5. A confidence score is an analytical assessment, not a
--    calibrated probability unless empirically validated.
--
-- 6. A mapping does not independently prove attribution.
--
-- 7. Review revoked and deprecated techniques before reporting.
-- ============================================================
