/*
 Day 120: Final Cybersecurity Capstone
 PostgreSQL 14+ synthetic SOC control register.
 Uses fictional data and performs no live security action.
*/
BEGIN;
CREATE SCHEMA IF NOT EXISTS day_120_final_cybersecurity_capstone;
SET search_path TO day_120_final_cybersecurity_capstone,public;
CREATE TABLE IF NOT EXISTS capstone_cases(
 case_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 case_code TEXT NOT NULL UNIQUE,
 title TEXT NOT NULL,
 assessment_scope TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS signal_catalog(
 signal_code TEXT PRIMARY KEY,
 weight INTEGER NOT NULL CHECK(weight BETWEEN 0 AND 100),
 meaning TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS control_observations(
 observation_id TEXT PRIMARY KEY,
 case_id BIGINT NOT NULL REFERENCES capstone_cases(case_id) ON DELETE RESTRICT,
 entity TEXT NOT NULL,
 control_area TEXT NOT NULL,
 observed_at TIMESTAMPTZ NOT NULL,
 confidence NUMERIC(4,3) NOT NULL CHECK(confidence BETWEEN 0 AND 1),
 context TEXT NOT NULL,
 attributes JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE TABLE IF NOT EXISTS control_signals(
 observation_id TEXT NOT NULL REFERENCES control_observations(observation_id) ON DELETE RESTRICT,
 signal_code TEXT NOT NULL REFERENCES signal_catalog(signal_code) ON DELETE RESTRICT,
 PRIMARY KEY(observation_id,signal_code)
);
CREATE INDEX IF NOT EXISTS capstone_time_idx ON control_observations(observed_at);
CREATE INDEX IF NOT EXISTS capstone_attributes_idx ON control_observations USING GIN(attributes);
CREATE OR REPLACE FUNCTION capstone_priority(p_score NUMERIC)
RETURNS TEXT LANGUAGE SQL IMMUTABLE AS $$
 SELECT CASE WHEN COALESCE(p_score,0)>=70 THEN 'HIGH'
             WHEN COALESCE(p_score,0)>=40 THEN 'MEDIUM' ELSE 'LOW' END;
$$;
INSERT INTO capstone_cases(case_code,title,assessment_scope)
VALUES('DAY-120-FINAL','Final Cybersecurity Capstone','Synthetic SOC-lab readiness assessment; not a certification audit.')
ON CONFLICT(case_code) DO NOTHING;
INSERT INTO signal_catalog VALUES ('missing_log_source',15,'A critical log source is not onboarded'),('detection_untested',12,'A detection has not passed a documented validation test'),('runbook_missing',10,'An incident response procedure is missing'),('backup_not_tested',12,'Recovery backup has not been restore-tested'),('mfa_gap',20,'A privileged or high-risk identity lacks required MFA'),('coverage_gap',15,'A required asset or technique area lacks measurable coverage'),('access_review_overdue',10,'A privileged access review is overdue'),('retention_gap',8,'Evidence retention does not meet the exercise policy')
ON CONFLICT(signal_code) DO UPDATE SET weight=EXCLUDED.weight,meaning=EXCLUDED.meaning;
INSERT INTO control_observations(observation_id,case_id,entity,control_area,observed_at,confidence,context,attributes)
VALUES ('CAP-120-01',1,'control:telemetry-onboarding','capstone_control','2026-12-15T21:00:00Z'::timestamptz,0.95,'Capstone review finds cloud audit logs and one network sensor are not connected to the SIEM.','{"control":"telemetry_onboarding","owner":"soc-engineering","status":"PARTIAL","evidence_ref":"architecture-review-01","acceptance_test":"all critical sources report healthy ingestion"}'::jsonb),('CAP-120-02',1,'control:identity-hardening','capstone_control','2026-12-15T21:05:00Z'::timestamptz,0.92,'A privileged identity control, the identity-compromise response runbook and access review require completion.','{"control":"identity_hardening","owner":"iam-team","status":"PARTIAL","evidence_ref":"iam-review-02","acceptance_test":"MFA enforced and privileged groups reviewed"}'::jsonb),('CAP-120-03',1,'control:incident-recovery','capstone_control','2026-12-15T21:10:00Z'::timestamptz,0.85,'The recovery path has not been restore-tested and one high-priority detection lacks validation evidence.','{"control":"incident_recovery","owner":"platform-security","status":"NOT_DONE","evidence_ref":null,"acceptance_test":"restore exercise and detection replay signed off"}'::jsonb),('CAP-120-04',1,'control:evidence-governance','capstone_control','2026-12-15T21:15:00Z'::timestamptz,0.2,'Evidence retention, access control, chain-of-custody template and report review are documented and signed off.','{"control":"evidence_governance","owner":"incident-response","status":"DONE","evidence_ref":"evidence-governance-04","acceptance_test":"retention and evidence handling procedure approved"}'::jsonb),('CAP-120-05',1,'control:detection-engineering','capstone_control','2026-12-15T21:20:00Z'::timestamptz,0.75,'Detection coverage exists for endpoint events but network and cloud telemetry retention is shorter than the capstone objective.','{"control":"detection_engineering","owner":"detection-team","status":"PARTIAL","evidence_ref":"detection-matrix-05","acceptance_test":"coverage mapped, tested and retained for policy duration"}'::jsonb)
ON CONFLICT(observation_id) DO NOTHING;
INSERT INTO control_signals VALUES ('CAP-120-01','missing_log_source'),('CAP-120-01','coverage_gap'),('CAP-120-02','mfa_gap'),('CAP-120-02','runbook_missing'),('CAP-120-02','access_review_overdue'),('CAP-120-03','backup_not_tested'),('CAP-120-03','detection_untested'),('CAP-120-05','coverage_gap'),('CAP-120-05','retention_gap') ON CONFLICT DO NOTHING;
CREATE OR REPLACE VIEW control_risk_assessment AS
SELECT o.observation_id,o.entity,o.control_area,o.observed_at,
 LEAST(100,COALESCE(SUM(s.weight*o.confidence),0))::NUMERIC(6,2) AS risk_score,
 capstone_priority(LEAST(100,COALESCE(SUM(s.weight*o.confidence),0))) AS priority,
 o.attributes->>'owner' AS owner,
 o.attributes->>'status' AS status,
 o.attributes->>'evidence_ref' AS evidence_ref,
 o.context
FROM control_observations o
LEFT JOIN control_signals cs ON cs.observation_id=o.observation_id
LEFT JOIN signal_catalog s ON s.signal_code=cs.signal_code
GROUP BY o.observation_id,o.entity,o.control_area,o.observed_at,o.attributes,o.context;
CREATE OR REPLACE VIEW capstone_readiness_summary AS
SELECT COUNT(*) AS controls_reviewed,
 COUNT(*) FILTER(WHERE UPPER(COALESCE(attributes->>'status','UNKNOWN'))='DONE') AS completed,
 COUNT(*) FILTER(WHERE UPPER(COALESCE(attributes->>'status','UNKNOWN'))='PARTIAL') AS partial,
 COUNT(*) FILTER(WHERE UPPER(COALESCE(attributes->>'status','UNKNOWN'))='NOT_DONE') AS not_done,
 COUNT(*) FILTER(WHERE NULLIF(attributes->>'evidence_ref','') IS NULL) AS missing_evidence
FROM control_observations;
CREATE OR REPLACE VIEW owner_remediation_queue AS
SELECT observation_id,entity,attributes->>'owner' AS owner,
 attributes->>'acceptance_test' AS acceptance_test,
 risk_score,priority,evidence_ref
FROM control_risk_assessment
WHERE status IS DISTINCT FROM 'DONE'
ORDER BY risk_score DESC;
COMMIT;

/* Capstone review queries:
 SELECT * FROM day_120_final_cybersecurity_capstone.control_risk_assessment ORDER BY risk_score DESC;
 SELECT * FROM day_120_final_cybersecurity_capstone.capstone_readiness_summary;
 SELECT * FROM day_120_final_cybersecurity_capstone.owner_remediation_queue;
*/
