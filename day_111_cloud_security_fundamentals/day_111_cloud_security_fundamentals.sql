-- Day 111: Cloud Security Fundamentals; PostgreSQL 14+; offline synthetic defensive dataset.
BEGIN;
CREATE SCHEMA IF NOT EXISTS day_111_cloud_security_fundamentals;
SET search_path TO day_111_cloud_security_fundamentals,public;
CREATE TABLE IF NOT EXISTS cases(case_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,case_code TEXT UNIQUE NOT NULL,title TEXT NOT NULL,mode TEXT NOT NULL,scope TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS signal_catalog(signal_code TEXT PRIMARY KEY,weight INTEGER NOT NULL CHECK(weight BETWEEN 0 AND 100),meaning TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS observations(observation_id TEXT PRIMARY KEY,case_id BIGINT NOT NULL REFERENCES cases(case_id),entity TEXT NOT NULL,event_type TEXT NOT NULL,observed_at TIMESTAMPTZ NOT NULL,confidence NUMERIC(4,3) NOT NULL CHECK(confidence BETWEEN 0 AND 1),context TEXT NOT NULL,attributes JSONB NOT NULL DEFAULT '{}'::jsonb);
CREATE TABLE IF NOT EXISTS observation_signals(observation_id TEXT REFERENCES observations(observation_id) ON DELETE RESTRICT,signal_code TEXT REFERENCES signal_catalog(signal_code),PRIMARY KEY(observation_id,signal_code));
CREATE INDEX IF NOT EXISTS observations_entity_time_idx ON observations(entity,observed_at);
CREATE INDEX IF NOT EXISTS observations_attributes_idx ON observations USING GIN(attributes);
CREATE OR REPLACE FUNCTION risk_band(n NUMERIC) RETURNS TEXT LANGUAGE SQL IMMUTABLE AS $$ SELECT CASE WHEN COALESCE(n,0)>=70 THEN 'HIGH' WHEN COALESCE(n,0)>=40 THEN 'MEDIUM' ELSE 'LOW' END $$;
INSERT INTO cases(case_code,title,mode,scope) VALUES('DAY-111-LAB','Cloud Security Fundamentals','cloud_security_fundamentals','Synthetic observations only; no external system is queried.') ON CONFLICT(case_code) DO NOTHING;
INSERT INTO signal_catalog VALUES
('public_storage',30,'Storage resource is configured for public access'),
('broad_admin_role',25,'Identity role grants broader permissions than required'),
('audit_logging_disabled',30,'A required audit source is disabled or absent'),
('unencrypted_storage',15,'Sensitive data store lacks an encryption control'),
('unrestricted_ingress',20,'Network rule allows traffic from an overly broad source range'),
('stale_credential',18,'Credential age exceeds the example policy threshold'),
('mfa_missing',20,'Privileged identity lacks the required MFA control')
ON CONFLICT(signal_code) DO UPDATE SET weight=EXCLUDED.weight,meaning=EXCLUDED.meaning;
INSERT INTO observations(observation_id,case_id,entity,event_type,observed_at,confidence,context,attributes) VALUES
('CLD-111-01',1,'storage-finance-archive','cloud_asset_review','2026-12-15T12:00:00Z'::timestamptz,0.98,'Synthetic object-storage inventory shows public-read configuration and no encryption flag.','{"provider":"provider-neutral","resource_type":"object_storage","environment":"production","owner":"finance-platform"}'::jsonb),
('CLD-111-02',1,'role-automation-admin','iam_policy_review','2026-12-15T12:10:00Z'::timestamptz,0.9,'Automation identity has wildcard administrative scope and no MFA exemption review.','{"provider":"provider-neutral","resource_type":"iam_role","environment":"production","owner":"cloud-platform"}'::jsonb),
('CLD-111-03',1,'vnet-shared-services','network_configuration_review','2026-12-15T12:16:00Z'::timestamptz,0.87,'An ingress rule is broader than the approved baseline and flow logging is disabled.','{"provider":"provider-neutral","resource_type":"virtual_network","environment":"staging","owner":"network-team"}'::jsonb)
ON CONFLICT(observation_id) DO NOTHING;
INSERT INTO observation_signals VALUES
('CLD-111-01','public_storage'),
('CLD-111-01','unencrypted_storage'),
('CLD-111-02','broad_admin_role'),
('CLD-111-02','mfa_missing'),
('CLD-111-03','unrestricted_ingress'),
('CLD-111-03','audit_logging_disabled')
ON CONFLICT DO NOTHING;
CREATE OR REPLACE VIEW risk_assessment AS
SELECT o.observation_id,o.entity,o.event_type,o.observed_at,o.confidence,
 LEAST(100,COALESCE(SUM(c.weight*o.confidence),0))::NUMERIC(6,2) AS risk_score,
 risk_band(LEAST(100,COALESCE(SUM(c.weight*o.confidence),0))) AS priority,
 COUNT(s.signal_code) AS signal_count,o.context,o.attributes
FROM observations o LEFT JOIN observation_signals s USING(observation_id)
LEFT JOIN signal_catalog c USING(signal_code)
GROUP BY o.observation_id,o.entity,o.event_type,o.observed_at,o.confidence,o.context,o.attributes;
CREATE OR REPLACE VIEW signal_frequency AS
SELECT c.signal_code,c.meaning,COUNT(*) AS hits FROM observation_signals s JOIN signal_catalog c USING(signal_code) GROUP BY c.signal_code,c.meaning;
COMMIT;
-- Review:
-- SELECT * FROM day_111_cloud_security_fundamentals.risk_assessment ORDER BY risk_score DESC;
-- SELECT * FROM day_111_cloud_security_fundamentals.signal_frequency ORDER BY hits DESC;
-- SELECT entity,count(*) FROM day_111_cloud_security_fundamentals.observations GROUP BY entity;
