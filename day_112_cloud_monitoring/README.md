# Day 112: Cloud Monitoring

## Project objective

Analyze cloud audit records, identify unusual identity and control-plane activity, correlate events by principal and time, and create reviewable monitoring evidence.

This project is a defensive, offline learning implementation. It analyzes invented records and does not connect to a cloud account or modify a running environment.

## Learning outcomes

1. Cloud audit trails and management-plane events
2. Principal, source address, region and API context
3. Burst detection and sequence-based correlation
4. Alert enrichment, severity, retention and investigation handoff

## Synthetic exercise dataset

- **MON-112-01** — `principal:svc-backup`, event `AssumeRole`, confidence 0.82, signals: unusual_region, unusual_api_rate.
- **MON-112-02** — `principal:contractor-24`, event `PutRolePolicy`, confidence 0.91, signals: privilege_change, access_key_created.
- **MON-112-03** — `principal:unknown-test`, event `StopAuditTrail`, confidence 0.97, signals: audit_trail_disabled.
- **MON-112-04** — `principal:contractor-24`, event `ConsoleLogin`, confidence 0.8, signals: failed_auth_burst.

Every record contains an entity, event type, UTC observation time, confidence, signal list, analyst context and structured attributes. The data is intentionally synthetic and should not be interpreted as a finding in a real tenant.

## Scoring model

Each matched signal contributes a transparent weight. The score is capped at 100 and multiplied by the stated confidence:

`score = min(100, sum(signal weights) × confidence)`

LOW is below 40, MEDIUM is 40–69.99 and HIGH is 70 or above. This is a training heuristic, not a probability or final risk assessment.

| Signal | Weight | Meaning |
|---|---:|---|
| `unusual_region` | 15 | Activity originates from a region outside the synthetic baseline |
| `privilege_change` | 25 | A privileged role or policy changed |
| `access_key_created` | 20 | A new long-lived credential was created |
| `audit_trail_disabled` | 30 | Audit collection was disabled or modified |
| `failed_auth_burst` | 20 | Repeated authentication failures require identity review |
| `security_group_change` | 18 | A network exposure control changed |
| `unusual_api_rate` | 18 | API activity is above the exercise baseline |

## Processing flow

1. Load the sample observations.
2. Keep entity, timestamp, source context and attributes.
3. Match signals to the catalogue and disclose unknown signal codes.
4. Calculate a bounded review score.
5. Aggregate observations by principal or resource.
6. Generate a report for an analyst to validate.

## File guide

- `day_112_cloud_monitoring.py`: Python implementation and optional JSON report export.
- `day_112_cloud_monitoring.js`: Node.js implementation using built-in modules.
- `day_112_cloud_monitoring.cpp`: C++17 scoring and summary implementation.
- `day_112_cloud_monitoring.java`: Java 17 implementation using records and collections.
- `day_112_cloud_monitoring.sql`: PostgreSQL tables, constraints, sample data and views.
- `README.md`: concepts, execution, validation and reflection.

## Run instructions

Python 3.9+:
```bash
python3 day_112_cloud_monitoring.py
python3 day_112_cloud_monitoring.py --output report.json
```

Node.js 18+:
```bash
node day_112_cloud_monitoring.js
node day_112_cloud_monitoring.js --output report.json
```

C++17:
```bash
g++ -std=c++17 -O2 -Wall -Wextra day_112_cloud_monitoring.cpp -o day_112_cloud_monitoring
./day_112_cloud_monitoring
```

Java 17:
```bash
javac day_112_cloud_monitoring.java
java Day112CloudMonitoring
```

PostgreSQL 14+:
```bash
createdb day_112_lab
psql -d day_112_lab -f day_112_cloud_monitoring.sql
```

Example queries:
```sql
SELECT * FROM day_112_cloud_monitoring.risk_assessment ORDER BY score DESC;
SELECT * FROM day_112_cloud_monitoring.signal_frequency ORDER BY hits DESC;
```

## Topic study notes

### Audit-event monitoring
Cloud monitoring should retain the actor, API action, time, source address, region, resource, result and session context. A single unusual event is often ambiguous. Correlation adds value when a privilege change, new credential and unexpected source occur within a relevant time window. Monitor audit-pipeline health itself: a disabled trail or ingestion delay can create blind spots.
Use baselines that are specific to a role and workload. Avoid hard-coded geographic assumptions, and validate travel or volume anomalies against VPN, service identity and maintenance records.

## Validation checklist

- A record with no signals must remain visible and receive a LOW result.
- Check the score manually for a record with two weighted signals.
- Verify that duplicate IDs are rejected by the primary key.
- Verify that invalid confidence values are rejected by the database check.
- Compare output across Python, JavaScript, C++ and Java.
- Add a benign event and document a potential false positive.
- For live cloud or container controls, require authorized read-only access and an approved assessment scope.

## Safety, limitations and responsible use

Use sanitized exports and authorized lab environments only. These examples do not call provider APIs, inspect production infrastructure or change resource configuration. A configuration snapshot may be stale or incomplete. A missing audit event can represent ingestion failure rather than absence of activity. Validate each finding against the source platform, owner, change record and business context. Use least-privilege access and protect report files.

## Suggested extensions

1. Add schema validation and versioned telemetry contracts.
2. Add source provenance, collection time and parser version.
3. Add policy baselines per workload and business tier.
4. Add unit tests, labelled examples and false-positive tracking.
5. Store analyst disposition separately from machine-generated scoring.

## Review questions

1. Which additional context would confirm the strongest signal?
2. How can a legitimate system change appear suspicious?
3. Which controls are owned by the cloud provider and which by the customer?
4. How should the SOC detect failures in its own audit pipeline?
5. What evidence is required before escalating a finding?

## Completion checklist

- [ ] Explain each learning outcome in your own words.
- [ ] Run all four programming-language implementations.
- [ ] Execute the PostgreSQL file and inspect the views.
- [ ] Add two synthetic test records and calculate expected results.
- [ ] Document one false positive, one telemetry gap and one improvement.
