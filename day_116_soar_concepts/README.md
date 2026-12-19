# Day 116: SOAR Concepts

## Objective

Model a security orchestration playbook as a deterministic, auditable workflow with alert enrichment, branching, idempotency, error handling and approval-gated simulated containment.

The project demonstrates a defensive workflow through synthetic, offline observations. It does not connect to a real SIEM, SOAR service, endpoint, cloud tenant or identity provider.

## Learning outcomes

1. Normalize and enrich alerts before entering a playbook.
2. Design playbook stages, branches, retries, timeouts and dead-letter handling.
3. Use approval gates for high-impact containment actions.
4. Preserve action provenance, idempotency keys, rollback plans and audit events.

## Sample observations

- **SOAR-116-01** — `alert-PHISH-401`, `playbook_alert`, confidence 0.9; signals: phishing_report, malicious_attachment_indicator, high_confidence_enrichment.
- **SOAR-116-02** — `alert-IAM-402`, `playbook_alert`, confidence 0.86; signals: credential_abuse, approval_pending.
- **SOAR-116-03** — `alert-PHISH-403`, `playbook_alert`, confidence 0.92; signals: phishing_report, multiple_recipients.

Records include identifiers, entity, event type, timestamp, confidence, signal codes, analyst context and structured attributes. They are fictional training examples.

## Assessment model

`risk_score = min(100, sum(signal weight) × confidence)`

Priority bands are LOW below 40, MEDIUM from 40 to 69.99 and HIGH at 70 or above. This is a transparent learning heuristic, not a probability or final incident classification.

| Signal | Weight | Description |
|---|---:|---|
| `phishing_report` | 10 | User report initiated the workflow |
| `malicious_attachment_indicator` | 25 | Synthetic attachment reputation requires analyst review |
| `credential_abuse` | 25 | Identity telemetry suggests credential misuse |
| `multiple_recipients` | 12 | Several recipients are associated with the same exercise alert |
| `high_confidence_enrichment` | 18 | Multiple independent mock sources support enrichment |
| `approval_pending` | 8 | A response action is waiting for required human approval |

## Workflow

1. Load observations into the assessment engine.
2. Match signal codes against the documented catalogue.
3. Calculate a bounded priority score.
4. Apply the topic summary, preserving provenance and context.
5. Produce a human-readable report.
6. Validate evidence and document analyst disposition separately.

## Files

- `day_116_soar_concepts.py`: Python scoring, topic summaries and optional JSON output.
- `day_116_soar_concepts.js`: Node.js equivalent using standard modules.
- `day_116_soar_concepts.cpp`: C++17 typed event and scoring implementation.
- `day_116_soar_concepts.java`: Java 17 record-based implementation.
- `day_116_soar_concepts.sql`: PostgreSQL tables, seed data and analysis views.
- `README.md`: concepts, run instructions, safeguards and exercises.

## Run

Python 3.9+:
```bash
python3 day_116_soar_concepts.py
python3 day_116_soar_concepts.py --output report.json
```

Node.js 18+:
```bash
node day_116_soar_concepts.js
node day_116_soar_concepts.js --output report.json
```

C++17:
```bash
g++ -std=c++17 -O2 -Wall -Wextra day_116_soar_concepts.cpp -o day_116_soar_concepts
./day_116_soar_concepts
```

Java 17:
```bash
javac day_116_soar_concepts.java
java Day116SoarConcepts
```

PostgreSQL 14+:
```bash
createdb day_116_lab
psql -d day_116_lab -f day_116_soar_concepts.sql
```

Explore the SQL views:
```sql
SELECT * FROM day_116_soar_concepts.risk_assessment ORDER BY score DESC;
SELECT * FROM day_116_soar_concepts.signal_frequency ORDER BY hits DESC;
```

## Topic notes

### Playbook lifecycle
A playbook normally has a trigger, normalization stage, enrichment stage, decision branches, response proposal, approval gate, execution adapter, verification stage and audit close-out. Retries must be bounded; repeated delivery should not produce repeated side effects. Use an idempotency key such as alert identifier plus action type. A failed integration should move to a retry or dead-letter queue with a recorded error. High-impact actions require a human approver and a rollback path. This repository models the approval decision only: every action is a label ending in simulation and no API is invoked.

## Validation and testing

- Confirm a record without signals remains in output and is assigned LOW.
- Verify the manually calculated score for a row with multiple indicators.
- Ensure invalid confidence values fail database validation.
- Ensure duplicate event identifiers cannot be inserted twice.
- Compare Python, JavaScript, C++ and Java outputs for the same input.
- Add a controlled error scenario and explain how it should be retried or escalated.
- Verify that provenance and timestamps survive every transformation.

## Responsible use and limitations

Operate only with authorized and sanitized data. The examples make no live changes and do not execute response actions. In production, use separate service identities, least privilege, signed integrations, secret management, immutable audit logs, approval gates, rate limits, timeouts, idempotency and rollback procedures. A failed parser or disconnected connector must be visible as a telemetry-health issue rather than silently dropping events.

## Suggested extensions

1. Add versioned JSON schemas for incoming alerts.
2. Add structured error codes and dead-letter persistence.
3. Introduce unit and integration tests for playbook branches.
4. Track service objectives for ingestion freshness and case creation.
5. Separate machine recommendations from approved actions.

## Review questions

1. What makes a playbook idempotent?
2. Which actions should always require human approval?
3. How do you identify an event dropped by a parser?
4. Which event fields are essential for reliable correlation?
5. How do you measure detection quality and pipeline health?

## Completion checklist

- [ ] Explain the architecture and all major stages.
- [ ] Run all four programming-language examples.
- [ ] Execute the SQL and query the result views.
- [ ] Add two synthetic scenarios, including a failure or approval case.
- [ ] Record one limitation, one safeguard and one measurable improvement.
