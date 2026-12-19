# Day 117: Advanced SOC Engineering

## Objective

Design a resilient SOC telemetry and detection pipeline with normalization, data-quality checks, enrichment, deduplication, correlation, pipeline health and measurable service levels.

The project demonstrates a defensive workflow through synthetic, offline observations. It does not connect to a real SIEM, SOAR service, endpoint, cloud tenant or identity provider.

## Learning outcomes

1. Define telemetry architecture, event contracts and schema versions.
2. Normalize timestamps, identifiers, actors, assets and event categories.
3. Correlate events using entity keys and bounded time windows.
4. Monitor parser failures, event lag, duplicates, dead-letter queues and detection lifecycle metrics.

## Sample observations

- **SOC-117-01** — `pipeline:windows-endpoint`, `ingestion_health`, confidence 0.94; signals: parser_failure, pipeline_lag.
- **SOC-117-02** — `incident-correlation:INC-77`, `correlation`, confidence 0.91; signals: cross_source_correlation, high_confidence_detection.
- **SOC-117-03** — `pipeline:cloud-audit`, `data_quality`, confidence 0.82; signals: duplicate_event, clock_skew, missing_asset_context.

Records include identifiers, entity, event type, timestamp, confidence, signal codes, analyst context and structured attributes. They are fictional training examples.

## Assessment model

`risk_score = min(100, sum(signal weight) × confidence)`

Priority bands are LOW below 40, MEDIUM from 40 to 69.99 and HIGH at 70 or above. This is a transparent learning heuristic, not a probability or final incident classification.

| Signal | Weight | Description |
|---|---:|---|
| `parser_failure` | 12 | Event parser rejected or could not normalize a record |
| `duplicate_event` | 15 | Duplicate event identifier detected |
| `clock_skew` | 10 | Event timestamp falls outside expected clock-skew tolerance |
| `missing_asset_context` | 12 | Asset inventory enrichment is missing |
| `cross_source_correlation` | 20 | Independent sources support the same detection hypothesis |
| `high_confidence_detection` | 22 | Detection confidence crosses the exercise threshold |
| `pipeline_lag` | 18 | Ingestion or processing delay exceeds the service objective |

## Workflow

1. Load observations into the assessment engine.
2. Match signal codes against the documented catalogue.
3. Calculate a bounded priority score.
4. Apply the topic summary, preserving provenance and context.
5. Produce a human-readable report.
6. Validate evidence and document analyst disposition separately.

## Files

- `day_117_advanced_soc_engineering.py`: Python scoring, topic summaries and optional JSON output.
- `day_117_advanced_soc_engineering.js`: Node.js equivalent using standard modules.
- `day_117_advanced_soc_engineering.cpp`: C++17 typed event and scoring implementation.
- `day_117_advanced_soc_engineering.java`: Java 17 record-based implementation.
- `day_117_advanced_soc_engineering.sql`: PostgreSQL tables, seed data and analysis views.
- `README.md`: concepts, run instructions, safeguards and exercises.

## Run

Python 3.9+:
```bash
python3 day_117_advanced_soc_engineering.py
python3 day_117_advanced_soc_engineering.py --output report.json
```

Node.js 18+:
```bash
node day_117_advanced_soc_engineering.js
node day_117_advanced_soc_engineering.js --output report.json
```

C++17:
```bash
g++ -std=c++17 -O2 -Wall -Wextra day_117_advanced_soc_engineering.cpp -o day_117_advanced_soc_engineering
./day_117_advanced_soc_engineering
```

Java 17:
```bash
javac day_117_advanced_soc_engineering.java
java Day117AdvancedSocEngineering
```

PostgreSQL 14+:
```bash
createdb day_117_lab
psql -d day_117_lab -f day_117_advanced_soc_engineering.sql
```

Explore the SQL views:
```sql
SELECT * FROM day_117_advanced_soc_engineering.risk_assessment ORDER BY score DESC;
SELECT * FROM day_117_advanced_soc_engineering.signal_frequency ORDER BY hits DESC;
```

## Topic notes

### SOC pipeline engineering
A production telemetry architecture separates collection, transport, parsing, normalization, enrichment, correlation, detection, case management and retention. Define a versioned event contract with source identity, event time, ingestion time, tenant, principal, asset, action, result and a stable event identifier. Monitor freshness, parser error ratio, duplicate rate, queue depth, dropped events and dead-letter count.
Correlate events by normalized user, host, session or resource identifiers within a documented time window. Keep raw events available so transformations can be audited. Detection logic should be tested, versioned and measured for precision, recall, false-positive rate and operational cost.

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
