# Day 113: Container Security

## Project objective

Review container image provenance, build and runtime posture, privilege boundaries, dependency hygiene, secrets handling and supply-chain evidence.

This project is a defensive, offline learning implementation. It analyzes invented records and does not connect to a cloud account or modify a running environment.

## Learning outcomes

1. Image layers, registries, tags and immutable digests
2. Non-root execution, read-only filesystems and Linux capabilities
3. Secrets exposure and build-time versus runtime configuration
4. Image scanning, SBOMs, signing and admission policy

## Synthetic exercise dataset

- **IMG-113-01** — `registry.example.invalid/payments-api:latest`, event `image_posture`, confidence 0.94, signals: latest_tag, root_user, outdated_base_image.
- **IMG-113-02** — `registry.example.invalid/worker:v2.4`, event `runtime_posture`, confidence 0.96, signals: privileged_container, excessive_capabilities.
- **IMG-113-03** — `public-registry.invalid/demo:1.0`, event `build_review`, confidence 0.88, signals: untrusted_registry, secret_in_layer, no_healthcheck.

Every record contains an entity, event type, UTC observation time, confidence, signal list, analyst context and structured attributes. The data is intentionally synthetic and should not be interpreted as a finding in a real tenant.

## Scoring model

Each matched signal contributes a transparent weight. The score is capped at 100 and multiplied by the stated confidence:

`score = min(100, sum(signal weights) × confidence)`

LOW is below 40, MEDIUM is 40–69.99 and HIGH is 70 or above. This is a training heuristic, not a probability or final risk assessment.

| Signal | Weight | Meaning |
|---|---:|---|
| `latest_tag` | 8 | Mutable latest tag weakens reproducibility |
| `privileged_container` | 30 | Container requests privileged host-level access |
| `root_user` | 18 | Workload runs as root without documented need |
| `untrusted_registry` | 20 | Image source is not in the approved registry set |
| `no_healthcheck` | 5 | No health-check metadata is configured |
| `secret_in_layer` | 30 | Build metadata indicates a possible secret in an image layer |
| `excessive_capabilities` | 25 | Container has capabilities beyond the required baseline |
| `outdated_base_image` | 12 | Base image is older than the maintained baseline |

## Processing flow

1. Load the sample observations.
2. Keep entity, timestamp, source context and attributes.
3. Match signals to the catalogue and disclose unknown signal codes.
4. Calculate a bounded review score.
5. Aggregate observations by principal or resource.
6. Generate a report for an analyst to validate.

## File guide

- `day_113_container_security.py`: Python implementation and optional JSON report export.
- `day_113_container_security.js`: Node.js implementation using built-in modules.
- `day_113_container_security.cpp`: C++17 scoring and summary implementation.
- `day_113_container_security.java`: Java 17 implementation using records and collections.
- `day_113_container_security.sql`: PostgreSQL tables, constraints, sample data and views.
- `README.md`: concepts, execution, validation and reflection.

## Run instructions

Python 3.9+:
```bash
python3 day_113_container_security.py
python3 day_113_container_security.py --output report.json
```

Node.js 18+:
```bash
node day_113_container_security.js
node day_113_container_security.js --output report.json
```

C++17:
```bash
g++ -std=c++17 -O2 -Wall -Wextra day_113_container_security.cpp -o day_113_container_security
./day_113_container_security
```

Java 17:
```bash
javac day_113_container_security.java
java Day113ContainerSecurity
```

PostgreSQL 14+:
```bash
createdb day_113_lab
psql -d day_113_lab -f day_113_container_security.sql
```

Example queries:
```sql
SELECT * FROM day_113_container_security.risk_assessment ORDER BY score DESC;
SELECT * FROM day_113_container_security.signal_frequency ORDER BY hits DESC;
```

## Topic study notes

### Container image and runtime posture
An image is a collection of layers plus metadata. A mutable tag such as latest can change without changing a deployment manifest; prefer immutable digests and a controlled registry. Review image provenance, signature verification, software bill of materials, base-image support window and vulnerability results.
At runtime, avoid privileged mode, use a non-root identity, drop unnecessary capabilities, set resource limits and apply read-only filesystems where practical. Secret scanning must account for all image layers: deleting a secret in a later layer does not remove it from earlier history. Rotate exposed credentials and rebuild from a clean context.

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
