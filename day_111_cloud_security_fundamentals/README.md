# Day 111: Cloud Security Fundamentals

## Project objective

Assess provider-neutral cloud resources against shared-responsibility, identity, network, storage, encryption and audit-control baselines.

This is a self-contained defensive learning project. It uses a synthetic dataset, transparent signal weights and reproducible reports. No real endpoint, cloud tenant, cluster, sample file or external threat-intelligence feed is contacted.

## Learning outcomes

1. Explain shared responsibility across IaaS, PaaS and SaaS service models.
2. Review cloud identity roles, federation, MFA and least-privilege access.
3. Assess virtual networks, ingress rules, segmentation and public resource exposure.
4. Evaluate encryption, key ownership, logging and cloud configuration baselines.

## Scenario data

- **CLD-111-01** — `storage-finance-archive`, `cloud_asset_review`, confidence 0.98; signals: public_storage, unencrypted_storage.
- **CLD-111-02** — `role-automation-admin`, `iam_policy_review`, confidence 0.9; signals: broad_admin_role, mfa_missing.
- **CLD-111-03** — `vnet-shared-services`, `network_configuration_review`, confidence 0.87; signals: unrestricted_ingress, audit_logging_disabled.

The exercise uses structured observations with an identifier, entity, event type, UTC timestamp, confidence value, matched signals, analyst context and topic-specific attributes. Preserve all of these fields during ingestion so a score can be traced back to evidence.

## Assessment model

The program adds the configured weight for each matched signal and multiplies the total by the analyst confidence. The final score is capped at 100:

`score = min(100, sum(signal weights) × confidence)`

Priority bands are LOW below 40, MEDIUM from 40 to 69.99, and HIGH at 70 or above. These are educational thresholds only. They are neither probabilities nor a determination that a security incident occurred.

| Signal | Points | Interpretation |
|---|---:|---|
| `public_storage` | 30 | Storage resource is configured for public access |
| `broad_admin_role` | 25 | Identity role grants broader permissions than required |
| `audit_logging_disabled` | 30 | A required audit source is disabled or absent |
| `unencrypted_storage` | 15 | Sensitive data store lacks an encryption control |
| `unrestricted_ingress` | 20 | Network rule allows traffic from an overly broad source range |
| `stale_credential` | 18 | Credential age exceeds the example policy threshold |
| `mfa_missing` | 20 | Privileged identity lacks the required MFA control |

## Architecture

1. Load the embedded training observations.
2. Retain source context, timestamp, entity and attributes.
3. Score only known signal codes and report unknown codes separately.
4. Apply the topic-specific summary, such as a behavior timeline or resource-level grouping.
5. Produce a report suitable for analyst review.
6. Confirm any suspected issue against independent evidence and documented procedures.

## Files

| File | Role |
|---|---|
| `day_111_cloud_security_fundamentals.py` | Python reference implementation and optional JSON export |
| `day_111_cloud_security_fundamentals.js` | Node.js implementation using built-in modules |
| `day_111_cloud_security_fundamentals.cpp` | C++17 implementation of the scoring and summary workflow |
| `day_111_cloud_security_fundamentals.java` | Java 17 implementation using records and collections |
| `day_111_cloud_security_fundamentals.sql` | PostgreSQL schema, constraints, sample records and views |
| `README.md` | Concepts, execution instructions, validation and review |

## Run instructions

Python 3.9+:

```bash
python3 day_111_cloud_security_fundamentals.py
python3 day_111_cloud_security_fundamentals.py --output report.json
```

Node.js 18+:

```bash
node day_111_cloud_security_fundamentals.js
node day_111_cloud_security_fundamentals.js --output report.json
```

C++17:

```bash
g++ -std=c++17 -O2 -Wall -Wextra day_111_cloud_security_fundamentals.cpp -o day_111_cloud_security_fundamentals
./day_111_cloud_security_fundamentals
```

Java 17:

```bash
javac day_111_cloud_security_fundamentals.java
java Day111CloudSecurityFundamentals
```

PostgreSQL 14+:

```bash
createdb day_111_lab
psql -d day_111_lab -f day_111_cloud_security_fundamentals.sql
```

Then inspect:

```sql
SELECT * FROM day_111_cloud_security_fundamentals.risk_assessment ORDER BY risk_score DESC;
SELECT * FROM day_111_cloud_security_fundamentals.signal_frequency ORDER BY hits DESC;
```

## Validation exercises

- Confirm that a record with no signals remains in the result set with a LOW score.
- Add one observation with two known signals and calculate the expected weighted score manually.
- Test a confidence value outside 0–1 in the database and confirm that the check constraint rejects it.
- Test a duplicate observation identifier and confirm the primary key prevents duplicate ingestion.
- Compare the risk band returned by Python, JavaScript, C++ and Java.
- Add a benign event that resembles a security indicator and document the false-positive risk.

## Topic-specific study notes

### Cloud responsibility and control review
Cloud security responsibility is shared between the provider and customer. The precise boundary changes between IaaS, PaaS and SaaS. The customer commonly remains responsible for identity configuration, data classification, access policy, workload settings and appropriate logging. Evaluate resources by owner, environment, business criticality and service-specific control requirements. A broad permission or public endpoint should be compared with the approved architecture and documented exception process.

### Practical interpretation
Use a provider-neutral inventory first, then map the findings to the actual provider's IAM, storage, network, key-management and audit services. Validate every control using configuration evidence; a sample configuration record is not proof of the live environment.

## Safety and limitations

- Work only with authorized evidence and isolated labs.
- Keep original evidence unchanged and maintain an auditable chain of custody when applicable.
- This implementation does not make live changes, execute samples, connect to cloud APIs or contact destinations.
- Rule-based scores can be wrong; review false positives and missing context.
- Production use requires access control, secure secret handling, change approval, monitoring, retention and testing.

## Suggested extensions

1. Add unit tests for all rules and a labelled regression dataset.
2. Introduce a versioned event schema and validated ingestion boundary.
3. Add provenance fields for source system, collection method and parser version.
4. Separate automated assessment from analyst disposition.
5. Build a dashboard for trend, confidence and coverage metrics.

## Review questions

1. Which signals are strongest, and what independent evidence would validate them?
2. How can a benign action produce the same telemetry as a suspicious action?
3. What does the confidence multiplier represent, and what does it not represent?
4. Which telemetry gaps would weaken the conclusions?
5. Which decisions require a human reviewer or formal change approval?

## Completion checklist

- [ ] Explain the key concepts in your own words.
- [ ] Run all four programming-language examples.
- [ ] Execute the PostgreSQL script and inspect both views.
- [ ] Create two additional synthetic test records.
- [ ] Record one false-positive example and one limitation.
- [ ] Write a short reflection with evidence and results.
