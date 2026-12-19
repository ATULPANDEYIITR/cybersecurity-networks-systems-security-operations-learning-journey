# Day 115: Security Automation

## Objective

Build repeatable, auditable defensive automation for indicator normalization, validation, enrichment, deduplication and analyst handoff.

The project uses synthetic records to demonstrate a defensive workflow. It does not connect to a live Kubernetes API, endpoint, cloud account or threat-intelligence provider.

## Learning outcomes

1. Validate and canonicalize security inputs before processing.
2. Handle IPv4/IPv6, domains, URLs and cryptographic hashes as different data types.
3. Preserve enrichment provenance, confidence, freshness and source disagreement.
4. Design idempotent jobs with safe retries, rate limits and human review.

## Scenario records

- **IOC-115-01** — `indicator:203.0.113.77`, event `ioc_ingest`, confidence 0.91; signals high_confidence_feed_match.
- **IOC-115-02** — `indicator:updates.example.invalid`, event `ioc_ingest`, confidence 0.84; signals malicious_domain_indicator, conflicting_enrichment.
- **IOC-115-03** — `indicator:sha256:dddd`, event `ioc_ingest`, confidence 0.4; signals malformed_ioc, missing_provenance.
- **IOC-115-04** — `indicator:203.0.113.77`, event `ioc_ingest`, confidence 0.7; signals duplicate_indicator.

Each row preserves the entity, event type, timestamp, confidence, matched signals, analyst context and additional structured attributes. All data is fabricated for training.

## Risk model

`score = min(100, sum(signal weights) × confidence)`

Priority bands: LOW below 40, MEDIUM from 40 to 69.99, HIGH at 70 or above. These values are educational thresholds, not probabilities or a production severity standard.

| Signal | Weight | Meaning |
|---|---:|---|
| `malformed_ioc` | 15 | Indicator fails type-specific validation |
| `duplicate_indicator` | 8 | Indicator is repeated and should be deduplicated |
| `high_confidence_feed_match` | 25 | A mock feed reports a high-confidence match |
| `conflicting_enrichment` | 10 | Enrichment sources disagree and require review |
| `missing_provenance` | 12 | No reliable source metadata accompanies the indicator |
| `malicious_domain_indicator` | 20 | A synthetic reputation feed flags a domain for review |

## Processing stages

1. Load the embedded sample data.
2. Validate and preserve identifiers and attributes.
3. Apply the documented signal catalogue.
4. Calculate a bounded score and priority.
5. Produce a topic-specific summary.
6. Retain evidence context for analyst review.

## File inventory

- `day_115_security_automation.py`: Python implementation, report generation and topic checks.
- `day_115_security_automation.js`: Node.js implementation with built-in modules.
- `day_115_security_automation.cpp`: C++17 implementation with typed event records.
- `day_115_security_automation.java`: Java 17 implementation using records and collections.
- `day_115_security_automation.sql`: PostgreSQL schema, constraints, seed data and views.
- `README.md`: study notes, commands, tests and review questions.

## Run

Python:
```bash
python3 day_115_security_automation.py
python3 day_115_security_automation.py --output report.json
```

Node.js:
```bash
node day_115_security_automation.js
node day_115_security_automation.js --output report.json
```

C++17:
```bash
g++ -std=c++17 -O2 -Wall -Wextra day_115_security_automation.cpp -o day_115_security_automation
./day_115_security_automation
```

Java 17:
```bash
javac day_115_security_automation.java
java Day115SecurityAutomation
```

PostgreSQL 14+:
```bash
createdb day_115_lab
psql -d day_115_lab -f day_115_security_automation.sql
```

Useful database checks:
```sql
SELECT * FROM day_115_security_automation.risk_assessment ORDER BY score DESC;
SELECT * FROM day_115_security_automation.signal_frequency ORDER BY hits DESC;
```

## Topic guide

### Safe IOC automation
Treat every indicator as untrusted input. Validate type-specific syntax before enrichment; canonicalize case where the indicator type permits it; preserve the original submitted string. Hashes must be exactly the expected length and character set. Domain and IP syntax validation does not establish reputation or safety.
An enrichment record should include feed name, retrieval time, feed confidence, source reference and expiry. Dedupe by a canonical key, but keep provenance from every source. Conflicting feeds should lower confidence or route the item to review, not be silently overwritten. Use bounded retries, rate limits and idempotency keys. Never automatically block, resolve or contact an IOC based only on this toy example.

## Validation exercises

- Check that an unknown signal does not silently receive a weight.
- Add a benign configuration or indicator and document a false positive.
- Verify that duplicate IDs are rejected by the database primary key.
- Verify that confidence outside 0–1 fails the database check.
- Compare output from the four language implementations.
- Record source provenance and the collection timestamp in every imported record.

## Safety and operational limitations

Only use authorized configuration exports and approved lab environments. Do not paste real secrets into source files or commit history. Keep credentials in a dedicated secret manager. Do not use the examples to change cluster policy, block indicators or take action on a production identity. A static manifest can differ from the deployed workload, and a mock feed does not represent verified threat intelligence.

## Further work

1. Add unit tests for valid, invalid and boundary-value inputs.
2. Add schema versioning and a signed source manifest.
3. Separate automated observations from analyst disposition.
4. Add a policy baseline per environment and risk tier.
5. Add audit logs, retention controls and a documented exception workflow.

## Review questions

1. Which least-privilege control would reduce the largest risk?
2. What additional context is needed before confirming a finding?
3. How should conflicting or duplicate data be retained?
4. What should happen when a validation or enrichment dependency is unavailable?
5. Which actions must remain subject to human approval?

## Completion checklist

- [ ] Explain the core concepts without referring only to code.
- [ ] Run all four programming-language versions.
- [ ] Execute the SQL file and inspect both views.
- [ ] Add two synthetic test records and compare expected output.
- [ ] Document one false positive and one operational limitation.
