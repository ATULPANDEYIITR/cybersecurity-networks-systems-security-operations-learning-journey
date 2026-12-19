# Day 120: Final Cybersecurity Capstone

## 1. Capstone objective

Design and assess a complete defensive SOC lab spanning architecture, telemetry coverage, identity and endpoint controls, SIEM detections, incident response, digital forensics, threat hunting, automation, governance and executive reporting.

The final exercise is an integrated defensive learning project. It demonstrates how the earlier days combine into a small SOC operating model: architecture, telemetry, detection, threat intelligence, threat hunting, incident response, digital forensics, automation, governance and reporting.

It is a readiness assessment over fictional control observations. It is not a full production SOC, compliance audit or certification. No real endpoint, SIEM, cloud tenant, network or external service is queried or modified.

## 2. Learning outcomes

1. Define a segmented SOC lab architecture with documented trust boundaries, data flows, roles and retention zones.
2. Onboard Windows, Linux, network, identity and cloud audit telemetry; verify parsing, timestamps and source health.
3. Develop and validate alert triage, detection engineering, threat hunting and MITRE ATT&CK coverage.
4. Run an authorized tabletop incident, preserve evidence, document chain of custody and exercise recovery.
5. Automate repeatable enrichment and reporting while retaining approval gates for containment actions.
6. Report operational KPIs, control gaps, owners, remediation deadlines and residual risk to technical and executive audiences.

## 3. Reference architecture

A practical lab can be divided into the following logical zones:

1. **Lab endpoints:** a Windows workstation/server and a Linux host containing only approved test data.
2. **Network telemetry:** a virtual switch or isolated network segment with a passive sensor collecting DNS, connection and protocol metadata.
3. **Identity and control plane:** directory or identity test services, privileged access controls and cloud audit exports.
4. **Collection layer:** endpoint agents, syslog forwarders and API-based log exports with authenticated transport.
5. **SOC analytics:** a SIEM or log platform with parsing, normalization, enrichment, correlation and detection rules.
6. **Investigation layer:** case management, evidence register, timeline, analyst notes and chain-of-custody records.
7. **Automation layer:** offline enrichment and reporting workflows, with human approvals for high-impact actions.
8. **Governance layer:** access control, retention, backup, change management, recovery testing and executive reporting.

Segment the lab from personal and production networks. Use synthetic identities and test datasets. Synchronize clocks and document time zones. Collect the minimum telemetry necessary for the exercise and protect it as potentially sensitive evidence.

## 4. Capstone work packages

### A. Architecture and asset inventory
Create a network and data-flow diagram. Record the purpose, owner, environment, criticality, trust boundary and telemetry source for each asset. Identify where credentials, evidence and reports are stored.

### B. Telemetry onboarding
Onboard representative Windows, Linux, identity, firewall, DNS, network and cloud audit data. Confirm event timestamps, source identifiers, parsing success, field normalization, ingestion delay, storage and retention. Measure the percentage of critical sources reporting healthy data.

### C. Detection engineering and threat hunting
Write a small detection catalogue with rule owner, data source, query logic, test case, ATT&CK mapping, severity, false-positive guidance and last validation date. Use benign, authorized test events or offline sample logs. Review precision, false-positive rate and telemetry dependencies.

### D. Incident response
Create an incident intake form, severity matrix, escalation contacts and response playbooks. Run a tabletop scenario that tests identification, scoping, containment approval, eradication planning, recovery and lessons learned. Keep hypotheses separate from confirmed facts.

### E. Digital forensics
Define acquisition steps, evidence identifiers, timestamps, source, collector, hash, storage location, access history and chain of custody. Work from authorized, read-only or properly acquired evidence. Keep raw evidence separate from analysis output.

### F. Security automation
Automate repeatable, low-risk tasks such as parsing, normalization, deduplication, enrichment and report generation. Add timeouts, rate limits, retries and idempotency. Do not automate irreversible containment without explicit authorization, an approver and a rollback procedure.

### G. Governance and recovery
Review privileged access, MFA, secret storage, patching, backup restore tests, evidence retention and change management. Record every gap with an owner, due date, acceptance test and residual risk.

### H. Reporting
Produce a technical report for operators and a concise executive report for leadership. Summarize service coverage, top risks, incident metrics, detection gaps, response performance, recovery readiness and funded remediation priorities.

## 5. Synthetic control register

The embedded dataset contains five fictional control observations:

- **CAP-120-01** — `control:telemetry-onboarding`, status **PARTIAL**, owner `soc-engineering`, signals: missing_log_source, coverage_gap.
- **CAP-120-02** — `control:identity-hardening`, status **PARTIAL**, owner `iam-team`, signals: mfa_gap, runbook_missing, access_review_overdue.
- **CAP-120-03** — `control:incident-recovery`, status **NOT_DONE**, owner `platform-security`, signals: backup_not_tested, detection_untested.
- **CAP-120-04** — `control:evidence-governance`, status **DONE**, owner `incident-response`, signals: none.
- **CAP-120-05** — `control:detection-engineering`, status **PARTIAL**, owner `detection-team`, signals: coverage_gap, retention_gap.

These records are training examples. They should be replaced with properly sanitized and authorized evidence if this capstone is extended. A missing evidence reference is a visible gap, not a value to invent.

## 6. Scoring model

A transparent signal model calculates an illustrative score:

`risk_score = min(100, sum(signal weight) × confidence)`

Priority bands are LOW below 40, MEDIUM from 40 to 69.99 and HIGH at 70 or above. This is a practice heuristic; it is not a calibrated risk probability or assurance rating.

| Signal | Weight | Interpretation |
|---|---:|---|
| `missing_log_source` | 15 | A critical log source is not onboarded |
| `detection_untested` | 12 | A detection has not passed a documented validation test |
| `runbook_missing` | 10 | An incident response procedure is missing |
| `backup_not_tested` | 12 | Recovery backup has not been restore-tested |
| `mfa_gap` | 20 | A privileged or high-risk identity lacks required MFA |
| `coverage_gap` | 15 | A required asset or technique area lacks measurable coverage |
| `access_review_overdue` | 10 | A privileged access review is overdue |
| `retention_gap` | 8 | Evidence retention does not meet the exercise policy |

The readiness percentage is calculated as the proportion of controls marked DONE in the supplied exercise register. It does not measure the quality, effectiveness or independence of the control. A control should be marked DONE only when its acceptance test has been performed and supporting evidence is attached.

## 7. Files and implementation guide

| File | Purpose |
|---|---|
| `day_120_final_cybersecurity_capstone.py` | Python readiness scoring, owner/evidence checks and JSON report generation |
| `day_120_final_cybersecurity_capstone.js` | Node.js implementation using built-in modules |
| `day_120_final_cybersecurity_capstone.cpp` | C++17 typed event scoring and priority summary |
| `day_120_final_cybersecurity_capstone.java` | Java 17 implementation using records and collections |
| `day_120_final_cybersecurity_capstone.sql` | PostgreSQL control register, signal catalogue, risk and remediation views |
| `README.md` | Capstone architecture, work packages, assessment and submission checklist |

## 8. Running the implementations

Python 3.9+:

```bash
python3 day_120_final_cybersecurity_capstone.py
python3 day_120_final_cybersecurity_capstone.py --output capstone_report.json
```

Node.js 18+:

```bash
node day_120_final_cybersecurity_capstone.js
node day_120_final_cybersecurity_capstone.js --output capstone_report.json
```

C++17:

```bash
g++ -std=c++17 -O2 -Wall -Wextra day_120_final_cybersecurity_capstone.cpp -o capstone
./capstone
```

Java 17:

```bash
javac day_120_final_cybersecurity_capstone.java
java Day120FinalCybersecurityCapstone
```

PostgreSQL 14+:

```bash
createdb cybersecurity_capstone
psql -d cybersecurity_capstone -f day_120_final_cybersecurity_capstone.sql
```

Review the SQL outputs:

```sql
SELECT * FROM day_120_final_cybersecurity_capstone.control_risk_assessment ORDER BY risk_score DESC;
SELECT * FROM day_120_final_cybersecurity_capstone.capstone_readiness_summary;
SELECT * FROM day_120_final_cybersecurity_capstone.owner_remediation_queue;
```

## 9. Final deliverables

A completed capstone submission should contain:

1. **Architecture pack:** network diagram, asset inventory, trust boundaries and telemetry data-flow diagram.
2. **Telemetry evidence:** source onboarding matrix, parser tests, freshness metrics and retention configuration.
3. **Detection pack:** documented rules, benign validation records, ATT&CK coverage matrix and false-positive review.
4. **Incident-response pack:** tabletop scenario, incident timeline, severity decision, approval record and after-action report.
5. **Forensic pack:** evidence register, hashes, acquisition notes, access log and chain-of-custody template.
6. **Automation pack:** source code, tests, exception handling, audit log and approval-gate design.
7. **Governance pack:** access review, MFA status, backup restore evidence, retention policy and change-control notes.
8. **Executive report:** major outcomes, residual risks, owners, due dates and recommended investment priorities.

## 10. Validation and quality gates

- Verify that all critical telemetry sources are onboarded and healthy.
- Test parsing, timestamps, duplicate handling and ingestion-delay alerts.
- Re-run detection validation after any parser, schema or rule change.
- Check that every incident finding links to source evidence.
- Verify that privileged actions require documented authorization.
- Perform a backup restore test rather than relying only on backup-job success.
- Confirm that evidence access is restricted and auditable.
- Make sure unresolved gaps have named owners, deadlines and acceptance criteria.
- Compare Python and JavaScript report outputs and manually verify a sample score.
- Verify database confidence constraints, keys, views and remediation queue.

## 11. Security, ethics and limitations

Use only systems and data for which you have written authorization. Isolate the lab from production. Do not place real passwords, private keys, customer data or malware samples in the repository. Use a secret manager for credentials and sanitize telemetry before sharing. This repository does not provide an operational SOC deployment blueprint with live credentials or production integrations. Production operation requires architecture review, privacy and legal review, resilience testing, access controls, change approvals and incident governance.

The score and status fields are illustrative. They cannot establish that the organization is secure. An independent assessor should validate control design and operating effectiveness before any assurance claim is made.

## 12. Suggested extensions

1. Add unit and integration test suites for every processing stage.
2. Add versioned JSON schemas and signed evidence manifests.
3. Add a dashboard for telemetry freshness, alert quality and remediation aging.
4. Add automated evidence integrity verification and immutable audit storage.
5. Add tabletop scoring and a tracked post-exercise remediation backlog.
6. Add recovery-time and recovery-point objectives with tested evidence.

## 13. Final review questions

1. Can you explain the complete path from an endpoint event to a closed incident?
2. Which control gaps have the highest business impact and why?
3. How do you prove that a detection works, rather than only that a rule exists?
4. How do you preserve forensic evidence and maintain chain of custody?
5. Which automation tasks are safe to run automatically, and which need approval?
6. What evidence supports the executive readiness statement?
7. What remains as residual risk after the capstone is complete?

## 14. Completion checklist

- [ ] Architecture and asset inventory documented.
- [ ] Critical telemetry sources onboarded and validated.
- [ ] Detection catalogue and test evidence completed.
- [ ] Threat-hunting hypothesis and findings documented.
- [ ] Tabletop incident timeline and after-action report completed.
- [ ] Evidence register and chain-of-custody procedure prepared.
- [ ] Defensive automation tested with retries and audit logs.
- [ ] MFA, privileged access, backups and retention reviewed.
- [ ] Remediation owners, due dates and acceptance tests assigned.
- [ ] Technical and executive reports produced.

**Final completion evidence:** submit the architecture pack, control register, query outputs, test logs, incident timeline, forensic evidence register, remediation plan and executive summary as the concluding artifacts for the 120-day journey.
