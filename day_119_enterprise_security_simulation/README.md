# Day 119: Enterprise Security Simulation

## Objective

Run a tabletop-style enterprise incident simulation using synthetic alerts, asset context, evidence timelines, triage decisions, containment approvals and after-action reporting.

This is an offline defensive exercise using fictional records. It does not provide attack commands, payloads or automated containment.

## Learning outcomes

1. Define exercise objectives, rules of engagement, participant roles and inject schedule.
2. Assess incident scope, severity, impact, confidence and affected business services.
3. Correlate identity, endpoint and data-access evidence into a common timeline.
4. Practice containment decisions, communications, recovery and lessons learned.

## Scenario dataset

- **SIM-119-01** — `incident:ENT-9001`, `identity_alert`, confidence 0.88; signals: suspicious_auth_chain, confirmed_user_report.
- **SIM-119-02** — `incident:ENT-9001`, `endpoint_alert`, confidence 0.91; signals: endpoint_execution, lateral_movement_indicator.
- **SIM-119-03** — `incident:ENT-9001`, `data_access_alert`, confidence 0.83; signals: data_access_anomaly, exfiltration_indicator.

Each observation retains an identifier, entity, event type, UTC timestamp, confidence, signal codes, analyst context and structured attributes. The dataset is deliberately synthetic and suitable for a learning exercise only.

## Assessment model

The sample engine calculates a bounded prioritization score:

`risk_score = min(100, sum(signal weight) × confidence)`

LOW is below 40, MEDIUM is 40–69.99 and HIGH is 70 or above. These values are illustrative. They are not a probability, proof of compromise or substitute for documented incident severity criteria.

| Signal | Weight | Explanation |
|---|---:|---|
| `suspicious_auth_chain` | 20 | A sequence of identity events needs investigation |
| `endpoint_execution` | 20 | Endpoint telemetry contains an unusual execution indicator |
| `lateral_movement_indicator` | 25 | Cross-host activity is consistent with lateral movement and requires validation |
| `data_access_anomaly` | 20 | A data-access pattern differs from the established baseline |
| `exfiltration_indicator` | 25 | Synthetic volume or destination metadata warrants data-loss review |
| `confirmed_user_report` | 12 | A user or service owner supplied corroborating evidence |

## Workflow

1. Load the synthetic test or incident observations.
2. Validate timestamps, entity identifiers and confidence values.
3. Apply the transparent indicator catalogue.
4. Generate topic-specific metrics and a chronological view.
5. Preserve evidence references and analyst notes.
6. Record remediation decisions separately from automated scores.

## Files

- `day_119_enterprise_security_simulation.py`: Python analytics, report generation and topic metrics.
- `day_119_enterprise_security_simulation.js`: Node.js implementation using built-in modules.
- `day_119_enterprise_security_simulation.cpp`: C++17 typed event and scoring implementation.
- `day_119_enterprise_security_simulation.java`: Java 17 record-based implementation.
- `day_119_enterprise_security_simulation.sql`: PostgreSQL schema, data and analysis views.
- `README.md`: project guide, study notes, tests and checklist.

## Execution

Python 3.9+:
```bash
python3 day_119_enterprise_security_simulation.py
python3 day_119_enterprise_security_simulation.py --output report.json
```

Node.js 18+:
```bash
node day_119_enterprise_security_simulation.js
node day_119_enterprise_security_simulation.js --output report.json
```

C++17:
```bash
g++ -std=c++17 -O2 -Wall -Wextra day_119_enterprise_security_simulation.cpp -o day_119_enterprise_security_simulation
./day_119_enterprise_security_simulation
```

Java 17:
```bash
javac day_119_enterprise_security_simulation.java
java Day119EnterpriseSecuritySimulation
```

PostgreSQL 14+:
```bash
createdb day_119_lab
psql -d day_119_lab -f day_119_enterprise_security_simulation.sql
```

Then query:
```sql
SELECT * FROM day_119_enterprise_security_simulation.risk_assessment ORDER BY score DESC;
SELECT * FROM day_119_enterprise_security_simulation.signal_frequency ORDER BY hits DESC;
```

## Topic guidance

### Enterprise tabletop lifecycle
A tabletop exercise evaluates people, decisions, communications and controls without carrying out an operational intrusion. Use a pre-approved scenario and release synthetic injects in sequence. The incident commander establishes scope and severity; identity, endpoint, network, cloud, data and legal/privacy representatives contribute evidence and decisions.
Maintain one UTC timeline with observation time, source, asset, user, confidence and evidence reference. Distinguish confirmed facts from hypotheses. Assess business impact, affected service owners, data sensitivity and recovery dependencies. Containment must follow documented approval paths. Conclude with an after-action report containing strengths, gaps, assigned owners, due dates and retest criteria.

## Validation plan

- Test a case with expected detection present and another with a detection gap.
- Test a benign event that triggers a false positive.
- Confirm a case timeline is ordered by UTC time.
- Confirm database constraints reject duplicate IDs and invalid confidence.
- Compare risk bands across the language implementations.
- Ensure every exercise record has a documented source and evidence reference or a clearly recorded gap.
- Check that no exercise action exceeds the written authorization scope.

## Safety and limitations

Only use authorized, pre-approved exercises. Do not translate this tabletop data into unapproved live tests. Keep operational response actions out of the sample code. Use a dedicated test environment, a named exercise lead, stop conditions, evidence retention and rollback arrangements. A tabletop does not prove that a technical control works; it validates decisions and process. A purple-team test requires evidence that telemetry, detection and analyst workflow all function.

## Suggested extensions

1. Add a formal rules-of-engagement record and participant/approver roles.
2. Track test-to-technique mappings and retest status.
3. Add a timeline export and after-action report template.
4. Add evidence integrity hashes and immutable audit events.
5. Track remediation owner, due date and verified closure.

## Review questions

1. How do you distinguish a telemetry failure from a detection-rule failure?
2. What makes a test safe, authorized and repeatable?
3. Which incident facts are confirmed and which are hypotheses?
4. Who approves containment and how is that decision recorded?
5. What objective evidence is needed to close a remediation item?

## Completion checklist

- [ ] Explain the exercise lifecycle and responsibilities.
- [ ] Run all four programming-language implementations.
- [ ] Execute the SQL file and inspect both views.
- [ ] Add two synthetic test or incident injects.
- [ ] Record one gap, one false positive and one remediation action.
- [ ] Write a brief after-action note with owner and verification criteria.
