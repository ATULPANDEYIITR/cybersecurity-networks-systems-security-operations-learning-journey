# Day 118: Purple Team Operations

## Objective

Measure defensive control validation through safe, pre-authorized emulation plans, expected telemetry, detection outcomes and remediation tracking.

This is an offline defensive exercise using fictional records. It does not provide attack commands, payloads or automated containment.

## Learning outcomes

1. Establish written rules of engagement, scope, owners and a rollback plan.
2. Map defensive test objectives to ATT&CK techniques at a conceptual level.
3. Define expected telemetry, detection assertions and evidence capture before a test.
4. Measure coverage, false positives, telemetry gaps and retest outcomes.

## Scenario dataset

- **PUR-118-01** — `test:T1059.001`, `purple_validation`, confidence 0.95; signals: successful_detection.
- **PUR-118-02** — `test:T1110`, `purple_validation`, confidence 0.93; signals: detection_gap, telemetry_gap.
- **PUR-118-03** — `test:T1078`, `purple_validation`, confidence 0.76; signals: false_positive, control_coverage_gap.

Each observation retains an identifier, entity, event type, UTC timestamp, confidence, signal codes, analyst context and structured attributes. The dataset is deliberately synthetic and suitable for a learning exercise only.

## Assessment model

The sample engine calculates a bounded prioritization score:

`risk_score = min(100, sum(signal weight) × confidence)`

LOW is below 40, MEDIUM is 40–69.99 and HIGH is 70 or above. These values are illustrative. They are not a probability, proof of compromise or substitute for documented incident severity criteria.

| Signal | Weight | Explanation |
|---|---:|---|
| `detection_gap` | 30 | Expected detection did not fire in the controlled exercise |
| `telemetry_gap` | 20 | Required telemetry was not collected or retained |
| `control_coverage_gap` | 15 | No tested control maps to the planned behavior |
| `false_positive` | 12 | Detection fired for a benign validation event |
| `successful_detection` | 0 | Expected detection fired and supporting evidence was captured |

## Workflow

1. Load the synthetic test or incident observations.
2. Validate timestamps, entity identifiers and confidence values.
3. Apply the transparent indicator catalogue.
4. Generate topic-specific metrics and a chronological view.
5. Preserve evidence references and analyst notes.
6. Record remediation decisions separately from automated scores.

## Files

- `day_118_purple_team_operations.py`: Python analytics, report generation and topic metrics.
- `day_118_purple_team_operations.js`: Node.js implementation using built-in modules.
- `day_118_purple_team_operations.cpp`: C++17 typed event and scoring implementation.
- `day_118_purple_team_operations.java`: Java 17 record-based implementation.
- `day_118_purple_team_operations.sql`: PostgreSQL schema, data and analysis views.
- `README.md`: project guide, study notes, tests and checklist.

## Execution

Python 3.9+:
```bash
python3 day_118_purple_team_operations.py
python3 day_118_purple_team_operations.py --output report.json
```

Node.js 18+:
```bash
node day_118_purple_team_operations.js
node day_118_purple_team_operations.js --output report.json
```

C++17:
```bash
g++ -std=c++17 -O2 -Wall -Wextra day_118_purple_team_operations.cpp -o day_118_purple_team_operations
./day_118_purple_team_operations
```

Java 17:
```bash
javac day_118_purple_team_operations.java
java Day118PurpleTeamOperations
```

PostgreSQL 14+:
```bash
createdb day_118_lab
psql -d day_118_lab -f day_118_purple_team_operations.sql
```

Then query:
```sql
SELECT * FROM day_118_purple_team_operations.risk_assessment ORDER BY score DESC;
SELECT * FROM day_118_purple_team_operations.signal_frequency ORDER BY hits DESC;
```

## Topic guidance

### Purple-team validation cycle
Start with authorization and rules of engagement: systems in scope, test window, contacts, safety constraints, stop conditions and evidence handling. Define a test objective before conducting any emulation. For each planned behavior, specify expected data sources, event fields, detection rule, alert route and the exact assertion that constitutes success. Prefer benign emulation records or safe test harnesses in isolated systems. Avoid using production accounts or unapproved payloads.
A detection test is successful only when the telemetry arrives, the parser normalizes it, the rule matches, the alert reaches the correct queue and the analyst can explain the evidence. Record a detection gap separately from a telemetry gap. Track false positives and repeat tests after remediation. ATT&CK mappings are a taxonomy for coverage discussion, not proof that an adversary performed a technique.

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
