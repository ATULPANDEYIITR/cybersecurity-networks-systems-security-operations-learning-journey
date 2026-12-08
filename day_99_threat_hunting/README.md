# Threat Hunting and Behavioral Investigation

## 1. Technical Scope

Threat hunting is a proactive cybersecurity investigation process that searches for potentially malicious activity that may not have generated an existing security alert.

Traditional alert-driven monitoring evaluates events against predefined detection rules. Threat hunting begins with a security question or hypothesis and examines available telemetry to determine whether the expected behavior exists.

The implementations model five connected capabilities:

- Hypothesis-driven investigation.
- Historical behavioral baselines.
- Anomaly identification.
- Behavioral correlation and risk assessment.
- Evidence-based investigation management.

The system distinguishes an unusual event from a confirmed security incident. An anomaly is an observation that differs from an established baseline. It does not independently establish malicious intent.

## 2. Threat Hunting Architecture

The logical architecture is:

Security Telemetry
        |
        v
Event Collection and Validation
        |
        v
Event Normalization and Storage
        |
        v
Hunting Hypotheses
        |
        v
Historical Baseline Comparison
        |
        v
Behavioral Anomaly Detection
        |
        v
Event Correlation and Risk Assessment
        |
        v
Detection Records
        |
        v
Analyst Investigation
        |
        v
Evidence Collection
        |
        v
Investigation Conclusion
        |
        v
Operational Reporting

Each component has a separate responsibility.

| Component | Responsibility |
|---|---|
| Event collection | Receives security telemetry |
| Normalization | Converts records into a consistent structure |
| Event storage | Maintains searchable observations |
| Hypothesis management | Defines investigation objectives |
| Baseline engine | Represents historical behavior |
| Anomaly engine | Identifies statistical deviations |
| Correlation engine | Connects related observations |
| Risk engine | Prioritizes investigation activity |
| Investigation service | Manages analyst workflows |
| Evidence management | Preserves investigation findings |
| Reporting | Measures detection and investigation activity |

## 3. Hypothesis-Driven Threat Hunting

A hunting hypothesis is a testable statement about potentially suspicious behavior.

A hypothesis should contain:

- A unique identifier.
- An investigation title.
- A description of the suspected behavior.
- A security rationale.
- The relevant telemetry category.
- Expected behavioral indicators.
- A time window.
- An evaluation threshold.
- An investigation method.

### Example: Potential Account Compromise

**Hypothesis:** A legitimate user account may have been compromised if repeated authentication failures are followed by successful access from an unusual location.

The investigation examines:

- Authentication failures.
- Subsequent successful authentication.
- User identity.
- Source IP address.
- Host identity.
- Privileged account status.
- Historical login behavior.
- Related process and network activity.

The hypothesis is not confirmed merely because an unusual login occurs.

The analyst must establish whether the observation is consistent with legitimate activity, misconfiguration, automated activity, or unauthorized access.

### Hypothesis lifecycle

Draft → Active → Suspended → Retired

A draft hypothesis requires sufficient technical definition before activation. A suspended hypothesis remains available for later evaluation but is not executed as an active hunt.

A retired hypothesis is retained for historical reference and audit purposes.

### Investigation time windows

A hunting window limits the telemetry considered during a particular execution.

For example:

- Authentication investigation: 60 minutes.
- Outbound network investigation: 120 minutes.
- Process execution investigation: 60 minutes.

The window should reflect the expected duration of the behavior and the relationships between relevant events.

A short window may miss delayed activity. An unnecessarily broad window increases computational cost and can produce unrelated correlations.

## 4. Security Telemetry and Event Normalization

The system uses five event categories.

| Category | Typical observations | Investigation purpose |
|---|---|---|
| Authentication | Login, logout, failure, MFA | Account misuse |
| Network | Connections, destinations, outbound volume | Unusual communication |
| Process | Process creation, parent process, command execution | Suspicious execution |
| File | File access and modification | Unauthorized access or modification |
| Privilege | Privilege changes and elevation | Unauthorized privilege use |

A normalized event contains:

- Event identifier.
- Event timestamp.
- Event category.
- Hostname.
- Username.
- Action.
- Source address.
- Destination information.
- Process information.
- Success or failure state.
- Additional structured attributes.

Normalization makes different telemetry sources comparable.

For example, an authentication event from an operating system and an authentication event from a cloud identity platform can be represented using the same logical fields.

The original event should also be preserved when forensic traceability is required.

### Event validation

All implementations enforce basic data-integrity requirements.

These include:

- Nonempty identifiers.
- Valid timestamps.
- Supported event categories.
- Valid investigation inputs.
- Duplicate event protection.
- Bounded attribute sizes.
- Valid time ranges.

The Python and JavaScript implementations use bounded event stores. The Java implementation rejects new events when its configured capacity is reached. The C++ implementation uses bounded storage with duplicate checks.

The PostgreSQL implementation applies relational constraints and JSONB validation.

## 5. Behavioral Baselines

A behavioral baseline describes expected activity over a historical observation period.

It provides a reference against which current activity can be evaluated.

Examples include:

- Average daily login frequency.
- Normal outbound connection volume.
- Typical authentication locations.
- Common process execution patterns.
- Normal administrative activity.
- Expected file access frequency.

### Frequency-based baseline

Suppose a user has the following daily login counts:

`3, 4, 4, 5, 4, 3, 5`

The historical mean is:

\[
\mu = \frac{\sum_{i=1}^{n}x_i}{n}
\]

The population standard deviation is:

\[
\sigma =
\sqrt{
\frac{\sum_{i=1}^{n}(x_i-\mu)^2}{n}
}
\]

The Z-score for a new observation is:

\[
Z = \frac{x-\mu}{\sigma}
\]

Where:

- \(x\) is the observed value.
- \(\mu\) is the historical mean.
- \(\sigma\) is the historical standard deviation.

A Z-score of 3 indicates that an observation is three standard deviations above the historical mean.

The implementations use a minimum standard deviation of 1 to prevent division by zero.

### Baseline limitations

A baseline is only meaningful when its historical data is representative.

Potential problems include:

- Insufficient training observations.
- Seasonal activity changes.
- New employee responsibilities.
- Software deployment changes.
- Previously compromised activity included in training data.
- Shared accounts.
- Changes in network architecture.

A baseline should not be treated as permanent. It requires controlled retraining and version management.

The PostgreSQL implementation records the training interval, sample count, measurement name, and model version.

## 6. Anomaly Detection

An anomaly is a measurable deviation from expected behavior.

The system evaluates multiple behavioral signals.

### Authentication anomalies

- Repeated failed logins.
- Successful login following repeated failures.
- Unusual access location.
- Unexpected privileged account activity.

### Network anomalies

- Rare network destinations.
- Unusual destination ports.
- Unexpected outbound data volume.

### Process anomalies

- Suspicious parent-child relationships.
- Encoded command execution.
- Unsigned executables.

### File anomalies

- Sensitive file access.
- Unusual mass modification.

### Privilege anomalies

- Unexpected privilege elevation.
- Unusual administrative activity.

The implementations use deterministic indicator scoring to demonstrate how these observations can contribute to investigation priority.

| Indicator | Score |
|---|---:|
| Failed authentication | 20 |
| Repeated authentication failures | 25 |
| Unusual login location | 20 |
| Privileged account activity | 15 |
| Rare network destination | 25 |
| Unusual destination port | 15 |
| High outbound traffic | 30 |
| Suspicious parent process | 25 |
| Encoded command execution | 30 |
| Unsigned executable | 20 |
| Sensitive file access | 20 |
| Mass file modification | 35 |
| Privilege-related activity | 20 |
| Unexpected privilege elevation | 35 |

The final event score is capped at 100.

### Severity classification

| Risk score | Severity |
|---|---|
| 0–34 | Low |
| 35–59 | Medium |
| 60–79 | High |
| 80–100 | Critical |

These scores are illustrative prioritization values, not calibrated probabilities of compromise.

A production implementation should validate thresholds against historical incidents, false positives, and analyst feedback.

## 7. Behavioral Correlation

Individual events may be insufficient to explain a security incident.

Correlation combines related observations using shared characteristics.

Important correlation dimensions include:

- User identity.
- Host identity.
- Source IP address.
- Destination IP address.
- Process identity.
- Event timestamp.
- Authentication session.
- Investigation hypothesis.

### Example

Consider two authentication events:

| Event | Time | User | Result |
|---|---|---|---|
| AUTH-001 | 10:00 | analyst01 | Failed login |
| AUTH-002 | 10:02 | analyst01 | Successful login |

Both events belong to the same user and workstation.

Their relationship makes the combined observation more relevant than either event considered independently.

A process event or outbound network event involving the same host may provide further investigative context.

Correlation must preserve event provenance. Related observations do not automatically prove a common cause.

### Correlation complexity

The implementations group events using user and host keys.

For \(n\) events, building the groups is approximately \(O(n)\) expected time with hash-based collections.

Sorting identifiers for deterministic detection fingerprints adds \(O(n \log n)\) work within a group.

The database implementation uses indexes on event timestamps, categories, users, hosts, and event relationships to reduce retrieval costs.

## 8. Risk Assessment and Detection Prioritization

Risk assessment combines multiple observations into an investigation priority.

The implemented scoring mechanism is deterministic.

It provides:

- A numeric risk score.
- A severity classification.
- A collection of contributing reasons.
- A list of associated event identifiers.

The implementations use the maximum event score within a user-host group, with an additional baseline-deviation contribution when applicable.

This is a deliberately simple prioritization strategy.

It avoids adding every event score together, which could artificially inflate risk when many similar observations occur.

The same risk score must not be interpreted as:

- A probability of compromise.
- A measure of financial loss.
- A confirmed incident classification.
- A replacement for analyst investigation.

The detection record preserves the contributing reasons so that an analyst can understand why an investigation was prioritized.

## 9. Investigation Management

A detection and an investigation are different records.

A detection represents an analytical finding.

An investigation represents the work performed to determine its significance.

The investigation lifecycle is:

Created → Investigating → Confirmed
                         |
                         ├── Benign
                         |
                         └── Inconclusive

Confirmed → Closed

Benign → Closed

Inconclusive → Investigating or Closed

### Investigation states

| State | Meaning |
|---|---|
| Created | Investigation record exists |
| Investigating | Analyst is examining the evidence |
| Confirmed | Malicious or unauthorized behavior is established |
| Benign | The behavior has a legitimate explanation |
| Inconclusive | Available evidence is insufficient |
| Closed | Investigation work is completed |

The implementations enforce permitted state transitions.

A conclusion is mandatory when the analyst classifies an investigation as confirmed, benign, or inconclusive.

The system prevents invalid transitions, such as moving directly from Created to Confirmed.

### Evidence management

Evidence may include:

- Original security events.
- Authentication records.
- Process execution records.
- Network connection records.
- File activity.
- Analyst observations.
- Integrity hashes.
- Source references.

The PostgreSQL implementation associates evidence with an investigation and optionally with an original event.

Evidence records identify the collecting analyst and collection timestamp.

For production forensic use, evidence storage should also implement immutable retention, access auditing, integrity verification, and chain-of-custody controls.

## 10. Python Implementation

The Python script implements the complete core investigation workflow using standard-library functionality.

### Main components

| Component | Function |
|---|---|
| SecurityEvent | Immutable event representation |
| EventStore | Bounded event storage |
| BehavioralBaseline | Historical frequency analysis |
| HuntingHypothesis | Hunting definition and validation |
| Detection | Analytical finding |
| ThreatHunter | Hunting and correlation |
| Investigation | Investigation state representation |
| ThreatHunterTests | Validation and behavior tests |

### Python-specific design

Dataclasses provide structured domain records.

Enums restrict event categories, severity levels, and investigation states.

Dictionaries and sets support efficient event lookup, correlation, and reason aggregation.

The `statistics` module provides baseline calculations.

The `hashlib` module creates deterministic detection fingerprints.

The `argparse` module provides command-line execution.

JSON export supports integration with external reporting workflows.

### Execution

Run the script with:

`python threat_hunting.py`

Run the built-in tests with:

`python threat_hunting.py --test`

Specify an output file with:

`python threat_hunting.py --output report.json`

The script creates a simulated authentication investigation and exports a structured report.

## 11. JavaScript Implementation

The JavaScript implementation provides an event-driven architecture.

### Main components

| Component | Function |
|---|---|
| EventStream | Event ingestion and event notifications |
| Hypothesis | Validated investigation definition |
| BaselineEngine | Historical behavioral analysis |
| DetectionEngine | Indicator-based evaluation |
| InvestigationService | State transition management |
| ThreatHuntingPlatform | Orchestration and reporting |

### Event-driven behavior

The implementation extends Node.js EventEmitter.

Important events include:

- `event`
- `event-ingested`
- `detection-created`

This separates event ingestion from downstream detection consumers.

The asynchronous batch-ingestion method yields to the Node.js event loop during larger workloads.

The implementation also prevents overlapping ingestion batches within the same platform instance.

### Persistence

The report export uses Node.js filesystem operations.

A temporary file is written before renaming it to the target report path.

This reduces the likelihood of exposing a partially written report.

The file-system operation does not provide a complete transactional guarantee across all filesystems.

Production deployments should use managed persistence and appropriate filesystem permissions.

### Execution

Run:

`node threat_hunting.js`

The application writes `threat_hunting_report.json`.

The module exports its main classes for independent testing and integration.

## 12. C++17 Implementation

The C++ implementation emphasizes domain modeling and explicit resource management.

### Main components

| Component | Function |
|---|---|
| Event | Security telemetry structure |
| Hypothesis | Investigation hypothesis |
| EventRepository | Bounded event storage |
| Baseline | Historical statistical model |
| BaselineEngine | Baseline training and evaluation |
| RiskEngine | Behavioral scoring |
| Detection | Correlated finding |
| Investigation | Investigation state management |
| RepositoryGovernanceEngine | Hunting orchestration |

The implementation uses STL containers and algorithms rather than third-party dependencies.

`unordered_map` provides expected constant-time event lookup.

`map` provides ordered domain grouping.

`set` removes duplicate investigative reasons.

`vector` stores historical observations and event identifiers.

`optional` distinguishes an unavailable baseline from a valid numerical result.

The implementation rejects conflicting duplicate event identifiers.

Its investigation state machine prevents invalid transitions.

The program also demonstrates expected validation failures.

### Compilation

Compile using:

`g++ -std=c++17 -O2 -Wall -Wextra -pedantic threat_hunting.cpp -o threat_hunting`

Execute:

`./threat_hunting`

The implementation uses Unix-style event timestamps and does not include a production telemetry ingestion interface.

## 13. Java 17 Implementation

The Java implementation represents an enterprise-oriented hunting service.

### Main components

| Component | Function |
|---|---|
| SecurityEvent | Immutable telemetry record |
| Hypothesis | Validated hunting specification |
| EventRepository | Event persistence abstraction |
| BehavioralBaseline | Historical frequency analysis |
| RiskPolicy | Detection evaluation |
| Detection | Investigation finding |
| Investigation | Evidence-based investigation |
| InvestigationService | Investigation management |
| HuntingService | Workflow orchestration |

### Java-specific design

Records provide immutable event, hypothesis, assessment, and detection structures.

Enums restrict the domain states.

Collections and streams support grouping, filtering, and reporting.

ConcurrentHashMap supports concurrent lookup and storage.

LongAdder maintains ingestion metrics.

The investigation transition service uses explicit permitted-state sets.

The event repository synchronizes insertion and enforces a capacity limit.

The design deliberately rejects events when capacity is reached instead of silently removing potentially important security telemetry.

### Enterprise considerations

A production enterprise implementation should separate:

- Event ingestion.
- Analytical processing.
- Investigation management.
- Evidence storage.
- Identity and access management.
- Reporting.
- Retention and archival.

The current program is an in-memory domain implementation. It does not provide durable database transactions or distributed coordination.

### Compilation

Compile:

`javac --release 17 ThreatHuntingEnterprise.java`

Execute:

`java ThreatHuntingEnterprise`

## 14. PostgreSQL Implementation

The PostgreSQL script implements the relational investigation model.

### Main relational entities

| Table | Purpose |
|---|---|
| analysts | Authorized investigation personnel |
| monitored_assets | Monitored endpoints and servers |
| hunting_hypotheses | Investigation hypotheses |
| security_events | Normalized security telemetry |
| behavioral_baselines | Historical statistical references |
| hunting_runs | Individual hunting executions |
| detections | Analytical findings |
| detection_events | Event-to-detection relationships |
| investigations | Analyst investigation records |
| investigation_evidence | Preserved investigation evidence |
| investigation_history | Investigation state changes |

### Relationship model

Analysts → Hunting Hypotheses → Hunting Runs

Monitored Assets → Security Events

Hunting Runs → Detections

Hypotheses → Detections

Detections → Detection Events → Security Events

Detections → Investigations

Investigations → Evidence

Investigations → Investigation History

### Relational integrity

Primary keys uniquely identify records.

Foreign keys preserve relationships between domain entities.

Unique constraints prevent duplicate external event identifiers and detection fingerprints.

Check constraints enforce valid risk scores, thresholds, event attributes, and time ranges.

Partial indexes support frequently accessed active hypotheses.

GIN indexes support JSONB attribute queries.

Time-oriented indexes support telemetry retrieval.

### Database functions

`classify_risk` converts a numeric score into a severity category.

`calculate_anomaly_zscore` evaluates a numerical deviation from a historical baseline.

`evaluate_authentication_event` calculates an authentication event's risk score and contributing reasons.

`associate_detection_event` creates or updates a detection-to-event relationship.

### Triggers

The investigation transition trigger validates permitted state changes.

The investigation history trigger records initial creation and subsequent state changes.

The database therefore protects investigation integrity even when records are updated outside the main application.

### Views

`v_detection_overview` provides detection and correlation information.

`v_investigation_overview` provides analyst workload and evidence counts.

`v_hypothesis_effectiveness` aggregates hunting execution and investigation outcomes.

### Transactions

The sample workflow executes within a transaction.

A savepoint demonstrates how an invalid investigation transition can be rolled back without discarding the remaining transaction.

## 15. Distinctions Between Core Concepts

The following concepts must remain separate.

| Concept | Question answered |
|---|---|
| Hypothesis | What suspicious behavior should be investigated? |
| Telemetry | What activity was observed? |
| Baseline | What behavior is historically expected? |
| Anomaly | What differs from expected behavior? |
| Correlation | Which observations may be related? |
| Detection | What analytical finding was produced? |
| Risk assessment | How should the finding be prioritized? |
| Investigation | What did the analyst establish? |
| Evidence | What observations support the conclusion? |
| Reporting | What does the investigation activity reveal? |

An anomaly is not necessarily malicious.

A detection is not necessarily a confirmed incident.

A risk score is not a probability.

An investigation conclusion should be supported by recorded evidence.

## 16. False Positives and False Negatives

Threat hunting systems operate under uncertainty.

### False positives

A false positive occurs when legitimate behavior is incorrectly identified as suspicious.

Common causes include:

- Newly deployed applications.
- Authorized administrative activity.
- VPN location changes.
- Software updates.
- Automated service accounts.
- Changes in operational schedules.
- Incomplete baselines.

Reducing false positives requires contextual investigation, baseline refinement, and review of detection logic.

### False negatives

A false negative occurs when malicious activity is not detected.

Common causes include:

- Missing telemetry.
- Insufficient monitoring coverage.
- Incorrect hypotheses.
- Weak detection thresholds.
- Adversarial behavior that resembles normal activity.
- Delayed or incomplete event ingestion.
- Inappropriate baseline training data.

Multiple telemetry sources and complementary hunting hypotheses improve investigative coverage.

## 17. Performance and Scalability

The sample implementations use bounded in-memory collections.

This is appropriate for demonstrating investigation logic, but it is not a substitute for a production telemetry platform.

| Operation | Expected complexity |
|---|---|
| Hash-based event lookup | O(1) average |
| Event insertion | O(1) average |
| Linear time-range filtering | O(n) |
| Grouping events | O(n) average |
| Sorting event identifiers | O(n log n) |
| Baseline evaluation | O(1) after baseline preparation |
| Severity aggregation | O(d), where d is detections |

Production deployments should consider:

- Time-partitioned telemetry tables.
- Event retention policies.
- Indexed time-range queries.
- Batch ingestion.
- Asynchronous processing.
- Distributed event processing.
- Deduplication.
- Query workload isolation.
- Baseline versioning.
- Detection idempotency.
- Evidence retention.
- Resource limits.

The PostgreSQL implementation includes indexes for the principal retrieval patterns.

For large telemetry volumes, historical data should be partitioned by event time and archived according to retention requirements.

## 18. Security and Operational Controls

Threat hunting platforms handle sensitive security information.

Important controls include:

### Access control

- Authenticate analysts.
- Apply role-based permissions.
- Restrict evidence access.
- Separate administrative privileges.
- Record investigation changes.

### Data integrity

- Preserve original event identifiers.
- Calculate integrity hashes.
- Detect conflicting duplicate records.
- Retain event provenance.
- Protect evidence from unauthorized modification.

### Privacy

- Restrict unnecessary personal information.
- Apply data-retention rules.
- Limit access to sensitive authentication data.
- Avoid storing passwords, authentication tokens, or private keys in telemetry attributes.

### Application security

- Validate event input.
- Limit event sizes.
- Use parameterized database queries.
- Protect exported reports.
- Avoid logging credentials and sensitive payloads.
- Apply database permissions to schemas and tables.

### Operational resilience

- Monitor ingestion failures.
- Detect missing telemetry sources.
- Track baseline training failures.
- Record unsuccessful hunting runs.
- Monitor stale investigations.
- Maintain audit records.
- Establish controlled recovery and archival procedures.

The sample PostgreSQL schema demonstrates data integrity and workflow controls. Production deployments should also use database roles, restricted execution privileges, row-level security where appropriate, encrypted transport, encrypted storage, and tested backups.

## 19. Limitations of the Implementations

The five implementations provide related but independently executable demonstrations.

They intentionally use deterministic scoring and simplified historical frequency models.

They do not implement:

- Full-scale SIEM integration.
- Endpoint detection and response integration.
- Cloud provider telemetry connectors.
- Distributed stream processing.
- Advanced statistical anomaly detection.
- Machine-learning classification.
- Automated incident containment.
- Threat intelligence enrichment.
- Full forensic chain-of-custody infrastructure.
- Production authentication and authorization.
- Distributed transaction management.

The baseline models use historical daily counts. They do not automatically account for seasonality, user-role differences, or complex behavioral dependencies.

The Java, Python, C++, and JavaScript implementations use in-memory event storage. Their state does not survive process termination.

The SQL implementation provides durable relational structures but does not constitute a complete production access-control or telemetry-ingestion deployment.

These limitations are important when interpreting experimental results.

## 20. Practical Investigation Scenario

Consider an employee account exhibiting repeated authentication failures followed by a successful login from an unusual location.

The hunting process proceeds as follows:

**Stage 1: Hypothesis**

Define the possibility of account compromise.

**Stage 2: Telemetry collection**

Retrieve authentication events for the relevant account and time interval.

**Stage 3: Baseline comparison**

Compare the observed login frequency and characteristics with historical activity.

**Stage 4: Anomaly identification**

Identify repeated failures, unusual access location, or unexpected privileged activity.

**Stage 5: Correlation**

Connect authentication observations with associated host, process, and network activity.

**Stage 6: Detection**

Create a finding containing event identifiers, risk score, severity, and contributing reasons.

**Stage 7: Investigation**

Assign an analyst and move the investigation into the Investigating state.

**Stage 8: Evidence**

Preserve original event references, investigation notes, timestamps, and integrity information.

**Stage 9: Conclusion**

Classify the result as confirmed, benign, or inconclusive.

**Stage 10: Reporting**

Record the final investigation state and update operational metrics.

This workflow separates statistical deviation, analytical detection, and analyst-confirmed findings. That separation is essential for reliable threat hunting.
