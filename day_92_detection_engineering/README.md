# Detection Engineering

## 1. Domain Overview

Detection Engineering is the discipline of designing, implementing, testing, evaluating and maintaining security detection mechanisms.

Its purpose is to identify malicious activity from security telemetry while controlling false alerts and minimizing undetected threats.

A detection system converts raw security events into actionable findings through a sequence of processing operations.

The implementations in this repository model six interconnected capabilities:

- Security event processing
- Signature-based detection
- Threshold-based detection
- Behavioral anomaly detection
- Alert correlation and deduplication
- Detection performance measurement

The central engineering objective is to develop detections that identify meaningful malicious behavior without producing excessive false positives.

## 2. Detection Engineering Architecture

The implemented architecture follows this workflow:

Security Event Sources
        |
        v
Event Collection
        |
        v
Event Validation and Normalization
        |
        v
Feature Extraction
        |
        v
Detection Logic
        |
        +--------------------+
        |                    |
        v                    v
Signature Detection    Behavioral Detection
        |                    |
        v                    v
Threshold Detection    Anomaly Scoring
        |                    |
        +----------+---------+
                   |
                   v
             Alert Generation
                   |
                   v
          Correlation and Deduplication
                   |
                   v
             Detection Evaluation
                   |
                   v
       Precision / Recall / F1 / FPR
                   |
                   v
           Detection Refinement

The five implementations approach this architecture through different programming paradigms.

| Implementation | Engineering perspective |
|---|---|
| Python | Simulation, behavioral analysis and evaluation |
| JavaScript | Asynchronous and event-driven detection |
| C++17 | Efficient stateful detection engine |
| Java 17 | Enterprise detection services and domain policies |
| PostgreSQL | Persistent detection data and analytical reporting |

## 3. Security Events and Telemetry

A security event represents an observable occurrence within an information system.

Examples include:

- Authentication success or failure
- Privileged account access
- File execution
- Network connections
- Outbound data transfers
- Endpoint process creation
- Changes to security configurations
- Unusual access to sensitive resources

An event contains contextual attributes that support detection decisions.

| Attribute | Description |
|---|---|
| Event ID | Unique event identifier |
| Timestamp | Time of occurrence |
| User | Associated identity |
| Source IP | Originating network address |
| Event type | Classification of activity |
| Numeric features | Quantitative observations |
| Boolean features | Binary security attributes |

Event normalization establishes a consistent representation before detection logic executes.

Validation prevents incomplete or malformed telemetry from silently influencing detection results.

Timestamps must be consistently interpreted, preferably using UTC. Event timestamps and ingestion timestamps represent different concepts and should not be confused.

The Python, C++, JavaScript and Java implementations use structured event objects. PostgreSQL stores the same information using relational columns and JSONB feature attributes.

## 4. Detection Logic

Detection logic defines the conditions under which an event or sequence of events is considered suspicious.

Three detection approaches are implemented.

### 4.1 Signature-Based Detection

Signature-based detection identifies known patterns or explicitly defined conditions.

Examples include:

- Execution of a known malicious file hash
- Privileged access from an unmanaged device
- Communication with a known malicious indicator
- Execution of a prohibited process

A signature rule can be represented as:

`Detection = Condition(Event)`

For example:

`event_type = file_execution AND malicious_hash = true`

When the condition matches, the system generates a detection.

**Characteristics**

- Deterministic evaluation
- Explainable detection conditions
- Relatively low computational cost
- Effective against known indicators and patterns
- Limited ability to identify previously unknown behavior

Signature-based detection depends on accurate and maintained detection intelligence.

A matching indicator is not automatically proof of compromise. Context, indicator quality and evidence reliability remain important.

### 4.2 Threshold-Based Detection

Threshold-based detection identifies activity exceeding a predefined numerical or frequency limit.

The implementations include repeated authentication failures within a sliding time window.

For example:

- Five or more authentication failures
- From the same source IP
- Within five minutes

The detection condition is:

`FailureCount(source_ip, window) >= threshold`

The sliding-window mechanism removes observations outside the configured time range.

This differs from a simple lifetime counter because old events do not permanently contribute to the current detection decision.

**Engineering considerations**

- Window duration
- Threshold selection
- Event timestamp ordering
- Late-arriving events
- Memory consumption
- Aggregation keys
- Duplicate telemetry

The C++ and Java implementations use deques. Python uses collections.deque. JavaScript uses event-specific arrays.

These structures support efficient insertion and removal of observations.

For large distributed environments, window aggregation should generally use partitioned stream-processing infrastructure rather than a single process-local collection.

### 4.3 Behavioral Detection

Behavioral detection identifies deviations from established activity patterns.

Instead of asking whether an event matches a fixed signature, behavioral detection asks whether an observed activity is unusual relative to a baseline.

The implementations use user-specific outbound data transfer observations.

For example, an analyst may ordinarily transfer approximately 100 units of data during a comparable observation period. A sudden transfer of 500 units may represent suspicious behavior.

The statistical approach uses a Z-score:

\[
Z = \frac{x-\mu}{\sigma}
\]

Where:

| Symbol | Meaning |
|---|---|
| \(x\) | Observed value |
| \(\mu\) | Baseline mean |
| \(\sigma\) | Baseline standard deviation |
| \(Z\) | Standardized deviation |

A detection occurs when:

\[
Z \geq T
\]

Here, \(T\) represents the configured anomaly threshold.

The implementations use a threshold of 2.5 for the sample behavioral detector.

**Behavioral detection characteristics**

- Identifies deviations from expected activity
- Can identify previously unseen patterns
- Requires suitable historical observations
- Can be sensitive to changing user behavior
- Requires baseline quality assessment
- Can generate false positives during legitimate operational changes

The sample implementations use historical observations to calculate the mean and sample standard deviation.

A production system should consider seasonality, workload variation, user roles, observation windows and baseline contamination.

A standard Z-score is not appropriate for every distribution. Skewed or heavy-tailed data may require robust statistical methods, percentile-based thresholds or other anomaly models.

## 5. Detection Rules and Rule Management

A detection rule is a maintained definition of suspicious behavior.

A rule generally contains:

| Attribute | Purpose |
|---|---|
| Rule ID | Unique identifier |
| Rule name | Human-readable name |
| Detection type | Signature, threshold or behavioral |
| Severity | Operational priority |
| Confidence | Detection confidence estimate |
| Condition | Evaluation logic |
| Enabled state | Operational activation |
| Version | Rule revision |

The implementations separate rule registration from event processing.

Python uses a rule registry containing callable conditions.

JavaScript uses a private Map-based registry.

C++ uses a map of domain-specific rule structures.

Java uses the `DetectionPolicy` interface and immutable `RulePolicy` record.

PostgreSQL stores rule definitions in `detection_rules`.

This separation allows detection policies to be maintained without changing the fundamental event-processing workflow.

Rule versioning is particularly important when evaluating historical detection performance. A changed rule should not be treated as identical to its previous version.

## 6. Detection Confidence and Severity

Detection confidence and severity are different attributes.

**Confidence** expresses the strength of evidence supporting a detection decision.

**Severity** expresses the potential operational impact or urgency associated with the detected activity.

For example:

| Scenario | Confidence | Severity |
|---|---:|---|
| Unusual login time | Moderate | Medium |
| Repeated authentication failures | High | High |
| Confirmed malicious file hash | Very high | Critical |
| Large outbound transfer | Variable | Critical |

Confidence is not necessarily a calibrated probability.

A detection with 99% confidence does not automatically imply that 99% of all similar alerts represent actual incidents.

Calibration requires comparison against independently established ground-truth labels.

Severity should also be determined using operational context rather than confidence alone.

## 7. Alert Deduplication and Correlation

A single security incident may generate many related events.

Generating a separate alert for every matching event can overwhelm analysts.

Deduplication reduces repeated notifications by associating alerts with a correlation key.

The implementations use:

`CorrelationKey = User + RuleID`

A cooldown interval determines when another alert can be generated for the same key.

For example, a ten-minute cooldown suppresses repeated alerts associated with the same user and rule during that period.

Deduplication reduces alert volume, but it introduces trade-offs.

- A long cooldown can suppress meaningful subsequent activity.
- A short cooldown can generate excessive alerts.
- Incorrect correlation keys can combine unrelated events.
- Process-local state is lost when an application restarts.

Production systems should consider durable correlation state, distributed processing, event-time semantics and incident-level aggregation.

Deduplication must not delete the underlying security evidence.

## 8. Detection Performance Evaluation

Detection performance is measured using predictions compared with independently established ground-truth labels.

The four fundamental outcomes form a confusion matrix.

| Actual condition | Predicted malicious | Predicted benign |
|---|---|---|
| Malicious | True Positive (TP) | False Negative (FN) |
| Benign | False Positive (FP) | True Negative (TN) |

### 8.1 True Positive

A malicious event correctly identified by the detection system.

Example: A known malicious executable is identified and generates an alert.

### 8.2 False Positive

A benign event incorrectly identified as malicious.

Example: A legitimate administrator accesses a sensitive resource using an unusual but authorized device.

False positives consume investigation capacity and can reduce analyst confidence in detection systems.

### 8.3 False Negative

A malicious event that the detection system fails to identify.

Example: An attacker transfers sensitive information without triggering any configured detection rule.

False negatives represent missed detection opportunities.

### 8.4 True Negative

A benign event correctly classified as benign.

True negatives are important when calculating false-positive rates.

## 9. Precision

Precision measures the proportion of generated detections that correspond to actual malicious events.

\[
Precision = \frac{TP}{TP+FP}
\]

High precision means that a relatively large proportion of alerts are correct.

Low precision indicates that a substantial proportion of alerts are false positives.

Precision is particularly important when security analysts have limited investigation capacity.

A system generating many alerts with poor precision can create alert fatigue.

## 10. Recall

Recall measures the proportion of actual malicious events identified by the detection system.

\[
Recall = \frac{TP}{TP+FN}
\]

High recall means that the detection system identifies a large proportion of known malicious events.

Low recall indicates that many malicious events remain undetected.

Recall is important when missing an attack could result in substantial operational or security consequences.

## 11. F1-Score

The F1-score combines precision and recall using their harmonic mean.

\[
F1 = 2 \times
\frac{Precision \times Recall}
{Precision + Recall}
\]

The F1-score is useful when both false positives and false negatives matter.

It does not incorporate true negatives.

Consequently, it should not be interpreted as a complete measure of detection quality.

## 12. False-Positive Rate

The false-positive rate measures the proportion of benign events incorrectly identified as malicious.

\[
FPR = \frac{FP}{FP+TN}
\]

A low false-positive rate indicates that benign events are less frequently classified as malicious.

The false-positive rate differs from the false discovery proportion.

The distinction is:

| Metric | Formula | Interpretation |
|---|---|---|
| Precision | TP / (TP + FP) | Correct detections among generated detections |
| Recall | TP / (TP + FN) | Identified malicious events among actual malicious events |
| FPR | FP / (FP + TN) | Benign events incorrectly detected |
| False discovery proportion | FP / (TP + FP) | Incorrect detections among generated detections |

False discovery proportion equals one minus precision when the denominator is nonzero.

## 13. Threshold Calibration

Threshold selection directly affects detection performance.

Consider a behavioral anomaly score.

A low threshold increases the number of detected anomalies.

This can improve recall, but it may also increase false positives.

A high threshold generally reduces alerts but may miss subtle malicious activity.

The implementations evaluate multiple thresholds against labeled observations.

The calibration process calculates confusion-matrix values and associated metrics for each candidate threshold.

The objective is not simply to maximize precision or recall independently.

Threshold selection should reflect:

- Threat severity
- Investigation capacity
- Operational tolerance for false positives
- Cost of missed detections
- Detection latency requirements
- Data distribution
- Quality and representativeness of ground truth

Thresholds should be validated using separate training, validation and test datasets where appropriate.

Repeatedly selecting thresholds using the final test dataset creates evaluation bias.

## 14. Python Implementation

The Python implementation provides a complete detection simulation.

### Main components

| Component | Responsibility |
|---|---|
| `SecurityEvent` | Immutable event representation |
| `DetectionRule` | Configurable detection conditions |
| `RuleRegistry` | Rule registration and retrieval |
| `BehaviorProfile` | Historical behavioral observations |
| `BehavioralDetector` | Statistical anomaly scoring |
| `SlidingWindowDetector` | Authentication burst identification |
| `AlertDeduplicator` | Cooldown-based alert suppression |
| `DetectionEngine` | Integrated event processing |
| `DetectionEvaluator` | Confusion-matrix calculation |
| `ThresholdCalibrator` | Threshold comparison |

The implementation uses dataclasses and enumerations to establish structured domain types.

The behavioral detector uses sample standard deviation.

The sliding-window detector uses `deque` to remove expired observations efficiently.

The evaluation engine measures performance at event level rather than counting individual detection rules as independent malicious events.

Automated tests validate metrics, baseline anomalies, invalid confidence values, sliding-window behavior and threshold calibration.

## 15. JavaScript Implementation

The JavaScript implementation uses an event-driven architecture.

Its principal design decisions include:

- `EventEmitter` for detection notifications
- `Map` for rule and behavioral state
- `Set` for processed-event tracking
- `Promise` and `async/await` for asynchronous enrichment
- Private class fields for internal state protection
- Immutable normalized event objects
- UUID-based detection identifiers

The asynchronous enrichment stage represents a boundary where external context can be introduced.

The example uses local enrichment to remain executable without third-party services.

Rule evaluation errors are isolated so that one faulty rule does not necessarily terminate processing of other rules.

Duplicate event identifiers are rejected before processing.

A failed event releases its in-memory identifier to permit retry.

A production deployment should replace this process-local behavior with durable idempotency records and controlled retry handling.

## 16. C++17 Implementation

The C++ implementation focuses on efficient stateful processing and explicit domain modeling.

Important components include:

- `SecurityEvent`
- `DetectionRule`
- `Detection`
- `BehavioralBaseline`
- `AuthenticationDetector`
- `AlertDeduplicator`
- `DetectionEngine`
- `Metrics`

The implementation uses STL containers to maintain rule definitions, user profiles, authentication histories and alert correlation state.

The sliding-window detector uses a deque.

The behavioral baseline uses a two-pass calculation of mean and sample variance.

The detection engine separates rule evaluation, behavioral scoring and threshold-based detection.

Exceptions handle invalid configurations, malformed events and duplicate event identifiers.

The program uses no external libraries and is compatible with the C++17 standard.

## 17. Java 17 Implementation

The Java implementation models an enterprise detection service.

Its architecture emphasizes explicit interfaces, immutable records and controlled event-state transitions.

### Domain types

`SecurityEvent` represents validated security telemetry.

`Detection` represents a generated detection.

`RulePolicy` defines a reusable detection policy.

`DetectionPolicy` establishes the contract for policy evaluation.

### Event lifecycle

The event-processing state machine uses:

`RECEIVED → VALIDATED → EVALUATED → DETECTED → PROCESSED`

An event that encounters a processing failure transitions to `FAILED`.

The implementation rejects invalid transitions.

### Service separation

| Service | Responsibility |
|---|---|
| `PolicyRegistry` | Detection policy management |
| `BehavioralDetectionService` | Baseline analysis |
| `AuthenticationPolicy` | Sliding-window detection |
| `AlertCorrelationService` | Alert suppression |
| `DetectionService` | Detection orchestration |
| `EvaluationService` | Performance measurement |
| `CalibrationService` | Threshold comparison |

The Java implementation uses records for immutable data and streams for collection analysis.

The explicit state machine helps distinguish an event's processing state from the detection decisions made about it.

## 18. PostgreSQL Implementation

The PostgreSQL implementation provides persistent storage and analytical processing.

It separates operational telemetry, detection definitions, generated alerts and evaluation labels.

### Relational model

| Table | Purpose |
|---|---|
| `security_users` | Security identities |
| `security_events` | Normalized telemetry |
| `detection_rules` | Detection definitions |
| `behavioral_baselines` | User-specific statistical profiles |
| `event_labels` | Ground-truth classifications |
| `detections` | Generated detection records |
| `event_state_history` | Processing transition audit |

The schema uses foreign keys, unique constraints, check constraints and indexes to enforce data integrity.

JSONB stores event-specific features without requiring every event type to share an identical attribute structure.

### Detection recording

The `record_detection` function validates the detection confidence, verifies rule availability and checks event existence.

The unique event/rule constraint prevents duplicate records for the same rule and event.

The function updates event processing status when a detection is successfully recorded.

### Behavioral scoring

`calculate_behavioral_score` calculates a Z-score using a stored user-specific baseline.

A missing baseline returns NULL rather than silently treating an unknown behavioral profile as normal.

Zero standard deviation receives explicit handling.

### State management

The event transition trigger restricts invalid processing transitions.

The audit trigger records state changes in `event_state_history`.

These mechanisms preserve a basic operational history and prevent certain inconsistent updates.

### Analytical views

`event_detection_outcomes` derives event-level classifications.

`rule_performance` aggregates results by detection rule.

`daily_detection_summary` supports operational monitoring.

`evaluate_detection_performance()` calculates the confusion matrix and performance metrics using labeled events.

Unlabeled events are excluded from the evaluation.

## 19. Important Distinctions

The following concepts should not be treated as interchangeable.

| Concept | Primary question |
|---|---|
| Detection logic | What conditions indicate suspicious activity? |
| Signature detection | Does activity match a known pattern? |
| Threshold detection | Has an activity limit been exceeded? |
| Behavioral detection | Does activity deviate from expected behavior? |
| Detection confidence | How strongly does the evidence support the detection? |
| Severity | How important is the potential security impact? |
| Precision | How many generated detections are correct? |
| Recall | How many actual malicious events are detected? |
| False-positive rate | How frequently are benign events incorrectly detected? |
| Threshold calibration | Which detection threshold provides an acceptable operating point? |
| Alert deduplication | How can repeated notifications be controlled? |

A detection rule is not the same as a confirmed security incident.

An alert indicates that a configured detection condition has been satisfied. Investigation is required to determine the operational meaning of the alert.

## 20. Performance Considerations

The implementations demonstrate several computational trade-offs.

| Operation | Typical complexity |
|---|---|
| Rule lookup in a hash-based registry | O(1) average |
| Evaluation of R rules per event | O(R) |
| Baseline training for N observations | O(N) |
| Behavioral scoring after training | O(1) |
| Sliding-window insertion | O(1) amortized |
| Expiration of K observations | O(K) total removals |
| Event-level evaluation | O(E + D) average |
| Threshold calibration for T thresholds and N samples | O(T × N) |

Where:

- R is the number of enabled rules.
- N is the number of observations.
- K is the number of expired window observations.
- E is the number of evaluated events.
- D is the number of generated detections.
- T is the number of candidate thresholds.

Actual performance depends on the underlying collection implementations and workload characteristics.

A large-scale deployment should also consider:

- Partitioning telemetry by time and source.
- Streaming aggregation.
- Distributed state management.
- Index selectivity.
- Database connection pooling.
- Backpressure and queue limits.
- Event retention policies.
- Memory limits.
- Query execution plans.

## 21. Security and Reliability Considerations

Detection systems process potentially sensitive and adversarially controlled data.

The following controls are important.

**Input validation**

Validate event structure, timestamps, identifiers and numerical features before evaluation.

**Event integrity**

Preserve original telemetry and maintain appropriate ingestion and processing audit information.

**Access control**

Restrict access to security events, detection configurations, behavioral baselines and investigation records.

**Rule governance**

Control who can create, modify, enable or disable production detection rules.

**Baseline protection**

Prevent attacker-controlled observations from silently poisoning behavioral baselines.

**Duplicate processing**

Use idempotency controls to avoid repeated processing and duplicate alerts.

**Failure handling**

Distinguish invalid input, rule execution errors, unavailable baselines and infrastructure failures.

**Time handling**

Account for late-arriving events, clock skew and differences between event time and ingestion time.

**Data protection**

Apply appropriate retention, encryption, access restrictions and privacy controls to security telemetry.

**Auditability**

Record rule versions, evaluation timestamps, configuration changes and investigation outcomes.

## 22. Limitations of the Implementations

These programs are executable educational implementations rather than production security monitoring platforms.

| Area | Limitation |
|---|---|
| Signature detection | Uses predefined demonstration conditions |
| Behavioral detection | Uses simple statistical baselines |
| Threshold detection | Uses in-memory event windows |
| Correlation | Uses process-local state |
| Event ingestion | Uses sample security events |
| Ground truth | Uses predefined demonstration labels |
| Confidence | Demonstration values are not probability-calibrated |
| Distributed processing | Not implemented |
| Persistent application state | Only PostgreSQL provides persistent storage |
| Incident investigation | Not a complete incident-response workflow |

The sample labels are assumed to be correct for demonstration purposes.

Real security datasets may contain incomplete, delayed, contradictory or incorrectly assigned labels.

The SQL workflow also uses a simplified demonstration of event processing. Production deployments should use explicit transaction boundaries, role-based permissions and carefully controlled database functions.

## 23. Practical Detection Engineering Workflow

A practical detection development process can be represented as:

1. Identify the threat behavior and detection objective.
2. Identify the relevant telemetry sources.
3. Validate event quality and required attributes.
4. Select signature, threshold or behavioral logic.
5. Implement the detection condition.
6. Test against representative benign and malicious events.
7. Measure precision, recall and false-positive rate.
8. Adjust thresholds and rule conditions.
9. Deploy with version control and change approval.
10. Monitor detection quality and operational impact.
11. Investigate false positives and false negatives.
12. Update the detection using investigation findings.

The process should be iterative.

A detection that performs well against historical data may perform differently when user behavior, infrastructure or attacker techniques change.

## 24. Final Technical Relationship

The complete engineering relationship is:

**Telemetry** provides observable security activity.

**Detection logic** determines whether activity satisfies suspicious conditions.

**Behavioral analysis** identifies deviations from established patterns.

**Alert correlation** manages repeated or related detections.

**Ground-truth labeling** provides an evaluation reference.

**Precision and recall** measure different aspects of detection effectiveness.

**False-positive analysis** identifies unnecessary alerts.

**Threshold calibration** adjusts detection sensitivity.

**Operational monitoring** identifies degradation and supports continuous improvement.

Detection Engineering therefore combines software engineering, statistical analysis, security domain knowledge, data quality management and operational measurement.
