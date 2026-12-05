# Network Detection and Security Monitoring System

## 1. Project Description

Network detection is the systematic examination of network activity to identify communication patterns that may indicate unauthorized access, reconnaissance, malware communication, data exfiltration, or violations of network security policies.

This project implements a network detection system across five technical environments:

- Python: Network traffic analysis and workflow simulation.
- JavaScript: Event-driven detection and asynchronous processing.
- C++17: Efficient network event analysis using STL data structures.
- Java 17: Enterprise-oriented detection services and domain modeling.
- PostgreSQL: Relational storage, detection rules, analytical queries, and operational reporting.

The implementations examine five primary detection categories:

| Category | Detection objective |
|---|---|
| Scanning | Identify repeated connections to multiple ports or hosts |
| Beaconing | Identify periodic communication patterns |
| DNS anomalies | Identify malformed, unusually long, or high-entropy DNS queries |
| Unusual protocols | Identify communication outside an approved protocol inventory |
| Suspicious connections | Identify connections to configured suspicious ports or denied connections |

The system uses observable network metadata. It does not require packet payload inspection or assume that every unusual connection represents malicious activity.

## 2. Network Detection Architecture

The logical processing architecture is:

Network Sensors
        |
        v
Network Event Collection
        |
        v
Event Validation
        |
        v
Feature Extraction
        |
        v
Detection Rules
        |
        v
Alert Generation
        |
        v
Alert Deduplication
        |
        v
Security Reporting

The architecture separates event collection, detection, and reporting. This separation makes it possible to change detection policies without changing the underlying network event representation.

### 2.1 Network Events

A network event represents an observed communication between two endpoints.

The primary fields are:

| Field | Description |
|---|---|
| Timestamp | Time at which the connection was observed |
| Source IP | Originating network address |
| Destination IP | Target network address |
| Source port | Originating transport port |
| Destination port | Target transport port |
| Protocol | Observed communication protocol |
| Bytes sent | Outbound traffic volume |
| Bytes received | Inbound traffic volume |
| DNS query | Requested domain, when available |
| Connection allowed | Whether the connection was permitted |

An event is an observation, not a security conclusion.

A connection to an unfamiliar destination can be legitimate. A detection engine must evaluate context, repetition, policy, and other evidence before classifying activity as suspicious.

## 3. Network Scanning Detection

Scanning is the systematic examination of network services or hosts.

Two separate patterns are implemented.

### 3.1 Port Scanning

Port scanning occurs when a source contacts multiple destination ports.

For example:

| Source | Destination | Destination port |
|---|---|---:|
| 192.0.2.10 | 198.51.100.20 | 1000 |
| 192.0.2.10 | 198.51.100.20 | 1001 |
| 192.0.2.10 | 198.51.100.20 | 1002 |
| 192.0.2.10 | 198.51.100.20 | 1003 |

The detection engine counts unique destination ports within a configured observation window.

The Python, JavaScript, and C++ implementations use a default threshold of ten distinct ports within sixty seconds.

The Java implementation applies the same configurable policy.

The PostgreSQL implementation uses grouped analytical queries and time buckets.

A threshold-based rule is computationally efficient, but its effectiveness depends on the observation window and the characteristics of the monitored network.

### 3.2 Host Scanning

Host scanning occurs when one source contacts multiple destination addresses.

The detection engine calculates:

- Number of distinct destination addresses.
- Number of connections.
- Source address.
- Observation period.

Port scanning and host scanning are separate detection conditions. One identifies service exploration, while the other identifies exploration across network endpoints.

### 3.3 Detection Limitations

A high connection count does not establish malicious intent.

Legitimate examples include:

- Vulnerability assessment.
- Network inventory.
- Service discovery.
- Authorized infrastructure monitoring.
- Application health checks.

Production deployments should maintain approved scanner inventories and source-specific policies.

## 4. Beaconing Detection

Beaconing refers to repeated communication between endpoints at regular or approximately regular intervals.

A compromised endpoint may periodically contact an external command-and-control destination.

The system measures connection intervals.

For timestamps:

`t1, t2, t3, ..., tn`

The intervals are:

`d1 = t2 - t1`

`d2 = t3 - t2`

`d3 = t4 - t3`

The arithmetic mean is:

`mean = sum(intervals) / number_of_intervals`

The population standard deviation measures variation around the mean.

The coefficient of variation is:

`CV = standard_deviation / mean`

A low coefficient indicates comparatively regular communication.

The default tolerance is 0.20, meaning that the coefficient of variation must not exceed 0.20.

The detection requires at least five observations in the Python, JavaScript, C++, and Java policies.

### 4.1 Practical Interpretation

Regular communication can occur in legitimate systems.

Examples include:

- Scheduled synchronization.
- Monitoring agents.
- Software update services.
- Distributed application health checks.

Beaconing should therefore be evaluated with destination reputation, endpoint identity, application context, and historical traffic.

The implementations use a simplified interval model. A production system should use event-time windows, bounded retention, and robust statistical methods.

## 5. DNS Anomaly Detection

The Domain Name System translates domain names into network addresses.

DNS traffic provides useful security information because malicious applications may use DNS for command communication, tunneling, and domain-generation techniques.

The implementations examine several characteristics.

### 5.1 Query Length

Unusually long DNS queries can indicate encoded data or suspicious domain-generation behavior.

The default detection threshold is seventy characters.

The DNS standard permits a maximum total textual domain length of 253 characters, excluding the final root representation.

Individual labels are limited to 63 characters.

### 5.2 Character Entropy

Shannon entropy measures the uncertainty of a character distribution.

The formula is:

`H(X) = -sum(p(x) * log2(p(x)))`

A highly varied character sequence can have higher entropy than a repeated-character sequence.

For example:

- `aaaaaa` has low entropy.
- `abcd12` has higher entropy.

The implementations calculate entropy for the leftmost DNS label.

A configured threshold of 3.5 identifies potentially unusual labels.

Entropy is a heuristic, not a malware classification mechanism. Legitimate encoded identifiers and randomly generated application names can also have high entropy.

### 5.3 DNS Structural Validation

The implementations check:

- Empty labels.
- Label length.
- Domain length.
- Invalid characters.
- Invalid hyphen placement.

The PostgreSQL implementation provides `is_valid_dns_query()` for structural validation.

DNS validation should also consider internationalized domain names, normalization, punycode, and the DNS record type in production systems.

## 6. Unusual Protocol Detection

Protocol detection compares observed protocols with an approved protocol inventory.

The implementations distinguish the following protocols:

| Protocol | Purpose |
|---|---|
| TCP | Reliable transport communication |
| UDP | Datagram-based transport |
| ICMP | Network diagnostics and control |
| DNS | Domain name resolution |
| HTTP | Web communication |
| HTTPS | Encrypted web communication |
| SSH | Secure remote access |
| OTHER | Unclassified or unsupported protocol |

The detection engine evaluates whether the observed protocol is included in the configured allowlist.

A protocol outside the allowlist generates an alert.

The allowlist must reflect the actual network architecture. A protocol should not automatically be considered malicious merely because it is uncommon.

## 7. Suspicious Connection Detection

Suspicious connection detection evaluates destination ports and connection enforcement results.

The default configuration includes:

| Port | Configured severity |
|---:|---|
| 4444 | HIGH |
| 5555 | HIGH |
| 6667 | HIGH |
| 31337 | CRITICAL |
| 12345 | HIGH |

These values are configurable monitoring indicators, not universal classifications.

A port number alone cannot establish the presence of malware.

The system also evaluates denied connections.

A denied connection is useful security evidence because it records an attempted communication that an enforcement control rejected.

The system retains the distinction between an observed connection and its enforcement outcome.

## 8. Detection Rules and Alert Management

Detection rules define how observations are converted into alerts.

Each rule has:

- Detection category.
- Threshold or evaluation condition.
- Severity.
- Observation window, where applicable.
- Enabled or disabled state.
- Description.

### 8.1 Alert Severity

| Severity | Interpretation |
|---|---|
| LOW | Minor deviation requiring contextual evaluation |
| MEDIUM | Suspicious activity requiring investigation |
| HIGH | Significant suspicious behavior |
| CRITICAL | High-priority activity requiring immediate assessment |

Severity is assigned by the configured policy rather than being treated as a mathematical certainty.

### 8.2 Alert Evidence

An alert contains:

- Detection category.
- Source address.
- Destination address.
- Timestamp.
- Severity.
- Description.
- Supporting evidence.

The Python implementation stores evidence in dictionaries.

JavaScript uses immutable alert objects.

C++ uses structured evidence maps.

Java uses immutable records.

PostgreSQL stores evidence in JSONB.

### 8.3 Deduplication

Repeated detection of the same condition can create excessive alert volume.

The implementations use source-based alert keys to suppress repeated alerts.

This is a simplified deduplication strategy.

A production alert management platform should also consider:

- Time-based suppression.
- Alert grouping.
- Rule version.
- Destination identity.
- Incident state.
- Repeated occurrence count.
- Suppression expiration.

## 9. Python Implementation

The Python implementation provides a repository-independent network event simulation.

### Main components

| Component | Responsibility |
|---|---|
| `NetworkEvent` | Immutable network event representation |
| `DetectionConfig` | Configurable detection thresholds |
| `NetworkDetectionEngine` | Central detection service |
| `DetectionAlert` | Structured security alert |
| `DetectionTests` | Validation and detection tests |

### Processing workflow

1. Validate network event fields.
2. Append the event to the observation history.
3. Examine source activity.
4. Evaluate scanning behavior.
5. Evaluate periodic communication.
6. Inspect DNS queries.
7. Check protocol policies.
8. Examine suspicious destination ports.
9. Generate deduplicated alerts.
10. Produce a detection report.

Python dictionaries and sets support efficient aggregation of unique hosts and ports.

Dataclasses provide structured event and configuration objects.

Enums prevent inconsistent representations of detection categories and severity levels.

The standard-library `unittest` framework validates important conditions.

### Performance considerations

The demonstration implementation retains historical events in memory.

Its scanning implementation filters previous observations for each event. This approach is appropriate for a small simulation but can become expensive as the event history grows.

For production processing, use bounded sliding windows, per-source deques, indexed event stores, and time-based expiration.

## 10. JavaScript Implementation

The JavaScript implementation uses an event-driven architecture.

### Main components

| Component | Responsibility |
|---|---|
| `NetworkEvent` | Validated immutable event |
| `DetectionPolicy` | Detection configuration |
| `NetworkDetectionSystem` | Event processing service |
| `EventEmitter` | Alert and processing notifications |
| `processBatch()` | Asynchronous batch processing |

### Event-driven processing

The system extends Node.js `EventEmitter`.

It publishes three important events:

- `alert`: A detection alert was generated.
- `processed`: A network event completed processing.
- `rejected`: An event failed validation.

This separates detection logic from downstream consumers.

A monitoring dashboard, audit service, or notification processor can subscribe to alert events without changing the detection rules.

### Asynchronous processing

The `processBatch()` method sorts events by timestamp and processes them sequentially.

It yields to the Node.js event loop during larger batches.

Sequential processing preserves the ordering assumptions of the demonstration detection engine.

For production environments, use bounded queues and controlled concurrency. Unrestricted parallel processing can introduce race conditions in source histories and duplicate-alert suppression.

## 11. C++17 Implementation

The C++ implementation emphasizes structured domain modeling and STL-based processing.

### Main components

| Component | Responsibility |
|---|---|
| `NetworkEvent` | Network observation |
| `DetectionAlert` | Detection result |
| `GovernancePolicy` | Configurable rules |
| `NetworkDetectionEngine` | Central detection engine |
| `ConnectionKey` | Composite connection identity |

The engine uses:

- `vector` for event and alert collections.
- `set` for unique destination ports and hosts.
- `map` for connection histories and evidence.
- `tuple` for composite connection identities.
- `unordered_set` alternatives where appropriate for faster membership checks.

The event processor rejects out-of-order events. Batch processing sorts observations before evaluation.

This makes the temporal assumptions explicit.

### Engineering tradeoffs

The demonstration stores events in memory and recalculates scanning aggregates over the retained collection.

For larger workloads, a bounded event window and indexed per-source data structures would reduce repeated scanning.

The implementation avoids third-party libraries and uses C++17 standard-library features.

The demonstration validates nonempty addresses and port ranges. It does not implement complete IPv4 and IPv6 address parsing. Production ingestion should use a dedicated IP address parser or an equivalent rigorously validated representation.

## 12. Java 17 Enterprise Implementation

The Java implementation emphasizes enterprise service boundaries, immutable domain types, and configurable policies.

### Main components

| Component | Responsibility |
|---|---|
| `NetworkEvent` | Validated immutable event record |
| `DetectionPolicy` | Immutable detection policy |
| `DetectionAlert` | Immutable alert record |
| `DetectionRule` | Detection rule interface |
| `AlertRepository` | Alert storage abstraction |
| `NetworkDetectionService` | Detection orchestration |
| `NetworkDetectionException` | Domain validation exception |

Java records provide concise immutable domain representations.

The `DetectionRule` interface establishes an extension point for specialized rule implementations.

The alert repository separates alert persistence from detection logic.

The service class coordinates event processing and detection.

### Enterprise considerations

A production enterprise system should extend the demonstration with:

- Persistent event repositories.
- Authentication and role-based access.
- Sensor identity verification.
- Configurable policy versioning.
- Structured audit logging.
- Retention controls.
- Centralized exception monitoring.
- Transactional alert persistence.
- Integration with incident management systems.

The demonstration uses in-memory collections to keep the implementation independently executable.

## 13. PostgreSQL Database Design

The PostgreSQL implementation provides persistent relational modeling and analytical SQL.

### 13.1 Database Relationships

The principal relationships are:

Sensors
   |
   v
Network Events
   |
   +------ Detection Alerts
   |             |
   |             v
   |       Processing Audit
   |
   +------ Detection Rules

Network Events
   |
   +------ Allowed Protocols
   |
   +------ Suspicious Ports

The `sensors` table identifies the observation source.

The `network_events` table stores network metadata.

The `detection_rules` table stores configurable detection policies.

The `allowed_protocols` table defines approved protocols.

The `suspicious_ports` table stores destination-port indicators.

The `detection_alerts` table stores detection outcomes.

The `processing_audit` table records processing operations.

### 13.2 Integrity Controls

The schema includes:

- Primary keys.
- Foreign keys.
- Unique constraints.
- Check constraints.
- Enumerated data types.
- Validation triggers.
- Analytical indexes.

These controls prevent invalid relational references and enforce important domain restrictions.

The event validation trigger enforces DNS-related data consistency.

### 13.3 Analytical SQL

The database demonstrates several important analytical operations.

| SQL mechanism | Application |
|---|---|
| CTE | Organizing scanning and beaconing queries |
| `COUNT(DISTINCT ...)` | Counting unique ports and hosts |
| `LAG()` | Calculating successive connection intervals |
| `AVG()` | Measuring average communication intervals |
| `STDDEV_POP()` | Measuring interval variability |
| `FILTER` | Aggregating alerts by severity |
| JSONB | Storing structured detection evidence |
| Window functions | Comparing successive observations |
| Views | Providing security operations reports |
| Functions | Validating DNS and ingesting events |
| Procedures | Processing pending network events |
| Triggers | Enforcing validation and audit behavior |

### 13.4 Transaction Management

The database script uses a transaction around schema creation and sample data insertion.

The `ingest_network_event()` function validates sensor availability and DNS structure before inserting an event.

The `evaluate_network_event()` function applies configured protocol and suspicious-port rules.

The `process_pending_events()` procedure evaluates events that have not completed successful processing.

A production ingestion pipeline should also implement idempotency keys, concurrent-worker coordination, and explicit retry policies.

## 14. Detection Categories Compared

| Detection category | Main feature | Primary analytical method |
|---|---|---|
| Port scanning | Unique destination ports | Distinct-port counting |
| Host scanning | Unique destination hosts | Distinct-host counting |
| Beaconing | Regular connection intervals | Statistical variation |
| DNS anomalies | Length and character distribution | Structural validation and entropy |
| Unusual protocols | Protocol outside allowlist | Policy comparison |
| Suspicious connections | Configured port or denied connection | Indicator matching |

These categories are complementary.

A single event can satisfy more than one detection condition. For example, an unusual protocol can also target a configured suspicious destination port.

## 15. Validation and Failure Handling

The implementations validate the following conditions:

| Condition | Expected behavior |
|---|---|
| Invalid IP representation | Reject event |
| Port outside 1-65535 | Reject event |
| Negative traffic volume | Reject event |
| Unsupported protocol representation | Reject event |
| Invalid DNS structure | Generate anomaly alert or reject during ingestion, according to the validation layer |
| Missing sensor | Reject database ingestion |
| Disabled sensor | Reject database ingestion |
| Out-of-order C++ event | Reject event |
| Invalid detection policy | Reject configuration |
| Duplicate alert | Suppress repeated alert |
| Empty DNS query | Handle as invalid input |

A distinction is important between invalid input and suspicious behavior.

An invalid event may be rejected before analysis. A valid event exhibiting suspicious behavior should remain available for investigation.

## 16. Security Considerations

Network monitoring systems process potentially sensitive operational information.

Production implementations should consider the following controls.

### Data protection

- Restrict access to source and destination addresses.
- Encrypt stored traffic metadata where required.
- Apply appropriate retention periods.
- Protect DNS query information.
- Restrict access to alert evidence.

### Processing security

- Authenticate network sensors.
- Validate all incoming fields.
- Prevent event injection.
- Protect ingestion endpoints.
- Apply rate limits.
- Separate detection permissions from administrative permissions.

### Operational security

- Preserve event timestamps and source identity.
- Synchronize sensor clocks.
- Record detection rule changes.
- Maintain audit records.
- Protect alert integrity.
- Monitor ingestion failures.

### Detection quality

- Maintain approved scanner inventories.
- Tune thresholds to network characteristics.
- Evaluate false-positive rates.
- Correlate events across multiple sensors.
- Consider encrypted traffic limitations.
- Validate detections against known benign activity.

A detection alert should be treated as evidence requiring investigation, not as automatic proof of compromise.

## 17. Performance and Scalability

The demonstration implementations use in-memory processing for clarity and independent execution.

Large-scale network monitoring requires additional engineering.

| Challenge | Production design consideration |
|---|---|
| High event volume | Streaming ingestion and bounded queues |
| Growing event history | Time-based partitioning |
| Repeated aggregation | Incremental counters and window state |
| Duplicate alerts | Time-based deduplication |
| Out-of-order observations | Event-time processing and lateness handling |
| High-cardinality sources | Memory limits and state expiration |
| Expensive DNS analysis | Selective analysis and caching |
| Database growth | Partitioning and retention policies |
| Concurrent processing | Transactional state updates |
| Alert overload | Grouping and severity-based prioritization |

The PostgreSQL indexes support common source, destination, timestamp, protocol, and alert retrieval patterns.

For sustained high-volume ingestion, time partitioning and controlled archival are important.

## 18. Demonstration and Execution

All five implementations are designed to run independently.

| Implementation | Execution |
|---|---|
| Python | `python network_detection.py` |
| JavaScript | `node network_detection.js` |
| C++17 | Compile with `g++ -std=c++17 -O2 network_detection.cpp -o network_detection` and execute `./network_detection` |
| Java 17 | Compile with `javac NetworkDetectionEnterprise.java` and execute `java NetworkDetectionEnterprise` |
| PostgreSQL | Execute the SQL script using a PostgreSQL client |

The Python, JavaScript, C++, and Java implementations include executable validation tests.

The PostgreSQL implementation creates its own schema and sample records. Running it again replaces the existing `network_detection` schema.

## 19. Technical Limitations

The project is a metadata-based detection demonstration rather than a complete network intrusion detection platform.

Its principal limitations are:

- No packet capture implementation.
- No deep packet inspection.
- No full TCP session reconstruction.
- No complete IPv6 validation in every implementation.
- No DNS response correlation.
- No domain reputation integration.
- No threat intelligence enrichment.
- No persistent streaming state in the in-memory implementations.
- No machine-learning classification.
- No automated incident response.
- No complete distributed sensor synchronization.

The SQL beaconing and scanning queries are analytical demonstrations. Their time grouping and thresholds are not equivalent to a fully maintained streaming sliding window.

The simplified entropy and interval-based detection methods require network-specific calibration.

These limitations distinguish the implemented detection mechanisms from a production network security monitoring deployment.
