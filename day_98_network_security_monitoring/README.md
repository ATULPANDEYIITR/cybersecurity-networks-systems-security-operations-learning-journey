# Network Security Monitoring

## 1. Domain and system objectives

Network Security Monitoring (NSM) is the continuous collection, examination, correlation, and interpretation of network activity to identify suspicious behavior, policy violations, and security incidents.

The implementation models six complementary telemetry categories:

| Category | Observed information | Security purpose |
|---|---|---|
| Connections | Source, destination, ports, protocol, traffic volume | Identify unusual connections, scanning indicators, and excessive outbound traffic |
| DNS | Query names, query frequency, resolution behavior | Detect suspicious domains and possible DNS tunneling |
| HTTP | Methods, hostnames, status codes | Identify suspicious web requests and server errors |
| TLS | Protocol versions, cipher metadata, server names | Identify deprecated encryption protocols and unusual TLS configurations |
| Files | SHA-256 hashes, sizes, transfer observations | Correlate file transfers with known suspicious indicators |
| Protocol behavior | TCP flags, retransmissions, connection states | Identify unusual network-level behavior |

The five implementation files provide different engineering perspectives on the same monitoring domain.

The examples use documentation IP addresses and reserved example domains. Threat indicators are illustrative local records, not claims about actual malicious infrastructure.

## 2. Network security monitoring architecture

The logical processing architecture is:

    Network Sensors
          |
          v
    Event Collection
          |
          v
    Event Validation
          |
          v
    Telemetry Classification
          |
          +-------------------+
          |         |         |
          v         v         v
        DNS       HTTP       TLS
          |         |         |
          +---------+---------+
                    |
          +---------+---------+
          |                   |
          v                   v
     Connections            Files
          |                   |
          +---------+---------+
                    |
                    v
             Protocol Analysis
                    |
                    v
           Threat Intelligence
                    |
                    v
             Detection Rules
                    |
                    v
             Alert Generation
                    |
                    v
           Incident Investigation
                    |
                    v
               Reporting

The system separates observation, detection, and investigation.

- Observation records what happened on the network.
- Detection evaluates observations against rules and indicators.
- Alert generation records potentially important findings.
- Investigation determines whether an alert represents a genuine security incident.

A suspicious observation is not automatically proof of compromise.

## 3. Network connections

A network connection represents communication between two endpoints.

A connection record generally contains:

- Source IP address.
- Destination IP address.
- Source port.
- Destination port.
- Transport protocol.
- Connection timestamp.
- Bytes transmitted.
- Bytes received.
- Connection state.

The implementations distinguish network endpoints from the applications and services associated with those endpoints.

### Connection monitoring mechanisms

The monitoring engines implement:

**Connection frequency analysis**

A sliding time window counts connections associated with a source address.

If the configured threshold is reached, a connection-burst alert is generated.

For example, five connections from one source during a 60-second window satisfy the default Python and JavaScript demonstration threshold.

**Destination port analysis**

Selected destination ports are monitored as local detection indicators.

The monitored examples include ports 4444, 5555, 6667, and 31337.

Port numbers alone do not establish malicious activity. Legitimate applications can use unusual ports.

**Outbound traffic analysis**

Large outbound transfers are flagged for investigation.

This helps identify potentially unusual data movement, although legitimate backups and file synchronization can also generate substantial traffic.

### Connection monitoring limitations

A connection count does not establish whether a TCP connection completed successfully.

Production monitoring should distinguish:

- Connection attempts.
- Established connections.
- Failed connections.
- Connection resets.
- Connection duration.
- Bytes transferred.
- Concurrent sessions.

The sample implementations use event-based connection observations rather than maintaining complete TCP session state.

## 4. DNS monitoring

The Domain Name System translates domain names into network addresses and supports other service-discovery functions.

DNS monitoring provides visibility into domain lookups, query frequency, response codes, and resolution behavior.

### Important DNS fields

| Field | Meaning |
|---|---|
| Query name | Requested domain |
| Query type | Record type, such as A, AAAA, MX, or TXT |
| Response code | DNS response outcome |
| Resolved addresses | Returned IP addresses |
| Client address | Address initiating the query |
| Query timestamp | Time of observation |

### DNS detection mechanisms

**Suspicious domain correlation**

DNS requests are compared with locally maintained threat indicators.

A match produces a critical alert in the demonstration.

**Query-frequency monitoring**

A sliding window identifies unusually frequent DNS requests from one source.

**Long DNS labels**

Long labels may indicate encoded information or possible DNS tunneling.

DNS tunneling can use DNS requests and responses to transfer information through DNS infrastructure.

A long domain name is only an investigation indicator. It is not sufficient evidence of tunneling.

### DNS monitoring considerations

DNS monitoring should consider:

- Recursive resolver behavior.
- DNS caching.
- Internal versus external resolution.
- NXDOMAIN frequency.
- TXT record activity.
- Domain entropy.
- Subdomain diversity.
- Query-to-response ratios.
- Unusual query periodicity.

Encrypted DNS protocols can limit visibility into DNS content at intermediate network observation points.

## 5. HTTP monitoring

HTTP is an application-layer protocol used for communication between clients and web servers.

HTTP monitoring can identify application behavior without requiring complete packet-payload retention.

### Important HTTP attributes

| Attribute | Description |
|---|---|
| Method | GET, POST, PUT, DELETE, and other methods |
| Host | Requested hostname |
| URI path | Requested resource path |
| Status code | Server response |
| User-Agent | Client software identification |
| Content-Type | Representation format |
| Request size | Size of request data |
| Response size | Size of response data |

### HTTP detection rules

The implementations validate HTTP methods and response status codes.

They generate alerts for:

- Suspicious HTTP methods.
- Requests to locally listed suspicious domains.
- Server errors with status codes of 500 or higher.

The implementation treats CONNECT and TRACE as methods requiring policy verification.

Neither method is inherently malicious.

### HTTP visibility limitations

Traditional HTTP can expose request metadata and application content to network monitoring.

HTTPS encrypts HTTP application data.

Consequently, a passive network sensor normally cannot read the complete HTTP request or response inside TLS-encrypted traffic.

HTTP metadata may instead be collected through authorized application logs, reverse proxies, web gateways, or endpoint telemetry.

## 6. TLS monitoring

Transport Layer Security (TLS) provides confidentiality, integrity, and authentication for network communications.

TLS monitoring focuses on metadata that can be observed without decrypting application traffic.

### Important TLS attributes

| Attribute | Purpose |
|---|---|
| TLS version | Identifies the negotiated protocol version |
| Cipher suite | Identifies cryptographic algorithms |
| Server Name Indication | Provides requested server-name information when visible |
| Certificate fingerprint | Identifies a certificate |
| Certificate validity | Indicates certificate validation outcome |
| JA3 | TLS client fingerprinting technique |
| JA4 | Family of network traffic fingerprinting techniques |

The Python, JavaScript, C++, and Java programs examine TLS versions and cipher metadata.

The PostgreSQL implementation stores additional fields for certificate fingerprints and JA3/JA4 fingerprints.

### Deprecated protocol detection

The demonstration flags:

- SSLv2
- SSLv3
- TLS 1.0
- TLS 1.1

TLS 1.2 and TLS 1.3 are not automatically treated as suspicious.

A TLS version alone does not establish the strength of the complete connection. Cipher selection, certificate validation, configuration, and implementation details also matter.

### TLS visibility limitations

TLS encryption prevents passive sensors from routinely inspecting encrypted application payloads.

Some handshake metadata may also be encrypted, particularly with Encrypted ClientHello.

Therefore, monitoring should distinguish:

- Directly observed handshake metadata.
- Metadata obtained from network infrastructure.
- Metadata obtained from endpoints.
- Metadata derived from application logs.

The sample programs process supplied TLS observations. They do not perform TLS interception or packet decryption.

## 7. File monitoring

File monitoring correlates observed file transfers with known file characteristics.

SHA-256 is used as the file-identification mechanism.

A SHA-256 digest is a 256-bit cryptographic hash normally represented by 64 hexadecimal characters.

### File observation fields

- Filename.
- SHA-256 hash.
- File size.
- MIME type.
- Transfer status.
- Source location.
- Associated network event.

### File detection

The implementations validate SHA-256 formatting and compare hashes against local indicators.

A matching hash produces a critical alert.

Large file transfers are separately identified for investigation.

A hash match is meaningful only when the indicator is reliable, current, and correctly associated with the observed file.

### Important limitations

Encrypted transfers may prevent passive network sensors from obtaining file contents.

A filename or file extension does not establish actual file type.

Production file monitoring may use endpoint detection, secure web gateways, sandbox analysis, or authorized file-transfer inspection.

The sample programs store metadata and do not download, execute, or inspect transferred files.

## 8. Protocol behavior monitoring

Protocol behavior monitoring examines characteristics of communication beyond application content.

For TCP, relevant attributes include:

- SYN flag.
- ACK flag.
- FIN flag.
- RST flag.
- PSH flag.
- URG flag.
- Retransmission count.
- Connection state.

The C++ and Java implementations model TCP flag observations.

### TCP flag anomalies

A SYN and FIN combination is flagged for investigation.

A SYN and RST combination is also flagged.

These observations may arise from unusual traffic, crafted packets, scanning activity, malformed traffic, or monitoring artifacts.

They require contextual investigation rather than automatic classification as an attack.

### Additional protocol indicators

A production implementation could also examine:

- Unusual ICMP frequency.
- Fragmentation patterns.
- Abnormal TCP retransmissions.
- Unexpected protocol usage.
- Connection-state inconsistencies.
- UDP traffic volume.
- Unusual source and destination port combinations.

The current implementation does not reconstruct packets or maintain a complete protocol state machine.

## 9. Threat intelligence correlation

Threat intelligence provides contextual information about potentially suspicious infrastructure and files.

The example system maintains three indicator categories:

| Indicator | Matching attribute |
|---|---|
| IP | Destination IP address |
| DOMAIN | DNS query name |
| SHA256 | File digest |

Each indicator has:

- Value.
- Severity.
- Source.
- Confidence.
- Active status.
- First observation.
- Expiry information.

Threat indicators should have expiration and confidence management.

Expired or low-confidence indicators can produce misleading alerts if they remain active indefinitely.

The examples use local in-memory collections or relational records rather than external threat intelligence services.

## 10. Detection and alert management

Detection rules convert network observations into alerts.

An alert contains:

- Unique identifier.
- Timestamp.
- Severity.
- Detection category.
- Source address.
- Destination address.
- Description.
- Supporting evidence.
- Investigation status.

### Severity levels

| Severity | Interpretation |
|---|---|
| INFO | Informational observation |
| LOW | Minor issue requiring contextual review |
| MEDIUM | Suspicious behavior requiring investigation |
| HIGH | Significant security concern |
| CRITICAL | Strong indicator requiring priority investigation |

Severity is a prioritization mechanism, not a definitive measurement of compromise.

### Alert lifecycle

    Event Received
          |
          v
       Validated
          |
          v
       Analyzed
          |
          v
      Alert Created
          |
          v
          OPEN
          |
          v
     INVESTIGATING
          |
          +-------------------+
          |                   |
          v                   v
       RESOLVED        FALSE_POSITIVE

The PostgreSQL implementation records alert status transitions in an audit table.

This provides a historical record of investigation workflow changes.

## 11. Python implementation

File: `network_security_monitor.py`

The Python implementation provides a repository-independent monitoring simulator.

### Main components

| Component | Responsibility |
|---|---|
| NetworkEvent | Immutable network observation |
| ThreatIntelligence | Local indicator matching |
| AlertEngine | Alert creation |
| NetworkSecurityMonitor | Event processing and aggregation |
| MonitorStatistics | Processing counters |
| MonitorTests | Input and detection tests |

### Important mechanisms

**Dataclasses**

`NetworkEvent`, `Alert`, and `MonitorStatistics` provide structured data models.

**Enums**

Severity, event type, and transport protocol are represented using enumerations.

**Dictionaries and sets**

Dictionaries maintain source-specific histories and counters. Sets provide efficient duplicate-event and threat-indicator membership checks.

**Sliding windows**

Deques maintain recent event timestamps and discard observations outside the configured monitoring interval.

**Exceptions**

Validation failures are represented using `ValidationError`.

**File handling**

JSON reports are written to a temporary file before replacement of the destination file.

### Execution

- `python network_security_monitor.py`
- `python network_security_monitor.py --json`
- `python network_security_monitor.py --self-test`

The script uses only the Python standard library.

## 12. JavaScript implementation

File: `network_security_monitor.js`

The JavaScript implementation emphasizes event-driven processing and asynchronous reporting.

### Main components

| Component | Responsibility |
|---|---|
| NetworkSecurityMonitor | Event-driven monitoring service |
| SlidingWindow | Time-window frequency analysis |
| ThreatIntelligence | Indicator management |
| ValidationError | Structured validation failure |
| EventEmitter | Alert event distribution |

### Engineering decisions

**EventEmitter**

Alert creation emits an event that is consumed by the monitoring service.

This separates detection from alert collection.

**Maps and Sets**

Maps maintain counters and source-specific sliding windows. Sets maintain event identifiers and indicator membership.

**Promises and asynchronous file operations**

The reporting method uses asynchronous filesystem operations and temporary files.

**Immutable alert objects**

Alert objects and their evidence are frozen to reduce accidental modification.

### Execution

- `node network_security_monitor.js`
- `node network_security_monitor.js --json`
- `node network_security_monitor.js --test`

No npm dependencies are required.

## 13. C++17 implementation

File: `network_security_monitor.cpp`

The C++ implementation emphasizes deterministic processing, explicit domain structures, and efficient container usage.

### Main components

| Component | Responsibility |
|---|---|
| Event | Network telemetry record |
| Alert | Detection result |
| ThreatIntelligence | Indicator lookup |
| NetworkSecurityMonitor | Monitoring and state management |
| ValidationError | Input validation failure |
| Statistics | Processing counters |

### Engineering decisions

**STL containers**

- `unordered_set` maintains processed event identifiers.
- `unordered_map` maintains counters and source-specific histories.
- `deque` maintains sliding time windows.
- `vector` stores generated alerts.
- `map` stores structured event metadata.

**Algorithms**

The implementation uses STL algorithms for validation, transformation, and indicator processing.

**Exception handling**

Invalid network addresses, ports, domain names, hashes, and metadata are rejected through explicit validation errors.

### Execution

Compile:

`g++ -std=c++17 -O2 -Wall -Wextra -pedantic network_security_monitor.cpp -o network_security_monitor`

Run:

`./network_security_monitor`

Run tests:

`./network_security_monitor --test`

The program does not require external libraries.

## 14. Java 17 implementation

File: `NetworkSecurityMonitor.java`

The Java implementation adopts an enterprise-oriented architecture based on interfaces, records, immutable policies, and specialized analyzers.

### Main components

| Component | Responsibility |
|---|---|
| NetworkEvent | Immutable event record |
| SecurityAlert | Immutable alert record |
| MonitorPolicy | Monitoring configuration |
| EventAnalyzer | Analyzer interface |
| ConnectionAnalyzer | Connection behavior |
| DNSAnalyzer | DNS behavior |
| HTTPAnalyzer | HTTP behavior |
| TLSAnalyzer | TLS metadata |
| FileAnalyzer | File hash observations |
| ProtocolAnalyzer | TCP behavior |
| MonitoringService | Central processing service |

### Analyzer architecture

Each telemetry category has a separate analyzer implementing `EventAnalyzer`.

This separates protocol-specific detection rules from central event processing.

The analyzer registry uses `EnumMap` to associate event categories with their implementations.

### Policy management

`MonitorPolicy` contains:

- Connection threshold.
- DNS threshold.
- Time-window duration.
- Large-transfer threshold.
- Monitored ports.
- Deprecated TLS versions.

The policy is immutable after construction.

This avoids inconsistent monitoring behavior caused by uncontrolled configuration changes.

### Execution

Compile:

`javac NetworkSecurityMonitor.java`

Run:

`java NetworkSecurityMonitor`

Run tests:

`java NetworkSecurityMonitor --test`

The implementation requires Java 17 and no third-party dependencies.

## 15. PostgreSQL implementation

File: `network_monitor.sql`

The PostgreSQL implementation models persistent network telemetry and incident management.

### Relational architecture

    Sensors
       |
       v
    Network Events
       |
       +------ DNS Observations
       |
       +------ HTTP Observations
       |
       +------ TLS Observations
       |
       +------ File Observations
       |
       +------ Protocol Observations
       |
       v
    Detection Triggers
       |
       v
    Security Alerts
       |
       v
    Alert Audit

Threat indicators are stored independently and correlated with incoming events.

### Core tables

| Table | Purpose |
|---|---|
| sensors | Monitoring sensor inventory |
| network_assets | Registered infrastructure assets |
| threat_indicators | Local threat intelligence |
| network_events | Common event records |
| dns_observations | DNS-specific metadata |
| http_observations | HTTP-specific metadata |
| tls_observations | TLS metadata |
| file_observations | File identification records |
| protocol_observations | Protocol behavior |
| security_alerts | Detection results |
| alert_audit | Alert status history |

### Database integrity

The schema implements:

- Primary keys.
- Foreign keys.
- Unique constraints.
- Check constraints.
- Enumerated types.
- JSONB metadata.
- Generated columns.
- Indexes.
- Triggers.
- Views.
- Functions.
- Procedures.
- Transactions.

### Event ingestion

The `network_events` table stores common event attributes.

Specialized tables store protocol-specific observations.

This avoids creating a single extremely wide table containing unrelated columns for every protocol.

The `validate_event_metadata` trigger checks event metadata before insertion.

The `inspect_network_event` trigger performs detection after event insertion.

### Query performance

Indexes support:

- Time-based retrieval.
- Source-address investigations.
- Destination-address investigations.
- Event-type filtering.
- Protocol and destination-port filtering.
- JSONB metadata searches.
- Threat indicator matching.
- File hash searches.
- TLS hostname and version searches.

GIN indexes support appropriate JSONB queries.

The usefulness of each index should be verified against actual query plans and production event volume.

### Transaction handling

The SQL script creates the schema, inserts sample data, performs detection, and validates important database conditions within a transaction.

The alert-update procedure maintains the investigation status and audit history.

### Execution

`psql -U postgres -d network_monitor -f network_monitor.sql`

The database must exist before execution.

The script drops and recreates its dedicated `network_monitor` schema.

## 16. Technical distinctions between telemetry categories

The six telemetry categories are related, but they answer different security questions.

| Category | Primary question | Typical detection |
|---|---|---|
| Connections | Who communicated with whom? | Connection bursts |
| DNS | Which names were requested? | Suspicious domain queries |
| HTTP | Which web operations occurred? | Unusual methods and server errors |
| TLS | How was communication encrypted? | Deprecated protocol versions |
| Files | Which files were transferred or observed? | Hash indicator matches |
| Protocol behavior | How did the network protocol behave? | Unusual TCP flag combinations |

A connection record does not necessarily contain DNS query information.

A DNS query does not establish that a connection was successfully established.

A TLS handshake does not reveal the complete encrypted HTTP request.

A file transfer record does not establish that the file executed.

A protocol anomaly does not independently prove an intrusion.

Correlating these observations provides stronger investigative context than examining each category independently.

## 17. Validation, security, and operational considerations

### Input validation

The implementations validate:

- IP address formatting.
- DNS domain syntax.
- Port ranges.
- Non-negative byte counts.
- HTTP methods.
- HTTP status codes.
- TLS metadata.
- SHA-256 formatting.
- TCP flag values.
- Timestamp validity.

Invalid records should be rejected or placed in a controlled quarantine process.

### Duplicate events

Unique event identifiers help prevent duplicate processing.

The Python and JavaScript implementations retain identifiers in memory.

The C++ implementation uses an in-memory set.

The Java implementation records successfully processed identifiers.

PostgreSQL enforces uniqueness through `external_event_id`.

Production systems should use durable deduplication and idempotent ingestion to survive restarts and retries.

### Time synchronization

Accurate timestamps are essential for correlation and frequency analysis.

Production systems should account for:

- Sensor clock differences.
- Time zones.
- Clock drift.
- Out-of-order delivery.
- Delayed event ingestion.
- Event-time versus processing-time windows.

### Data protection

Network telemetry can contain sensitive operational information.

Production deployments should enforce:

- Role-based database access.
- Least-privilege permissions.
- Encryption in transit.
- Encryption at rest.
- Controlled retention periods.
- Audit logging.
- Access restrictions for sensitive metadata.
- Secure handling of exported reports.

The example implementations do not provide production authentication, authorization, or encrypted storage.

### Alert quality

A large number of low-quality alerts can reduce investigation effectiveness.

Detection thresholds should be calibrated using:

- Normal traffic baselines.
- Asset criticality.
- Business operating hours.
- Known maintenance activity.
- Network segmentation.
- Historical event patterns.

## 18. Performance and scalability

The implementations use in-memory structures for demonstration.

Their performance characteristics differ from a distributed production monitoring system.

| Mechanism | Typical operation cost |
|---|---|
| Hash-set event lookup | Average O(1) |
| Hash-map counter update | Average O(1) |
| Sliding-window insertion | Amortized O(1) |
| Alert append | Amortized O(1) |
| Full alert report | O(A) |
| Database indexed lookup | Depends on index and selectivity |

Here, A represents the number of retained alerts.

The Python and JavaScript implementations retain event identifiers and alerts in memory. Long-running production deployments require retention limits or persistent storage.

The C++ implementation also maintains unbounded in-memory collections.

The Java implementation uses separate analyzers to isolate protocol-specific processing, but its event history still requires operational limits.

PostgreSQL provides persistent records and indexed retrieval, although indexes increase write and storage costs.

High-volume systems should consider:

- Time-based table partitioning.
- Batched ingestion.
- Message queues.
- Backpressure.
- Retention policies.
- Aggregated telemetry.
- Materialized views where justified.
- Horizontal sensor distribution.
- Centralized correlation.
- Durable event identifiers.

## 19. Implementation limitations

The five programs are educational monitoring engines rather than complete packet-capture or intrusion-detection platforms.

They do not implement:

- Live network packet capture.
- Full TCP stream reconstruction.
- Deep packet inspection.
- Complete DNS protocol parsing.
- HTTP payload reconstruction.
- TLS decryption.
- Endpoint process attribution.
- Distributed threat intelligence synchronization.
- Machine-learning-based anomaly detection.
- Production incident response automation.
- High-availability deployment.
- Centralized authentication and authorization.

The examples consume structured observations supplied to their event-processing interfaces.

A production deployment would require authorized telemetry collection, secure transport, durable storage, monitoring infrastructure, and operational security controls.

## 20. Verification and expected behavior

The implementations include sample observations representing normal and suspicious conditions.

| Event | Expected behavior |
|---|---|
| Normal TCP connection | Record connection |
| Normal DNS request | Record domain observation |
| Normal HTTP GET | Record HTTP metadata |
| TLS 1.3 connection | Record modern TLS metadata |
| Unknown file hash | Record file observation |
| Listed destination IP | Generate critical alert |
| Listed DNS domain | Generate critical alert |
| TLS 1.0 connection | Generate high-severity alert |
| HTTP 503 response | Generate low-severity alert |
| SYN and FIN combination | Generate high-severity alert |
| Repeated connections | Generate connection-burst alert |
| Invalid IP address | Reject event |
| Invalid SHA-256 hash | Reject event |
| Duplicate event identifier | Avoid repeated processing |

The Python, JavaScript, C++, and Java versions include executable validation tests.

The PostgreSQL version includes integrity checks and deliberately invalid SQL examples for controlled testing.

These implementations establish a common monitoring model while retaining the distinct strengths of each programming language and database platform.
