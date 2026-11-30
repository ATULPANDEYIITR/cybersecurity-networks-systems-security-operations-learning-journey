# MITRE ATT&CK: Tactics, Techniques, Sub-Techniques, Procedures and ATT&CK Mapping

## 1. Domain Overview

MITRE ATT&CK is a knowledge base describing adversary behavior observed or documented during cyber operations. It provides a structured vocabulary for describing how adversaries conduct activities against information systems.

ATT&CK is used in:

- Threat intelligence analysis
- Security operations centre investigations
- Threat hunting
- Detection engineering
- Incident response
- Adversary emulation
- Security architecture assessment
- Detection coverage measurement
- Cybersecurity risk analysis

The framework organizes adversary behavior into related components. These components must be distinguished because each describes a different level of information.

| Component | Meaning | Example |
|---|---|---|
| Tactic | Adversary objective | Execution |
| Technique | Method used to achieve an objective | Command and Scripting Interpreter |
| Sub-technique | More specific implementation of a technique | PowerShell |
| Procedure | Observed or documented implementation | Execution using an encoded PowerShell command |
| ATT&CK mapping | Analytical association between evidence and an ATT&CK behavior | EDR event mapped to T1059.001 |

ATT&CK describes behavior rather than providing a complete list of vulnerabilities, security products, malware signatures or defensive controls.

## 2. ATT&CK Knowledge Structure

### 2.1 Tactics

A tactic describes the adversary's operational objective.

It answers:

**Why is the adversary performing an activity?**

The Enterprise ATT&CK Matrix contains the following tactic identifiers:

| Tactic | ATT&CK ID | Operational objective |
|---|---|---|
| Reconnaissance | TA0043 | Collect information about a target |
| Resource Development | TA0042 | Establish operational resources |
| Initial Access | TA0001 | Obtain initial access |
| Execution | TA0002 | Execute malicious code |
| Persistence | TA0003 | Maintain access |
| Privilege Escalation | TA0004 | Obtain higher permissions |
| Defense Evasion | TA0005 | Avoid defensive mechanisms |
| Credential Access | TA0006 | Obtain authentication information |
| Discovery | TA0007 | Understand the target environment |
| Lateral Movement | TA0008 | Move between systems |
| Collection | TA0009 | Gather information of interest |
| Command and Control | TA0011 | Communicate with compromised systems |
| Exfiltration | TA0010 | Remove information |
| Impact | TA0040 | Disrupt or manipulate systems and data |

An activity may support more than one tactic depending on its context and the behavior being documented.

### 2.2 Techniques

A technique describes how an adversary attempts to achieve a tactical objective.

Examples implemented in the source files:

| Technique ID | Technique | Tactic |
|---|---|---|
| T1059 | Command and Scripting Interpreter | Execution |
| T1003 | OS Credential Dumping | Credential Access |
| T1021 | Remote Services | Lateral Movement |
| T1566 | Phishing | Initial Access |
| T1071 | Application Layer Protocol | Command and Control |
| T1041 | Exfiltration Over C2 Channel | Exfiltration |
| T1486 | Data Encrypted for Impact | Impact |

A technique provides a behavioral description. It does not establish that every observation associated with that technique is malicious.

### 2.3 Sub-Techniques

Sub-techniques describe more specific behavioral implementations.

Examples:

| Parent technique | Sub-technique ID | Sub-technique |
|---|---|---|
| T1059 | T1059.001 | PowerShell |
| T1059 | T1059.003 | Windows Command Shell |
| T1059 | T1059.004 | Unix Shell |
| T1003 | T1003.001 | LSASS Memory |
| T1021 | T1021.001 | Remote Desktop Protocol |
| T1566 | T1566.001 | Spearphishing Attachment |
| T1566 | T1566.002 | Spearphishing Link |
| T1071 | T1071.001 | Web Protocols |

The relationship between a parent technique and its sub-techniques is hierarchical.

A sub-technique provides greater behavioral specificity. It should be used when the available evidence supports that level of detail.

### 2.4 Procedures

A procedure describes how an adversary actually implements a technique or sub-technique.

The distinction is important:

- Technique: PowerShell execution.
- Procedure: Execution of a PowerShell command using a particular command-line pattern.
- Evidence: An endpoint security event recording the process execution.
- Mapping: An analyst associates the event with T1059.001.

Procedures may be associated with threat actors, malware families, campaigns or particular investigations when reliable evidence supports those associations.

A procedure should not be invented merely because an event resembles a known technique.

## 3. ATT&CK Mapping

ATT&CK mapping is the analytical process of associating observed security evidence with one or more ATT&CK techniques.

It converts raw security observations into a structured behavioral representation.

### 3.1 Mapping workflow

    Security Telemetry
          |
          v
    Event Normalization
          |
          v
    Indicator Extraction
          |
          v
    Behavioral Analysis
          |
          v
    Candidate Technique Identification
          |
          v
    ATT&CK Technique Mapping
          |
          v
    Analyst Validation
          |
          v
    Detection Coverage Assessment
          |
          v
    Threat Intelligence Reporting

Each stage has a different responsibility.

| Stage | Responsibility |
|---|---|
| Telemetry collection | Obtain endpoint, network, identity and application events |
| Normalization | Convert different event formats into consistent records |
| Indicator extraction | Identify processes, commands, network connections and other relevant attributes |
| Behavioral analysis | Interpret the observed activity |
| Candidate identification | Find potentially relevant ATT&CK techniques |
| Mapping | Associate evidence with technique identifiers |
| Validation | Assess the evidence and analytical rationale |
| Reporting | Present validated mappings and coverage |

### 3.2 Evidence requirements

A mapping should contain:

- Evidence identifier
- Evidence source
- Event timestamp
- Event description
- Relevant indicators
- Technique identifier
- Confidence score
- Mapping rationale
- Analyst identity
- Mapping status
- ATT&CK release reference

A technique association should be traceable to the original evidence.

This makes it possible to revisit an analytical decision when additional evidence becomes available.

### 3.3 Mapping confidence

The implementations use a confidence score between zero and one.

| Confidence | Illustrative interpretation |
|---|---|
| 0.00–0.49 | Weak supporting evidence |
| 0.50–0.69 | Possible behavioral association |
| 0.70–0.84 | Moderate supporting evidence |
| 0.85–1.00 | Strong supporting evidence |

These thresholds are configurable examples, not official MITRE ATT&CK confidence categories.

A confidence score must not automatically be interpreted as a statistical probability.

Confidence should consider:

- Evidence completeness
- Indicator reliability
- Behavioral specificity
- Alternative explanations
- Source quality
- Corroborating observations
- Analyst expertise

An observed PowerShell process does not automatically establish malicious execution. Administrative automation, software installation and legitimate system maintenance can produce similar telemetry.

## 4. Python Implementation: Repository-Style Analytical Model

The Python implementation models the mapping lifecycle through classes, dataclasses, enumerations and dictionaries.

### 4.1 Main components

| Component | Responsibility |
|---|---|
| `Technique` | Represents an ATT&CK technique |
| `Evidence` | Represents a security observation |
| `AttackMapping` | Represents an evidence-to-technique association |
| `Procedure` | Represents documented adversary behavior |
| `AttackCatalog` | Maintains the technique reference catalog |
| `AttackMapper` | Manages evidence and mappings |
| `classify_event()` | Produces candidate mappings using rules |

### 4.2 Technique catalog

The catalog contains parent techniques and sub-techniques.

The `get()` method validates technique identifiers against the available catalog.

The `search()` method supports keyword-based retrieval.

Unknown identifiers raise validation errors instead of silently creating invalid mappings.

### 4.3 Evidence management

Each evidence object contains:

- Unique evidence identifier
- Event type
- Description
- Data source
- Timestamp
- Severity
- Indicators

Timestamp validation prevents malformed observations from entering the mapping workflow.

The implementation uses dictionaries for efficient identifier-based retrieval.

### 4.4 Candidate classification

The `classify_event()` function uses behavioral indicators to propose candidate techniques.

Examples include:

| Observed indicator | Candidate mapping |
|---|---|
| PowerShell execution | T1059.001 |
| LSASS access | T1003.001 |
| RDP activity | T1021.001 |
| Phishing attachment | T1566.001 |
| Periodic HTTPS communication | T1071.001 |
| Mass file encryption | T1486 |
| Outbound data transfer | T1041 |

The classification mechanism is intentionally rule-based.

It does not establish malicious intent, campaign attribution or definitive technique execution.

### 4.5 Mapping lifecycle

The mapping status model contains:

| Status | Meaning |
|---|---|
| Proposed | Candidate association created |
| Validated | Analyst has accepted the mapping |
| Rejected | Mapping has been rejected |
| Needs Review | Additional investigation is required |

The implementation checks confidence, evidence existence and technique validity.

The reporting mechanism distinguishes validated mappings from unreviewed proposals.

### 4.6 Coverage reporting

The `coverage_report()` method groups validated mappings by tactic.

The result supports:

- Tactic-level visibility
- Technique-level reporting
- Identification of observed behavioral areas
- Structured JSON export

The report represents observed mapping coverage, not the percentage of an organization protected against attacks.

## 5. JavaScript Implementation: Event-Driven Mapping

The JavaScript implementation adopts an event-driven design using Node.js standard-library components.

Its central components are:

| Component | Responsibility |
|---|---|
| `TechniqueRegistry` | Technique lookup and search |
| `MappingPolicy` | Confidence and evidence evaluation |
| `AttackRepository` | Evidence and mapping management |
| `EventAnalyzer` | Candidate technique identification |
| `ReportService` | Asynchronous report generation |
| `EventEmitter` | Event notification |

### 5.1 Event-driven architecture

The implementation uses events such as:

- `evidence.created`
- `mapping.proposed`
- `mapping.updated`

This separates the creation of analytical records from the processes that consume their state changes.

For example, a mapping proposal can trigger logging, review notification or reporting operations.

### 5.2 Policy evaluation

`MappingPolicy` checks whether a proposed mapping satisfies a configured confidence threshold and evidence requirements.

The policy returns:

- Eligibility status
- Evaluation reasons

This allows an application to distinguish a technically valid record from an analytically acceptable mapping.

### 5.3 State transitions

The implementation uses explicit transition rules.

Invalid transitions generate domain errors.

For example, a rejected mapping cannot be directly changed into a validated mapping.

This prevents inconsistent analytical records.

### 5.4 Asynchronous reporting

`ReportService` uses asynchronous file operations.

The report contains:

- Mapping records
- Technique information
- Validation status
- Tactic coverage
- Generation timestamp

The implementation uses JSON serialization and restricted file permissions when writing the report.

## 6. C++17 Implementation: Threat Mapping and Governance Engine

The C++17 program uses strongly typed domain structures and STL containers.

Its design emphasizes explicit state management, predictable lookup and rule evaluation.

### 6.1 Domain structures

| Structure | Purpose |
|---|---|
| `Technique` | ATT&CK technique definition |
| `SecurityEvent` | Security evidence |
| `Mapping` | Evidence-to-technique relationship |
| `StatusCheck` | Automated validation result |
| `Review` | Reviewer decision |
| `BranchProtection` | Repository governance configuration |
| `PullRequest` | Proposed repository changes |

### 6.2 Mapping engine

`TechniqueCatalog` maintains the available technique definitions.

`MappingEngine` manages:

- Evidence registration
- Technique validation
- Mapping creation
- Mapping state transitions
- Tactic coverage

The implementation uses `std::map` for deterministic identifier-based storage and `std::set` for deduplicated coverage.

### 6.3 Governance evaluation

The additional governance engine demonstrates how ATT&CK mapping changes can be controlled through a protected repository workflow.

The example evaluates:

- Pull Request state
- Source and target branches
- Merge conflicts
- Required approvals
- Reviewer eligibility
- Status checks
- Conversation resolution
- Linear history

This is repository governance for changes to an ATT&CK mapping implementation. It is not an ATT&CK framework requirement.

The merge engine reports individual blocking conditions instead of returning only a Boolean result.

## 7. Java 17 Implementation: Enterprise Threat Intelligence Model

The Java implementation provides explicit domain types and service-layer separation.

### 7.1 Domain model

Java records represent immutable data structures.

Important records include:

- `Technique`
- `Evidence`
- `Procedure`
- `MappingCandidate`
- `Review`
- `StatusCheck`
- `BranchProtection`
- `PullRequest`

The `AttackMapping` class maintains controlled state transitions.

### 7.2 Service architecture

| Service | Responsibility |
|---|---|
| `TechniqueRegistry` | Technique reference management |
| `EvidenceService` | Evidence registration and retrieval |
| `MappingService` | Mapping creation and validation |
| `ReviewPolicy` | Mapping quality requirements |
| `MergeEligibilityService` | Repository merge policy evaluation |

The service separation prevents evidence management, analytical mapping and repository governance from becoming one undifferentiated operation.

### 7.3 Immutable data

Records and immutable collection copies reduce unintended changes to domain objects.

This is particularly important when analytical records are shared between multiple services.

### 7.4 Exception handling

`DomainException` represents invalid business operations.

Examples include:

- Unknown ATT&CK identifiers
- Invalid confidence values
- Duplicate evidence
- Missing mapping records
- Invalid mapping transitions
- Invalid repository configuration

These conditions are treated as domain failures rather than silently ignored.

## 8. PostgreSQL Implementation: Relational Threat Intelligence Repository

The PostgreSQL implementation provides a relational model for managing ATT&CK reference data and analytical decisions.

### 8.1 Database architecture

    attack_intelligence
          |
          +-- attack_releases
          |
          +-- tactics
          |
          +-- techniques
          |      |
          |      +-- parent technique
          |      +-- sub-techniques
          |
          +-- technique_tactics
          |
          +-- data_sources
          |      |
          |      +-- data_components
          |
          +-- evidence
          |
          +-- procedures
          |
          +-- attack_mappings
          |      |
          |      +-- mapping_reviews
          |      +-- mapping_audit
          |
          +-- analysts

### 8.2 Main tables

| Table | Function |
|---|---|
| `attack_releases` | Stores ATT&CK release metadata |
| `tactics` | Stores tactical objectives |
| `techniques` | Stores techniques and sub-techniques |
| `release_techniques` | Associates techniques with releases |
| `technique_tactics` | Implements the many-to-many tactic relationship |
| `data_sources` | Stores telemetry source information |
| `data_components` | Stores individual telemetry components |
| `technique_data_components` | Relates techniques to detection data |
| `procedures` | Stores documented adversary procedures |
| `evidence` | Stores security observations |
| `attack_mappings` | Stores mapping decisions |
| `mapping_reviews` | Stores analyst review decisions |
| `mapping_audit` | Maintains mapping state history |
| `analysts` | Stores analyst identities and roles |

### 8.3 Relational design

A technique may be associated with multiple tactics.

A security event may support multiple ATT&CK mappings.

Multiple evidence records may support the same technique.

These relationships are implemented through foreign keys and relationship tables.

The parent technique relationship is represented using a self-referencing foreign key.

This permits hierarchical retrieval without duplicating parent technique information.

### 8.4 Integrity controls

The database implements:

- Primary keys
- Foreign keys
- Unique constraints
- Confidence range validation
- Non-empty rationale validation
- Mapping state validation
- Sub-technique parent validation
- Timestamp tracking
- Mapping audit records

The transition trigger prevents invalid changes to mapping states.

The validation function locks the target mapping during the validation transaction.

This reduces the risk of concurrent analysts modifying the same mapping inconsistently.

### 8.5 Query and reporting capabilities

The SQL script demonstrates:

| Operation | Database mechanism |
|---|---|
| Technique retrieval | Joins |
| Hierarchy inspection | Self-join |
| Mapping validation | Constraints and PL/pgSQL |
| State history | Trigger |
| Coverage reporting | Aggregation |
| Analyst workload | Grouping and filtering |
| Procedure correlation | Relational joins |
| Detection coverage | Relationship queries |
| Release comparison | Common table expressions |
| Confidence evaluation | Conditional expressions |

JSONB stores structured event metadata.

GIN indexes support queries over JSONB attributes and indicator arrays.

B-tree indexes support identifier-based retrieval, status filtering and timestamp-oriented queries.

## 9. Detection Engineering and ATT&CK Coverage

ATT&CK mapping is useful for evaluating the relationship between adversary behavior and available security telemetry.

### 9.1 Detection coverage

Detection coverage measures whether an organization has relevant telemetry, analytics and investigative capabilities for particular ATT&CK behaviors.

A technique may be known but not adequately detectable in a specific environment.

A meaningful assessment should distinguish:

1. Technique exists in the reference catalog.
2. Relevant telemetry is available.
3. Telemetry is collected successfully.
4. A detection analytic exists.
5. The analytic has been tested.
6. Alerts can be investigated.
7. Response procedures are operational.

The PostgreSQL implementation models data-source and data-component relationships.

It does not claim that the presence of a data component proves detection effectiveness.

### 9.2 Coverage interpretation

| Condition | Interpretation |
|---|---|
| No evidence | No observed mapping in the dataset |
| Proposed mapping | Candidate behavioral association |
| Validated mapping | Analyst-confirmed association |
| Available data component | Relevant telemetry source is documented |
| Tested detection | Detection logic has been evaluated |
| Operational detection | Detection and response capability is functioning |

A validated mapping does not necessarily mean a detection control exists.

Similarly, the absence of mapped evidence does not establish that a technique cannot occur.

## 10. Important Technical Distinctions

| Concept | What it represents | What it does not establish |
|---|---|---|
| Tactic | Adversary objective | Specific command execution |
| Technique | Behavioral method | Proof of an incident |
| Sub-technique | More specific method | Attribution to an actor |
| Procedure | Observed implementation | Universal technique behavior |
| Evidence | Recorded security observation | Definitive malicious intent |
| Mapping | Analytical association | Confirmed campaign attribution |
| Confidence | Strength of analytical assessment | Automatically calibrated probability |
| Detection coverage | Visibility and detection capability | Complete protection |

These distinctions are essential when interpreting threat intelligence and communicating security findings.

## 11. Security and Operational Considerations

### 11.1 Data provenance

Every mapping should retain its original evidence reference.

Source systems, timestamps and analyst decisions should remain traceable.

### 11.2 ATT&CK version management

ATT&CK evolves over time.

A production implementation should maintain release-specific catalog information and account for:

- New techniques
- New sub-techniques
- Modified descriptions
- Revoked techniques
- Deprecated techniques
- Changed relationships

The SQL implementation provides release-related tables, but its demonstration catalog is intentionally limited.

### 11.3 Access control

Operational deployments should implement:

- Role-based access control
- Least-privilege database permissions
- Separation of analyst and administrator responsibilities
- Audit logging
- Protected evidence storage
- Controlled export permissions

The demonstration programs provide domain-level validation but do not replace authentication or production authorization systems.

### 11.4 Sensitive information

Raw security events may contain:

- User identifiers
- Internal IP addresses
- Authentication metadata
- Hostnames
- File paths
- Command-line arguments
- Security tokens

Sensitive values should be protected through access restrictions, retention controls and appropriate data minimization.

### 11.5 Performance

The implementations use different data structures for different workloads.

| Implementation | Main performance consideration |
|---|---|
| Python | Dictionary-based lookup and structured report generation |
| JavaScript | Map-based storage and event-driven processing |
| C++17 | Ordered map lookup and set-based deduplication |
| Java 17 | Hash-based retrieval and immutable collection processing |
| PostgreSQL | Indexed relational retrieval and aggregation |

For large-scale environments, additional considerations include:

- Partitioning evidence by timestamp
- Bulk ingestion
- Asynchronous event processing
- Incremental coverage aggregation
- Catalog caching
- Retention policies
- Query optimization
- Duplicate event suppression

## 12. Limitations of the Implementations

The five implementations are working educational models of ATT&CK mapping and governance.

They deliberately use a limited reference catalog rather than reproducing the complete ATT&CK knowledge base.

The rule-based classifiers are illustrative and should not be treated as production detection engines.

The implementations do not independently perform:

- Full STIX ingestion
- Enterprise-scale telemetry collection
- Malware analysis
- Automated threat attribution
- Statistical confidence calibration
- Complete ATT&CK Navigator compatibility
- Production SIEM integration
- Automated detection validation

The repository governance components demonstrate controlled software changes to mapping systems. They do not represent additional requirements imposed by MITRE ATT&CK.

A production implementation requires a maintained ATT&CK release, reliable telemetry integration, documented analytical procedures, appropriate access controls and continuous validation of detection effectiveness.
