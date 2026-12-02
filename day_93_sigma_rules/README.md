# Sigma Rules: Structure, Detection, Log Sources and Conversion

## 1. Project Overview

Sigma is a generic, structured detection-rule format used to describe security events in a backend-independent manner.

It allows detection engineers to define suspicious activity without tying the original detection logic to one particular Security Information and Event Management (SIEM) platform.

A Sigma rule describes:

- What activity should be detected.
- Which log sources provide the relevant telemetry.
- Which event fields must match.
- How multiple selections combine.
- What severity and metadata describe the detection.
- Which conditions determine a positive match.

The five implementations demonstrate rule modeling, event normalization, selection evaluation, condition processing, detection execution, validation, and conversion into target query formats.

## 2. Sigma Rule Architecture

A conventional Sigma rule uses a structured YAML document.

Its major components are:

| Component | Purpose |
|---|---|
| `title` | Human-readable rule name |
| `id` | Unique rule identifier |
| `description` | Explanation of the detection objective |
| `status` | Development and maintenance state |
| `level` | Detection severity |
| `author` | Rule author or responsible team |
| `date` | Creation or modification date |
| `references` | Supporting technical references |
| `tags` | Classification and threat-framework references |
| `logsource` | Required telemetry category and product |
| `detection` | Selection definitions and detection condition |
| `falsepositives` | Known legitimate activity that may trigger the rule |

The essential relationship is:

`Sigma Rule = Metadata + Log Source + Detection Definition`

Metadata describes the rule. The log source establishes the expected telemetry. The detection definition describes the activity that should produce a match.

The Python, JavaScript, C++17, and Java 17 implementations represent this structure using domain objects. The PostgreSQL implementation stores the components in relational tables.

## 3. Log Sources

### 3.1 Meaning

A log source specifies the type of telemetry required by a detection rule.

The principal components are:

| Attribute | Description |
|---|---|
| `category` | Type of activity represented by an event |
| `product` | Operating system, application, or technology producing the event |
| `service` | Specific component or service when required |

Examples include:

| Category | Product | Example telemetry |
|---|---|---|
| `process_creation` | Windows | Process execution |
| `network_connection` | Windows | Network connections |
| `authentication` | Windows | Login and authentication activity |
| `file_access` | Windows | File operations |
| `dns_query` | Windows | DNS requests |
| `process_creation` | Linux | Process execution |

A process-creation detection rule should not evaluate authentication events simply because both originate from Windows.

The implementations therefore check the category and product before evaluating selections.

### 3.2 Telemetry availability

A rule is only useful when the underlying telemetry is available.

For example, a process-creation detection may depend on:

- Executable path.
- Command-line arguments.
- Parent process.
- User identity.
- Event timestamp.
- Process identifier.

Missing fields can produce false negatives.

An event that does not contain the fields required by a selection is treated as a non-match rather than an assumed match.

## 4. Detection Selections

A selection defines conditions that event fields must satisfy.

Consider the following conceptual detection:

- Identify a PowerShell executable.
- Identify a download-related command.
- Require both conditions to match.

The first selection examines the executable path.

The second examines the command line.

Each selection contains one or more field-value comparisons.

### 4.1 Field matching

A field comparison has three conceptual components:

`Field + Modifier + Expected Value`

Examples:

| Expression | Meaning |
|---|---|
| `Image: powershell.exe` | Exact matching |
| `CommandLine|contains: DownloadString` | Substring matching |
| `Image|endswith: powershell.exe` | Suffix matching |
| `CommandLine|startswith: powershell` | Prefix matching |
| `CommandLine|re: pattern` | Regular-expression matching |

The implementations support exact matching and selected string modifiers.

The database represents field names, modifiers, and expected values separately.

### 4.2 Multiple values

A field can have multiple expected values.

For example:

`CommandLine|contains: [DownloadString, Invoke-WebRequest]`

This means that a match against at least one expected value is sufficient for that field.

Multiple fields inside a selection are combined using AND semantics.

Multiple values for a field are generally evaluated using OR semantics, subject to the applicable modifier.

This distinction is essential when designing detection conditions.

## 5. Detection Conditions

Selections define individual conditions. The detection condition combines their results.

The implementations use a restricted Boolean expression parser.

Supported operators are:

| Operator | Meaning |
|---|---|
| `and` | Every connected expression must be true |
| `or` | At least one connected expression must be true |
| `not` | Reverses the Boolean result |
| Parentheses | Explicitly control evaluation order |

For the sample rule:

`selection_process and selection_download`

The final detection is true only when both selections match.

### 5.1 Evaluation precedence

The implementations use the following precedence:

1. Parentheses.
2. NOT.
3. AND.
4. OR.

This prevents ambiguous condition evaluation.

The C++17 and Java implementations use recursive-descent parsing. JavaScript also implements a recursive-descent parser rather than executing a condition as arbitrary source code.

The Python implementation uses a restricted translated expression with disabled built-ins. It is a teaching simulator, not a production-grade parser for arbitrary Sigma condition syntax.

### 5.2 Advanced Sigma conditions

Sigma supports additional condition constructs, including:

- `1 of selection_*`
- `all of selection_*`
- `1 of them`
- `all of them`
- Named selection combinations.
- Nested Boolean expressions.

These constructs allow a rule to match a subset or all of its defined selections.

The Python and JavaScript implementations demonstrate wildcard selection expansion. The C++17 and Java implementations demonstrate named-selection Boolean evaluation.

Full Sigma condition compatibility requires a complete grammar and parser.

## 6. Modifiers and Matching Semantics

Modifiers change how an event value is compared with an expected value.

| Modifier | Matching behavior |
|---|---|
| `contains` | Expected text appears within the event value |
| `startswith` | Event value begins with expected text |
| `endswith` | Event value ends with expected text |
| `re` | Expected regular expression matches the event value |
| `all` | All specified values must be satisfied |
| `base64` | Represents a Base64-related transformation |

Modifiers are not interchangeable.

An exact comparison is generally more restrictive than a substring comparison.

Regular expressions provide flexibility but can increase processing costs and introduce performance risks.

The implementations deliberately reject unsupported modifiers rather than silently treating them as exact comparisons.

## 7. Field Normalization

Different telemetry providers can use different field names for equivalent information.

For example:

| Original field | Normalized field |
|---|---|
| `Image` | `process.executable` |
| `CommandLine` | `process.command_line` |
| `ParentImage` | `process.parent.executable` |
| `User` | `user.name` |
| `DestinationIp` | `destination.ip` |
| `TargetFilename` | `file.path` |
| `QueryName` | `dns.question.name` |

Normalization creates a consistent representation for detection evaluation.

The implementations use explicit alias mappings.

In an operational environment, normalization should follow the selected event schema and preserve the original event.

Field normalization must not silently discard conflicting values.

A production pipeline should also validate field types, timestamps, event identifiers, and source-specific requirements.

## 8. Detection Execution Workflow

The implementations follow this processing sequence:

`Raw Event`

`↓`

`Log Source Identification`

`↓`

`Field Normalization`

`↓`

`Selection Evaluation`

`↓`

`Boolean Condition Evaluation`

`↓`

`Detection Result`

`↓`

`Reporting and Statistics`

### 8.1 Source identification

The engine compares the event category and product with the rule's log source.

An event from an unrelated category is rejected before expensive selection evaluation.

### 8.2 Selection evaluation

Each selection evaluates its required fields.

A missing field normally results in a non-match.

### 8.3 Condition evaluation

The engine combines the Boolean results of individual selections.

The resulting Boolean value determines whether the event matches the rule.

### 8.4 Detection result

A detection result contains:

- Rule identifier.
- Rule title.
- Match status.
- Severity.
- Matched selections.
- Timestamp.

Recording matched selections is useful for debugging detection behavior.

It helps determine whether an alert resulted from the intended combination of event characteristics.

## 9. False Positives and Detection Quality

A false positive occurs when legitimate activity satisfies a detection rule.

For example, an administrator may use PowerShell to download an approved maintenance script.

The activity may resemble suspicious behavior even though it is authorized.

False-positive management requires:

- Documenting known legitimate activity.
- Reviewing affected event samples.
- Examining process ancestry.
- Considering the executing user.
- Assessing destination reputation.
- Evaluating command-line context.
- Refining detection conditions.
- Testing changes against both malicious and legitimate examples.

A detection should not be weakened solely to reduce alert volume.

The security objective is to maintain an appropriate balance between detection coverage and operational noise.

## 10. Rule Status and Severity

These attributes represent different concepts.

### 10.1 Rule status

| Status | Meaning |
|---|---|
| `experimental` | Initial or exploratory implementation |
| `test` | Under evaluation |
| `stable` | Suitable for established operational use |
| `deprecated` | No longer recommended for continued use |

Status describes the development and maintenance lifecycle.

### 10.2 Severity

| Level | Meaning |
|---|---|
| `informational` | Activity worth recording |
| `low` | Limited security significance |
| `medium` | Potentially meaningful suspicious activity |
| `high` | Significant security concern |
| `critical` | Severe security concern requiring urgent attention |

Severity describes the perceived importance of a detection.

A stable rule can have critical severity. An experimental rule can have low severity.

The two attributes must remain independent.

## 11. Sigma Rule Conversion

Sigma separates detection logic from the target SIEM query language.

Conversion translates the generic rule representation into a target-specific query.

The Python, JavaScript, C++17, and Java 17 implementations demonstrate two conversion targets.

### 11.1 Splunk SPL

Splunk uses Search Processing Language.

A converted detection generally contains:

- Index or event-source constraints.
- Field comparisons.
- Boolean operators.
- Search filters.

The sample conversion produces an exact-match-oriented SPL query.

A production converter must also consider:

- Index configuration.
- Field extraction.
- Field aliases.
- Data-model constraints.
- Wildcard semantics.
- Escaping.
- Time-field conventions.
- Backend-specific search behavior.

### 11.2 Elasticsearch Query DSL

Elasticsearch uses structured JSON queries.

The implementations represent detection conditions using:

| Query element | Purpose |
|---|---|
| `bool` | Combines Boolean conditions |
| `filter` | Applies mandatory filtering |
| `should` | Represents alternative conditions |
| `term` | Exact-value matching |
| `terms` | Matching against multiple exact values |
| `minimum_should_match` | Defines the required number of alternatives |

The sample conversion uses mandatory log-source filtering and alternative selection queries.

### 11.3 Other conversion targets

Sigma conversion can also target environments such as:

- Microsoft Sentinel.
- QRadar.
- Humio.
- Other supported detection and analytics platforms.

Each backend has different query semantics.

A converter must preserve the meaning of the original detection as closely as possible.

A syntactically valid target query is not necessarily semantically equivalent to its original Sigma rule.

### 11.4 Conversion limitations

The implementations intentionally support a limited subset of Sigma.

They do not claim complete compatibility with every Sigma specification feature.

In particular, production conversion requires careful handling of:

- Field mappings.
- Wildcards.
- Regular expressions.
- Value modifiers.
- Null and missing-value behavior.
- Nested selections.
- Condition expansion.
- Backend-specific escaping.
- Special characters.
- Case sensitivity.
- Time and date transformations.

Conversion should be followed by target-platform validation and representative event testing.

## 12. Python Implementation

The Python script uses a modular detection architecture.

### Main components

| Component | Responsibility |
|---|---|
| `Severity` | Detection severity |
| `RuleStatus` | Rule lifecycle |
| `LogSource` | Telemetry requirements |
| `SigmaRule` | Rule metadata and detection definition |
| `normalize_event()` | Field normalization |
| `match_value()` | Modifier-based matching |
| `evaluate_selection()` | Selection evaluation |
| `evaluate_condition()` | Boolean evaluation |
| `DetectionEngine` | Detection execution |
| `SigmaConverter` | Query conversion |
| `RuleRepository` | Rule storage and retrieval |
| `SigmaTests` | Unit testing |

The script demonstrates dataclasses, enumerations, dictionaries, lists, exceptions, JSON serialization, and standard-library testing.

The rule repository uses a dictionary indexed by UUID.

This provides average constant-time rule lookup.

The implementation also exports registered rules to a JSON file.

The condition evaluator uses a restricted expression approach and should be replaced by a complete parser before processing untrusted production rule definitions.

### Execution

Run the script using Python 3.10 or later.

The program executes sample detections, prints converted queries, validates the rule, and runs unit tests.

## 13. JavaScript Implementation

The JavaScript implementation uses an event-driven architecture.

### Main components

| Component | Responsibility |
|---|---|
| `SigmaRule` | Immutable-style rule representation |
| `SigmaValidationError` | Rule validation failures |
| `DetectionEngine` | Asynchronous detection service |
| `EventEmitter` | Detection event notifications |
| `RuleRegistry` | Map-based rule management |
| `SigmaConverter` | Backend conversion |
| `normalizeEvent()` | Event normalization |
| `processBatch()` | Concurrent event processing |

### Event-driven processing

The detection engine publishes events when:

- A rule matches.
- An event does not match.
- Processing encounters an error.

This separates detection execution from downstream consumers.

A security monitoring application could use these events to initiate alert enrichment, incident creation, or notification workflows.

### Concurrent processing

The batch processor uses a configurable worker count.

The implementation preserves result ordering by assigning each event its original array index.

Concurrency is bounded to avoid starting an unlimited number of simultaneous operations.

The demonstration uses asynchronous execution, although its matching operations are CPU-bound and do not require external I/O.

For large-scale processing, additional controls would include bounded queues, backpressure, worker threads, and resource monitoring.

## 14. C++17 Implementation

The C++17 program focuses on domain modeling and explicit execution control.

### Main components

| Component | Responsibility |
|---|---|
| `LogSource` | Source identification |
| `Selection` | Field-value conditions |
| `SigmaRule` | Detection-rule representation |
| `EventNormalizer` | Field normalization |
| `RuleValidator` | Structural validation |
| `ConditionParser` | Boolean condition evaluation |
| `DetectionEngine` | Rule execution |
| `SigmaConverter` | Query generation |
| `RuleRegistry` | Rule indexing |

The implementation uses STL containers to store rules, fields, values, and selection results.

The condition parser uses recursive-descent evaluation.

This avoids executing user-provided condition strings as arbitrary code.

The registry uses an ordered map, providing logarithmic lookup and deterministic ordering.

Regular-expression matching is implemented using the C++ standard library.

The implementation demonstrates explicit exception handling and rejects unsupported matching operations.

## 15. Java 17 Implementation

The Java program models an enterprise detection service.

### Main components

| Component | Responsibility |
|---|---|
| `LogSource` record | Immutable telemetry definition |
| `Selection` record | Immutable selection |
| `SigmaRule` record | Rule domain model |
| `DetectionResult` record | Detection output |
| `EventNormalizer` | Event schema normalization |
| `ConditionParser` | Boolean expression processing |
| `DetectionService` | Rule evaluation |
| `RuleRegistry` | Rule lifecycle management |
| `SigmaConverter` | Query generation |

Java records provide compact immutable domain representations.

Collections are defensively copied to reduce accidental mutation.

The detection service maintains processing statistics.

The registry indexes rules using UUID values.

Custom exceptions distinguish rule validation failures from detection processing failures.

This architecture supports integration into larger enterprise applications through service interfaces and controlled persistence layers.

## 16. PostgreSQL Data Model

The PostgreSQL implementation uses a relational design.

### Entity relationships

`Log Sources`

`    ↓`

`Sigma Rules`

`    ↓`

`Selections`

`    ↓`

`Selection Fields`

`    ↓`

`Selection Values`

`    ↓`

`Detection Execution`

`    ↓`

`Detection Matches`

`    ↓`

`Security Events`

Conversion records are maintained separately because one Sigma rule can produce multiple backend-specific queries.

### Database objects

| Object | Purpose |
|---|---|
| `log_sources` | Telemetry source catalog |
| `sigma_rules` | Rule metadata and conditions |
| `selections` | Detection selections |
| `selection_fields` | Field names and modifiers |
| `selection_values` | Expected field values |
| `security_events` | Original and normalized events |
| `detection_executions` | Execution history |
| `detection_matches` | Recorded detections |
| `rule_conversions` | Target-specific queries |

### Integrity controls

The database uses:

- Primary keys.
- Foreign keys.
- Unique constraints.
- Check constraints.
- Enumerated types.
- Referential deletion rules.
- Indexes.
- JSONB columns.
- Triggers.
- Views.
- PL/pgSQL functions.

These controls help maintain consistency across the detection-rule lifecycle.

### JSONB event storage

The `security_events` table stores raw and normalized event representations.

JSONB supports flexible event schemas while allowing indexed field extraction.

GIN indexes support general JSONB queries.

Additional expression indexes can be introduced for frequently queried individual fields.

### Execution history

The `detection_executions` table records rule execution status, processing counts, detection counts, and failures.

The `detection_matches` table records the events and selections associated with positive detections.

This provides a basis for operational reporting and auditing.

### Transaction handling

The SQL script uses a transaction for the schema and sample data.

A savepoint demonstrates controlled rule updates.

The modification trigger updates timestamps and maintains a monotonically increasing version.

## 17. Performance Considerations

Detection performance depends on event volume, rule complexity, field availability, and the number of active rules.

Important engineering considerations include:

| Area | Performance consideration |
|---|---|
| Log source filtering | Reject unrelated events early |
| Field normalization | Avoid repeated transformations |
| Selection evaluation | Evaluate inexpensive fields first |
| Regular expressions | Avoid unnecessarily complex patterns |
| Rule indexing | Index rules by identifier and source |
| Event storage | Use appropriate timestamp and source indexes |
| JSONB queries | Index frequently queried JSON attributes |
| Batch processing | Apply bounded concurrency |
| Conversion | Cache validated converted rules |
| Reporting | Aggregate historical results efficiently |

For high-volume environments, rules should be compiled into reusable execution structures rather than reparsed for every event.

A production detection platform should also monitor event ingestion latency, dropped events, processing backlogs, and rule execution failures.

## 18. Security Considerations

Sigma rules are security-sensitive configuration artifacts.

Incorrect or malicious rules can create operational risks.

Important controls include:

- Validate rules before activation.
- Restrict who can publish stable rules.
- Maintain rule version history.
- Preserve the original rule document.
- Validate regular expressions.
- Limit expensive expressions.
- Prevent arbitrary code execution.
- Sanitize generated target queries.
- Protect event data containing personal or confidential information.
- Apply database least-privilege permissions.
- Record rule modifications and execution failures.
- Review conversion output before deployment.

The sample implementations use restricted parsers instead of directly executing arbitrary condition expressions.

The SQL database separates rule definitions from detection results.

A production system should enforce access control at the database and application layers.

## 19. Testing and Failure Scenarios

The sample implementations include representative positive and negative events.

| Scenario | Expected behavior |
|---|---|
| PowerShell download command | Detection match |
| Ordinary Notepad execution | No detection |
| Authentication event supplied to a process rule | Source rejection |
| Missing required field | No selection match |
| Unknown selection name | Condition evaluation error |
| Duplicate rule identifier | Registration failure |
| Invalid modifier | Processing failure |
| Invalid regular expression | Matching failure |
| Unsupported conversion modifier | Conversion failure |
| Malformed event structure | Validation or normalization failure |

Testing should cover both detection effectiveness and detection correctness.

A useful test dataset should include malicious examples, benign administrative activity, missing fields, unusual values, and events from unrelated sources.

## 20. Limitations of the Implementations

The implementations are educational detection engines, not complete replacements for the official Sigma processing ecosystem.

Their limitations include:

1. They support a deliberately restricted condition grammar.
2. They implement selected field modifiers rather than the entire Sigma modifier specification.
3. They do not implement every Sigma YAML feature.
4. Their field normalization mappings are illustrative.
5. Their conversion logic supports a limited subset of backend query semantics.
6. They do not connect to live Windows Event Log, Sysmon, Linux audit, Splunk, or Elasticsearch services.
7. The SQL database records detection results but does not implement a complete SQL-based Sigma execution engine.
8. The sample detection identifies suspicious command patterns, not confirmed malicious activity.

The PostgreSQL eligibility view establishes structural readiness, not proof that a rule is semantically correct.

Similarly, successful conversion does not guarantee that a target SIEM will produce identical detection results.

## 21. Practical Applications

Sigma-based detection engineering is relevant to:

- Security Operations Centers.
- Threat detection engineering.
- SIEM content development.
- Endpoint monitoring.
- Security analytics.
- Threat hunting.
- Detection-rule lifecycle management.
- Cross-platform detection migration.
- Security monitoring research.
- Detection validation and quality assurance.

The central engineering principle is to maintain a clear separation between the generic detection definition, its telemetry requirements, its execution semantics, and its target-specific query representation.
