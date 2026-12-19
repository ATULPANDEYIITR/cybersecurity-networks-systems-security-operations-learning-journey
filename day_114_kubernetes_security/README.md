# Day 114: Kubernetes Security

## Objective

Evaluate Kubernetes workload manifests, RBAC, service accounts, secrets, network policies and pod security settings using offline synthetic configuration data.

The project uses synthetic records to demonstrate a defensive workflow. It does not connect to a live Kubernetes API, endpoint, cloud account or threat-intelligence provider.

## Learning outcomes

1. Understand the control plane, API server, nodes, pods, services and namespaces.
2. Review RBAC roles, bindings, verbs, resources and service-account scope.
3. Assess pod security context, capabilities, host namespaces and hostPath volumes.
4. Apply NetworkPolicy, secrets management, admission controls and audit logging.

## Scenario records

- **K8S-114-01** — `prod/payments-api`, event `deployment_manifest_review`, confidence 0.97; signals privileged_pod, root_container, no_resource_limits.
- **K8S-114-02** — `prod/legacy-controller`, event `rbac_review`, confidence 0.95; signals wildcard_rbac, default_service_account.
- **K8S-114-03** — `dev/report-runner`, event `manifest_review`, confidence 0.9; signals host_path_mount, secret_plaintext, no_network_policy.

Each row preserves the entity, event type, timestamp, confidence, matched signals, analyst context and additional structured attributes. All data is fabricated for training.

## Risk model

`score = min(100, sum(signal weights) × confidence)`

Priority bands: LOW below 40, MEDIUM from 40 to 69.99, HIGH at 70 or above. These values are educational thresholds, not probabilities or a production severity standard.

| Signal | Weight | Meaning |
|---|---:|---|
| `wildcard_rbac` | 25 | RBAC grants wildcard verbs or resources |
| `privileged_pod` | 30 | Pod security context permits privileged execution |
| `host_path_mount` | 20 | A workload mounts a host filesystem path |
| `root_container` | 18 | Container may run as root |
| `no_resource_limits` | 8 | CPU or memory limits are missing |
| `no_network_policy` | 15 | Namespace lacks expected network isolation policy |
| `secret_plaintext` | 25 | Sensitive value is embedded directly in manifest data |
| `default_service_account` | 12 | Workload uses the default service account without review |

## Processing stages

1. Load the embedded sample data.
2. Validate and preserve identifiers and attributes.
3. Apply the documented signal catalogue.
4. Calculate a bounded score and priority.
5. Produce a topic-specific summary.
6. Retain evidence context for analyst review.

## File inventory

- `day_114_kubernetes_security.py`: Python implementation, report generation and topic checks.
- `day_114_kubernetes_security.js`: Node.js implementation with built-in modules.
- `day_114_kubernetes_security.cpp`: C++17 implementation with typed event records.
- `day_114_kubernetes_security.java`: Java 17 implementation using records and collections.
- `day_114_kubernetes_security.sql`: PostgreSQL schema, constraints, seed data and views.
- `README.md`: study notes, commands, tests and review questions.

## Run

Python:
```bash
python3 day_114_kubernetes_security.py
python3 day_114_kubernetes_security.py --output report.json
```

Node.js:
```bash
node day_114_kubernetes_security.js
node day_114_kubernetes_security.js --output report.json
```

C++17:
```bash
g++ -std=c++17 -O2 -Wall -Wextra day_114_kubernetes_security.cpp -o day_114_kubernetes_security
./day_114_kubernetes_security
```

Java 17:
```bash
javac day_114_kubernetes_security.java
java Day114KubernetesSecurity
```

PostgreSQL 14+:
```bash
createdb day_114_lab
psql -d day_114_lab -f day_114_kubernetes_security.sql
```

Useful database checks:
```sql
SELECT * FROM day_114_kubernetes_security.risk_assessment ORDER BY score DESC;
SELECT * FROM day_114_kubernetes_security.signal_frequency ORDER BY hits DESC;
```

## Topic guide

### Kubernetes control review
Review the Kubernetes API surface and workload configuration as one system. RBAC should grant only the verbs and resources a service needs. Avoid wildcard permissions and evaluate RoleBindings and ClusterRoleBindings together. Prefer dedicated service accounts and disable token mounting when it is not required.
For workloads, review privileged mode, Linux capabilities, host namespaces, hostPath volumes, user identity, read-only root filesystem and CPU/memory requests and limits. Use namespace NetworkPolicy as a default-deny foundation where compatible with the application. Store secrets through a managed secret workflow and encryption at rest; do not embed real credentials in manifests. Enforce suitable standards through admission policy and audit control-plane activity.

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
