#!/usr/bin/env python3
"""
Incident Triage and Security Alert Assessment Engine
Python 3.10+

Models alert validation, incident correlation, affected-host and account
scoping, severity assessment, triage decisions, and incident lifecycle.

Uses only Python standard-library modules.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import uuid

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum, IntEnum
from pathlib import Path
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

LOGGER = logging.getLogger("incident_triage")

MAX_ALERTS = 100_000
MAX_STRING_LENGTH = 500
MAX_EVIDENCE_ITEMS = 100
MAX_FILE_SIZE = 20 * 1024 * 1024


# ---------------------------------------------------------------------------
# Domain types
# ---------------------------------------------------------------------------

class AlertStatus(str, Enum):
    NEW = "NEW"
    VALIDATED = "VALIDATED"
    INVALID = "INVALID"
    CORRELATED = "CORRELATED"
    CLOSED = "CLOSED"


class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class Severity(IntEnum):
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


class AssetCriticality(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Confidence(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class TriageDecision(str, Enum):
    ESCALATE = "ESCALATE"
    INVESTIGATE = "INVESTIGATE"
    MONITOR = "MONITOR"
    CLOSE = "CLOSE"


class ValidationError(Exception):
    """Raised when an alert violates domain validation rules."""


class WorkflowError(Exception):
    """Raised when an invalid incident transition is requested."""


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Evidence:
    evidence_type: str
    description: str
    source: str
    observed_at: datetime

    def __post_init__(self):
        if not self.evidence_type.strip():
            raise ValidationError("Evidence type is required.")
        if not self.description.strip():
            raise ValidationError("Evidence description is required.")
        if not self.source.strip():
            raise ValidationError("Evidence source is required.")


@dataclass
class Alert:
    alert_id: str
    rule_id: str
    title: str
    source: str
    observed_at: datetime
    received_at: datetime
    host_ids: set[str] = field(default_factory=set)
    account_ids: set[str] = field(default_factory=set)
    indicators: set[str] = field(default_factory=set)
    raw_severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.MEDIUM
    status: AlertStatus = AlertStatus.NEW
    evidence: list[Evidence] = field(default_factory=list)
    validation_errors: list[str] = field(default_factory=list)

    def validate(self) -> list[str]:
        errors = []

        if not self.alert_id.strip():
            errors.append("Missing alert identifier.")

        if not self.rule_id.strip():
            errors.append("Missing detection rule identifier.")

        if not self.title.strip():
            errors.append("Missing alert title.")

        if not self.source.strip():
            errors.append("Missing alert source.")

        if self.observed_at.tzinfo is None:
            errors.append("Observation timestamp must include timezone.")

        if self.received_at.tzinfo is None:
            errors.append("Receipt timestamp must include timezone.")

        if self.observed_at > self.received_at + timedelta(minutes=5):
            errors.append("Alert observation time is implausibly in the future.")

        if len(self.evidence) > MAX_EVIDENCE_ITEMS:
            errors.append("Evidence limit exceeded.")

        if not self.host_ids and not self.account_ids:
            errors.append("Alert has no identifiable affected entity.")

        for value in self.host_ids | self.account_ids | self.indicators:
            if not value or len(value) > MAX_STRING_LENGTH:
                errors.append("Invalid entity or indicator identifier.")
                break

        return errors


@dataclass(frozen=True)
class Host:
    host_id: str
    hostname: str
    criticality: AssetCriticality
    environment: str
    business_unit: str
    internet_exposed: bool = False


@dataclass(frozen=True)
class Account:
    account_id: str
    account_type: str
    privilege_level: int
    business_unit: str
    privileged: bool = False
    service_account: bool = False

    def __post_init__(self):
        if not 0 <= self.privilege_level <= 10:
            raise ValidationError("Privilege level must be between 0 and 10.")


@dataclass
class Incident:
    incident_id: str
    title: str
    alert_ids: set[str]
    host_ids: set[str]
    account_ids: set[str]
    indicators: set[str]
    severity: Severity
    confidence: Confidence
    status: IncidentStatus
    created_at: datetime
    updated_at: datetime
    rationale: list[str] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Repository inventory
# ---------------------------------------------------------------------------

class AssetInventory:

    def __init__(self):
        self.hosts: dict[str, Host] = {}
        self.accounts: dict[str, Account] = {}

    def add_host(self, host: Host) -> None:
        if host.host_id in self.hosts:
            raise ValidationError(f"Duplicate host: {host.host_id}")
        self.hosts[host.host_id] = host

    def add_account(self, account: Account) -> None:
        if account.account_id in self.accounts:
            raise ValidationError(f"Duplicate account: {account.account_id}")
        self.accounts[account.account_id] = account

    def scope(self, alerts: list[Alert]) -> dict[str, Any]:
        host_ids = set().union(*(a.host_ids for a in alerts))
        account_ids = set().union(*(a.account_ids for a in alerts))

        known_hosts = host_ids & self.hosts.keys()
        known_accounts = account_ids & self.accounts.keys()

        unknown_hosts = host_ids - self.hosts.keys()
        unknown_accounts = account_ids - self.accounts.keys()

        hosts = [self.hosts[x] for x in sorted(known_hosts)]
        accounts = [self.accounts[x] for x in sorted(known_accounts)]

        return {
            "hosts": hosts,
            "accounts": accounts,
            "unknown_hosts": sorted(unknown_hosts),
            "unknown_accounts": sorted(unknown_accounts),
            "host_count": len(host_ids),
            "account_count": len(account_ids),
            "critical_hosts": [
                h.host_id for h in hosts
                if h.criticality == AssetCriticality.CRITICAL
            ],
            "internet_exposed_hosts": [
                h.host_id for h in hosts if h.internet_exposed
            ],
            "privileged_accounts": [
                a.account_id for a in accounts if a.privileged
            ],
            "service_accounts": [
                a.account_id for a in accounts if a.service_account
            ],
        }


# ---------------------------------------------------------------------------
# Alert validation
# ---------------------------------------------------------------------------

class AlertValidator:

    def __init__(self, inventory: AssetInventory):
        self.inventory = inventory

    def validate(self, alert: Alert) -> bool:
        errors = alert.validate()

        for host_id in alert.host_ids:
            if host_id not in self.inventory.hosts:
                LOGGER.warning("Unregistered host: %s", host_id)

        for account_id in alert.account_ids:
            if account_id not in self.inventory.accounts:
                LOGGER.warning("Unregistered account: %s", account_id)

        alert.validation_errors = errors

        if errors:
            alert.status = AlertStatus.INVALID
            return False

        alert.status = AlertStatus.VALIDATED
        return True


# ---------------------------------------------------------------------------
# Alert correlation
# ---------------------------------------------------------------------------

class AlertCorrelator:
    """
    Groups alerts when they share a host, account, or indicator and occur
    within the configured time window.

    A shared entity alone is insufficient when the alerts are temporally
    distant. This limits unrelated-alert aggregation.
    """

    def __init__(self, window_minutes: int = 60):
        if window_minutes <= 0:
            raise ValueError("Correlation window must be positive.")
        self.window = timedelta(minutes=window_minutes)

    def correlate(self, alerts: list[Alert]) -> list[list[Alert]]:
        valid = [
            a for a in alerts if a.status == AlertStatus.VALIDATED
        ]

        valid.sort(key=lambda a: a.observed_at)

        groups: list[list[Alert]] = []
        remaining = set(a.alert_id for a in valid)
        by_id = {a.alert_id: a for a in valid}

        # Entity index reduces candidate comparisons.
        entity_index: dict[str, set[str]] = defaultdict(set)

        for alert in valid:
            entities = (
                {f"H:{x}" for x in alert.host_ids}
                | {f"A:{x}" for x in alert.account_ids}
                | {f"I:{x}" for x in alert.indicators}
            )
            for entity in entities:
                entity_index[entity].add(alert.alert_id)

        while remaining:
            root_id = min(
                remaining,
                key=lambda x: by_id[x].observed_at
            )

            group_ids = {root_id}
            queue = [root_id]
            remaining.remove(root_id)

            while queue:
                current = by_id[queue.pop(0)]

                entities = (
                    {f"H:{x}" for x in current.host_ids}
                    | {f"A:{x}" for x in current.account_ids}
                    | {f"I:{x}" for x in current.indicators}
                )

                candidates = set()
                for entity in entities:
                    candidates.update(entity_index[entity])

                for candidate_id in candidates & remaining:
                    candidate = by_id[candidate_id]

                    if abs(
                        candidate.observed_at - current.observed_at
                    ) <= self.window:
                        group_ids.add(candidate_id)
                        remaining.remove(candidate_id)
                        queue.append(candidate_id)

            groups.append([by_id[x] for x in sorted(group_ids)])

        return groups


# ---------------------------------------------------------------------------
# Severity assessment
# ---------------------------------------------------------------------------

class SeverityEngine:
    """
    Uses an additive risk model.

    Alert severity, confidence, asset criticality, privilege exposure,
    and external exposure contribute independently.

    The model is an operational prioritization score, not a probability
    of compromise.
    """

    def assess(
        self,
        alerts: list[Alert],
        scope: dict[str, Any]
    ) -> tuple[Severity, list[str], int]:

        if not alerts:
            raise ValueError("Cannot assess an empty incident.")

        score = 0
        rationale = []

        alert_score = max(int(a.raw_severity) for a in alerts) * 12
        score += alert_score
        rationale.append(f"Maximum alert severity contribution: {alert_score}")

        if any(a.confidence == Confidence.HIGH for a in alerts):
            score += 15
            rationale.append("High-confidence detection: +15")
        elif any(a.confidence == Confidence.MEDIUM for a in alerts):
            score += 8
            rationale.append("Medium-confidence detection: +8")
        else:
            rationale.append("Low-confidence detection: +0")

        if scope["critical_hosts"]:
            score += 20
            rationale.append("Critical infrastructure affected: +20")

        if scope["internet_exposed_hosts"]:
            score += 10
            rationale.append("Internet-exposed host affected: +10")

        if scope["privileged_accounts"]:
            score += 20
            rationale.append("Privileged account affected: +20")

        if scope["unknown_hosts"] or scope["unknown_accounts"]:
            score += 10
            rationale.append("Unregistered affected entity: +10")

        if len(alerts) >= 5:
            score += 10
            rationale.append("Multiple correlated alerts: +10")

        if len(scope["hosts"]) >= 5:
            score += 5
            rationale.append("Broad host scope: +5")

        if score >= 100:
            severity = Severity.CRITICAL
        elif score >= 80:
            severity = Severity.HIGH
        elif score >= 55:
            severity = Severity.MEDIUM
        elif score >= 30:
            severity = Severity.LOW
        else:
            severity = Severity.INFORMATIONAL

        return severity, rationale, min(score, 100)


# ---------------------------------------------------------------------------
# Incident management
# ---------------------------------------------------------------------------

class IncidentManager:

    ALLOWED_TRANSITIONS = {
        IncidentStatus.OPEN: {
            IncidentStatus.INVESTIGATING,
            IncidentStatus.CONTAINED,
            IncidentStatus.FALSE_POSITIVE,
        },
        IncidentStatus.INVESTIGATING: {
            IncidentStatus.CONTAINED,
            IncidentStatus.RESOLVED,
            IncidentStatus.FALSE_POSITIVE,
        },
        IncidentStatus.CONTAINED: {
            IncidentStatus.INVESTIGATING,
            IncidentStatus.RESOLVED,
        },
        IncidentStatus.RESOLVED: {
            IncidentStatus.INVESTIGATING,
        },
        IncidentStatus.FALSE_POSITIVE: set(),
    }

    def __init__(self):
        self.incidents: dict[str, Incident] = {}

    def create(
        self,
        alerts: list[Alert],
        scope: dict[str, Any],
        severity: Severity,
        rationale: list[str]
    ) -> Incident:

        now = datetime.now(timezone.utc)

        incident = Incident(
            incident_id=str(uuid.uuid4()),
            title=f"Security incident: {alerts[0].title}",
            alert_ids={a.alert_id for a in alerts},
            host_ids=set().union(*(a.host_ids for a in alerts)),
            account_ids=set().union(*(a.account_ids for a in alerts)),
            indicators=set().union(*(a.indicators for a in alerts)),
            severity=severity,
            confidence=max(
                (a.confidence for a in alerts),
                key=lambda c: ["LOW", "MEDIUM", "HIGH"].index(c.value)
            ),
            status=IncidentStatus.OPEN,
            created_at=now,
            updated_at=now,
            rationale=rationale,
        )

        incident.timeline.append({
            "event": "INCIDENT_CREATED",
            "timestamp": now.isoformat(),
            "alert_count": len(alerts),
        })

        self.incidents[incident.incident_id] = incident
        return incident

    def transition(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        actor: str,
        reason: str
    ) -> Incident:

        incident = self.incidents.get(incident_id)

        if incident is None:
            raise WorkflowError("Incident does not exist.")

        if not actor.strip() or not reason.strip():
            raise WorkflowError("Actor and transition reason are required.")

        if new_status not in self.ALLOWED_TRANSITIONS[incident.status]:
            raise WorkflowError(
                f"Transition {incident.status.value} -> "
                f"{new_status.value} is not permitted."
            )

        now = datetime.now(timezone.utc)
        old_status = incident.status
        incident.status = new_status
        incident.updated_at = now

        incident.timeline.append({
            "event": "STATUS_CHANGED",
            "from": old_status.value,
            "to": new_status.value,
            "actor": actor,
            "reason": reason,
            "timestamp": now.isoformat(),
        })

        return incident


# ---------------------------------------------------------------------------
# Triage policy
# ---------------------------------------------------------------------------

class TriagePolicy:

    def evaluate(
        self,
        severity: Severity,
        scope: dict[str, Any],
        confidence: Confidence
    ) -> TriageDecision:

        if severity == Severity.CRITICAL:
            return TriageDecision.ESCALATE

        if (
            severity == Severity.HIGH
            and confidence != Confidence.LOW
        ):
            return TriageDecision.ESCALATE

        if scope["privileged_accounts"] or scope["critical_hosts"]:
            return TriageDecision.ESCALATE

        if severity in {Severity.HIGH, Severity.MEDIUM}:
            return TriageDecision.INVESTIGATE

        if confidence == Confidence.LOW:
            return TriageDecision.MONITOR

        if severity == Severity.LOW:
            return TriageDecision.MONITOR

        return TriageDecision.CLOSE


# ---------------------------------------------------------------------------
# Serialization and reporting
# ---------------------------------------------------------------------------

def serialize_datetime(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, set):
        return sorted(value)
    raise TypeError(f"Unsupported JSON type: {type(value).__name__}")


def incident_report(
    incident: Incident,
    scope: dict[str, Any],
    decision: TriageDecision,
    score: int
) -> dict[str, Any]:

    return {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "status": incident.status.value,
        "severity": incident.severity.name,
        "risk_score": score,
        "confidence": incident.confidence.value,
        "triage_decision": decision.value,
        "alert_ids": sorted(incident.alert_ids),
        "affected_hosts": sorted(incident.host_ids),
        "affected_accounts": sorted(incident.account_ids),
        "affected_host_count": scope["host_count"],
        "affected_account_count": scope["account_count"],
        "unknown_hosts": scope["unknown_hosts"],
        "unknown_accounts": scope["unknown_accounts"],
        "critical_hosts": scope["critical_hosts"],
        "internet_exposed_hosts": scope["internet_exposed_hosts"],
        "privileged_accounts": scope["privileged_accounts"],
        "service_accounts": scope["service_accounts"],
        "rationale": incident.rationale,
        "timeline": incident.timeline,
    }


def save_report(report: dict[str, Any], output_path: Path) -> None:
    output_path = output_path.expanduser().resolve()

    if output_path.exists() and output_path.is_dir():
        raise OSError("Output path is a directory.")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    temporary = output_path.with_suffix(output_path.suffix + ".tmp")

    try:
        with temporary.open("w", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=2,
                default=serialize_datetime
            )
            file.write("\n")

        temporary.replace(output_path)

    except OSError:
        temporary.unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# Example security environment
# ---------------------------------------------------------------------------

def build_demo() -> tuple[AssetInventory, list[Alert]]:

    inventory = AssetInventory()

    inventory.add_host(Host(
        "HOST-001", "finance-db-01",
        AssetCriticality.CRITICAL, "PRODUCTION",
        "FINANCE", True
    ))

    inventory.add_host(Host(
        "HOST-002", "web-server-01",
        AssetCriticality.HIGH, "PRODUCTION",
        "APPLICATIONS", True
    ))

    inventory.add_host(Host(
        "HOST-003", "workstation-01",
        AssetCriticality.MEDIUM, "CORPORATE",
        "OPERATIONS", False
    ))

    inventory.add_account(Account(
        "ACC-001", "HUMAN", 10,
        "FINANCE", True
    ))

    inventory.add_account(Account(
        "ACC-002", "SERVICE", 8,
        "APPLICATIONS", True, True
    ))

    inventory.add_account(Account(
        "ACC-003", "HUMAN", 2,
        "OPERATIONS", False
    ))

    now = datetime.now(timezone.utc)

    alerts = [
        Alert(
            alert_id="ALT-001",
            rule_id="DET-CREDENTIAL-001",
            title="Privileged account anomalous login",
            source="IDENTITY_MONITOR",
            observed_at=now - timedelta(minutes=8),
            received_at=now,
            host_ids={"HOST-001"},
            account_ids={"ACC-001"},
            indicators={"IP:198.51.100.20"},
            raw_severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            evidence=[
                Evidence(
                    "AUTHENTICATION",
                    "Unusual privileged login location",
                    "IDENTITY_MONITOR",
                    now
                )
            ]
        ),
        Alert(
            alert_id="ALT-002",
            rule_id="DET-EXECUTION-002",
            title="Suspicious process execution",
            source="ENDPOINT_DETECTION",
            observed_at=now - timedelta(minutes=5),
            received_at=now,
            host_ids={"HOST-001", "HOST-002"},
            account_ids={"ACC-002"},
            indicators={"IP:198.51.100.20", "HASH:abc123"},
            raw_severity=Severity.HIGH,
            confidence=Confidence.HIGH,
        ),
        Alert(
            alert_id="ALT-003",
            rule_id="DET-NETWORK-003",
            title="Suspicious outbound connection",
            source="NETWORK_MONITOR",
            observed_at=now - timedelta(minutes=3),
            received_at=now,
            host_ids={"HOST-002"},
            account_ids={"ACC-002"},
            indicators={"IP:198.51.100.20"},
            raw_severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
        ),
        Alert(
            alert_id="ALT-004",
            rule_id="DET-INVALID-004",
            title="Unattributed security event",
            source="UNKNOWN_SENSOR",
            observed_at=now,
            received_at=now,
            raw_severity=Severity.LOW,
        ),
    ]

    return inventory, alerts


# ---------------------------------------------------------------------------
# Main workflow
# ---------------------------------------------------------------------------

def run_triage(
    inventory: AssetInventory,
    alerts: list[Alert]
) -> list[dict[str, Any]]:

    if len(alerts) > MAX_ALERTS:
        raise ValueError("Maximum alert batch size exceeded.")

    validator = AlertValidator(inventory)
    manager = IncidentManager()
    correlator = AlertCorrelator(window_minutes=60)
    severity_engine = SeverityEngine()
    policy = TriagePolicy()

    valid_alerts = []

    for alert in alerts:
        if validator.validate(alert):
            valid_alerts.append(alert)
        else:
            LOGGER.warning(
                "Rejected alert %s: %s",
                alert.alert_id,
                alert.validation_errors
            )

    groups = correlator.correlate(valid_alerts)
    reports = []

    for group in groups:
        scope = inventory.scope(group)

        severity, rationale, score = severity_engine.assess(
            group, scope
        )

        incident = manager.create(
            group, scope, severity, rationale
        )

        confidence = incident.confidence
        decision = policy.evaluate(
            severity, scope, confidence
        )

        if decision == TriageDecision.ESCALATE:
            manager.transition(
                incident.incident_id,
                IncidentStatus.INVESTIGATING,
                "SOC_TIER_1",
                "Automated severity and exposure assessment requires escalation."
            )

        reports.append(
            incident_report(incident, scope, decision, score)
        )

    return reports


def main() -> int:

    parser = argparse.ArgumentParser(
        description="Security Incident Triage Engine"
    )

    parser.add_argument(
        "--output",
        default="incident_triage_report.json",
        help="JSON report output path."
    )

    args = parser.parse_args()

    try:
        inventory, alerts = build_demo()
        reports = run_triage(inventory, alerts)

        for report in reports:
            print(json.dumps(report, indent=2))

        output_path = Path(args.output)

        combined = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "incident_count": len(reports),
            "incidents": reports,
        }

        save_report(combined, output_path)

        LOGGER.info("Report written to %s", output_path.resolve())
        LOGGER.info("Processed %d incidents.", len(reports))

        # Basic behavioral assertions.
        assert len(reports) >= 1
        assert all(
            report["affected_host_count"] >= 0
            for report in reports
        )

        return 0

    except (OSError, ValueError, ValidationError, WorkflowError) as exc:
        LOGGER.error("Triage execution failed: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
