#!/usr/bin/env python3
"""
Incident Response Management System
Lifecycle:
Preparation -> Identification -> Containment -> Eradication
-> Recovery -> Lessons Learned

Python 3.10+
Standard-library only.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import uuid

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


# ---------------------------------------------------------
# Logging
# ---------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger("incident_response")


# ---------------------------------------------------------
# Domain enums
# ---------------------------------------------------------

class IncidentPhase(str, Enum):
    PREPARATION = "PREPARATION"
    IDENTIFICATION = "IDENTIFICATION"
    CONTAINMENT = "CONTAINMENT"
    ERADICATION = "ERADICATION"
    RECOVERY = "RECOVERY"
    LESSONS_LEARNED = "LESSONS_LEARNED"
    CLOSED = "CLOSED"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentCategory(str, Enum):
    MALWARE = "MALWARE"
    PHISHING = "PHISHING"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"
    DATA_BREACH = "DATA_BREACH"
    DENIAL_OF_SERVICE = "DENIAL_OF_SERVICE"
    INSIDER_THREAT = "INSIDER_THREAT"
    NETWORK_INTRUSION = "NETWORK_INTRUSION"
    OTHER = "OTHER"


class EvidenceType(str, Enum):
    LOG = "LOG"
    NETWORK = "NETWORK"
    FILE = "FILE"
    MEMORY = "MEMORY"
    EMAIL = "EMAIL"
    SCREENSHOT = "SCREENSHOT"
    OTHER = "OTHER"


class ActionStatus(str, Enum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------

class IncidentError(Exception):
    """Base exception for incident management."""


class ValidationError(IncidentError):
    pass


class TransitionError(IncidentError):
    pass


class AuthorizationError(IncidentError):
    pass


# ---------------------------------------------------------
# Utilities
# ---------------------------------------------------------

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def validate_text(
    value: str,
    field_name: str,
    minimum: int = 2,
    maximum: int = 500,
) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string.")

    value = value.strip()

    if not minimum <= len(value) <= maximum:
        raise ValidationError(
            f"{field_name} must contain {minimum}-{maximum} characters."
        )

    if any(ord(char) < 32 and char not in "\t\n\r" for char in value):
        raise ValidationError(f"{field_name} contains control characters.")

    return value


def validate_identifier(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{1,99}", value):
        raise ValidationError("Invalid identifier.")
    return value


# ---------------------------------------------------------
# Domain models
# ---------------------------------------------------------

@dataclass
class Evidence:
    evidence_id: str
    evidence_type: EvidenceType
    description: str
    collected_by: str
    collected_at: datetime = field(default_factory=utc_now)
    sha256: str | None = None
    source: str = "INTERNAL"

    def __post_init__(self):
        self.description = validate_text(
            self.description, "Evidence description"
        )
        self.collected_by = validate_text(
            self.collected_by, "Collector", 2, 100
        )

        if self.sha256 and not re.fullmatch(
            r"[a-fA-F0-9]{64}", self.sha256
        ):
            raise ValidationError("Evidence SHA-256 must contain 64 hex characters.")


@dataclass
class ResponseAction:
    action_id: str
    description: str
    owner: str
    status: ActionStatus = ActionStatus.OPEN
    created_at: datetime = field(default_factory=utc_now)
    completed_at: datetime | None = None

    def complete(self):
        if self.status == ActionStatus.CANCELLED:
            raise TransitionError("Cancelled actions cannot be completed.")

        self.status = ActionStatus.COMPLETED
        self.completed_at = utc_now()


@dataclass
class Incident:
    incident_id: str
    title: str
    description: str
    category: IncidentCategory
    severity: Severity
    reported_by: str

    phase: IncidentPhase = IncidentPhase.IDENTIFICATION
    assigned_team: str = "SOC"
    affected_assets: set[str] = field(default_factory=set)
    evidence: list[Evidence] = field(default_factory=list)
    actions: list[ResponseAction] = field(default_factory=list)
    timeline: list[dict[str, str]] = field(default_factory=list)

    containment_verified: bool = False
    eradication_verified: bool = False
    recovery_verified: bool = False

    root_cause: str | None = None
    lessons_learned: list[str] = field(default_factory=list)

    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)

    def __post_init__(self):
        self.title = validate_text(self.title, "Title", 5, 200)
        self.description = validate_text(
            self.description, "Description", 10, 3000
        )
        self.reported_by = validate_text(
            self.reported_by, "Reporter", 2, 100
        )

        self.record_event(
            "INCIDENT_CREATED",
            f"Incident created with severity {self.severity.value}",
        )

    def record_event(self, event: str, details: str):
        self.timeline.append({
            "timestamp": utc_now().isoformat(),
            "event": event,
            "details": details,
        })
        self.updated_at = utc_now()

    def add_asset(self, asset: str):
        asset = validate_identifier(asset)
        self.affected_assets.add(asset)
        self.record_event("ASSET_IDENTIFIED", asset)

    def add_evidence(self, evidence: Evidence):
        if any(e.evidence_id == evidence.evidence_id for e in self.evidence):
            raise ValidationError("Duplicate evidence identifier.")

        self.evidence.append(evidence)
        self.record_event(
            "EVIDENCE_COLLECTED",
            evidence.evidence_id,
        )

    def add_action(self, description: str, owner: str):
        action = ResponseAction(
            action_id=str(uuid.uuid4()),
            description=validate_text(description, "Action"),
            owner=validate_text(owner, "Owner", 2, 100),
        )
        self.actions.append(action)
        self.record_event("ACTION_CREATED", action.description)
        return action


# ---------------------------------------------------------
# Incident response state machine
# ---------------------------------------------------------

ALLOWED_TRANSITIONS = {
    IncidentPhase.PREPARATION: {
        IncidentPhase.IDENTIFICATION
    },
    IncidentPhase.IDENTIFICATION: {
        IncidentPhase.CONTAINMENT
    },
    IncidentPhase.CONTAINMENT: {
        IncidentPhase.ERADICATION
    },
    IncidentPhase.ERADICATION: {
        IncidentPhase.RECOVERY
    },
    IncidentPhase.RECOVERY: {
        IncidentPhase.LESSONS_LEARNED
    },
    IncidentPhase.LESSONS_LEARNED: {
        IncidentPhase.CLOSED
    },
    IncidentPhase.CLOSED: set(),
}


class IncidentWorkflow:

    @staticmethod
    def transition(
        incident: Incident,
        target: IncidentPhase,
        actor: str,
    ):
        actor = validate_text(actor, "Actor", 2, 100)

        if target not in ALLOWED_TRANSITIONS[incident.phase]:
            raise TransitionError(
                f"Transition from {incident.phase.value} "
                f"to {target.value} is not permitted."
            )

        # Mandatory control gates prevent premature progression.
        if target == IncidentPhase.ERADICATION:
            if not incident.containment_verified:
                raise TransitionError(
                    "Containment must be verified before eradication."
                )

        if target == IncidentPhase.RECOVERY:
            if not incident.eradication_verified:
                raise TransitionError(
                    "Eradication must be verified before recovery."
                )

        if target == IncidentPhase.LESSONS_LEARNED:
            if not incident.recovery_verified:
                raise TransitionError(
                    "Recovery must be verified before lessons learned."
                )

        if target == IncidentPhase.CLOSED:
            if not incident.root_cause:
                raise TransitionError("Root cause must be documented.")

            if not incident.lessons_learned:
                raise TransitionError(
                    "At least one lesson learned is required."
                )

            incomplete = [
                action.action_id
                for action in incident.actions
                if action.status == ActionStatus.IN_PROGRESS
            ]

            if incomplete:
                raise TransitionError(
                    "In-progress actions must be resolved before closure."
                )

        previous = incident.phase
        incident.phase = target
        incident.record_event(
            "PHASE_TRANSITION",
            f"{previous.value} -> {target.value}; actor={actor}",
        )


# ---------------------------------------------------------
# Response management service
# ---------------------------------------------------------

class IncidentResponseManager:

    def __init__(self):
        self.incidents: dict[str, Incident] = {}

    def create_incident(
        self,
        title: str,
        description: str,
        category: IncidentCategory,
        severity: Severity,
        reported_by: str,
    ) -> Incident:

        incident_id = "IR-" + uuid.uuid4().hex[:12].upper()

        incident = Incident(
            incident_id=incident_id,
            title=title,
            description=description,
            category=category,
            severity=severity,
            reported_by=reported_by,
        )

        self.incidents[incident_id] = incident
        logger.info("Created incident %s", incident_id)
        return incident

    def get_incident(self, incident_id: str) -> Incident:
        try:
            return self.incidents[incident_id]
        except KeyError:
            raise ValidationError("Incident not found.")

    def identify(
        self,
        incident_id: str,
        assets: list[str],
        evidence: list[Evidence],
    ):
        incident = self.get_incident(incident_id)

        if incident.phase != IncidentPhase.IDENTIFICATION:
            raise TransitionError("Incident is not in identification phase.")

        for asset in assets:
            incident.add_asset(asset)

        for item in evidence:
            incident.add_evidence(item)

        incident.record_event(
            "IDENTIFICATION_COMPLETED",
            f"{len(assets)} assets and {len(evidence)} evidence items recorded",
        )

    def contain(self, incident_id: str, actor: str):
        incident = self.get_incident(incident_id)

        if incident.phase != IncidentPhase.IDENTIFICATION:
            raise TransitionError("Identification must be completed first.")

        if not incident.affected_assets:
            raise ValidationError("At least one affected asset is required.")

        incident.record_event(
            "CONTAINMENT_STARTED",
            "Isolation and access restriction activities initiated.",
        )

        incident.containment_verified = True

        IncidentWorkflow.transition(
            incident,
            IncidentPhase.CONTAINMENT,
            actor,
        )

        incident.record_event(
            "CONTAINMENT_VERIFIED",
            "Containment controls verified by response team.",
        )

    def eradicate(self, incident_id: str, actor: str):
        incident = self.get_incident(incident_id)

        IncidentWorkflow.transition(
            incident,
            IncidentPhase.ERADICATION,
            actor,
        )

        incident.eradication_verified = True

        incident.record_event(
            "ERADICATION_VERIFIED",
            "Threat persistence and malicious artifacts addressed.",
        )

    def recover(self, incident_id: str, actor: str):
        incident = self.get_incident(incident_id)

        IncidentWorkflow.transition(
            incident,
            IncidentPhase.RECOVERY,
            actor,
        )

        incident.recovery_verified = True

        incident.record_event(
            "RECOVERY_VERIFIED",
            "Service integrity and monitoring checks passed.",
        )

    def document_lessons(
        self,
        incident_id: str,
        root_cause: str,
        lessons: list[str],
        actor: str,
    ):
        incident = self.get_incident(incident_id)

        IncidentWorkflow.transition(
            incident,
            IncidentPhase.LESSONS_LEARNED,
            actor,
        )

        incident.root_cause = validate_text(
            root_cause, "Root cause", 10, 2000
        )

        if not lessons:
            raise ValidationError("At least one lesson is required.")

        incident.lessons_learned = [
            validate_text(item, "Lesson", 5, 500)
            for item in lessons
        ]

        incident.record_event(
            "LESSONS_DOCUMENTED",
            f"{len(lessons)} lessons recorded.",
        )

    def close(self, incident_id: str, actor: str):
        incident = self.get_incident(incident_id)

        IncidentWorkflow.transition(
            incident,
            IncidentPhase.CLOSED,
            actor,
        )

        logger.info("Closed incident %s", incident_id)

    def dashboard(self) -> dict[str, Any]:
        result = {
            "total_incidents": len(self.incidents),
            "by_phase": {},
            "by_severity": {},
            "open_incidents": 0,
            "evidence_items": 0,
        }

        for incident in self.incidents.values():
            phase = incident.phase.value
            severity = incident.severity.value

            result["by_phase"][phase] = (
                result["by_phase"].get(phase, 0) + 1
            )

            result["by_severity"][severity] = (
                result["by_severity"].get(severity, 0) + 1
            )

            if incident.phase != IncidentPhase.CLOSED:
                result["open_incidents"] += 1

            result["evidence_items"] += len(incident.evidence)

        return result

    def export_json(self, destination: Path):
        payload = []

        for incident in self.incidents.values():
            data = asdict(incident)

            # Enum and datetime values require explicit serialization.
            payload.append(json.loads(json.dumps(
                data,
                default=lambda value: (
                    value.value if isinstance(value, Enum)
                    else value.isoformat() if isinstance(value, datetime)
                    else str(value)
                ),
            )))

        destination.parent.mkdir(parents=True, exist_ok=True)

        temporary = destination.with_suffix(
            destination.suffix + ".tmp"
        )

        try:
            temporary.write_text(
                json.dumps(payload, indent=2),
                encoding="utf-8",
            )
            temporary.replace(destination)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise


# ---------------------------------------------------------
# Demonstration
# ---------------------------------------------------------

def run_demo():
    manager = IncidentResponseManager()

    incident = manager.create_incident(
        title="Unauthorized access to production server",
        description=(
            "Security monitoring detected suspicious authentication "
            "activity and unauthorized access to a production system."
        ),
        category=IncidentCategory.UNAUTHORIZED_ACCESS,
        severity=Severity.CRITICAL,
        reported_by="SOC Analyst",
    )

    incident.add_asset("PROD-SERVER-01")
    incident.add_asset("IDENTITY-SERVICE-01")

    incident.add_evidence(Evidence(
        evidence_id="EV-001",
        evidence_type=EvidenceType.LOG,
        description="Authentication logs showing anomalous access.",
        collected_by="SOC Analyst",
        source="IDENTITY-SERVICE-01",
    ))

    incident.add_evidence(Evidence(
        evidence_id="EV-002",
        evidence_type=EvidenceType.NETWORK,
        description="Network telemetry indicating suspicious connections.",
        collected_by="Network Security Team",
        source="NETWORK-SENSOR-01",
    ))

    incident.add_action(
        "Review access logs and preserve forensic evidence.",
        "Forensics Team",
    )

    manager.contain(incident.incident_id, "Incident Commander")
    manager.eradicate(incident.incident_id, "Security Lead")
    manager.recover(incident.incident_id, "Operations Lead")

    manager.document_lessons(
        incident.incident_id,
        "Insufficient identity monitoring and access controls.",
        [
            "Improve identity anomaly detection.",
            "Enforce stronger privileged access controls.",
            "Test incident escalation procedures.",
        ],
        "Incident Commander",
    )

    manager.close(incident.incident_id, "Security Manager")

    print("\nINCIDENT REPORT")
    print("=" * 60)
    print(json.dumps(
        manager.dashboard(),
        indent=2,
    ))

    print("\nFINAL INCIDENT")
    print(json.dumps(
        json.loads(json.dumps(
            asdict(incident),
            default=lambda value: (
                value.value if isinstance(value, Enum)
                else value.isoformat() if isinstance(value, datetime)
                else str(value)
            ),
        )),
        indent=2,
    ))

    manager.export_json(Path("incident_report.json"))
    print("\nReport saved to incident_report.json")


def main():
    parser = argparse.ArgumentParser(
        description="Incident Response Lifecycle Simulator"
    )

    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the complete incident response demonstration.",
    )

    args = parser.parse_args()

    if args.demo or len(sys.argv) == 1:
        try:
            run_demo()
        except IncidentError as exc:
            logger.error("Incident workflow error: %s", exc)
            sys.exit(1)
        except OSError as exc:
            logger.error("File operation failed: %s", exc)
            sys.exit(2)


if __name__ == "__main__":
    main()
