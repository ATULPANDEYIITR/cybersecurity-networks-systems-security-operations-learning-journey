#!/usr/bin/env python3
"""
SOC Case Management System
Python 3.10+

Models security incident tickets, evidence preservation, analyst notes,
incident timelines, escalation policies, SLA monitoring, and communication.
Uses only the Python standard library.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Optional


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

logger = logging.getLogger("soc_case_management")


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class CaseStatus(str, Enum):
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    ERADICATED = "eradicated"
    RECOVERED = "recovered"
    RESOLVED = "resolved"
    CLOSED = "closed"
    REOPENED = "reopened"


class Role(str, Enum):
    ANALYST = "analyst"
    SENIOR_ANALYST = "senior_analyst"
    INCIDENT_MANAGER = "incident_manager"
    ADMIN = "admin"
    AUDITOR = "auditor"


class EvidenceType(str, Enum):
    LOG = "log"
    NETWORK_CAPTURE = "network_capture"
    MEMORY_DUMP = "memory_dump"
    DISK_IMAGE = "disk_image"
    SCREENSHOT = "screenshot"
    EMAIL = "email"
    MALWARE_SAMPLE = "malware_sample"
    OTHER = "other"


class CommunicationChannel(str, Enum):
    INTERNAL = "internal"
    EMAIL = "email"
    SECURE_MESSAGE = "secure_message"
    PHONE = "phone"


class EscalationLevel(str, Enum):
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    MANAGEMENT = "management"


@dataclass(frozen=True)
class User:
    user_id: str
    name: str
    role: Role
    email: str

    def __post_init__(self):
        if not self.name.strip():
            raise ValueError("User name is required")
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", self.email):
            raise ValueError("Invalid email address")


@dataclass
class TimelineEvent:
    event_id: str
    case_id: str
    event_type: str
    description: str
    actor_id: str
    occurred_at: datetime
    metadata: dict = field(default_factory=dict)


@dataclass
class Evidence:
    evidence_id: str
    case_id: str
    evidence_type: EvidenceType
    filename: str
    sha256: str
    collected_by: str
    collected_at: datetime
    storage_reference: str
    chain_of_custody: list = field(default_factory=list)


@dataclass
class AnalystNote:
    note_id: str
    case_id: str
    author_id: str
    content: str
    created_at: datetime
    classification: str = "internal"


@dataclass
class Communication:
    communication_id: str
    case_id: str
    sender_id: str
    recipient: str
    channel: CommunicationChannel
    message: str
    created_at: datetime
    delivery_status: str = "recorded"


@dataclass
class Escalation:
    escalation_id: str
    case_id: str
    previous_level: EscalationLevel
    new_level: EscalationLevel
    reason: str
    assigned_to: str
    escalated_at: datetime


@dataclass
class SOCCase:
    case_id: str
    title: str
    description: str
    severity: Severity
    status: CaseStatus
    created_by: str
    assigned_to: str
    created_at: datetime
    updated_at: datetime
    sla_deadline: datetime
    source: str
    affected_assets: list[str] = field(default_factory=list)
    tags: set[str] = field(default_factory=set)
    escalation_level: EscalationLevel = EscalationLevel.L1
    version: int = 1
    evidence: list[Evidence] = field(default_factory=list)
    notes: list[AnalystNote] = field(default_factory=list)
    communications: list[Communication] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    escalations: list[Escalation] = field(default_factory=list)


class AuthorizationError(Exception):
    pass


class CaseNotFoundError(Exception):
    pass


class InvalidTransitionError(Exception):
    pass


class EvidenceIntegrityError(Exception):
    pass


class ConcurrentUpdateError(Exception):
    pass


class SOCCaseManager:
    """In-memory SOC workflow engine with role checks and audit events."""

    STATUS_TRANSITIONS = {
        CaseStatus.NEW: {
            CaseStatus.TRIAGED,
            CaseStatus.CLOSED
        },
        CaseStatus.TRIAGED: {
            CaseStatus.INVESTIGATING,
            CaseStatus.CLOSED
        },
        CaseStatus.INVESTIGATING: {
            CaseStatus.CONTAINED,
            CaseStatus.ERADICATED,
            CaseStatus.RESOLVED
        },
        CaseStatus.CONTAINED: {
            CaseStatus.INVESTIGATING,
            CaseStatus.ERADICATED
        },
        CaseStatus.ERADICATED: {
            CaseStatus.RECOVERED
        },
        CaseStatus.RECOVERED: {
            CaseStatus.RESOLVED
        },
        CaseStatus.RESOLVED: {
            CaseStatus.CLOSED,
            CaseStatus.REOPENED
        },
        CaseStatus.CLOSED: {
            CaseStatus.REOPENED
        },
        CaseStatus.REOPENED: {
            CaseStatus.TRIAGED,
            CaseStatus.INVESTIGATING
        }
    }

    SLA_HOURS = {
        Severity.CRITICAL: 1,
        Severity.HIGH: 4,
        Severity.MEDIUM: 24,
        Severity.LOW: 72
    }

    ESCALATION_ORDER = [
        EscalationLevel.L1,
        EscalationLevel.L2,
        EscalationLevel.L3,
        EscalationLevel.MANAGEMENT
    ]

    def __init__(self):
        self.users: dict[str, User] = {}
        self.cases: dict[str, SOCCase] = {}

    @staticmethod
    def now() -> datetime:
        return datetime.now(timezone.utc)

    def register_user(self, user: User):
        if user.user_id in self.users:
            raise ValueError("User already registered")
        self.users[user.user_id] = user

    def _user(self, user_id: str) -> User:
        if user_id not in self.users:
            raise AuthorizationError("Unknown user")
        return self.users[user_id]

    def _case(self, case_id: str) -> SOCCase:
        if case_id not in self.cases:
            raise CaseNotFoundError(case_id)
        return self.cases[case_id]

    def _require(self, user_id: str, *roles: Role):
        user = self._user(user_id)
        if user.role not in roles:
            raise AuthorizationError(
                f"{user.role.value} cannot perform this operation"
            )
        return user

    def _record_event(
        self,
        case: SOCCase,
        event_type: str,
        description: str,
        actor_id: str,
        metadata: Optional[dict] = None
    ):
        case.timeline.append(
            TimelineEvent(
                event_id=str(uuid.uuid4()),
                case_id=case.case_id,
                event_type=event_type,
                description=description,
                actor_id=actor_id,
                occurred_at=self.now(),
                metadata=metadata or {}
            )
        )

        case.updated_at = self.now()
        case.version += 1

    def create_case(
        self,
        actor_id: str,
        title: str,
        description: str,
        severity: Severity,
        source: str,
        affected_assets: Optional[list[str]] = None,
        tags: Optional[list[str]] = None
    ) -> SOCCase:

        self._require(
            actor_id,
            Role.ANALYST,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN
        )

        if not title.strip() or not description.strip():
            raise ValueError("Title and description are required")

        if not source.strip():
            raise ValueError("Incident source is required")

        assets = affected_assets or []

        if len(assets) != len(set(assets)):
            raise ValueError("Duplicate affected assets")

        now = self.now()

        case = SOCCase(
            case_id=f"SOC-{uuid.uuid4().hex[:12].upper()}",
            title=title.strip(),
            description=description.strip(),
            severity=severity,
            status=CaseStatus.NEW,
            created_by=actor_id,
            assigned_to=actor_id,
            created_at=now,
            updated_at=now,
            sla_deadline=now + timedelta(
                hours=self.SLA_HOURS[severity]
            ),
            source=source.strip(),
            affected_assets=assets,
            tags=set(tags or [])
        )

        self.cases[case.case_id] = case

        self._record_event(
            case,
            "CASE_CREATED",
            f"Case created with severity {severity.value}",
            actor_id
        )

        logger.info("Created case %s", case.case_id)
        return case

    def assign_case(
        self,
        case_id: str,
        actor_id: str,
        assignee_id: str
    ):
        self._require(
            actor_id,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN
        )

        assignee = self._user(assignee_id)
        if assignee.role == Role.AUDITOR:
            raise AuthorizationError("Auditors cannot own incidents")

        case = self._case(case_id)
        previous = case.assigned_to
        case.assigned_to = assignee_id

        self._record_event(
            case,
            "ASSIGNED",
            f"Assignment changed from {previous} to {assignee_id}",
            actor_id
        )

    def transition_status(
        self,
        case_id: str,
        actor_id: str,
        new_status: CaseStatus,
        expected_version: Optional[int] = None
    ):
        self._require(
            actor_id,
            Role.ANALYST,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN
        )

        case = self._case(case_id)

        # Optimistic concurrency prevents silent overwrites.
        if expected_version is not None and case.version != expected_version:
            raise ConcurrentUpdateError("Case was modified by another operation")

        if new_status not in self.STATUS_TRANSITIONS[case.status]:
            raise InvalidTransitionError(
                f"Cannot move from {case.status.value} "
                f"to {new_status.value}"
            )

        if new_status == CaseStatus.REOPENED:
            self._require(
                actor_id,
                Role.SENIOR_ANALYST,
                Role.INCIDENT_MANAGER,
                Role.ADMIN
            )

        previous = case.status
        case.status = new_status

        self._record_event(
            case,
            "STATUS_CHANGED",
            f"{previous.value} -> {new_status.value}",
            actor_id
        )

    def add_note(
        self,
        case_id: str,
        actor_id: str,
        content: str,
        classification: str = "internal"
    ) -> AnalystNote:

        self._require(
            actor_id,
            Role.ANALYST,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN
        )

        if not content.strip():
            raise ValueError("Note content cannot be empty")

        if classification not in {"internal", "restricted"}:
            raise ValueError("Unsupported note classification")

        case = self._case(case_id)

        note = AnalystNote(
            note_id=str(uuid.uuid4()),
            case_id=case_id,
            author_id=actor_id,
            content=content.strip(),
            created_at=self.now(),
            classification=classification
        )

        case.notes.append(note)

        self._record_event(
            case,
            "NOTE_ADDED",
            f"Analyst note recorded: {classification}",
            actor_id,
            {"note_id": note.note_id}
        )

        return note

    def add_evidence(
        self,
        case_id: str,
        actor_id: str,
        filename: str,
        content: bytes,
        evidence_type: EvidenceType,
        storage_reference: str
    ) -> Evidence:

        self._require(
            actor_id,
            Role.ANALYST,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN
        )

        if not filename or not content:
            raise ValueError("Evidence filename and content are required")

        if len(content) > 50 * 1024 * 1024:
            raise ValueError("Evidence exceeds 50 MB demonstration limit")

        if not storage_reference.startswith("evidence://"):
            raise ValueError("Evidence must use a controlled storage reference")

        digest = hashlib.sha256(content).hexdigest()
        case = self._case(case_id)

        evidence = Evidence(
            evidence_id=str(uuid.uuid4()),
            case_id=case_id,
            evidence_type=evidence_type,
            filename=Path(filename).name,
            sha256=digest,
            collected_by=actor_id,
            collected_at=self.now(),
            storage_reference=storage_reference,
            chain_of_custody=[
                {
                    "action": "COLLECTED",
                    "actor": actor_id,
                    "timestamp": self.now().isoformat(),
                    "sha256": digest
                }
            ]
        )

        case.evidence.append(evidence)

        self._record_event(
            case,
            "EVIDENCE_ADDED",
            f"Evidence collected: {evidence.filename}",
            actor_id,
            {
                "evidence_id": evidence.evidence_id,
                "sha256": digest
            }
        )

        return evidence

    def verify_evidence(self, evidence: Evidence, content: bytes) -> bool:
        actual = hashlib.sha256(content).hexdigest()

        if actual != evidence.sha256:
            raise EvidenceIntegrityError(
                f"Evidence integrity failure: {evidence.evidence_id}"
            )

        return True

    def transfer_evidence(
        self,
        case_id: str,
        evidence_id: str,
        actor_id: str,
        recipient_id: str
    ):
        self._require(
            actor_id,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN
        )

        self._user(recipient_id)
        case = self._case(case_id)

        evidence = next(
            (item for item in case.evidence
             if item.evidence_id == evidence_id),
            None
        )

        if evidence is None:
            raise ValueError("Evidence not found")

        evidence.chain_of_custody.append({
            "action": "TRANSFERRED",
            "actor": actor_id,
            "recipient": recipient_id,
            "timestamp": self.now().isoformat(),
            "sha256": evidence.sha256
        })

        self._record_event(
            case,
            "EVIDENCE_TRANSFERRED",
            f"Evidence transferred to {recipient_id}",
            actor_id
        )

    def escalate(
        self,
        case_id: str,
        actor_id: str,
        new_level: EscalationLevel,
        reason: str,
        assigned_to: str
    ):

        self._require(
            actor_id,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN
        )

        if not reason.strip():
            raise ValueError("Escalation reason is required")

        self._user(assigned_to)
        case = self._case(case_id)

        old_index = self.ESCALATION_ORDER.index(case.escalation_level)
        new_index = self.ESCALATION_ORDER.index(new_level)

        if new_index <= old_index:
            raise ValueError("Escalation must move to a higher level")

        previous = case.escalation_level
        case.escalation_level = new_level
        case.assigned_to = assigned_to

        escalation = Escalation(
            escalation_id=str(uuid.uuid4()),
            case_id=case_id,
            previous_level=previous,
            new_level=new_level,
            reason=reason.strip(),
            assigned_to=assigned_to,
            escalated_at=self.now()
        )

        case.escalations.append(escalation)

        self._record_event(
            case,
            "ESCALATED",
            f"{previous.value} -> {new_level.value}: {reason}",
            actor_id
        )

    def communicate(
        self,
        case_id: str,
        actor_id: str,
        recipient: str,
        channel: CommunicationChannel,
        message: str
    ) -> Communication:

        self._require(
            actor_id,
            Role.ANALYST,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN
        )

        if not recipient.strip() or not message.strip():
            raise ValueError("Recipient and message are required")

        case = self._case(case_id)

        communication = Communication(
            communication_id=str(uuid.uuid4()),
            case_id=case_id,
            sender_id=actor_id,
            recipient=recipient,
            channel=channel,
            message=message.strip(),
            created_at=self.now()
        )

        case.communications.append(communication)

        self._record_event(
            case,
            "COMMUNICATION_RECORDED",
            f"Communication through {channel.value}",
            actor_id
        )

        return communication

    def evaluate_sla(self, case_id: str) -> dict:
        case = self._case(case_id)
        current = self.now()

        completed = case.status in {
            CaseStatus.RESOLVED,
            CaseStatus.CLOSED
        }

        breached = not completed and current > case.sla_deadline

        remaining = (
            case.sla_deadline - current
        ).total_seconds()

        return {
            "case_id": case_id,
            "severity": case.severity.value,
            "deadline": case.sla_deadline.isoformat(),
            "breached": breached,
            "remaining_seconds": max(0, remaining),
            "completed": completed
        }

    def search_cases(
        self,
        severity: Optional[Severity] = None,
        status: Optional[CaseStatus] = None,
        assigned_to: Optional[str] = None
    ) -> list[SOCCase]:

        results = self.cases.values()

        if severity:
            results = filter(
                lambda case: case.severity == severity,
                results
            )

        if status:
            results = filter(
                lambda case: case.status == status,
                results
            )

        if assigned_to:
            results = filter(
                lambda case: case.assigned_to == assigned_to,
                results
            )

        return list(results)

    def case_report(self, case_id: str, actor_id: str) -> dict:
        self._require(
            actor_id,
            Role.SENIOR_ANALYST,
            Role.INCIDENT_MANAGER,
            Role.ADMIN,
            Role.AUDITOR
        )

        case = self._case(case_id)

        return {
            "case": {
                "case_id": case.case_id,
                "title": case.title,
                "severity": case.severity.value,
                "status": case.status.value,
                "assigned_to": case.assigned_to,
                "escalation_level": case.escalation_level.value,
                "version": case.version
            },
            "sla": self.evaluate_sla(case_id),
            "evidence_count": len(case.evidence),
            "note_count": len(case.notes),
            "communication_count": len(case.communications),
            "timeline": [
                {
                    "type": event.event_type,
                    "description": event.description,
                    "actor": event.actor_id,
                    "timestamp": event.occurred_at.isoformat()
                }
                for event in case.timeline
            ]
        }

    def export_case(self, case_id: str, actor_id: str, output: Path):
        report = self.case_report(case_id, actor_id)

        # Export only the authorized report fields.
        temporary = output.with_suffix(output.suffix + ".tmp")

        try:
            temporary.write_text(
                json.dumps(report, indent=2),
                encoding="utf-8"
            )
            temporary.replace(output)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise


def run_tests(manager: SOCCaseManager, case_id: str, analyst: User):
    """Exercise validation and integrity behavior."""

    case = manager._case(case_id)

    assert case.status == CaseStatus.NEW

    manager.transition_status(
        case_id,
        analyst.user_id,
        CaseStatus.TRIAGED,
        expected_version=case.version
    )

    evidence = manager.add_evidence(
        case_id,
        analyst.user_id,
        "firewall.log",
        b"192.0.2.10 blocked suspicious traffic",
        EvidenceType.LOG,
        "evidence://soc/firewall-log-001"
    )

    assert manager.verify_evidence(
        evidence,
        b"192.0.2.10 blocked suspicious traffic"
    )

    try:
        manager.verify_evidence(evidence, b"tampered content")
        raise AssertionError("Tampering was not detected")
    except EvidenceIntegrityError:
        pass

    try:
        manager.transition_status(
            case_id,
            analyst.user_id,
            CaseStatus.CLOSED
        )
        raise AssertionError("Invalid transition was accepted")
    except InvalidTransitionError:
        pass


def main():
    manager = SOCCaseManager()

    analyst = User(
        "U001",
        "SOC Analyst",
        Role.ANALYST,
        "analyst@example.org"
    )

    senior = User(
        "U002",
        "Senior Analyst",
        Role.SENIOR_ANALYST,
        "senior@example.org"
    )

    auditor = User(
        "U003",
        "Security Auditor",
        Role.AUDITOR,
        "auditor@example.org"
    )

    manager.register_user(analyst)
    manager.register_user(senior)
    manager.register_user(auditor)

    case = manager.create_case(
        actor_id=analyst.user_id,
        title="Suspicious privileged account activity",
        description=(
            "Multiple failed authentication attempts followed "
            "by an unusual successful administrator login."
        ),
        severity=Severity.HIGH,
        source="SIEM",
        affected_assets=["SRV-001", "AD-001"],
        tags=["authentication", "privilege-escalation"]
    )

    manager.add_note(
        case.case_id,
        analyst.user_id,
        "Initial investigation indicates an abnormal login location."
    )

    manager.transition_status(
        case.case_id,
        analyst.user_id,
        CaseStatus.TRIAGED
    )

    manager.transition_status(
        case.case_id,
        analyst.user_id,
        CaseStatus.INVESTIGATING
    )

    evidence = manager.add_evidence(
        case.case_id,
        analyst.user_id,
        "authentication.log",
        b"LOGIN_FAILURE user=admin source=192.0.2.10",
        EvidenceType.LOG,
        "evidence://soc/authentication-001"
    )

    manager.verify_evidence(
        evidence,
        b"LOGIN_FAILURE user=admin source=192.0.2.10"
    )

    manager.assign_case(
        case.case_id,
        senior.user_id,
        senior.user_id
    )

    manager.escalate(
        case.case_id,
        senior.user_id,
        EscalationLevel.L2,
        "Suspicious privileged account activity requires senior review",
        senior.user_id
    )

    manager.communicate(
        case.case_id,
        senior.user_id,
        "security-team@example.org",
        CommunicationChannel.SECURE_MESSAGE,
        "Investigation initiated. Preserve authentication logs."
    )

    run_tests(manager, case.case_id, analyst)

    print(json.dumps(
        manager.case_report(case.case_id, auditor.user_id),
        indent=2
    ))

    print("\nSOC case management demonstration completed.")


if __name__ == "__main__":
    main()
