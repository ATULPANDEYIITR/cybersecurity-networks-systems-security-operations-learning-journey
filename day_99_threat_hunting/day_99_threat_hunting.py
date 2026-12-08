#!/usr/bin/env python3
"""
Threat Hunting Engine
Hypothesis-driven investigation, behavioral baselines, anomaly detection,
evidence correlation, investigation management, and risk prioritization.

Python 3.10+
Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import statistics
import sys
import unittest

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
logger = logging.getLogger("threat_hunting")


class HuntingError(Exception):
    """Base exception for hunting operations."""


class ValidationError(HuntingError):
    """Invalid event or investigation input."""


class InvestigationError(HuntingError):
    """Invalid investigation state transition."""


class EventCategory(str, Enum):
    AUTHENTICATION = "authentication"
    NETWORK = "network"
    PROCESS = "process"
    FILE = "file"
    PRIVILEGE = "privilege"


class InvestigationStatus(str, Enum):
    CREATED = "created"
    INVESTIGATING = "investigating"
    CONFIRMED = "confirmed"
    BENIGN = "benign"
    INCONCLUSIVE = "inconclusive"
    CLOSED = "closed"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    timestamp: datetime
    category: EventCategory
    host: str
    user: str
    action: str
    source_ip: str
    destination: str = ""
    process: str = ""
    success: bool = True
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.event_id or len(self.event_id) > 128:
            raise ValidationError("Invalid event identifier.")

        if self.timestamp.tzinfo is None:
            raise ValidationError("Event timestamps must include a timezone.")

        if not self.host or not self.user or not self.action:
            raise ValidationError("Host, user and action are required.")

        if len(self.attributes) > 100:
            raise ValidationError("Too many event attributes.")

        if any(
            len(str(k)) > 100 or len(str(v)) > 1000
            for k, v in self.attributes.items()
        ):
            raise ValidationError("Event attributes exceed allowed limits.")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityEvent:
        try:
            return cls(
                event_id=str(data["event_id"]),
                timestamp=datetime.fromisoformat(
                    str(data["timestamp"]).replace("Z", "+00:00")
                ),
                category=EventCategory(data["category"]),
                host=str(data["host"]),
                user=str(data["user"]),
                action=str(data["action"]),
                source_ip=str(data.get("source_ip", "")),
                destination=str(data.get("destination", "")),
                process=str(data.get("process", "")),
                success=bool(data.get("success", True)),
                attributes=data.get("attributes", {})
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise ValidationError(f"Invalid event: {exc}") from exc


@dataclass(frozen=True)
class HuntingHypothesis:
    hypothesis_id: str
    title: str
    description: str
    category: EventCategory
    detection_threshold: float
    severity: Severity
    investigation_window_minutes: int = 60

    def __post_init__(self) -> None:
        if not self.hypothesis_id or not self.title:
            raise ValidationError("Hypothesis ID and title are required.")

        if not 0 <= self.detection_threshold <= 1:
            raise ValidationError("Threshold must be between zero and one.")

        if not 1 <= self.investigation_window_minutes <= 10080:
            raise ValidationError("Invalid investigation window.")


@dataclass
class Detection:
    detection_id: str
    hypothesis_id: str
    event_ids: list[str]
    risk_score: float
    severity: Severity
    reasons: list[str]
    created_at: datetime


@dataclass
class Investigation:
    investigation_id: str
    hypothesis_id: str
    detection_id: str
    status: InvestigationStatus = InvestigationStatus.CREATED
    evidence: list[str] = field(default_factory=list)
    analyst: str = ""
    conclusion: str = ""
    history: list[str] = field(default_factory=list)


class EventStore:
    """Bounded in-memory event storage with duplicate protection."""

    def __init__(self, max_events: int = 100000):
        if max_events < 1:
            raise ValueError("max_events must be positive.")

        self.max_events = max_events
        self.events: dict[str, SecurityEvent] = {}
        self.order: deque[str] = deque()

    def add(self, event: SecurityEvent) -> None:
        if event.event_id in self.events:
            existing = self.events[event.event_id]
            if existing != event:
                raise ValidationError("Conflicting duplicate event.")
            return

        if len(self.order) >= self.max_events:
            oldest = self.order.popleft()
            del self.events[oldest]

        self.events[event.event_id] = event
        self.order.append(event.event_id)

    def query(
        self,
        start: datetime,
        end: datetime,
        category: EventCategory | None = None,
        host: str | None = None
    ) -> list[SecurityEvent]:

        if start.tzinfo is None or end.tzinfo is None or start > end:
            raise ValidationError("Invalid time range.")

        return [
            event
            for event in self.events.values()
            if start <= event.timestamp <= end
            and (category is None or event.category == category)
            and (host is None or event.host == host)
        ]


class BehavioralBaseline:
    """
    Learns historical event frequency by user, host and action.

    Mean and standard deviation provide a simple frequency baseline.
    Minimum variance prevents division by zero.
    """

    def __init__(self, minimum_samples: int = 3):
        self.minimum_samples = minimum_samples
        self.samples: dict[tuple[str, str, str], list[int]] = defaultdict(list)

    def train(self, events: Iterable[SecurityEvent]) -> None:
        buckets: dict[tuple[str, str, str, str], int] = defaultdict(int)

        for event in events:
            bucket = (
                event.user,
                event.host,
                event.action,
                event.timestamp.date().isoformat()
            )
            buckets[bucket] += 1

        for (user, host, action, _), count in buckets.items():
            self.samples[(user, host, action)].append(count)

    def evaluate(
        self,
        user: str,
        host: str,
        action: str,
        observed_count: int
    ) -> dict[str, float | bool]:

        values = self.samples.get((user, host, action), [])

        if len(values) < self.minimum_samples:
            return {
                "available": False,
                "z_score": 0.0,
                "mean": 0.0,
                "anomalous": False
            }

        mean = statistics.mean(values)
        deviation = statistics.pstdev(values)
        deviation = max(deviation, 1.0)

        z_score = (observed_count - mean) / deviation

        return {
            "available": True,
            "z_score": round(z_score, 3),
            "mean": round(mean, 3),
            "anomalous": z_score >= 3.0
        }


class ThreatHunter:
    def __init__(self):
        self.store = EventStore()
        self.baseline = BehavioralBaseline()
        self.hypotheses: dict[str, HuntingHypothesis] = {}
        self.detections: dict[str, Detection] = {}
        self.investigations: dict[str, Investigation] = {}

    def register_hypothesis(self, hypothesis: HuntingHypothesis) -> None:
        if hypothesis.hypothesis_id in self.hypotheses:
            raise ValidationError("Duplicate hypothesis identifier.")

        self.hypotheses[hypothesis.hypothesis_id] = hypothesis

    def ingest(self, events: Iterable[SecurityEvent]) -> int:
        count = 0

        for event in events:
            self.store.add(event)
            count += 1

        return count

    @staticmethod
    def score_event(event: SecurityEvent) -> tuple[float, list[str]]:
        score = 0.0
        reasons = []

        if event.category == EventCategory.AUTHENTICATION:
            if not event.success:
                score += 20
                reasons.append("Failed authentication")

            failures = int(event.attributes.get("failure_count", 0))
            if failures >= 5:
                score += 25
                reasons.append("Repeated authentication failures")

            if event.attributes.get("unusual_location"):
                score += 20
                reasons.append("Unusual login location")

            if event.attributes.get("privileged_account"):
                score += 15
                reasons.append("Privileged account activity")

        elif event.category == EventCategory.NETWORK:
            if event.attributes.get("rare_destination"):
                score += 25
                reasons.append("Rare network destination")

            if event.attributes.get("unusual_port"):
                score += 15
                reasons.append("Unusual destination port")

            if event.attributes.get("high_egress"):
                score += 30
                reasons.append("Unusually high outbound traffic")

        elif event.category == EventCategory.PROCESS:
            if event.attributes.get("suspicious_parent"):
                score += 25
                reasons.append("Unusual parent process")

            if event.attributes.get("encoded_command"):
                score += 30
                reasons.append("Encoded command execution")

            if event.attributes.get("unsigned_binary"):
                score += 20
                reasons.append("Unsigned executable")

        elif event.category == EventCategory.PRIVILEGE:
            score += 20
            reasons.append("Privilege-related activity")

            if event.attributes.get("unexpected_elevation"):
                score += 35
                reasons.append("Unexpected privilege elevation")

        elif event.category == EventCategory.FILE:
            if event.attributes.get("sensitive_file"):
                score += 20
                reasons.append("Sensitive file access")

            if event.attributes.get("mass_modification"):
                score += 35
                reasons.append("Unusual mass file modification")

        return min(score, 100.0), reasons

    @staticmethod
    def classify(score: float) -> Severity:
        if score >= 80:
            return Severity.CRITICAL
        if score >= 60:
            return Severity.HIGH
        if score >= 35:
            return Severity.MEDIUM
        return Severity.LOW

    def hunt(
        self,
        hypothesis_id: str,
        start: datetime,
        end: datetime
    ) -> list[Detection]:

        hypothesis = self.hypotheses.get(hypothesis_id)

        if hypothesis is None:
            raise HuntingError("Unknown hypothesis.")

        events = self.store.query(
            start,
            end,
            category=hypothesis.category
        )

        grouped: dict[tuple[str, str], list[SecurityEvent]] = defaultdict(list)

        for event in events:
            grouped[(event.user, event.host)].append(event)

        detections = []

        for (user, host), group in grouped.items():
            reasons = set()
            total_score = 0.0
            event_ids = []

            for event in group:
                score, event_reasons = self.score_event(event)
                total_score = max(total_score, score)
                reasons.update(event_reasons)
                event_ids.append(event.event_id)

            baseline = self.baseline.evaluate(
                user,
                host,
                group[0].action,
                len(group)
            )

            if baseline["anomalous"]:
                total_score += 20
                reasons.add("Behavioral frequency exceeds baseline")

            total_score = min(total_score, 100.0)

            if total_score < hypothesis.detection_threshold:
                continue

            fingerprint = hashlib.sha256(
                (
                    hypothesis_id + "|" + "|".join(sorted(event_ids))
                ).encode("utf-8")
            ).hexdigest()[:20]

            detection = Detection(
                detection_id=fingerprint,
                hypothesis_id=hypothesis_id,
                event_ids=sorted(event_ids),
                risk_score=total_score,
                severity=self.classify(total_score),
                reasons=sorted(reasons),
                created_at=datetime.now(timezone.utc)
            )

            self.detections[fingerprint] = detection
            detections.append(detection)

        return detections

    def create_investigation(
        self,
        detection_id: str,
        analyst: str
    ) -> Investigation:

        if detection_id not in self.detections:
            raise InvestigationError("Detection does not exist.")

        if not analyst.strip():
            raise ValidationError("Analyst identity is required.")

        investigation_id = hashlib.sha256(
            f"{detection_id}:{analyst}".encode()
        ).hexdigest()[:20]

        investigation = Investigation(
            investigation_id=investigation_id,
            hypothesis_id=self.detections[detection_id].hypothesis_id,
            detection_id=detection_id,
            analyst=analyst,
            history=["Investigation created"]
        )

        self.investigations[investigation_id] = investigation
        return investigation

    def transition(
        self,
        investigation_id: str,
        status: InvestigationStatus,
        evidence: str = "",
        conclusion: str = ""
    ) -> Investigation:

        investigation = self.investigations.get(investigation_id)

        if investigation is None:
            raise InvestigationError("Investigation not found.")

        allowed = {
            InvestigationStatus.CREATED: {
                InvestigationStatus.INVESTIGATING,
                InvestigationStatus.CLOSED
            },
            InvestigationStatus.INVESTIGATING: {
                InvestigationStatus.CONFIRMED,
                InvestigationStatus.BENIGN,
                InvestigationStatus.INCONCLUSIVE
            },
            InvestigationStatus.CONFIRMED: {
                InvestigationStatus.CLOSED
            },
            InvestigationStatus.BENIGN: {
                InvestigationStatus.CLOSED
            },
            InvestigationStatus.INCONCLUSIVE: {
                InvestigationStatus.INVESTIGATING,
                InvestigationStatus.CLOSED
            },
            InvestigationStatus.CLOSED: set()
        }

        if status not in allowed[investigation.status]:
            raise InvestigationError(
                f"Invalid transition: {investigation.status} -> {status}"
            )

        if evidence:
            investigation.evidence.append(evidence[:2000])

        if status in {
            InvestigationStatus.CONFIRMED,
            InvestigationStatus.BENIGN,
            InvestigationStatus.INCONCLUSIVE
        } and not conclusion.strip():
            raise ValidationError("A conclusion is required.")

        investigation.status = status

        if conclusion:
            investigation.conclusion = conclusion[:2000]

        investigation.history.append(
            f"Status changed to {status.value}"
        )

        return investigation

    def report(self) -> dict[str, Any]:
        severity_counts = defaultdict(int)

        for detection in self.detections.values():
            severity_counts[detection.severity.value] += 1

        status_counts = defaultdict(int)

        for investigation in self.investigations.values():
            status_counts[investigation.status.value] += 1

        return {
            "total_events": len(self.store.events),
            "total_hypotheses": len(self.hypotheses),
            "total_detections": len(self.detections),
            "severity_distribution": dict(severity_counts),
            "investigation_distribution": dict(status_counts)
        }


def create_demo_hunter() -> ThreatHunter:
    hunter = ThreatHunter()

    hypothesis = HuntingHypothesis(
        hypothesis_id="TH-001",
        title="Potential account compromise",
        description=(
            "Investigate unusual authentication activity "
            "involving repeated failures and unfamiliar locations."
        ),
        category=EventCategory.AUTHENTICATION,
        detection_threshold=50,
        severity=Severity.HIGH
    )

    hunter.register_hypothesis(hypothesis)

    now = datetime.now(timezone.utc)

    events = [
        SecurityEvent(
            event_id="EV-001",
            timestamp=now - timedelta(minutes=20),
            category=EventCategory.AUTHENTICATION,
            host="workstation-01",
            user="analyst01",
            action="login",
            source_ip="192.0.2.10",
            success=False,
            attributes={
                "failure_count": 8,
                "unusual_location": True,
                "privileged_account": True
            }
        ),
        SecurityEvent(
            event_id="EV-002",
            timestamp=now - timedelta(minutes=18),
            category=EventCategory.AUTHENTICATION,
            host="workstation-01",
            user="analyst01",
            action="login",
            source_ip="192.0.2.10",
            success=True,
            attributes={
                "failure_count": 8,
                "unusual_location": True
            }
        ),
        SecurityEvent(
            event_id="EV-003",
            timestamp=now - timedelta(minutes=10),
            category=EventCategory.PROCESS,
            host="server-01",
            user="service01",
            action="process_start",
            source_ip="192.0.2.20",
            process="powershell",
            attributes={
                "encoded_command": True,
                "suspicious_parent": True
            }
        ),
        SecurityEvent(
            event_id="EV-004",
            timestamp=now - timedelta(minutes=5),
            category=EventCategory.NETWORK,
            host="server-02",
            user="service02",
            action="outbound_connection",
            source_ip="192.0.2.30",
            destination="203.0.113.50",
            attributes={
                "rare_destination": True,
                "high_egress": True
            }
        )
    ]

    hunter.ingest(events)
    return hunter


def export_report(hunter: ThreatHunter, output: Path) -> None:
    data = hunter.report()
    data["detections"] = [
        {
            **asdict(detection),
            "severity": detection.severity.value,
            "created_at": detection.created_at.isoformat()
        }
        for detection in hunter.detections.values()
    ]

    output.parent.mkdir(parents=True, exist_ok=True)

    temporary = output.with_suffix(output.suffix + ".tmp")

    try:
        temporary.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8"
        )
        temporary.replace(output)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise


class ThreatHunterTests(unittest.TestCase):

    def test_scoring(self):
        event = SecurityEvent(
            event_id="TEST-1",
            timestamp=datetime.now(timezone.utc),
            category=EventCategory.AUTHENTICATION,
            host="host-1",
            user="user-1",
            action="login",
            source_ip="192.0.2.1",
            success=False,
            attributes={"failure_count": 10}
        )

        score, reasons = ThreatHunter.score_event(event)

        self.assertEqual(score, 45)
        self.assertTrue(reasons)

    def test_duplicate_detection(self):
        store = EventStore()
        event = SecurityEvent(
            event_id="DUP-1",
            timestamp=datetime.now(timezone.utc),
            category=EventCategory.NETWORK,
            host="host-1",
            user="user-1",
            action="connection",
            source_ip="192.0.2.1"
        )

        store.add(event)
        store.add(event)

        self.assertEqual(len(store.events), 1)

    def test_invalid_transition(self):
        hunter = create_demo_hunter()
        detection = hunter.hunt(
            "TH-001",
            datetime.now(timezone.utc) - timedelta(hours=1),
            datetime.now(timezone.utc)
        )[0]

        investigation = hunter.create_investigation(
            detection.detection_id,
            "analyst01"
        )

        with self.assertRaises(InvestigationError):
            hunter.transition(
                investigation.investigation_id,
                InvestigationStatus.CONFIRMED,
                conclusion="Confirmed"
            )

    def test_invalid_timezone(self):
        with self.assertRaises(ValidationError):
            SecurityEvent(
                event_id="INVALID",
                timestamp=datetime.now(),
                category=EventCategory.NETWORK,
                host="host",
                user="user",
                action="connect",
                source_ip="192.0.2.1"
            )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hypothesis-driven threat hunting engine."
    )
    parser.add_argument(
        "--output",
        default="threat_hunting_report.json"
    )
    parser.add_argument(
        "--test",
        action="store_true"
    )

    args = parser.parse_args()

    if args.test:
        unittest.main(argv=[sys.argv[0]], exit=False)
        return

    hunter = create_demo_hunter()

    now = datetime.now(timezone.utc)

    detections = hunter.hunt(
        "TH-001",
        now - timedelta(hours=1),
        now
    )

    for detection in detections:
        print(
            json.dumps(
                {
                    "detection_id": detection.detection_id,
                    "risk_score": detection.risk_score,
                    "severity": detection.severity.value,
                    "reasons": detection.reasons,
                    "event_ids": detection.event_ids
                },
                indent=2
            )
        )

        investigation = hunter.create_investigation(
            detection.detection_id,
            "security_analyst"
        )

        hunter.transition(
            investigation.investigation_id,
            InvestigationStatus.INVESTIGATING,
            evidence="Initial event correlation completed."
        )

    export_report(hunter, Path(args.output))

    print("\nHunting report:")
    print(json.dumps(hunter.report(), indent=2))


if __name__ == "__main__":
    main()
