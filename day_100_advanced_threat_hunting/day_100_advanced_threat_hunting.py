#!/usr/bin/env python3
"""Advanced Threat Hunting: defensive telemetry analysis and detection engine."""

from __future__ import annotations

import argparse
import json
import logging
import math
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Iterable


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
logger = logging.getLogger("threat_hunter")


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventType(str, Enum):
    PROCESS = "PROCESS"
    AUTHENTICATION = "AUTHENTICATION"
    NETWORK = "NETWORK"
    FILE = "FILE"
    SERVICE = "SERVICE"
    SCHEDULED_TASK = "SCHEDULED_TASK"
    REMOTE_ACCESS = "REMOTE_ACCESS"


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    timestamp: datetime
    host: str
    user: str
    event_type: EventType
    process: str = ""
    parent_process: str = ""
    command_line: str = ""
    destination: str = ""
    source_ip: str = ""
    success: bool = True
    privileged: bool = False
    metadata: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict) -> SecurityEvent:
        required = ("event_id", "timestamp", "host", "user", "event_type")
        missing = [key for key in required if not data.get(key)]
        if missing:
            raise ValueError(f"Missing fields: {missing}")

        timestamp = datetime.fromisoformat(
            data["timestamp"].replace("Z", "+00:00")
        )
        if timestamp.tzinfo is None:
            raise ValueError("Timestamps must include a timezone")

        event_type = EventType(data["event_type"].upper())

        return cls(
            event_id=str(data["event_id"]),
            timestamp=timestamp.astimezone(timezone.utc),
            host=str(data["host"]),
            user=str(data["user"]),
            event_type=event_type,
            process=str(data.get("process", "")),
            parent_process=str(data.get("parent_process", "")),
            command_line=str(data.get("command_line", "")),
            destination=str(data.get("destination", "")),
            source_ip=str(data.get("source_ip", "")),
            success=bool(data.get("success", True)),
            privileged=bool(data.get("privileged", False)),
            metadata=data.get("metadata", {})
        )


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    event_ids: list[str]
    hosts: list[str]
    explanation: str
    confidence: float
    indicators: list[str]


class ThreatRule:
    rule_id = "BASE"
    title = "Base detection"
    severity = Severity.LOW

    def evaluate(self, events: list[SecurityEvent]) -> list[Finding]:
        raise NotImplementedError

    @staticmethod
    def finding(
        rule: ThreatRule,
        events: Iterable[SecurityEvent],
        explanation: str,
        confidence: float,
        indicators: list[str]
    ) -> Finding:
        selected = list(events)
        return Finding(
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            event_ids=[e.event_id for e in selected],
            hosts=sorted({e.host for e in selected}),
            explanation=explanation,
            confidence=confidence,
            indicators=indicators
        )


class LivingOffTheLandRule(ThreatRule):
    rule_id = "TH-001"
    title = "Suspicious living-off-the-land execution"
    severity = Severity.HIGH

    SUSPICIOUS_TOOLS = {
        "powershell.exe",
        "pwsh.exe",
        "wmic.exe",
        "certutil.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "bitsadmin.exe",
        "msiexec.exe"
    }

    SUSPICIOUS_ARGUMENTS = (
        "-encodedcommand",
        "downloadstring",
        "frombase64string",
        "invoke-expression",
        "invoke-webrequest",
        "http://",
        "https://",
        "hidden",
        "bypass"
    )

    def evaluate(self, events: list[SecurityEvent]) -> list[Finding]:
        findings = []

        for event in events:
            if event.event_type != EventType.PROCESS:
                continue

            process = Path(event.process.lower()).name
            command = event.command_line.lower()

            if process not in self.SUSPICIOUS_TOOLS:
                continue

            matches = [
                item for item in self.SUSPICIOUS_ARGUMENTS
                if item in command
            ]

            if matches:
                findings.append(self.finding(
                    self,
                    [event],
                    "A native administrative utility was executed with "
                    "arguments associated with suspicious activity. "
                    "Legitimate administration must be considered.",
                    0.85,
                    [process, *matches]
                ))

        return findings


class PersistenceRule(ThreatRule):
    rule_id = "TH-002"
    title = "Suspicious persistence modification"
    severity = Severity.HIGH

    INDICATORS = (
        "run\\",
        "runonce",
        "currentversion\\run",
        "startup",
        "scheduled task",
        "schtasks /create",
        "new-service",
        "create service",
        "systemd"
    )

    def evaluate(self, events: list[SecurityEvent]) -> list[Finding]:
        findings = []

        for event in events:
            searchable = (
                event.command_line + " " + str(event.metadata)
            ).lower()

            if (
                event.event_type in {
                    EventType.FILE,
                    EventType.SERVICE,
                    EventType.SCHEDULED_TASK,
                    EventType.PROCESS
                }
                and any(term in searchable for term in self.INDICATORS)
            ):
                findings.append(self.finding(
                    self,
                    [event],
                    "An event contains an indicator associated with "
                    "startup execution, service creation, or scheduled "
                    "task persistence.",
                    0.80,
                    ["persistence modification"]
                ))

        return findings


class AuthenticationAnomalyRule(ThreatRule):
    rule_id = "TH-003"
    title = "Repeated authentication failures"
    severity = Severity.MEDIUM

    def __init__(self, threshold: int = 5, window_minutes: int = 10):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def evaluate(self, events: list[SecurityEvent]) -> list[Finding]:
        grouped = defaultdict(list)

        for event in events:
            if (
                event.event_type == EventType.AUTHENTICATION
                and not event.success
            ):
                grouped[(event.host, event.user, event.source_ip)].append(
                    event
                )

        findings = []

        for key, failures in grouped.items():
            failures.sort(key=lambda e: e.timestamp)

            left = 0
            for right, event in enumerate(failures):
                while (
                    event.timestamp - failures[left].timestamp > self.window
                ):
                    left += 1

                window = failures[left:right + 1]

                if len(window) >= self.threshold:
                    findings.append(self.finding(
                        self,
                        window,
                        f"Repeated failed authentication attempts for "
                        f"user {key[1]} from source {key[2]}.",
                        0.90,
                        [f"failure_count={len(window)}", key[2]]
                    ))
                    break

        return findings


class LateralMovementRule(ThreatRule):
    rule_id = "TH-004"
    title = "Potential lateral movement"
    severity = Severity.HIGH

    REMOTE_TOOLS = {
        "psexec.exe",
        "wmic.exe",
        "winrs.exe",
        "ssh",
        "powershell.exe"
    }

    def evaluate(self, events: list[SecurityEvent]) -> list[Finding]:
        findings = []

        for event in events:
            if event.event_type not in {
                EventType.REMOTE_ACCESS,
                EventType.PROCESS,
                EventType.NETWORK
            }:
                continue

            process = Path(event.process.lower()).name
            command = event.command_line.lower()

            indicators = []

            if process in self.REMOTE_TOOLS:
                indicators.append(f"remote_tool={process}")

            if any(x in command for x in (
                "invoke-command",
                "enter-pssession",
                "admin$",
                "c$",
                "remote execution"
            )):
                indicators.append("remote_execution_pattern")

            if event.destination:
                indicators.append(f"destination={event.destination}")

            if indicators and (
                process in self.REMOTE_TOOLS
                or "remote_execution_pattern" in indicators
            ):
                findings.append(self.finding(
                    self,
                    [event],
                    "Remote administration or execution activity "
                    "requires verification against approved administrative "
                    "activity and normal host relationships.",
                    0.78,
                    indicators
                ))

        return findings


class RareEventRule(ThreatRule):
    rule_id = "TH-005"
    title = "Rare process execution"
    severity = Severity.MEDIUM

    def __init__(self, minimum_hosts: int = 3):
        self.minimum_hosts = minimum_hosts

    def evaluate(self, events: list[SecurityEvent]) -> list[Finding]:
        host_counts = Counter(
            e.process.lower()
            for e in events
            if e.event_type == EventType.PROCESS and e.process
        )

        findings = []

        for event in events:
            if (
                event.event_type == EventType.PROCESS
                and event.process
                and host_counts[event.process.lower()] <= self.minimum_hosts
            ):
                findings.append(self.finding(
                    self,
                    [event],
                    "Process execution is uncommon in the analyzed "
                    "dataset. Rarity is a prioritization signal, not "
                    "proof of malicious behavior.",
                    0.55,
                    [
                        f"process={event.process}",
                        f"observed_count={host_counts[event.process.lower()]}"
                    ]
                ))

        return findings


class ThreatHuntingEngine:
    def __init__(self, rules: list[ThreatRule] | None = None):
        self.rules = rules or [
            LivingOffTheLandRule(),
            PersistenceRule(),
            AuthenticationAnomalyRule(),
            LateralMovementRule(),
            RareEventRule()
        ]

    @staticmethod
    def validate_events(events: list[SecurityEvent]) -> None:
        identifiers = set()

        for event in events:
            if event.event_id in identifiers:
                raise ValueError(f"Duplicate event ID: {event.event_id}")
            identifiers.add(event.event_id)

            if not event.host.strip() or not event.user.strip():
                raise ValueError("Host and user cannot be empty")

            if not math.isfinite(event.timestamp.timestamp()):
                raise ValueError("Invalid timestamp")

    def hunt(self, events: list[SecurityEvent]) -> list[Finding]:
        self.validate_events(events)
        ordered = sorted(events, key=lambda e: e.timestamp)

        findings = []
        for rule in self.rules:
            try:
                findings.extend(rule.evaluate(ordered))
            except Exception:
                logger.exception("Detection rule failed: %s", rule.rule_id)

        unique = {}
        for finding in findings:
            key = (
                finding.rule_id,
                tuple(finding.event_ids)
            )
            unique[key] = finding

        return sorted(
            unique.values(),
            key=lambda f: (
                list(Severity).index(f.severity),
                -f.confidence
            ),
            reverse=True
        )


def sample_events() -> list[SecurityEvent]:
    now = datetime.now(timezone.utc)

    records = [
        {
            "event_id": "EV-001",
            "timestamp": now.isoformat(),
            "host": "WS-104",
            "user": "analyst1",
            "event_type": "PROCESS",
            "process": "powershell.exe",
            "parent_process": "winword.exe",
            "command_line": "powershell.exe -EncodedCommand QUJDREVGRw=="
        },
        {
            "event_id": "EV-002",
            "timestamp": (now - timedelta(minutes=4)).isoformat(),
            "host": "DC-01",
            "user": "admin",
            "event_type": "SCHEDULED_TASK",
            "process": "schtasks.exe",
            "command_line": "schtasks /create /tn Maintenance"
        },
        {
            "event_id": "EV-003",
            "timestamp": (now - timedelta(minutes=8)).isoformat(),
            "host": "WS-204",
            "user": "unknown",
            "event_type": "REMOTE_ACCESS",
            "process": "psexec.exe",
            "command_line": "remote administration session",
            "destination": "SRV-02"
        }
    ]

    for i in range(6):
        records.append({
            "event_id": f"EV-AUTH-{i}",
            "timestamp": (
                now - timedelta(minutes=5, seconds=i * 20)
            ).isoformat(),
            "host": "VPN-GW",
            "user": "administrator",
            "event_type": "AUTHENTICATION",
            "source_ip": "198.51.100.25",
            "success": False
        })

    return [SecurityEvent.from_dict(r) for r in records]


def load_events(path: Path) -> list[SecurityEvent]:
    if path.stat().st_size > 50_000_000:
        raise ValueError("Input file exceeds 50 MB limit")

    events = []

    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                events.append(SecurityEvent.from_dict(json.loads(line)))
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                logger.warning("Invalid line %d: %s", line_number, exc)

    return events


def write_report(findings: list[Finding], output: Path) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "finding_count": len(findings),
        "findings": [
            {
                **asdict(f),
                "severity": f.severity.value
            }
            for f in findings
        ]
    }

    temporary = output.with_suffix(output.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2),
        encoding="utf-8"
    )
    temporary.replace(output)


def run_tests() -> None:
    events = sample_events()
    engine = ThreatHuntingEngine()
    findings = engine.hunt(events)

    assert findings
    assert any(f.rule_id == "TH-001" for f in findings)
    assert any(f.rule_id == "TH-003" for f in findings)

    duplicate = events + [events[0]]
    try:
        engine.hunt(duplicate)
        raise AssertionError("Duplicate IDs were not rejected")
    except ValueError:
        pass

    logger.info("All self-tests passed")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Defensive advanced threat hunting engine"
    )
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("hunt_report.json"))
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()

    try:
        if args.test:
            run_tests()
            return 0

        events = (
            load_events(args.input)
            if args.input
            else sample_events()
        )

        engine = ThreatHuntingEngine()
        findings = engine.hunt(events)
        write_report(findings, args.output)

        print(f"Events analyzed: {len(events)}")
        print(f"Findings generated: {len(findings)}")
        print(f"Report: {args.output.resolve()}")

        for finding in findings:
            print(
                f"[{finding.severity.value}] "
                f"{finding.rule_id}: {finding.title} "
                f"(confidence={finding.confidence:.2f})"
            )

        return 0

    except (OSError, ValueError) as exc:
        logger.error("Execution failed: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
