#!/usr/bin/env python3
"""
Linux Security Detection and Monitoring System

Detects:
- Suspicious processes
- SSH authentication anomalies
- Privilege escalation indicators
- Persistence mechanisms
- Correlated security events

Uses Python standard-library modules only.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventCategory(str, Enum):
    PROCESS = "PROCESS"
    SSH = "SSH"
    PRIVILEGE = "PRIVILEGE"
    PERSISTENCE = "PERSISTENCE"


@dataclass(frozen=True)
class DetectionConfig:
    failed_ssh_threshold: int = 5
    ssh_window_minutes: int = 10
    suspicious_process_names: tuple[str, ...] = (
        "xmrig",
        "kinsing",
        "kdevtmpfsi",
        "cryptominer",
        "reverse-shell",
        "reverse_shell",
    )
    suspicious_process_patterns: tuple[str, ...] = (
        r"/tmp/[^ ]+",
        r"/dev/shm/[^ ]+",
        r"curl\s+[^|]+\|\s*(sh|bash)",
        r"wget\s+[^|]+\|\s*(sh|bash)",
        r"nc\s+-[el]",
        r"ncat\s+--exec",
    )
    sensitive_commands: tuple[str, ...] = (
        "chmod u+s",
        "chmod 4755",
        "setcap",
        "usermod -aG sudo",
        "usermod -aG wheel",
        "visudo",
    )
    persistence_directories: tuple[str, ...] = (
        "/etc/systemd/system",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/rc.local",
    )


@dataclass
class SecurityEvent:
    timestamp: datetime
    category: EventCategory
    source: str
    description: str
    severity: Severity
    username: str = "unknown"
    source_ip: str = ""
    process_id: int | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["timestamp"] = self.timestamp.isoformat()
        result["category"] = self.category.value
        result["severity"] = self.severity.value
        return result


@dataclass
class Detection:
    rule_id: str
    severity: Severity
    title: str
    description: str
    evidence: list[str]
    timestamp: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


# ---------------------------------------------------------
# Logging
# ---------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

logger = logging.getLogger("linux-security-monitor")


# ---------------------------------------------------------
# Event validation
# ---------------------------------------------------------

class ValidationError(ValueError):
    pass


def validate_username(username: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", username))


def validate_ip(address: str) -> bool:
    if not address:
        return True

    try:
        socket.inet_pton(socket.AF_INET, address)
        return True
    except OSError:
        pass

    try:
        socket.inet_pton(socket.AF_INET6, address)
        return True
    except OSError:
        return False


def validate_event(event: SecurityEvent) -> None:
    if not isinstance(event.timestamp, datetime):
        raise ValidationError("Invalid event timestamp")

    if event.timestamp.tzinfo is None:
        raise ValidationError("Timestamp must include timezone information")

    if not validate_username(event.username):
        raise ValidationError("Invalid username")

    if not validate_ip(event.source_ip):
        raise ValidationError("Invalid source IP address")

    if event.process_id is not None and event.process_id <= 0:
        raise ValidationError("Process ID must be positive")

    if len(event.description) > 2000:
        raise ValidationError("Event description is too long")


# ---------------------------------------------------------
# Process detection
# ---------------------------------------------------------

class ProcessDetector:

    def __init__(self, config: DetectionConfig):
        self.config = config
        self.patterns = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in config.suspicious_process_patterns
        ]

    def inspect(
        self,
        process: dict[str, Any],
    ) -> list[Detection]:

        detections = []

        pid = int(process.get("pid", 0))
        name = str(process.get("name", "")).lower()
        command = str(process.get("command", ""))

        if pid <= 0:
            raise ValidationError("Invalid process ID")

        if not name or len(name) > 256:
            raise ValidationError("Invalid process name")

        evidence = []

        if name in self.config.suspicious_process_names:
            evidence.append(f"Known suspicious process name: {name}")

        for pattern in self.patterns:
            if pattern.search(command):
                evidence.append(
                    f"Suspicious command pattern matched: {pattern.pattern}"
                )

        if evidence:
            detections.append(
                Detection(
                    rule_id="LINUX-PROC-001",
                    severity=Severity.HIGH,
                    title="Suspicious process execution",
                    description=(
                        f"Process {name} with PID {pid} "
                        "matches suspicious execution indicators."
                    ),
                    evidence=evidence,
                )
            )

        if process.get("running_from_writable_directory", False):
            detections.append(
                Detection(
                    rule_id="LINUX-PROC-002",
                    severity=Severity.MEDIUM,
                    title="Process running from writable location",
                    description=(
                        f"Process {pid} executes from a writable "
                        "temporary or shared directory."
                    ),
                    evidence=[
                        str(process.get("executable", "unknown executable"))
                    ],
                )
            )

        if process.get("deleted_executable", False):
            detections.append(
                Detection(
                    rule_id="LINUX-PROC-003",
                    severity=Severity.HIGH,
                    title="Deleted executable still running",
                    description=(
                        "A running process references an executable "
                        "that has been deleted."
                    ),
                    evidence=[f"PID: {pid}"],
                )
            )

        return detections


# ---------------------------------------------------------
# SSH authentication detection
# ---------------------------------------------------------

class SSHDetector:

    def __init__(self, config: DetectionConfig):
        self.config = config

    def inspect(
        self,
        events: Iterable[SecurityEvent],
    ) -> list[Detection]:

        failures = defaultdict(list)

        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(
            minutes=self.config.ssh_window_minutes
        )

        for event in events:
            if event.category != EventCategory.SSH:
                continue

            if event.timestamp < cutoff or event.timestamp > now:
                continue

            if event.details.get("result") == "failed":
                key = event.source_ip or event.username
                failures[key].append(event)

        detections = []

        for source, attempts in failures.items():

            if len(attempts) >= self.config.failed_ssh_threshold:
                detections.append(
                    Detection(
                        rule_id="LINUX-SSH-001",
                        severity=Severity.HIGH,
                        title="Possible SSH brute-force activity",
                        description=(
                            f"{len(attempts)} failed SSH authentication "
                            f"attempts observed for {source}."
                        ),
                        evidence=[
                            f"Source: {source}",
                            f"Attempts: {len(attempts)}",
                            f"Window: {self.config.ssh_window_minutes} minutes",
                        ],
                    )
                )

        successful = defaultdict(list)

        for event in events:
            if (
                event.category == EventCategory.SSH
                and event.details.get("result") == "success"
                and event.timestamp >= cutoff
                and event.timestamp <= now
            ):
                successful[event.source_ip].append(event)

        for source, attempts in successful.items():

            if len(attempts) >= 3:
                detections.append(
                    Detection(
                        rule_id="LINUX-SSH-002",
                        severity=Severity.MEDIUM,
                        title="Repeated successful SSH logins",
                        description=(
                            f"Multiple successful SSH sessions from {source}."
                        ),
                        evidence=[
                            f"Successful sessions: {len(attempts)}"
                        ],
                    )
                )

        return detections


# ---------------------------------------------------------
# Privilege escalation detection
# ---------------------------------------------------------

class PrivilegeDetector:

    def __init__(self, config: DetectionConfig):
        self.config = config

    def inspect(
        self,
        event: SecurityEvent,
    ) -> list[Detection]:

        if event.category != EventCategory.PRIVILEGE:
            return []

        command = str(event.details.get("command", "")).lower()
        original_uid = event.details.get("original_uid")
        effective_uid = event.details.get("effective_uid")

        evidence = []

        for sensitive in self.config.sensitive_commands:
            if sensitive in command:
                evidence.append(
                    f"Sensitive privilege operation: {sensitive}"
                )

        if original_uid is not None and effective_uid is not None:
            if int(original_uid) != 0 and int(effective_uid) == 0:
                evidence.append(
                    "Non-root process acquired effective root privileges"
                )

        if not evidence:
            return []

        return [
            Detection(
                rule_id="LINUX-PRIV-001",
                severity=Severity.CRITICAL,
                title="Suspicious privilege modification",
                description=(
                    "A privileged operation or unexpected privilege "
                    "transition was observed."
                ),
                evidence=evidence,
            )
        ]


# ---------------------------------------------------------
# Persistence detection
# ---------------------------------------------------------

class PersistenceDetector:

    def __init__(self, config: DetectionConfig):
        self.config = config

    def inspect(
        self,
        file_record: dict[str, Any],
    ) -> list[Detection]:

        path = str(file_record.get("path", ""))

        if not path.startswith("/"):
            raise ValidationError("Persistence path must be absolute")

        normalized = os.path.normpath(path)

        if ".." in Path(path).parts:
            raise ValidationError("Path traversal is not permitted")

        matched_directory = next(
            (
                directory
                for directory in self.config.persistence_directories
                if normalized.startswith(directory.rstrip("/") + "/")
                or normalized == directory
            ),
            None,
        )

        if not matched_directory:
            return []

        if not file_record.get("modified", False):
            return []

        severity = (
            Severity.HIGH
            if file_record.get("unexpected_owner", False)
            else Severity.MEDIUM
        )

        return [
            Detection(
                rule_id="LINUX-PERSIST-001",
                severity=severity,
                title="Persistence configuration modified",
                description=(
                    "A monitored startup or scheduled-task location "
                    "has changed."
                ),
                evidence=[
                    f"Path: {normalized}",
                    f"Monitored directory: {matched_directory}",
                    f"Owner: {file_record.get('owner', 'unknown')}",
                ],
            )
        ]


# ---------------------------------------------------------
# Linux system inventory
# ---------------------------------------------------------

class LinuxInventory:

    @staticmethod
    def collect_processes() -> list[dict[str, Any]]:

        if sys.platform != "linux":
            raise RuntimeError("Live process inventory requires Linux")

        processes = []

        for entry in Path("/proc").iterdir():

            if not entry.name.isdigit():
                continue

            try:
                pid = int(entry.name)
                command_path = entry / "cmdline"
                executable_path = entry / "exe"
                status_path = entry / "status"

                command = command_path.read_bytes().replace(
                    b"\x00", b" "
                ).decode(errors="replace").strip()

                if not command:
                    command = "unknown"

                executable = "unknown"

                try:
                    executable = os.readlink(executable_path)
                except OSError:
                    pass

                status = status_path.read_text(errors="replace")

                uid_match = re.search(r"^Uid:\s+(\d+)", status, re.MULTILINE)
                uid = int(uid_match.group(1)) if uid_match else -1

                processes.append({
                    "pid": pid,
                    "name": entry.joinpath("comm").read_text(
                        errors="replace"
                    ).strip(),
                    "command": command[:4096],
                    "executable": executable,
                    "running_from_writable_directory": executable.startswith(
                        ("/tmp/", "/dev/shm/")
                    ),
                    "deleted_executable": executable.endswith(" (deleted)"),
                    "uid": uid,
                })

            except (PermissionError, FileNotFoundError, ProcessLookupError):
                continue
            except OSError as exc:
                logger.debug("Cannot inspect PID %s: %s", entry.name, exc)

        return processes

    @staticmethod
    def collect_persistence_inventory() -> list[dict[str, Any]]:

        records = []

        directories = (
            "/etc/systemd/system",
            "/etc/cron.d",
            "/etc/cron.daily",
            "/etc/cron.hourly",
            "/etc/cron.weekly",
        )

        for directory in directories:
            root = Path(directory)

            if not root.is_dir():
                continue

            try:
                for item in root.iterdir():

                    try:
                        stat = item.lstat()

                        records.append({
                            "path": str(item),
                            "modified": False,
                            "owner": stat.st_uid,
                            "unexpected_owner": (
                                stat.st_uid != 0
                                and item.is_file()
                            ),
                        })

                    except OSError:
                        continue

            except PermissionError:
                logger.warning("Cannot inspect %s", directory)

        return records


# ---------------------------------------------------------
# SSH log parser
# ---------------------------------------------------------

def parse_ssh_log_line(line: str) -> SecurityEvent | None:

    if len(line) > 8192:
        return None

    failed = re.search(
        r"Failed password for (?:invalid user )?(\S+) from "
        r"([0-9a-fA-F:.]+)",
        line,
    )

    accepted = re.search(
        r"Accepted \S+ for (\S+) from ([0-9a-fA-F:.]+)",
        line,
    )

    if failed:
        username, source_ip = failed.groups()
        result = "failed"

    elif accepted:
        username, source_ip = accepted.groups()
        result = "success"

    else:
        return None

    if not validate_username(username) or not validate_ip(source_ip):
        return None

    return SecurityEvent(
        timestamp=datetime.now(timezone.utc),
        category=EventCategory.SSH,
        source="sshd",
        description=f"SSH authentication {result}",
        severity=(
            Severity.HIGH if result == "failed" else Severity.LOW
        ),
        username=username,
        source_ip=source_ip,
        details={"result": result},
    )


# ---------------------------------------------------------
# Detection engine
# ---------------------------------------------------------

class DetectionEngine:

    def __init__(self, config: DetectionConfig):
        self.config = config

        self.process_detector = ProcessDetector(config)
        self.ssh_detector = SSHDetector(config)
        self.privilege_detector = PrivilegeDetector(config)
        self.persistence_detector = PersistenceDetector(config)

        self.events: list[SecurityEvent] = []
        self.detections: list[Detection] = []

    def ingest(self, event: SecurityEvent) -> None:
        validate_event(event)

        if len(self.events) >= 100_000:
            raise RuntimeError("Event capacity exceeded")

        self.events.append(event)

    def inspect_processes(
        self,
        processes: Iterable[dict[str, Any]],
    ) -> None:

        for process in processes:
            self.detections.extend(
                self.process_detector.inspect(process)
            )

    def inspect_ssh(self) -> None:
        self.detections.extend(
            self.ssh_detector.inspect(self.events)
        )

    def inspect_privilege_events(self) -> None:

        for event in self.events:
            self.detections.extend(
                self.privilege_detector.inspect(event)
            )

    def inspect_persistence(
        self,
        records: Iterable[dict[str, Any]],
    ) -> None:

        for record in records:
            self.detections.extend(
                self.persistence_detector.inspect(record)
            )

    def run(self) -> list[Detection]:

        self.inspect_ssh()
        self.inspect_privilege_events()

        return self.detections

    def report(self) -> dict[str, Any]:

        severity_counts = Counter(
            detection.severity.value
            for detection in self.detections
        )

        category_counts = Counter(
            event.category.value
            for event in self.events
        )

        return {
            "hostname": socket.gethostname(),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "events_processed": len(self.events),
            "event_categories": dict(category_counts),
            "total_detections": len(self.detections),
            "severity_distribution": dict(severity_counts),
            "detections": [
                {
                    **asdict(detection),
                    "timestamp": detection.timestamp.isoformat(),
                    "severity": detection.severity.value,
                }
                for detection in self.detections
            ],
        }


# ---------------------------------------------------------
# Sample security dataset
# ---------------------------------------------------------

def create_sample_events() -> list[SecurityEvent]:

    now = datetime.now(timezone.utc)

    events = []

    for index in range(7):
        events.append(
            SecurityEvent(
                timestamp=now - timedelta(minutes=index),
                category=EventCategory.SSH,
                source="sshd",
                description="Failed SSH authentication",
                severity=Severity.HIGH,
                username="admin",
                source_ip="203.0.113.45",
                details={"result": "failed"},
            )
        )

    events.append(
        SecurityEvent(
            timestamp=now,
            category=EventCategory.PRIVILEGE,
            source="audit",
            description="Unexpected privilege transition",
            severity=Severity.CRITICAL,
            username="developer",
            details={
                "command": "chmod u+s /usr/local/bin/application",
                "original_uid": 1000,
                "effective_uid": 0,
            },
        )
    )

    return events


# ---------------------------------------------------------
# Reporting and persistence
# ---------------------------------------------------------

def save_report(
    report: dict[str, Any],
    destination: Path,
) -> None:

    destination = destination.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)

    temporary = destination.with_name(destination.name + ".tmp")

    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)

        os.replace(temporary, destination)

    except OSError:
        temporary.unlink(missing_ok=True)
        raise


def run_live(config: DetectionConfig) -> DetectionEngine:

    engine = DetectionEngine(config)

    processes = LinuxInventory.collect_processes()
    engine.inspect_processes(processes)

    persistence = LinuxInventory.collect_persistence_inventory()
    engine.inspect_persistence(persistence)

    auth_log = Path("/var/log/auth.log")

    if not auth_log.exists():
        auth_log = Path("/var/log/secure")

    if auth_log.exists():

        try:
            with auth_log.open(
                "r", encoding="utf-8", errors="replace"
            ) as handle:

                # Bound the amount of log data read into memory.
                for line in handle.readlines()[-10000:]:
                    event = parse_ssh_log_line(line)

                    if event:
                        engine.ingest(event)

        except PermissionError:
            logger.warning("Authentication log access denied")

    engine.run()
    return engine


# ---------------------------------------------------------
# Tests
# ---------------------------------------------------------

def run_tests() -> None:

    config = DetectionConfig()
    engine = DetectionEngine(config)

    assert validate_username("administrator")
    assert not validate_username("admin;rm")
    assert validate_ip("127.0.0.1")
    assert not validate_ip("999.999.999.999")

    processes = [
        {
            "pid": 1001,
            "name": "xmrig",
            "command": "/tmp/xmrig -o example.invalid",
            "executable": "/tmp/xmrig",
            "running_from_writable_directory": True,
            "deleted_executable": False,
        }
    ]

    engine.inspect_processes(processes)
    assert len(engine.detections) >= 2

    for event in create_sample_events():
        engine.ingest(event)

    engine.run()

    assert any(
        detection.rule_id == "LINUX-SSH-001"
        for detection in engine.detections
    )

    assert any(
        detection.rule_id == "LINUX-PRIV-001"
        for detection in engine.detections
    )

    persistence = PersistenceDetector(config)

    result = persistence.inspect({
        "path": "/etc/cron.d/security-monitor",
        "modified": True,
        "unexpected_owner": True,
    })

    assert len(result) == 1
    assert result[0].severity == Severity.HIGH

    try:
        validate_event(
            SecurityEvent(
                timestamp=datetime.now(),
                category=EventCategory.SSH,
                source="test",
                description="Invalid timestamp",
                severity=Severity.LOW,
            )
        )
        raise AssertionError("Naive timestamps should be rejected")
    except ValidationError:
        pass

    print("All security detection tests passed.")


# ---------------------------------------------------------
# Main execution
# ---------------------------------------------------------

def main() -> None:

    parser = argparse.ArgumentParser(
        description="Linux Security Detection and Monitoring"
    )

    parser.add_argument(
        "--mode",
        choices=("demo", "live", "test"),
        default="demo",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("linux_security_report.json"),
    )

    args = parser.parse_args()

    config = DetectionConfig()

    if args.mode == "test":
        run_tests()
        return

    engine = DetectionEngine(config)

    if args.mode == "demo":

        sample_processes = [
            {
                "pid": 4100,
                "name": "xmrig",
                "command": "/tmp/xmrig --config config.json",
                "executable": "/tmp/xmrig",
                "running_from_writable_directory": True,
                "deleted_executable": False,
            },
            {
                "pid": 4200,
                "name": "sshd",
                "command": "/usr/sbin/sshd -D",
                "executable": "/usr/sbin/sshd",
                "running_from_writable_directory": False,
                "deleted_executable": False,
            },
        ]

        engine.inspect_processes(sample_processes)

        for event in create_sample_events():
            engine.ingest(event)

        engine.inspect_persistence([
            {
                "path": "/etc/cron.d/unknown-job",
                "modified": True,
                "unexpected_owner": True,
                "owner": 1000,
            }
        ])

        engine.run()

    else:
        if sys.platform != "linux":
            raise RuntimeError("Live mode is Linux-specific")

        if os.geteuid() != 0:
            logger.warning(
                "Running without root privileges may limit visibility"
            )

        engine = run_live(config)

    report = engine.report()

    save_report(report, args.output)

    print(json.dumps(report, indent=2))
    print(f"\nReport saved to: {args.output}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValidationError) as error:
        logger.error("Execution failed: %s", error)
        sys.exit(1)
