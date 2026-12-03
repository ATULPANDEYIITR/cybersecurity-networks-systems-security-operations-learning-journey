#!/usr/bin/env python3
"""
Windows Detection and Security Monitoring
Detects suspicious processes, encoded PowerShell commands,
and common Windows persistence indicators.

Python 3.10+
Standard library only.
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import logging
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


APP_NAME = "WindowsDetection"
VERSION = "1.0.0"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
logger = logging.getLogger(APP_NAME)


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DetectionType(str, Enum):
    SUSPICIOUS_PROCESS = "SUSPICIOUS_PROCESS"
    ENCODED_POWERSHELL = "ENCODED_POWERSHELL"
    SUSPICIOUS_ARGUMENT = "SUSPICIOUS_ARGUMENT"
    PERSISTENCE = "PERSISTENCE"
    UNUSUAL_EXECUTION = "UNUSUAL_EXECUTION"


@dataclass
class ProcessRecord:
    pid: int
    name: str
    executable: str
    command_line: str
    parent_name: str = ""
    username: str = ""

    def validate(self) -> None:
        if self.pid <= 0:
            raise ValueError("Process ID must be positive.")
        if not self.name.strip():
            raise ValueError("Process name cannot be empty.")
        if len(self.command_line) > 32768:
            raise ValueError("Command line exceeds the supported limit.")


@dataclass
class PersistenceRecord:
    category: str
    name: str
    location: str
    command: str = ""
    writable_by_user: bool = False

    def validate(self) -> None:
        if not self.category or not self.name or not self.location:
            raise ValueError("Persistence fields cannot be empty.")
        if len(self.command) > 32768:
            raise ValueError("Persistence command is too long.")


@dataclass
class Detection:
    detection_type: DetectionType
    severity: Severity
    description: str
    evidence: str
    pid: int | None = None
    indicators: list[str] = field(default_factory=list)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass
class DetectionReport:
    generated_at: str
    host: str
    total_processes: int
    total_persistence_records: int
    detections: list[dict[str, Any]]
    statistics: dict[str, int]


class PowerShellAnalyzer:
    """Identifies suspicious PowerShell command-line characteristics."""

    ENCODED_FLAGS = {
        "-enc", "-encodedcommand", "-e", "-ec"
    }

    SUSPICIOUS_ARGUMENTS = {
        "-windowstyle hidden",
        "-w hidden",
        "-executionpolicy bypass",
        "-ep bypass",
        "-noprofile",
        "-noninteractive",
    }

    SUSPICIOUS_TOKENS = {
        "downloadstring",
        "invoke-expression",
        "iex",
        "frombase64string",
        "start-bitstransfer",
        "invoke-webrequest",
        "invoke-restmethod",
        "add-mppreference",
        "amsiutils",
        "virtualalloc",
        "reflection.assembly",
    }

    @staticmethod
    def decode_command(command: str) -> str | None:
        """Decode a PowerShell encoded command without executing it."""
        tokens = command.split()

        for index, token in enumerate(tokens):
            if token.lower() in PowerShellAnalyzer.ENCODED_FLAGS:
                if index + 1 >= len(tokens):
                    return None

                encoded = tokens[index + 1].strip('"\'')
                if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", encoded):
                    return None

                try:
                    encoded = encoded.replace("-", "+").replace("_", "/")
                    encoded += "=" * (-len(encoded) % 4)
                    raw = base64.b64decode(
                        encoded,
                        validate=True
                    )
                    # Windows PowerShell commonly uses UTF-16LE.
                    if len(raw) % 2 == 0:
                        return raw.decode("utf-16le")
                    return raw.decode("utf-8", errors="replace")
                except (ValueError, UnicodeDecodeError):
                    return None

        return None

    @classmethod
    def analyze(cls, process: ProcessRecord) -> list[Detection]:
        results = []
        command = process.command_line.lower()

        is_powershell = (
            "powershell" in process.name.lower()
            or "pwsh" in process.name.lower()
            or "powershell" in process.executable.lower()
        )

        if not is_powershell:
            return results

        indicators = []

        for flag in cls.ENCODED_FLAGS:
            if re.search(
                rf"(?:^|\s){re.escape(flag)}(?:\s|$)",
                command
            ):
                indicators.append(f"Encoded command flag: {flag}")

        if indicators:
            decoded = cls.decode_command(process.command_line)
            if decoded:
                indicators.append("Encoded content successfully decoded")
                for token in cls.SUSPICIOUS_TOKENS:
                    if token in decoded.lower():
                        indicators.append(
                            f"Suspicious decoded token: {token}"
                        )

            results.append(
                Detection(
                    DetectionType.ENCODED_POWERSHELL,
                    Severity.HIGH if decoded else Severity.MEDIUM,
                    "PowerShell encoded command detected.",
                    process.command_line[:1000],
                    process.pid,
                    indicators
                )
            )

        argument_indicators = [
            item for item in cls.SUSPICIOUS_ARGUMENTS
            if item in command
        ]

        if argument_indicators:
            results.append(
                Detection(
                    DetectionType.SUSPICIOUS_ARGUMENT,
                    Severity.MEDIUM,
                    "PowerShell uses suspicious execution arguments.",
                    process.command_line[:1000],
                    process.pid,
                    argument_indicators
                )
            )

        suspicious_tokens = [
            token for token in cls.SUSPICIOUS_TOKENS
            if token in command
        ]

        if suspicious_tokens:
            results.append(
                Detection(
                    DetectionType.SUSPICIOUS_PROCESS,
                    Severity.HIGH,
                    "PowerShell command contains suspicious indicators.",
                    process.command_line[:1000],
                    process.pid,
                    suspicious_tokens
                )
            )

        return results


class ProcessAnalyzer:
    """Evaluates process identity, paths, and parent-child relationships."""

    SUSPICIOUS_NAMES = {
        "mimikatz.exe",
        "psexec.exe",
        "procdump.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
    }

    HIGH_RISK_PARENTS = {
        "winword.exe",
        "excel.exe",
        "outlook.exe",
        "powerpnt.exe",
    }

    USER_WRITABLE_PATHS = (
        "\\appdata\\local\\temp\\",
        "\\appdata\\roaming\\",
        "\\users\\public\\",
        "\\downloads\\",
    )

    @classmethod
    def analyze(cls, process: ProcessRecord) -> list[Detection]:
        results = []
        name = process.name.lower()
        path = process.executable.lower()
        parent = process.parent_name.lower()

        if name in cls.SUSPICIOUS_NAMES:
            results.append(
                Detection(
                    DetectionType.SUSPICIOUS_PROCESS,
                    Severity.MEDIUM,
                    "Process belongs to a monitored executable category.",
                    process.executable,
                    process.pid,
                    [f"Monitored executable: {name}"]
                )
            )

        if any(location in path for location in cls.USER_WRITABLE_PATHS):
            results.append(
                Detection(
                    DetectionType.UNUSUAL_EXECUTION,
                    Severity.HIGH,
                    "Executable is running from a user-writable location.",
                    process.executable,
                    process.pid,
                    ["User-writable execution path"]
                )
            )

        if parent in cls.HIGH_RISK_PARENTS:
            results.append(
                Detection(
                    DetectionType.UNUSUAL_EXECUTION,
                    Severity.HIGH,
                    "Office application is the parent of this process.",
                    f"{parent} -> {name}",
                    process.pid,
                    ["Office-to-child process relationship"]
                )
            )

        return results


class PersistenceAnalyzer:
    """Examines startup and scheduled execution records."""

    RISKY_CATEGORIES = {
        "run_key",
        "runonce_key",
        "scheduled_task",
        "startup_folder",
        "service",
        "wmi_subscription",
        "winlogon",
        "appinit_dll",
    }

    @classmethod
    def analyze(
        cls,
        records: list[PersistenceRecord]
    ) -> list[Detection]:
        results = []

        for record in records:
            record.validate()
            category = record.category.lower()
            indicators = []

            if category in cls.RISKY_CATEGORIES:
                indicators.append(f"Persistence mechanism: {category}")

            command = record.command.lower()

            if any(
                location in command
                for location in ProcessAnalyzer.USER_WRITABLE_PATHS
            ):
                indicators.append("Persistence command uses writable path")

            if record.writable_by_user:
                indicators.append("Location is user-writable")

            if any(
                token in command
                for token in PowerShellAnalyzer.SUSPICIOUS_TOKENS
            ):
                indicators.append("Suspicious command content")

            if indicators:
                severity = (
                    Severity.HIGH
                    if record.writable_by_user
                    or "Suspicious command content" in indicators
                    else Severity.MEDIUM
                )

                results.append(
                    Detection(
                        DetectionType.PERSISTENCE,
                        severity,
                        "Potential persistence configuration requires review.",
                        f"{record.name}: {record.location}",
                        indicators=indicators
                    )
                )

        return results


class WindowsCollector:
    """Collects read-only process information on Windows."""

    @staticmethod
    def collect_processes() -> list[ProcessRecord]:
        if os.name != "nt":
            raise OSError("Live collection requires Windows.")

        script = (
            "Get-CimInstance Win32_Process | "
            "Select-Object ProcessId,Name,ExecutablePath,"
            "CommandLine,ParentProcessId | "
            "ConvertTo-Json -Depth 3 -Compress"
        )

        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False
        )

        if completed.returncode != 0:
            raise RuntimeError(
                f"Process collection failed: {completed.stderr[:1000]}"
            )

        data = json.loads(completed.stdout or "[]")

        if isinstance(data, dict):
            data = [data]

        parent_names = {
            int(item.get("ProcessId") or 0):
            str(item.get("Name") or "")
            for item in data
        }

        processes = []

        for item in data:
            parent_pid = int(item.get("ParentProcessId") or 0)
            processes.append(
                ProcessRecord(
                    pid=int(item.get("ProcessId") or 0),
                    name=str(item.get("Name") or ""),
                    executable=str(item.get("ExecutablePath") or ""),
                    command_line=str(item.get("CommandLine") or ""),
                    parent_name=parent_names.get(parent_pid, "")
                )
            )

        return processes

    @staticmethod
    def collect_startup_records() -> list[PersistenceRecord]:
        if os.name != "nt":
            raise OSError("Live collection requires Windows.")

        script = r"""
$locations = @(
    @{Name='HKCU Run'; Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Category='run_key'},
    @{Name='HKCU RunOnce'; Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Category='runonce_key'},
    @{Name='HKLM Run'; Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Category='run_key'},
    @{Name='HKLM RunOnce'; Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Category='runonce_key'}
)
$results = @()
foreach ($entry in $locations) {
    if (Test-Path -LiteralPath $entry.Path) {
        $properties = Get-ItemProperty -LiteralPath $entry.Path
        foreach ($property in $properties.PSObject.Properties) {
            if ($property.Name -notlike 'PS*') {
                $results += [PSCustomObject]@{
                    Category = $entry.Category
                    Name = $property.Name
                    Location = $entry.Path
                    Command = [string]$property.Value
                    WritableByUser = $false
                }
            }
        }
    }
}
ConvertTo-Json -InputObject $results -Depth 3 -Compress
"""

        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False
        )

        if completed.returncode != 0:
            raise RuntimeError(
                f"Startup collection failed: {completed.stderr[:1000]}"
            )

        data = json.loads(completed.stdout or "[]")
        if isinstance(data, dict):
            data = [data]

        return [
            PersistenceRecord(
                category=item["Category"],
                name=item["Name"],
                location=item["Location"],
                command=item["Command"],
                writable_by_user=bool(item["WritableByUser"])
            )
            for item in data
        ]


class DetectionEngine:
    def __init__(self) -> None:
        self.detections: list[Detection] = []

    def analyze(
        self,
        processes: list[ProcessRecord],
        persistence: list[PersistenceRecord]
    ) -> DetectionReport:
        self.detections.clear()

        seen_pids = set()

        for process in processes:
            process.validate()

            if process.pid in seen_pids:
                logger.warning("Duplicate PID ignored: %s", process.pid)
                continue

            seen_pids.add(process.pid)

            self.detections.extend(
                ProcessAnalyzer.analyze(process)
            )
            self.detections.extend(
                PowerShellAnalyzer.analyze(process)
            )

        self.detections.extend(
            PersistenceAnalyzer.analyze(persistence)
        )

        statistics = dict(
            Counter(
                detection.severity.value
                for detection in self.detections
            )
        )

        return DetectionReport(
            generated_at=datetime.now(timezone.utc).isoformat(),
            host=os.environ.get("COMPUTERNAME", "Unknown"),
            total_processes=len(seen_pids),
            total_persistence_records=len(persistence),
            detections=[
                asdict(item) for item in self.detections
            ],
            statistics=statistics
        )


def load_snapshot(path: Path) -> tuple[
    list[ProcessRecord],
    list[PersistenceRecord]
]:
    if path.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("Input snapshot exceeds 10 MB.")

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    processes = [
        ProcessRecord(**item)
        for item in data.get("processes", [])
    ]

    persistence = [
        PersistenceRecord(**item)
        for item in data.get("persistence", [])
    ]

    return processes, persistence


def save_report(report: DetectionReport, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)

    temporary = output.with_suffix(output.suffix + ".tmp")

    with temporary.open("w", encoding="utf-8") as file:
        json.dump(asdict(report), file, indent=2)
        file.flush()
        os.fsync(file.fileno())

    temporary.replace(output)


def export_csv(report: DetectionReport, output: Path) -> None:
    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "timestamp",
                "detection_type",
                "severity",
                "description",
                "evidence",
                "pid",
                "indicators",
            ]
        )
        writer.writeheader()

        for item in report.detections:
            row = dict(item)
            row["indicators"] = "; ".join(row["indicators"])
            row["detection_type"] = row["detection_type"].value
            row["severity"] = row["severity"].value
            writer.writerow(row)


def create_sample_data() -> tuple[
    list[ProcessRecord],
    list[PersistenceRecord]
]:
    encoded = base64.b64encode(
        "Invoke-Expression".encode("utf-16le")
    ).decode("ascii")

    processes = [
        ProcessRecord(
            1200,
            "explorer.exe",
            r"C:\Windows\explorer.exe",
            "explorer.exe",
            "winlogon.exe",
            "SYSTEM"
        ),
        ProcessRecord(
            1300,
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            f"powershell.exe -NoProfile -EncodedCommand {encoded}",
            "winword.exe",
            "user"
        ),
        ProcessRecord(
            1400,
            "unknown.exe",
            r"C:\Users\Public\unknown.exe",
            "unknown.exe --background",
            "explorer.exe",
            "user"
        ),
        ProcessRecord(
            1500,
            "notepad.exe",
            r"C:\Windows\System32\notepad.exe",
            "notepad.exe",
            "explorer.exe",
            "user"
        )
    ]

    persistence = [
        PersistenceRecord(
            "run_key",
            "Updater",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            r"C:\Users\Public\updater.exe",
            True
        ),
        PersistenceRecord(
            "scheduled_task",
            "DailyMaintenance",
            r"\Microsoft\Windows\DailyMaintenance",
            "maintenance.exe",
            False
        )
    ]

    return processes, persistence


def run_self_tests() -> None:
    assert PowerShellAnalyzer.decode_command(
        "-EncodedCommand " + base64.b64encode(
            "Write-Output test".encode("utf-16le")
        ).decode()
    ) == "Write-Output test"

    assert PowerShellAnalyzer.decode_command(
        "-EncodedCommand invalid@@"
    ) is None

    test_process = ProcessRecord(
        10,
        "powershell.exe",
        "powershell.exe",
        "powershell.exe -ExecutionPolicy Bypass"
    )

    assert len(PowerShellAnalyzer.analyze(test_process)) == 1

    try:
        ProcessRecord(0, "test.exe", "", "").validate()
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid PID was accepted.")

    logger.info("All self-tests passed.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Windows detection and monitoring."
    )

    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("detection_report.json"))
    parser.add_argument("--csv", type=Path)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--sample", action="store_true")
    parser.add_argument("--test", action="store_true")

    args = parser.parse_args()

    try:
        if args.test:
            run_self_tests()
            return 0

        if args.sample:
            processes, persistence = create_sample_data()
        elif args.input:
            processes, persistence = load_snapshot(args.input)
        elif args.live:
            processes = WindowsCollector.collect_processes()
            persistence = WindowsCollector.collect_startup_records()
        else:
            parser.error("Specify --sample, --input, or --live.")

        engine = DetectionEngine()
        report = engine.analyze(processes, persistence)

        save_report(report, args.output)

        if args.csv:
            export_csv(report, args.csv)

        print(json.dumps(asdict(report), indent=2))
        logger.info("Report saved to %s", args.output)
        return 0

    except (
        OSError,
        ValueError,
        RuntimeError,
        json.JSONDecodeError,
        subprocess.SubprocessError
    ) as error:
        logger.error("Detection failed: %s", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
