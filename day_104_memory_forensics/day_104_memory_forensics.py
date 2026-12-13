#!/usr/bin/env python3
"""
Memory Forensics Analyzer
Python 3

Analyzes offline memory-forensics records covering:
- Processes and parent-child relationships
- Network connections
- Loaded DLLs and module signatures
- Process handles
- Memory regions and injected-code indicators

Input format: tab-separated records.

PROCESS  pid  ppid  name  path  signer
CONNECTION  pid  local  remote  state
DLL  pid  name  path  signer
HANDLE  pid  type  target
REGION  pid  address  size  protection  type

Example:
PROCESS	100	1	explorer.exe	C:\\Windows\\explorer.exe	Microsoft
DLL	100	test.dll	C:\\Temp\\test.dll	UNSIGNED
REGION	100	0x100000	4096	RWX	PRIVATE
"""

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, asdict
from pathlib import PureWindowsPath
from typing import Dict, List, Optional, Set


MAX_LINE_LENGTH = 16384
MAX_RECORDS = 100000
MAX_SIZE = 2**63 - 1

SUSPICIOUS_PATHS = (
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
)

EXECUTABLE_PERMISSIONS = {"RX", "RWX", "X", "WX"}
WRITABLE_EXECUTABLE = {"RWX", "WX"}
SUSPICIOUS_PROCESS_NAMES = {
    "mimikatz.exe",
    "procdump.exe",
    "nanodump.exe",
}


@dataclass
class Finding:
    severity: str
    category: str
    pid: int
    description: str
    evidence: str


class MemoryForensicsAnalyzer:
    def __init__(self):
        self.processes: Dict[int, dict] = {}
        self.connections: List[dict] = []
        self.dlls: List[dict] = []
        self.handles: List[dict] = []
        self.regions: List[dict] = []
        self.findings: List[Finding] = []

    @staticmethod
    def integer(value: str, field: str) -> int:
        try:
            number = int(value, 0)
            if number < 0 or number > MAX_SIZE:
                raise ValueError
            return number
        except (ValueError, TypeError):
            raise ValueError(f"Invalid {field}: {value}")

    @staticmethod
    def valid_text(value: str, field: str) -> str:
        value = value.strip()
        if not value or len(value) > 4096:
            raise ValueError(f"Invalid {field}")
        if any(ord(c) < 32 for c in value):
            raise ValueError(f"Control character in {field}")
        return value

    def load(self, stream):
        count = 0

        for line_number, raw in enumerate(stream, 1):
            if len(raw) > MAX_LINE_LENGTH:
                raise ValueError(f"Line {line_number}: record too long")

            line = raw.strip()

            if not line or line.startswith("#"):
                continue

            count += 1
            if count > MAX_RECORDS:
                raise ValueError("Maximum record count exceeded")

            fields = line.split("\t")
            record_type = fields[0].upper()

            try:
                if record_type == "PROCESS" and len(fields) == 6:
                    pid = self.integer(fields[1], "PID")
                    ppid = self.integer(fields[2], "PPID")

                    if pid == 0 or pid in self.processes:
                        raise ValueError("Invalid or duplicate PID")

                    self.processes[pid] = {
                        "pid": pid,
                        "ppid": ppid,
                        "name": self.valid_text(fields[3], "process name"),
                        "path": self.valid_text(fields[4], "process path"),
                        "signer": self.valid_text(fields[5], "process signer"),
                    }

                elif record_type == "CONNECTION" and len(fields) == 5:
                    pid = self.integer(fields[1], "PID")
                    local = self.valid_text(fields[2], "local address")
                    remote = self.valid_text(fields[3], "remote address")
                    state = self.valid_text(fields[4], "connection state")

                    self.connections.append({
                        "pid": pid,
                        "local": local,
                        "remote": remote,
                        "state": state.upper(),
                    })

                elif record_type == "DLL" and len(fields) == 5:
                    self.dlls.append({
                        "pid": self.integer(fields[1], "PID"),
                        "name": self.valid_text(fields[2], "DLL name"),
                        "path": self.valid_text(fields[3], "DLL path"),
                        "signer": self.valid_text(fields[4], "DLL signer"),
                    })

                elif record_type == "HANDLE" and len(fields) == 4:
                    self.handles.append({
                        "pid": self.integer(fields[1], "PID"),
                        "type": self.valid_text(fields[2], "handle type"),
                        "target": self.valid_text(fields[3], "handle target"),
                    })

                elif record_type == "REGION" and len(fields) == 6:
                    size = self.integer(fields[3], "region size")
                    if size == 0:
                        raise ValueError("Memory region size must be positive")

                    self.regions.append({
                        "pid": self.integer(fields[1], "PID"),
                        "address": self.valid_text(fields[2], "address"),
                        "size": size,
                        "protection": self.valid_text(
                            fields[4], "memory protection"
                        ).upper(),
                        "type": self.valid_text(fields[5], "region type").upper(),
                    })

                else:
                    raise ValueError("Unknown record type or incorrect field count")

            except ValueError as exc:
                raise ValueError(f"Line {line_number}: {exc}") from exc

        self.validate_references()

    def validate_references(self):
        for record in (
            self.connections + self.dlls + self.handles + self.regions
        ):
            if record["pid"] not in self.processes:
                raise ValueError(
                    f"Record references unknown PID {record['pid']}"
                )

    @staticmethod
    def suspicious_path(path: str) -> bool:
        normalized = "\\" + path.lower().replace("/", "\\")
        return any(marker in normalized for marker in SUSPICIOUS_PATHS)

    def add(self, severity, category, pid, description, evidence):
        self.findings.append(
            Finding(severity, category, pid, description, evidence)
        )

    def analyze(self):
        for pid, process in self.processes.items():
            if process["name"].lower() in SUSPICIOUS_PROCESS_NAMES:
                self.add(
                    "HIGH",
                    "PROCESS",
                    pid,
                    "Known memory-analysis or credential-dumping tool name",
                    process["name"],
                )

            if process["ppid"] != 0 and process["ppid"] not in self.processes:
                self.add(
                    "MEDIUM",
                    "PROCESS",
                    pid,
                    "Parent process is absent from the supplied snapshot",
                    f"PPID={process['ppid']}",
                )

        for dll in self.dlls:
            if dll["signer"].upper() in {"UNSIGNED", "UNKNOWN", "NONE"}:
                if self.suspicious_path(dll["path"]):
                    self.add(
                        "HIGH",
                        "DLL",
                        dll["pid"],
                        "Unsigned or unverified DLL loaded from a writable-style path",
                        f"{dll['name']} | {dll['path']} | {dll['signer']}",
                    )

        for region in self.regions:
            protection = region["protection"]
            region_type = region["type"]

            if protection in WRITABLE_EXECUTABLE:
                self.add(
                    "HIGH",
                    "INJECTED_CODE",
                    region["pid"],
                    "Memory region has simultaneous write and execute permissions",
                    (
                        f"Address={region['address']}; "
                        f"Size={region['size']}; "
                        f"Protection={protection}; Type={region_type}"
                    ),
                )

            elif (
                protection in EXECUTABLE_PERMISSIONS
                and region_type in {"PRIVATE", "MEM_PRIVATE"}
            ):
                self.add(
                    "MEDIUM",
                    "INJECTED_CODE",
                    region["pid"],
                    "Executable private memory region requires investigation",
                    (
                        f"Address={region['address']}; "
                        f"Size={region['size']}; "
                        f"Protection={protection}"
                    ),
                )

        for handle in self.handles:
            if handle["type"].lower() in {"process", "thread"}:
                match = re.fullmatch(r"PID:(\d+)", handle["target"], re.I)

                if match:
                    target_pid = int(match.group(1))

                    if target_pid != handle["pid"]:
                        self.add(
                            "INFO",
                            "HANDLE",
                            handle["pid"],
                            "Cross-process or cross-thread handle observed",
                            (
                                f"Type={handle['type']}; "
                                f"Target PID={target_pid}"
                            ),
                        )

        for connection in self.connections:
            remote = connection["remote"]

            try:
                address = remote.rsplit(":", 1)[0].strip("[]")
                ipaddress.ip_address(address)
            except ValueError:
                continue

            if connection["state"] in {"ESTABLISHED", "SYN_SENT"}:
                self.add(
                    "INFO",
                    "NETWORK",
                    connection["pid"],
                    "Active or pending network connection observed",
                    (
                        f"{connection['local']} -> {remote}; "
                        f"State={connection['state']}"
                    ),
                )

        severity_order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
        self.findings.sort(
            key=lambda item: (
                severity_order[item.severity],
                item.pid,
                item.category,
            )
        )

        return self.findings

    def report(self):
        return {
            "summary": {
                "processes": len(self.processes),
                "connections": len(self.connections),
                "dlls": len(self.dlls),
                "handles": len(self.handles),
                "memory_regions": len(self.regions),
                "findings": len(self.findings),
                "high": sum(f.severity == "HIGH" for f in self.findings),
                "medium": sum(f.severity == "MEDIUM" for f in self.findings),
                "info": sum(f.severity == "INFO" for f in self.findings),
            },
            "findings": [asdict(f) for f in self.findings],
        }


def main():
    parser = argparse.ArgumentParser(
        description="Analyze offline memory-forensics records."
    )
    parser.add_argument(
        "--input",
        help="Input TSV file. Reads standard input when omitted.",
    )
    parser.add_argument(
        "--output",
        help="Optional JSON report file.",
    )
    args = parser.parse_args()

    try:
        if args.input:
            with open(args.input, "r", encoding="utf-8") as stream:
                analyzer = MemoryForensicsAnalyzer()
                analyzer.load(stream)
        else:
            analyzer = MemoryForensicsAnalyzer()
            analyzer.load(sys.stdin)

        analyzer.analyze()
        output = json.dumps(analyzer.report(), indent=2)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as stream:
                stream.write(output + "\n")
        else:
            print(output)

    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
