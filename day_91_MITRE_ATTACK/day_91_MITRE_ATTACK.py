#!/usr/bin/env python3
"""
MITRE ATT&CK Mapping and Threat Intelligence Analysis Engine

Models:
- ATT&CK tactics, techniques and sub-techniques
- Adversary procedures
- Detection evidence
- Technique-to-event mapping
- Confidence and coverage assessment
- Threat intelligence correlation
- Mapping validation and reporting

Uses only the Python standard library.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
logger = logging.getLogger("attack_mapper")


class Tactic(str, Enum):
    RECONNAISSANCE = "TA0043"
    RESOURCE_DEVELOPMENT = "TA0042"
    INITIAL_ACCESS = "TA0001"
    EXECUTION = "TA0002"
    PERSISTENCE = "TA0003"
    PRIVILEGE_ESCALATION = "TA0004"
    DEFENSE_EVASION = "TA0005"
    CREDENTIAL_ACCESS = "TA0006"
    DISCOVERY = "TA0007"
    LATERAL_MOVEMENT = "TA0008"
    COLLECTION = "TA0009"
    COMMAND_AND_CONTROL = "TA0011"
    EXFILTRATION = "TA0010"
    IMPACT = "TA0040"


class MappingStatus(str, Enum):
    PROPOSED = "proposed"
    VALIDATED = "validated"
    REJECTED = "rejected"
    NEEDS_REVIEW = "needs_review"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    tactics: tuple[str, ...]
    description: str
    detection_guidance: str
    subtechniques: tuple[str, ...] = ()


@dataclass
class Evidence:
    evidence_id: str
    event_type: str
    description: str
    source: str
    timestamp: str
    severity: Severity
    indicators: list[str] = field(default_factory=list)

    def validate(self) -> None:
        if not self.evidence_id.strip():
            raise ValueError("Evidence ID cannot be empty")
        if not self.source.strip():
            raise ValueError("Evidence source is required")
        if not self.event_type.strip():
            raise ValueError("Event type is required")
        datetime.fromisoformat(self.timestamp.replace("Z", "+00:00"))


@dataclass
class AttackMapping:
    mapping_id: str
    evidence_id: str
    technique_id: str
    confidence: float
    rationale: str
    status: MappingStatus = MappingStatus.PROPOSED
    analyst: str = "security-analyst"
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def validate(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("Confidence must be between 0 and 1")
        if not self.rationale.strip():
            raise ValueError("Mapping rationale is required")


@dataclass
class Procedure:
    procedure_id: str
    technique_id: str
    description: str
    observed_behavior: str
    source_reference: str


class AttackCatalog:
    """A small illustrative catalog using established ATT&CK identifiers."""

    def __init__(self):
        self.techniques: dict[str, Technique] = {
            "T1059": Technique(
                "T1059",
                "Command and Scripting Interpreter",
                ("TA0002",),
                "Execution through command and scripting interpreters.",
                "Monitor command execution and interpreter activity.",
                ("T1059.001", "T1059.003", "T1059.004")
            ),
            "T1059.001": Technique(
                "T1059.001",
                "PowerShell",
                ("TA0002",),
                "Execution through PowerShell commands and scripts.",
                "Monitor PowerShell process creation, script content and logs."
            ),
            "T1059.003": Technique(
                "T1059.003",
                "Windows Command Shell",
                ("TA0002",),
                "Execution through the Windows command shell.",
                "Monitor cmd.exe execution and associated command arguments."
            ),
            "T1059.004": Technique(
                "T1059.004",
                "Unix Shell",
                ("TA0002",),
                "Execution through Unix shell commands.",
                "Monitor shell process execution and command history."
            ),
            "T1003": Technique(
                "T1003",
                "OS Credential Dumping",
                ("TA0006",),
                "Obtaining credentials from operating system stores.",
                "Monitor credential-access behavior.",
                ("T1003.001",)
            ),
            "T1003.001": Technique(
                "T1003.001",
                "LSASS Memory",
                ("TA0006",),
                "Accessing LSASS process memory to obtain credentials.",
                "Monitor suspicious access to LSASS memory."
            ),
            "T1021": Technique(
                "T1021",
                "Remote Services",
                ("TA0008",),
                "Using remote services to access other systems.",
                "Monitor remote authentication and session creation.",
                ("T1021.001", "T1021.002")
            ),
            "T1021.001": Technique(
                "T1021.001",
                "Remote Desktop Protocol",
                ("TA0008",),
                "Using RDP for remote system access.",
                "Monitor RDP authentication and network activity."
            ),
            "T1071": Technique(
                "T1071",
                "Application Layer Protocol",
                ("TA0011",),
                "Using application-layer protocols for command and control.",
                "Analyze network protocol patterns.",
                ("T1071.001",)
            ),
            "T1071.001": Technique(
                "T1071.001",
                "Web Protocols",
                ("TA0011",),
                "Using HTTP or HTTPS for command and control.",
                "Analyze suspicious HTTP and HTTPS traffic."
            ),
            "T1566": Technique(
                "T1566",
                "Phishing",
                ("TA0001",),
                "Using phishing messages to gain initial access.",
                "Inspect email messages, attachments and links.",
                ("T1566.001", "T1566.002")
            ),
            "T1566.001": Technique(
                "T1566.001",
                "Spearphishing Attachment",
                ("TA0001",),
                "Delivering a malicious attachment through phishing.",
                "Analyze suspicious email attachments."
            ),
            "T1566.002": Technique(
                "T1566.002",
                "Spearphishing Link",
                ("TA0001",),
                "Delivering a malicious link through phishing.",
                "Analyze email URLs and subsequent browser activity."
            ),
            "T1486": Technique(
                "T1486",
                "Data Encrypted for Impact",
                ("TA0040",),
                "Encrypting data to disrupt availability.",
                "Monitor unusual file modifications and encryption patterns."
            ),
            "T1041": Technique(
                "T1041",
                "Exfiltration Over C2 Channel",
                ("TA0010",),
                "Exfiltrating data over an existing command-and-control channel.",
                "Monitor outbound traffic and unusual data transfers."
            )
        }

    def get(self, technique_id: str) -> Technique:
        try:
            return self.techniques[technique_id]
        except KeyError:
            raise ValueError(f"Unknown ATT&CK technique: {technique_id}")

    def search(self, keyword: str) -> list[Technique]:
        keyword = keyword.lower()
        return [
            technique
            for technique in self.techniques.values()
            if keyword in technique.name.lower()
            or keyword in technique.description.lower()
        ]


class AttackMapper:
    def __init__(self, catalog: AttackCatalog):
        self.catalog = catalog
        self.evidence: dict[str, Evidence] = {}
        self.mappings: dict[str, AttackMapping] = {}
        self.procedures: dict[str, Procedure] = {}

    def add_evidence(self, evidence: Evidence) -> None:
        evidence.validate()
        if evidence.evidence_id in self.evidence:
            raise ValueError("Duplicate evidence ID")
        self.evidence[evidence.evidence_id] = evidence

    def map_evidence(self, mapping: AttackMapping) -> None:
        mapping.validate()
        if mapping.mapping_id in self.mappings:
            raise ValueError("Duplicate mapping ID")
        if mapping.evidence_id not in self.evidence:
            raise ValueError("Referenced evidence does not exist")

        self.catalog.get(mapping.technique_id)
        self.mappings[mapping.mapping_id] = mapping

    def validate_mapping(self, mapping_id: str) -> None:
        mapping = self.mappings[mapping_id]
        mapping.validate()
        mapping.status = MappingStatus.VALIDATED

    def add_procedure(self, procedure: Procedure) -> None:
        self.catalog.get(procedure.technique_id)
        if procedure.procedure_id in self.procedures:
            raise ValueError("Duplicate procedure ID")
        if not procedure.description.strip():
            raise ValueError("Procedure description is required")
        self.procedures[procedure.procedure_id] = procedure

    def coverage_report(self) -> dict:
        coverage = {}
        for mapping in self.mappings.values():
            technique = self.catalog.get(mapping.technique_id)
            for tactic in technique.tactics:
                coverage.setdefault(tactic, set()).add(
                    mapping.technique_id
                )

        return {
            tactic: {
                "technique_count": len(techniques),
                "techniques": sorted(techniques)
            }
            for tactic, techniques in sorted(coverage.items())
        }

    def technique_report(self) -> list[dict]:
        report = []
        for mapping in self.mappings.values():
            technique = self.catalog.get(mapping.technique_id)
            report.append({
                "mapping_id": mapping.mapping_id,
                "evidence_id": mapping.evidence_id,
                "technique_id": technique.technique_id,
                "technique_name": technique.name,
                "tactics": list(technique.tactics),
                "confidence": mapping.confidence,
                "status": mapping.status.value,
                "analyst": mapping.analyst
            })
        return report

    def export_json(self, filename: str) -> None:
        output = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "mappings": self.technique_report(),
            "coverage": self.coverage_report()
        }

        path = Path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(output, indent=2),
            encoding="utf-8"
        )


def classify_event(event: Evidence) -> list[tuple[str, float, str]]:
    """Rule-based candidate generation, not proof of adversary activity."""

    event_type = event.event_type.lower()
    indicators = {item.lower() for item in event.indicators}
    candidates = []

    if "powershell" in event_type or "powershell.exe" in indicators:
        candidates.append((
            "T1059.001",
            0.90,
            "PowerShell execution indicator observed."
        ))

    if "lsass" in event_type or "lsass.exe" in indicators:
        candidates.append((
            "T1003.001",
            0.85,
            "Potential LSASS memory access observed."
        ))

    if "rdp" in event_type:
        candidates.append((
            "T1021.001",
            0.85,
            "RDP activity observed."
        ))

    if "phishing_attachment" in event_type:
        candidates.append((
            "T1566.001",
            0.90,
            "Suspicious email attachment reported."
        ))

    if "https_beacon" in event_type:
        candidates.append((
            "T1071.001",
            0.75,
            "Possible web-protocol command-and-control behavior."
        ))

    if "mass_file_encryption" in event_type:
        candidates.append((
            "T1486",
            0.90,
            "Unusual mass file encryption observed."
        ))

    if "outbound_data_transfer" in event_type:
        candidates.append((
            "T1041",
            0.65,
            "Potential outbound data exfiltration."
        ))

    return candidates


def run_demo() -> AttackMapper:
    catalog = AttackCatalog()
    mapper = AttackMapper(catalog)

    events = [
        Evidence(
            "EV-001",
            "powershell_execution",
            "Unusual encoded PowerShell process execution",
            "EDR",
            "2026-11-30T08:00:00+00:00",
            Severity.HIGH,
            ["powershell.exe", "encoded_command"]
        ),
        Evidence(
            "EV-002",
            "lsass_access",
            "Unexpected access to LSASS process memory",
            "EDR",
            "2026-11-30T08:10:00+00:00",
            Severity.CRITICAL,
            ["lsass.exe", "process_access"]
        ),
        Evidence(
            "EV-003",
            "rdp_login",
            "Unusual remote desktop authentication",
            "Windows Security Log",
            "2026-11-30T08:20:00+00:00",
            Severity.MEDIUM,
            ["remote_login"]
        ),
        Evidence(
            "EV-004",
            "https_beacon",
            "Periodic outbound HTTPS communication",
            "Network IDS",
            "2026-11-30T08:30:00+00:00",
            Severity.HIGH,
            ["periodic_connection"]
        )
    ]

    for event in events:
        mapper.add_evidence(event)

        for index, (technique_id, confidence, rationale) in enumerate(
            classify_event(event), start=1
        ):
            mapping = AttackMapping(
                f"MAP-{event.evidence_id}-{index}",
                event.evidence_id,
                technique_id,
                confidence,
                rationale
            )
            mapper.map_evidence(mapping)

    for mapping in mapper.mappings.values():
        if mapping.confidence >= 0.85:
            mapper.validate_mapping(mapping.mapping_id)

    mapper.add_procedure(
        Procedure(
            "PROC-001",
            "T1059.001",
            "Suspicious PowerShell execution following initial access",
            "PowerShell launched with an encoded command",
            "Internal EDR investigation EV-001"
        )
    )

    print("\nMITRE ATT&CK MAPPING REPORT")
    print("=" * 65)

    for record in mapper.technique_report():
        print(
            f"{record['mapping_id']} | "
            f"{record['technique_id']} | "
            f"{record['technique_name']} | "
            f"{record['confidence']:.0%} | "
            f"{record['status']}"
        )

    print("\nTACTIC COVERAGE")
    for tactic, details in mapper.coverage_report().items():
        print(tactic, details)

    mapper.export_json("attack_output/report.json")
    logger.info("Report exported to attack_output/report.json")

    return mapper


if __name__ == "__main__":
    mapper = run_demo()

    assert len(mapper.evidence) == 4
    assert len(mapper.mappings) == 4
    assert mapper.catalog.get("T1059.001").tactics == ("TA0002",)

    print("\nValidation assertions passed.")
