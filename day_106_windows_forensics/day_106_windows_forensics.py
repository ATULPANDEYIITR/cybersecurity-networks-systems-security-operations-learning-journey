#!/usr/bin/env python3
"""
Windows Forensics Artifact Analyzer
Analyzes exported Prefetch, Amcache, Shimcache, Windows Event Log,
and Registry artifacts.

Input: CSV file containing normalized forensic records.
Output: JSON forensic analysis report.

Read-only analysis. Does not modify evidence or collect artifacts.
"""

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


ARTIFACTS = {
    "prefetch",
    "amcache",
    "shimcache",
    "eventlog",
    "registry",
}

PROCESS_CREATION_EVENTS = {"1", "4688"}
EXECUTION_ARTIFACTS = {"prefetch"}
INVENTORY_ARTIFACTS = {"amcache", "shimcache"}

REQUIRED_COLUMNS = {
    "timestamp", "artifact", "path", "sha256", "event_id", "details"
}


def normalize_path(path):
    """Normalize Windows paths for correlation."""
    return path.strip().replace("/", "\\").casefold()


def validate_timestamp(value):
    try:
        datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return True
    except (ValueError, TypeError):
        return False


def validate_hash(value):
    return not value or bool(re.fullmatch(r"[a-fA-F0-9]{64}", value))


def classify_record(record):
    artifact = record["artifact"]
    event_id = record["event_id"]
    details = record["details"].casefold()

    if artifact == "prefetch":
        return "execution_evidence", "Prefetch execution-related artifact"

    if artifact == "eventlog" and event_id in PROCESS_CREATION_EVENTS:
        return "execution_evidence", "Process creation event"

    if artifact == "amcache":
        return "inventory_evidence", "Application inventory evidence"

    if artifact == "shimcache":
        return "compatibility_evidence", (
            "Application compatibility evidence; not proof of execution"
        )

    if artifact == "registry":
        persistence_terms = (
            "currentversion\\run",
            "currentversion\\runonce",
            "services\\",
            "winlogon",
            "image file execution options",
        )

        if any(term in details for term in persistence_terms):
            return "persistence_indicator", "Potential persistence registry entry"

        return "registry_evidence", "Registry artifact"

    return "informational", "Unclassified evidence"


def load_records(csv_path):
    records = []

    with open(csv_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
            raise ValueError(
                "CSV must contain: " + ", ".join(sorted(REQUIRED_COLUMNS))
            )

        for line_number, row in enumerate(reader, start=2):
            artifact = (row.get("artifact") or "").strip().casefold()
            timestamp = (row.get("timestamp") or "").strip()
            path = (row.get("path") or "").strip()
            sha256 = (row.get("sha256") or "").strip().lower()
            event_id = (row.get("event_id") or "").strip()
            details = (row.get("details") or "").strip()

            if artifact not in ARTIFACTS:
                raise ValueError(f"Invalid artifact at line {line_number}")

            if not timestamp or not validate_timestamp(timestamp):
                raise ValueError(f"Invalid timestamp at line {line_number}")

            if not path:
                raise ValueError(f"Missing path at line {line_number}")

            if not validate_hash(sha256):
                raise ValueError(f"Invalid SHA-256 at line {line_number}")

            if event_id and not event_id.isdigit():
                raise ValueError(f"Invalid event ID at line {line_number}")

            records.append({
                "timestamp": timestamp,
                "artifact": artifact,
                "path": path,
                "normalized_path": normalize_path(path),
                "sha256": sha256,
                "event_id": event_id,
                "details": details,
            })

    return records


def analyze(records):
    groups = defaultdict(list)
    analyzed_records = []

    for record in records:
        classification, explanation = classify_record(record)

        item = {
            **record,
            "classification": classification,
            "explanation": explanation,
        }

        analyzed_records.append(item)
        groups[record["normalized_path"]].append(item)

    findings = []

    for normalized_path, entries in groups.items():
        artifacts = sorted({e["artifact"] for e in entries})
        hashes = sorted({e["sha256"] for e in entries if e["sha256"]})

        execution_sources = sorted({
            e["artifact"]
            for e in entries
            if e["classification"] == "execution_evidence"
        })

        persistence = any(
            e["classification"] == "persistence_indicator"
            for e in entries
        )

        inventory_sources = sorted({
            e["artifact"]
            for e in entries
            if e["artifact"] in INVENTORY_ARTIFACTS
        })

        findings.append({
            "path": entries[0]["path"],
            "normalized_path": normalized_path,
            "artifact_count": len(entries),
            "artifacts": artifacts,
            "sha256_values": hashes,
            "execution_corroborated": bool(execution_sources),
            "execution_sources": execution_sources,
            "inventory_sources": inventory_sources,
            "persistence_indicator": persistence,
            "first_observed": min(e["timestamp"] for e in entries),
            "last_observed": max(e["timestamp"] for e in entries),
            "assessment": (
                "POTENTIAL_PERSISTENCE"
                if persistence
                else "EXECUTION_EVIDENCE"
                if execution_sources
                else "INVENTORY_OR_COMPATIBILITY_ONLY"
                if inventory_sources
                else "REVIEW_REQUIRED"
            ),
        })

    findings.sort(key=lambda item: item["normalized_path"])

    return {
        "report_type": "Windows Forensic Artifact Analysis",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "record_count": len(records),
        "unique_paths": len(findings),
        "artifact_summary": {
            artifact: sum(
                1 for record in records if record["artifact"] == artifact
            )
            for artifact in sorted(ARTIFACTS)
        },
        "records": analyzed_records,
        "findings": findings,
        "limitations": [
            "Prefetch is execution-related evidence, not definitive attribution.",
            "Amcache does not independently prove execution.",
            "Shimcache does not independently prove execution.",
            "Registry indicators require contextual validation.",
            "Missing artifacts do not establish that an event did not occur.",
            "Timestamps must be interpreted using their original time zones.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(
        description="Analyze normalized Windows forensic artifacts."
    )

    parser.add_argument("input", help="Input forensic CSV file")
    parser.add_argument(
        "-o", "--output",
        default="windows_forensics_report.json",
        help="Output JSON report"
    )

    args = parser.parse_args()

    try:
        input_path = Path(args.input).resolve(strict=True)

        if not input_path.is_file():
            raise ValueError("Input must be a regular file")

        records = load_records(input_path)
        report = analyze(records)

        output_path = Path(args.output).resolve()

        if output_path == input_path:
            raise ValueError("Output cannot overwrite the evidence CSV")

        output_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )

        print(json.dumps({
            "status": "success",
            "records": report["record_count"],
            "unique_paths": report["unique_paths"],
            "output": str(output_path),
        }, indent=2))

    except (OSError, ValueError, csv.Error) as error:
        print(f"Analysis failed: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
