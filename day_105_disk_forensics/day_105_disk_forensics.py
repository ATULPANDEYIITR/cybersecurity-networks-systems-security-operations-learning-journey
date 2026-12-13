#!/usr/bin/env python3
"""
Disk Forensics Evidence Analyzer
Python 3

Analyzes forensic evidence exported from authorized disk examinations.
Supports filesystem artifacts, timestamps, browser history, deleted-file
records, metadata validation, SHA-256 verification, and evidence reporting.

Input: CSV evidence manifest.
Output: JSON forensic report.
"""

import argparse
import csv
import hashlib
import json
import logging
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_FILE_SIZE = 100 * 1024 * 1024
MAX_ROWS = 1_000_000

FIELDS = [
    "artifact_type",
    "path",
    "source",
    "created_utc",
    "modified_utc",
    "accessed_utc",
    "size_bytes",
    "sha256",
    "url",
    "title",
    "deleted",
]

VALID_TYPES = {
    "filesystem",
    "browser_history",
    "deleted_file",
    "metadata",
}

HASH_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")


def parse_timestamp(value: str) -> str | None:
    if not value:
        return None

    try:
        normalized = value.strip().replace("Z", "+00:00")
        timestamp = datetime.fromisoformat(normalized)

        if timestamp.tzinfo is None:
            raise ValueError("Timezone information is required")

        return timestamp.astimezone(timezone.utc).isoformat()
    except ValueError:
        return None


def validate_hash(value: str) -> bool:
    return not value or bool(HASH_PATTERN.fullmatch(value))


def calculate_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()

    with file_path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)

    return digest.hexdigest()


def analyze_record(row: dict[str, str], root: Path) -> dict[str, Any]:
    artifact_type = row["artifact_type"].strip().lower()

    if artifact_type not in VALID_TYPES:
        raise ValueError(f"Unsupported artifact type: {artifact_type}")

    size_value = row["size_bytes"].strip()

    try:
        size = int(size_value) if size_value else None
    except ValueError:
        raise ValueError("Invalid size_bytes value")

    if size is not None and size < 0:
        raise ValueError("File size cannot be negative")

    supplied_hash = row["sha256"].strip().lower()

    if not validate_hash(supplied_hash):
        raise ValueError("Invalid SHA-256 hash")

    timestamps = {}

    for field in ("created_utc", "modified_utc", "accessed_utc"):
        value = row[field].strip()
        parsed = parse_timestamp(value)

        if value and parsed is None:
            raise ValueError(f"Invalid timestamp: {field}")

        timestamps[field] = parsed

    result = {
        "artifact_type": artifact_type,
        "path": row["path"].strip(),
        "source": row["source"].strip(),
        "created_utc": timestamps["created_utc"],
        "modified_utc": timestamps["modified_utc"],
        "accessed_utc": timestamps["accessed_utc"],
        "size_bytes": size,
        "sha256": supplied_hash or None,
        "url": row["url"].strip() or None,
        "title": row["title"].strip() or None,
        "deleted": row["deleted"].strip().lower() in {"true", "1", "yes"},
        "hash_verification": "not_requested",
    }

    # Hash verification applies only to existing files inside the evidence root.
    relative_path = result["path"]

    if supplied_hash and relative_path and artifact_type == "filesystem":
        candidate = (root / relative_path).resolve()

        if not candidate.is_relative_to(root.resolve()):
            raise ValueError("Path escapes the evidence directory")

        if candidate.is_file():
            actual_hash = calculate_sha256(candidate)
            result["hash_verification"] = (
                "match" if actual_hash == supplied_hash else "mismatch"
            )
        else:
            result["hash_verification"] = "file_unavailable"

    return result


def generate_report(csv_path: Path, root: Path) -> dict[str, Any]:
    records = []
    errors = []

    with csv_path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        if reader.fieldnames is None:
            raise ValueError("CSV header is missing")

        missing = set(FIELDS) - set(reader.fieldnames)

        if missing:
            raise ValueError(f"Missing CSV columns: {sorted(missing)}")

        for line_number, row in enumerate(reader, start=2):
            if line_number > MAX_ROWS + 1:
                raise ValueError("Maximum evidence record count exceeded")

            try:
                if any(row.get(field) is None for field in FIELDS):
                    raise ValueError("Incomplete CSV record")

                records.append(analyze_record(row, root))
            except (ValueError, OSError) as exc:
                errors.append({
                    "line": line_number,
                    "error": str(exc),
                })

    type_counts = Counter(record["artifact_type"] for record in records)

    hash_counts = Counter(
        record["hash_verification"] for record in records
    )

    deleted_count = sum(record["deleted"] for record in records)

    return {
        "report_version": "1.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "evidence_directory": str(root),
        "input_file": csv_path.name,
        "summary": {
            "total_records": len(records),
            "invalid_records": len(errors),
            "deleted_file_records": deleted_count,
            "artifact_types": dict(type_counts),
            "hash_verification": dict(hash_counts),
        },
        "evidence": records,
        "validation_errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only disk forensic evidence analyzer"
    )

    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", default="forensic_report.json", type=Path)

    args = parser.parse_args()

    try:
        root = args.root.resolve(strict=True)

        if not root.is_dir():
            raise ValueError("Evidence root must be a directory")

        manifest = args.manifest.resolve(strict=True)

        if not manifest.is_file():
            raise ValueError("Manifest must be a regular file")

        if manifest.stat().st_size > MAX_FILE_SIZE:
            raise ValueError("Manifest exceeds maximum permitted size")

        report = generate_report(manifest, root)

        output = args.output.resolve()

        if output == manifest:
            raise ValueError("Output cannot overwrite the input manifest")

        if output.is_relative_to(root):
            raise ValueError("Report output must be outside evidence directory")

        output.parent.mkdir(parents=True, exist_ok=True)

        temporary = output.with_suffix(output.suffix + ".tmp")

        try:
            temporary.write_text(
                json.dumps(report, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            temporary.replace(output)
        finally:
            if temporary.exists():
                temporary.unlink()

        print(json.dumps(report["summary"], indent=2))

        print(f"\nReport saved: {output}")

        return 0 if not report["validation_errors"] else 1

    except (OSError, ValueError, csv.Error) as exc:
        logging.error("Analysis failed: %s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
