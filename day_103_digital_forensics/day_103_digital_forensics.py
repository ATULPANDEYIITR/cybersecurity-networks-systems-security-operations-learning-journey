#!/usr/bin/env python3
"""
Digital Forensics Evidence Management System
Python 3

Features:
- Forensic evidence acquisition by creating verified copies.
- SHA-256 integrity verification.
- Evidence metadata management.
- Append-only chain-of-custody records.
- Tamper detection through hash chaining.
- Restricted handling of source files and evidence vault.
- Case and evidence identification.
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


class ForensicError(Exception):
    """Application-specific forensic evidence error."""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_identifier(value, field):
    if not value or len(value) > 128:
        raise ForensicError(f"Invalid {field}.")
    if any(ord(c) < 32 or c in "\r\n\t" for c in value):
        raise ForensicError(f"Invalid characters in {field}.")
    return value


def load_json(path, default):
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError) as exc:
        raise ForensicError(f"Cannot read {path}: {exc}") from exc


def atomic_write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=".forensic_", dir=path.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    except Exception:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def event_hash(event):
    canonical = {
        "sequence": event["sequence"],
        "timestamp": event["timestamp"],
        "action": event["action"],
        "actor": event["actor"],
        "details": event["details"],
        "previous_hash": event["previous_hash"],
    }
    encoded = json.dumps(
        canonical, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def append_event(vault, action, actor, details):
    ledger_path = vault / "custody.json"
    events = load_json(ledger_path, [])

    previous = events[-1]["event_hash"] if events else "0" * 64

    event = {
        "sequence": len(events) + 1,
        "timestamp": utc_now(),
        "action": action,
        "actor": actor,
        "details": details,
        "previous_hash": previous,
    }
    event["event_hash"] = event_hash(event)
    events.append(event)

    atomic_write_json(ledger_path, events)
    return event


def verify_custody(vault):
    events = load_json(vault / "custody.json", [])
    previous = "0" * 64

    for index, event in enumerate(events, start=1):
        if event.get("sequence") != index:
            raise ForensicError("Custody sequence mismatch.")

        if event.get("previous_hash") != previous:
            raise ForensicError("Custody chain linkage failure.")

        calculated = event_hash(event)
        if calculated != event.get("event_hash"):
            raise ForensicError("Custody event integrity failure.")

        previous = calculated

    return len(events)


def acquire(args):
    source = Path(args.source).resolve()
    vault = Path(args.vault).resolve()

    if not source.is_file() or source.is_symlink():
        raise ForensicError("Source must be an existing regular file.")

    if not source.stat().st_size >= 0:
        raise ForensicError("Invalid source file.")

    case_id = validate_identifier(args.case_id, "case ID")
    evidence_id = validate_identifier(args.evidence_id, "evidence ID")
    collector = validate_identifier(args.collector, "collector")

    vault.mkdir(parents=True, exist_ok=True)

    evidence_path = vault / f"{evidence_id}.evidence"
    manifest_path = vault / f"{evidence_id}.manifest.json"

    if evidence_path.exists() or manifest_path.exists():
        raise ForensicError("Evidence ID already exists.")

    source_hash = sha256_file(source)
    source_size = source.stat().st_size

    fd, temporary = tempfile.mkstemp(
        prefix=".acquisition_", dir=vault
    )
    os.close(fd)

    try:
        shutil.copyfile(source, temporary)

        copied_hash = sha256_file(Path(temporary))
        copied_size = os.path.getsize(temporary)

        if source_hash != copied_hash or source_size != copied_size:
            raise ForensicError("Acquisition verification failed.")

        os.chmod(temporary, 0o400)
        os.replace(temporary, evidence_path)

    except Exception:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise

    manifest = {
        "case_id": case_id,
        "evidence_id": evidence_id,
        "source_name": source.name,
        "evidence_file": evidence_path.name,
        "collector": collector,
        "acquisition_time": utc_now(),
        "file_size": source_size,
        "hash_algorithm": "SHA-256",
        "source_sha256": source_hash,
        "evidence_sha256": copied_hash,
        "acquisition_method": "Verified file-level copy",
        "limitations": (
            "This operation does not acquire physical disk sectors, "
            "unallocated space, deleted data, or volatile memory."
        ),
    }

    atomic_write_json(manifest_path, manifest)

    append_event(
        vault,
        "ACQUISITION",
        collector,
        {
            "case_id": case_id,
            "evidence_id": evidence_id,
            "sha256": copied_hash,
            "file_size": source_size,
        },
    )

    print(json.dumps(manifest, indent=2))


def transfer(args):
    vault = Path(args.vault).resolve()
    evidence_id = validate_identifier(args.evidence_id, "evidence ID")
    manifest_path = vault / f"{evidence_id}.manifest.json"

    manifest = load_json(manifest_path, None)
    if not manifest:
        raise ForensicError("Evidence manifest not found.")

    verify_custody(vault)

    actor = validate_identifier(args.actor, "actor")
    recipient = validate_identifier(args.recipient, "recipient")
    location = validate_identifier(args.location, "location")
    reason = validate_identifier(args.reason, "reason")

    append_event(
        vault,
        "TRANSFER",
        actor,
        {
            "case_id": manifest["case_id"],
            "evidence_id": evidence_id,
            "recipient": recipient,
            "location": location,
            "reason": reason,
        },
    )

    print("Custody transfer recorded successfully.")


def verify(args):
    vault = Path(args.vault).resolve()
    evidence_id = validate_identifier(args.evidence_id, "evidence ID")

    manifest = load_json(
        vault / f"{evidence_id}.manifest.json", None
    )
    if not manifest:
        raise ForensicError("Evidence manifest not found.")

    evidence_path = vault / manifest["evidence_file"]

    if not evidence_path.is_file() or evidence_path.is_symlink():
        raise ForensicError("Evidence file missing or invalid.")

    actual_hash = sha256_file(evidence_path)
    actual_size = evidence_path.stat().st_size

    custody_count = verify_custody(vault)

    hash_valid = actual_hash == manifest["evidence_sha256"]
    size_valid = actual_size == manifest["file_size"]

    result = {
        "evidence_id": evidence_id,
        "sha256_valid": hash_valid,
        "file_size_valid": size_valid,
        "custody_events": custody_count,
        "integrity_status": (
            "VERIFIED" if hash_valid and size_valid else "FAILED"
        ),
    }

    print(json.dumps(result, indent=2))

    if not hash_valid or not size_valid:
        raise ForensicError("Evidence integrity verification failed.")


def main():
    parser = argparse.ArgumentParser(
        description="Digital Forensics Evidence Management System"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    acquisition = subparsers.add_parser("acquire")
    acquisition.add_argument("--source", required=True)
    acquisition.add_argument("--vault", required=True)
    acquisition.add_argument("--case-id", required=True)
    acquisition.add_argument("--evidence-id", required=True)
    acquisition.add_argument("--collector", required=True)
    acquisition.set_defaults(function=acquire)

    transfer_parser = subparsers.add_parser("transfer")
    transfer_parser.add_argument("--vault", required=True)
    transfer_parser.add_argument("--evidence-id", required=True)
    transfer_parser.add_argument("--actor", required=True)
    transfer_parser.add_argument("--recipient", required=True)
    transfer_parser.add_argument("--location", required=True)
    transfer_parser.add_argument("--reason", required=True)
    transfer_parser.set_defaults(function=transfer)

    verification = subparsers.add_parser("verify")
    verification.add_argument("--vault", required=True)
    verification.add_argument("--evidence-id", required=True)
    verification.set_defaults(function=verify)

    args = parser.parse_args()

    try:
        args.function(args)
    except (ForensicError, OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
