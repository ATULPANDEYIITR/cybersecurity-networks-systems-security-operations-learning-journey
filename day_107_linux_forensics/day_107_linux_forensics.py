#!/usr/bin/env python3
"""
Linux Forensics Analyzer

Analyzes:
- Bash history
- Authentication logs
- Cron jobs
- SSH artifacts
- Filesystem metadata

Read-only forensic collection with SHA-256 integrity verification.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

SUSPICIOUS_PATTERNS = {
    "bash_history": [
        r"\bcurl\b.*\|\s*(?:sudo\s+)?(?:ba)?sh",
        r"\bwget\b.*\|\s*(?:sudo\s+)?(?:ba)?sh",
        r"\buseradd\b",
        r"\busermod\b",
        r"\bchmod\s+[0-7]*777\b",
        r"\biptables\b",
        r"\bnc\s+-[el]",
        r"\bbase64\s+-d\b",
        r"\brm\s+-rf\b",
        r"\bcrontab\b",
        r"\bssh-keygen\b",
        r"\bauthorized_keys\b",
        r"\bpython[23]?\s+-c\b",
    ],
    "authentication": [
        r"Failed password",
        r"Invalid user",
        r"authentication failure",
        r"Accepted password",
        r"Accepted publickey",
        r"session opened",
        r"session closed",
    ],
    "cron": [
        r"curl|wget",
        r"base64",
        r"/tmp/",
        r"/dev/shm/",
        r"\bnc\b",
        r"\bchmod\b",
        r"\bpython[23]?\b",
        r"\bperl\b",
        r"\bphp\b",
    ],
    "ssh": [
        r"ssh-rsa",
        r"ssh-ed25519",
        r"ssh-dss",
        r"command=",
        r"no-pty",
        r"permitopen=",
        r"from=",
    ],
}


def sha256_file(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def analyze_text(path, category):
    findings = []

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as file:
            for line_number, line in enumerate(file, 1):
                matched = [
                    pattern
                    for pattern in SUSPICIOUS_PATTERNS[category]
                    if re.search(pattern, line, re.IGNORECASE)
                ]

                if matched:
                    findings.append({
                        "line": line_number,
                        "content": line.rstrip()[:1000],
                        "matched_patterns": matched,
                    })

    except (OSError, PermissionError) as error:
        return {"error": str(error), "findings": []}

    return {"findings": findings}


def analyze_metadata(path):
    try:
        metadata = os.lstat(path)

        return {
            "path": str(path),
            "type": (
                "symlink" if stat.S_ISLNK(metadata.st_mode)
                else "directory" if stat.S_ISDIR(metadata.st_mode)
                else "regular_file" if stat.S_ISREG(metadata.st_mode)
                else "other"
            ),
            "permissions": oct(stat.S_IMODE(metadata.st_mode)),
            "uid": metadata.st_uid,
            "gid": metadata.st_gid,
            "size": metadata.st_size,
            "inode": metadata.st_ino,
            "links": metadata.st_nlink,
            "modified_utc": datetime.fromtimestamp(
                metadata.st_mtime, timezone.utc
            ).isoformat(),
            "changed_utc": datetime.fromtimestamp(
                metadata.st_ctime, timezone.utc
            ).isoformat(),
            "accessed_utc": datetime.fromtimestamp(
                metadata.st_atime, timezone.utc
            ).isoformat(),
            "sha256": (
                sha256_file(path)
                if stat.S_ISREG(metadata.st_mode)
                else None
            ),
        }

    except OSError as error:
        return {"path": str(path), "error": str(error)}


def analyze_ssh(path):
    result = analyze_text(path, "ssh")
    result["metadata"] = analyze_metadata(path)
    return result


def collect_filesystem(root, limit):
    results = []

    try:
        for current_root, directories, files in os.walk(
            root, followlinks=False
        ):
            directories[:] = [
                directory for directory in directories
                if not os.path.islink(os.path.join(current_root, directory))
            ]

            for name in directories + files:
                path = os.path.join(current_root, name)
                results.append(analyze_metadata(path))

                if len(results) >= limit:
                    return results

    except OSError as error:
        results.append({"error": str(error)})

    return results


def analyze(root, filesystem_limit):
    root = Path(root).resolve()

    if not root.is_dir():
        raise ValueError("Evidence root must be an accessible directory.")

    locations = {
        "bash_history": [
            root / "root/.bash_history",
            root / "home",
        ],
        "authentication": [
            root / "var/log/auth.log",
            root / "var/log/secure",
        ],
        "cron": [
            root / "etc/crontab",
            root / "etc/cron.d",
            root / "var/spool/cron",
            root / "var/spool/cron/crontabs",
        ],
        "ssh": [
            root / "root/.ssh/authorized_keys",
            root / "etc/ssh/sshd_config",
        ],
    }

    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "evidence_root": str(root),
        "read_only": True,
        "results": {},
    }

    for category, paths in locations.items():
        report["results"][category] = []

        for path in paths:
            if not path.exists() and not path.is_symlink():
                continue

            if path.is_dir():
                if category == "bash_history":
                    candidates = list(path.glob("*/.bash_history"))
                elif category == "cron":
                    candidates = list(path.iterdir())
                else:
                    candidates = []

                for candidate in candidates:
                    if candidate.is_file() and not candidate.is_symlink():
                        report["results"][category].append({
                            "path": str(candidate),
                            **analyze_text(candidate, category),
                            "metadata": analyze_metadata(candidate),
                        })

            elif path.is_file() and not path.is_symlink():
                if category == "ssh":
                    result = analyze_ssh(path)
                else:
                    result = analyze_text(path, category)
                    result["metadata"] = analyze_metadata(path)

                result["path"] = str(path)
                report["results"][category].append(result)

    report["results"]["filesystem"] = collect_filesystem(
        root, filesystem_limit
    )

    report["statistics"] = {
        category: sum(
            len(item.get("findings", []))
            for item in entries
        )
        for category, entries in report["results"].items()
        if isinstance(entries, list)
        and category != "filesystem"
    }

    return report


def main():
    parser = argparse.ArgumentParser(
        description="Read-only Linux forensic artifact analyzer."
    )
    parser.add_argument(
        "--root",
        default="/",
        help="Evidence root directory or mounted forensic image."
    )
    parser.add_argument(
        "--output",
        default="linux_forensics_report.json",
        help="Output JSON report."
    )
    parser.add_argument(
        "--filesystem-limit",
        type=int,
        default=10000
    )

    args = parser.parse_args()

    if args.filesystem_limit <= 0:
        parser.error("--filesystem-limit must be positive")

    try:
        report = analyze(args.root, args.filesystem_limit)

        output = Path(args.output)

        if output.exists() and output.is_symlink():
            raise ValueError("Output path cannot be a symbolic link.")

        with open(output, "x", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        print(f"Analysis completed: {output}")
        print(json.dumps(report["statistics"], indent=4))

    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
