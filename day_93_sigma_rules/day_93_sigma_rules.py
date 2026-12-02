#!/usr/bin/env python3
"""
Sigma Rules: Structure, Log Sources, Detection Logic, and Conversion

A self-contained Sigma detection-rule simulator demonstrating:
- Sigma rule structure and metadata
- Log source identification
- Log field normalization
- Selection definitions
- Condition evaluation
- Boolean operators and modifiers
- Detection testing
- False-positive handling
- Conversion to Splunk SPL and Elasticsearch DSL
- Rule validation and security controls
- File-based rule management
- Unit testing

Python 3.10+
No external dependencies.
"""

from __future__ import annotations

import json
import re
import sys
import unittest

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable


# ============================================================
# 1. DOMAIN TYPES
# ============================================================

class Severity(str, Enum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleStatus(str, Enum):
    EXPERIMENTAL = "experimental"
    TEST = "test"
    STABLE = "stable"
    DEPRECATED = "deprecated"


class LogCategory(str, Enum):
    PROCESS_CREATION = "process_creation"
    NETWORK_CONNECTION = "network_connection"
    FILE_ACCESS = "file_access"
    AUTHENTICATION = "authentication"
    DNS_QUERY = "dns_query"


@dataclass(frozen=True)
class LogSource:
    category: LogCategory
    product: str
    service: str | None = None

    def matches(self, event: dict[str, Any]) -> bool:
        return (
            event.get("category") == self.category.value
            and event.get("product") == self.product
            and (
                self.service is None
                or event.get("service") == self.service
            )
        )


@dataclass
class SigmaRule:
    title: str
    rule_id: str
    description: str
    logsource: LogSource
    detection: dict[str, Any]
    level: Severity
    status: RuleStatus = RuleStatus.TEST
    author: str = "Security Detection Engineering"
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    date: str = "2026-12-02"

    def validate(self) -> list[str]:
        errors = []

        if not self.title.strip():
            errors.append("Rule title cannot be empty.")

        if not re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{12}",
            self.rule_id
        ):
            errors.append("Invalid UUID rule identifier.")

        if not self.description.strip():
            errors.append("Description is required.")

        if not self.detection:
            errors.append("Detection definition is empty.")
            return errors

        if "condition" not in self.detection:
            errors.append("Detection condition is missing.")

        for name, selection in self.detection.items():
            if name == "condition":
                continue

            if not isinstance(selection, dict):
                errors.append(f"Selection '{name}' must be an object.")
                continue

            if not selection:
                errors.append(f"Selection '{name}' is empty.")

            for field_name, value in selection.items():
                if not field_name.strip():
                    errors.append("Detection field cannot be empty.")

                if isinstance(value, list) and not value:
                    errors.append(
                        f"Selection '{name}' has an empty value list."
                    )

        return errors


# ============================================================
# 2. LOG FIELD NORMALIZATION
# ============================================================

FIELD_ALIASES = {
    "Image": "process.executable",
    "CommandLine": "process.command_line",
    "ParentImage": "process.parent.executable",
    "User": "user.name",
    "DestinationIp": "destination.ip",
    "DestinationPort": "destination.port",
    "SourceIp": "source.ip",
    "TargetFilename": "file.path",
    "QueryName": "dns.question.name",
}


def normalize_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize common Windows-style fields into a shared schema."""

    normalized = {}

    for key, value in raw.items():
        normalized[FIELD_ALIASES.get(key, key)] = value

    return normalized


# ============================================================
# 3. MODIFIER PROCESSING
# ============================================================

def split_modifiers(field_name: str) -> tuple[str, list[str]]:
    parts = field_name.split("|")
    return parts[0], parts[1:]


def match_value(
    actual: Any,
    expected: Any,
    modifiers: list[str]
) -> bool:

    if actual is None:
        return False

    if isinstance(actual, list):
        return any(
            match_value(item, expected, modifiers)
            for item in actual
        )

    actual_text = str(actual)
    expected_values = (
        expected if isinstance(expected, list) else [expected]
    )

    for modifier in modifiers:

        if modifier == "contains":
            return any(
                str(value).casefold() in actual_text.casefold()
                for value in expected_values
            )

        if modifier == "startswith":
            return any(
                actual_text.casefold().startswith(str(value).casefold())
                for value in expected_values
            )

        if modifier == "endswith":
            return any(
                actual_text.casefold().endswith(str(value).casefold())
                for value in expected_values
            )

        if modifier == "re":
            try:
                return any(
                    re.search(
                        str(value),
                        actual_text,
                        re.IGNORECASE
                    ) is not None
                    for value in expected_values
                )
            except re.error as exc:
                raise ValueError(
                    f"Invalid regular expression: {exc}"
                ) from exc

        if modifier == "all":
            return all(
                match_value(actual, value, [])
                for value in expected_values
            )

        if modifier == "base64":
            raise NotImplementedError(
                "Base64 decoding is not enabled in this simulator."
            )

        if modifier not in {
            "contains", "startswith", "endswith", "re", "all"
        }:
            raise ValueError(f"Unsupported modifier: {modifier}")

    if isinstance(actual, bool):
        return any(
            str(value).casefold() == str(actual).casefold()
            for value in expected_values
        )

    return any(
        actual_text.casefold() == str(value).casefold()
        for value in expected_values
    )


# ============================================================
# 4. SELECTION EVALUATION
# ============================================================

def evaluate_selection(
    event: dict[str, Any],
    selection: dict[str, Any]
) -> bool:

    for raw_field, expected in selection.items():

        field_name, modifiers = split_modifiers(raw_field)
        actual = event.get(field_name)

        if not match_value(actual, expected, modifiers):
            return False

    return True


# ============================================================
# 5. CONDITION EVALUATION
# ============================================================

def evaluate_condition(
    condition: str,
    selection_results: dict[str, bool]
) -> bool:
    """
    Evaluate a deliberately restricted condition language.

    Supported:
    selection names
    and / or / not
    parentheses
    1 of selection_*
    all of selection_*
    """

    expression = condition.strip()

    if not expression:
        raise ValueError("Condition cannot be empty.")

    expression = re.sub(
        r"\b(1|all)\s+of\s+([A-Za-z0-9_*]+)",
        lambda match: (
            "(" + (
                " or ".join(
                    name for name in selection_results
                    if match.group(2) == "*"
                    or name.startswith(match.group(2)[:-1])
                )
                if match.group(1) == "1"
                else " and ".join(
                    name for name in selection_results
                    if match.group(2) == "*"
                    or name.startswith(match.group(2)[:-1])
                )
            ) + ")"
        ),
        expression,
        flags=re.IGNORECASE
    )

    expression = re.sub(
        r"\bAND\b", "and", expression, flags=re.IGNORECASE
    )
    expression = re.sub(
        r"\bOR\b", "or", expression, flags=re.IGNORECASE
    )
    expression = re.sub(
        r"\bNOT\b", "not", expression, flags=re.IGNORECASE
    )

    tokens = re.findall(
        r"[A-Za-z_][A-Za-z0-9_]*|[()]",
        expression
    )

    allowed = {"and", "or", "not"}
    translated = []

    for token in tokens:

        if token in {"(", ")"} or token in allowed:
            translated.append(token)

        elif token in selection_results:
            translated.append(
                str(selection_results[token])
            )

        else:
            raise ValueError(
                f"Unknown selection in condition: {token}"
            )

    safe_expression = " ".join(translated)

    # No attribute access, function calls, or arbitrary identifiers.
    if not re.fullmatch(
        r"[\s()TrueFalsandornot]+",
        safe_expression
    ):
        raise ValueError("Unsafe condition expression.")

    return bool(eval(
        safe_expression,
        {"__builtins__": {}},
        {}
    ))


# ============================================================
# 6. DETECTION ENGINE
# ============================================================

@dataclass
class DetectionResult:
    rule_id: str
    title: str
    matched: bool
    severity: str
    matched_selections: list[str]
    timestamp: str


class DetectionEngine:

    def evaluate(
        self,
        rule: SigmaRule,
        raw_event: dict[str, Any]
    ) -> DetectionResult:

        errors = rule.validate()

        if errors:
            raise ValueError("; ".join(errors))

        event = normalize_event(raw_event)

        if not rule.logsource.matches(event):
            return DetectionResult(
                rule.rule_id,
                rule.title,
                False,
                rule.level.value,
                [],
                datetime.now(timezone.utc).isoformat()
            )

        selections = {
            name: evaluate_selection(event, definition)
            for name, definition in rule.detection.items()
            if name != "condition"
        }

        matched_names = [
            name for name, result in selections.items()
            if result
        ]

        matched = evaluate_condition(
            rule.detection["condition"],
            selections
        )

        return DetectionResult(
            rule.rule_id,
            rule.title,
            matched,
            rule.level.value,
            matched_names,
            datetime.now(timezone.utc).isoformat()
        )


# ============================================================
# 7. CONVERSION CONCEPTS
# ============================================================

class SigmaConverter:

    @staticmethod
    def to_spl(rule: SigmaRule) -> str:
        """Convert a supported selection to Splunk SPL."""

        clauses = []

        for name, selection in rule.detection.items():
            if name == "condition":
                continue

            conditions = []

            for raw_field, expected in selection.items():

                field_name, modifiers = split_modifiers(raw_field)

                if modifiers:
                    raise NotImplementedError(
                        "SPL conversion supports exact matching only."
                    )

                values = (
                    expected if isinstance(expected, list)
                    else [expected]
                )

                if len(values) == 1:
                    conditions.append(
                        f'{field_name}="{values[0]}"'
                    )
                else:
                    alternatives = " OR ".join(
                        f'{field_name}="{value}"'
                        for value in values
                    )
                    conditions.append(f"({alternatives})")

            clauses.append(
                f"({ ' AND '.join(conditions) })"
            )

        query = " OR ".join(clauses)

        return (
            f'index=* category="{rule.logsource.category.value}" '
            f'| search {query}'
        )

    @staticmethod
    def to_elasticsearch(rule: SigmaRule) -> dict[str, Any]:
        """Convert exact selections into Elasticsearch bool queries."""

        should = []

        for name, selection in rule.detection.items():
            if name == "condition":
                continue

            filters = []

            for raw_field, expected in selection.items():

                field_name, modifiers = split_modifiers(raw_field)

                if modifiers:
                    raise NotImplementedError(
                        "Elasticsearch conversion supports exact matching only."
                    )

                if isinstance(expected, list):
                    filters.append({
                        "terms": {field_name: expected}
                    })
                else:
                    filters.append({
                        "term": {field_name: expected}
                    })

            should.append({
                "bool": {"filter": filters}
            })

        return {
            "query": {
                "bool": {
                    "filter": [
                        {
                            "term": {
                                "category": rule.logsource.category.value
                            }
                        },
                        {
                            "term": {
                                "product": rule.logsource.product
                            }
                        }
                    ],
                    "should": should,
                    "minimum_should_match": 1
                }
            }
        }


# ============================================================
# 8. RULE REPOSITORY
# ============================================================

class RuleRepository:

    def __init__(self):
        self.rules: dict[str, SigmaRule] = {}

    def add(self, rule: SigmaRule) -> None:

        errors = rule.validate()

        if errors:
            raise ValueError("; ".join(errors))

        if rule.rule_id in self.rules:
            raise ValueError("Duplicate Sigma rule identifier.")

        self.rules[rule.rule_id] = rule

    def get(self, rule_id: str) -> SigmaRule:
        try:
            return self.rules[rule_id]
        except KeyError as exc:
            raise LookupError("Sigma rule not found.") from exc

    def by_severity(
        self,
        severity: Severity
    ) -> list[SigmaRule]:

        return [
            rule for rule in self.rules.values()
            if rule.level == severity
        ]

    def export_json(self, path: Path) -> None:

        records = []

        for rule in self.rules.values():
            record = {
                "title": rule.title,
                "id": rule.rule_id,
                "description": rule.description,
                "author": rule.author,
                "status": rule.status.value,
                "level": rule.level.value,
                "logsource": {
                    "category": rule.logsource.category.value,
                    "product": rule.logsource.product,
                    "service": rule.logsource.service
                },
                "detection": rule.detection,
                "tags": rule.tags,
                "falsepositives": rule.falsepositives,
                "references": rule.references
            }
            records.append(record)

        path.write_text(
            json.dumps(records, indent=2),
            encoding="utf-8"
        )


# ============================================================
# 9. REALISTIC SIGMA RULE
# ============================================================

SUSPICIOUS_PROCESS_RULE = SigmaRule(
    title="Suspicious PowerShell Download Activity",
    rule_id="a1b2c3d4-e5f6-4789-8123-abcdef123456",
    description=(
        "Detects PowerShell processes containing suspicious "
        "download-related command patterns."
    ),
    logsource=LogSource(
        category=LogCategory.PROCESS_CREATION,
        product="windows"
    ),
    detection={
        "selection_process": {
            "process.executable|endswith": "powershell.exe"
        },
        "selection_download": {
            "process.command_line|contains": [
                "DownloadString",
                "Invoke-WebRequest"
            ]
        },
        "condition": (
            "selection_process and selection_download"
        )
    },
    level=Severity.HIGH,
    status=RuleStatus.STABLE,
    tags=[
        "attack.execution",
        "attack.t1059.001"
    ],
    falsepositives=[
        "Authorized administrative download scripts."
    ]
)


# ============================================================
# 10. TEST CASES
# ============================================================

class SigmaTests(unittest.TestCase):

    def setUp(self):
        self.engine = DetectionEngine()

    def test_positive_detection(self):

        event = {
            "category": "process_creation",
            "product": "windows",
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": (
                "powershell.exe Invoke-WebRequest "
                "https://example.invalid/payload"
            )
        }

        result = self.engine.evaluate(
            SUSPICIOUS_PROCESS_RULE,
            event
        )

        self.assertTrue(result.matched)

    def test_negative_detection(self):

        event = {
            "category": "process_creation",
            "product": "windows",
            "Image": "C:\\Windows\\System32\\notepad.exe",
            "CommandLine": "notepad.exe"
        }

        result = self.engine.evaluate(
            SUSPICIOUS_PROCESS_RULE,
            event
        )

        self.assertFalse(result.matched)

    def test_wrong_logsource(self):

        event = {
            "category": "authentication",
            "product": "windows",
            "Image": "powershell.exe",
            "CommandLine": "Invoke-WebRequest"
        }

        result = self.engine.evaluate(
            SUSPICIOUS_PROCESS_RULE,
            event
        )

        self.assertFalse(result.matched)

    def test_contains_modifier(self):

        self.assertTrue(
            match_value(
                "Invoke-WebRequest https://example.invalid",
                "Invoke-WebRequest",
                ["contains"]
            )
        )

    def test_unknown_selection(self):

        with self.assertRaises(ValueError):
            evaluate_condition(
                "unknown_selection",
                {"selection": True}
            )

    def test_invalid_rule(self):

        invalid = SigmaRule(
            title="",
            rule_id="invalid",
            description="",
            logsource=SUSPICIOUS_PROCESS_RULE.logsource,
            detection={},
            level=Severity.HIGH
        )

        self.assertTrue(invalid.validate())


# ============================================================
# 11. EXECUTION
# ============================================================

def main():

    repository = RuleRepository()
    repository.add(SUSPICIOUS_PROCESS_RULE)

    engine = DetectionEngine()

    sample_events = [
        {
            "category": "process_creation",
            "product": "windows",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": (
                "powershell.exe -Command "
                "Invoke-WebRequest https://example.invalid/file"
            )
        },
        {
            "category": "process_creation",
            "product": "windows",
            "Image": "C:\\Windows\\System32\\notepad.exe",
            "CommandLine": "notepad.exe"
        },
        {
            "category": "authentication",
            "product": "windows",
            "User": "administrator"
        }
    ]

    print("\nSIGMA DETECTION ENGINE")
    print("=" * 65)

    for event in sample_events:

        result = engine.evaluate(
            SUSPICIOUS_PROCESS_RULE,
            event
        )

        print(
            f"\nRule: {result.title}"
            f"\nMatched: {result.matched}"
            f"\nSeverity: {result.severity}"
            f"\nSelections: {result.matched_selections}"
        )

    print("\nSPL CONVERSION")
    print(SigmaConverter.to_spl(SUSPICIOUS_PROCESS_RULE))

    print("\nELASTICSEARCH CONVERSION")
    print(json.dumps(
        SigmaConverter.to_elasticsearch(
            SUSPICIOUS_PROCESS_RULE
        ),
        indent=2
    ))

    print("\nRULE VALIDATION")
    print(repository.get(
        SUSPICIOUS_PROCESS_RULE.rule_id
    ).validate() or "Valid")

    print("\nUNIT TESTS")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        SigmaTests
    )

    result = unittest.TextTestRunner(verbosity=2).run(suite)

    if not result.wasSuccessful():
        sys.exit(1)


if __name__ == "__main__":
    main()
