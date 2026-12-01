#!/usr/bin/env python3
"""
Detection Engineering
Detection logic, behavioral detection, precision, recall and false positives.

A self-contained detection simulation featuring:
- Event normalization and validation
- Signature-based detection
- Threshold-based detection
- Behavioral anomaly detection
- Sliding-window aggregation
- Alert deduplication and cooldown
- Detection severity and confidence
- Ground-truth labeling
- Precision, recall, F1-score and false-positive rate
- Threshold evaluation
- Unit tests and operational reporting

Python 3.10+
"""

from __future__ import annotations

import json
import logging
import statistics
import unittest

from collections import defaultdict, deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Callable, Optional


logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger("detection-engineering")


# ============================================================
# 1. DOMAIN MODEL
# ============================================================

class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionType(Enum):
    SIGNATURE = "signature"
    THRESHOLD = "threshold"
    BEHAVIORAL = "behavioral"


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    timestamp: datetime
    user: str
    source_ip: str
    event_type: str
    features: dict[str, float | str | bool]

    def __post_init__(self):
        if not self.event_id.strip():
            raise ValueError("Event ID cannot be empty")

        if not self.user.strip():
            raise ValueError("User cannot be empty")

        if not self.source_ip.strip():
            raise ValueError("Source IP cannot be empty")

        if self.timestamp.tzinfo is None:
            raise ValueError("Timestamp must include timezone")

        if not self.event_type.strip():
            raise ValueError("Event type cannot be empty")


@dataclass
class Detection:
    detection_id: str
    event_id: str
    rule_id: str
    detection_type: DetectionType
    severity: Severity
    confidence: float
    reason: str
    detected_at: datetime

    def __post_init__(self):
        if not 0 <= self.confidence <= 1:
            raise ValueError("Confidence must be between 0 and 1")


@dataclass
class EvaluationResult:
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int

    @property
    def precision(self) -> float:
        denominator = self.true_positive + self.false_positive
        return self.true_positive / denominator if denominator else 0.0

    @property
    def recall(self) -> float:
        denominator = self.true_positive + self.false_negative
        return self.true_positive / denominator if denominator else 0.0

    @property
    def f1_score(self) -> float:
        denominator = self.precision + self.recall
        if denominator == 0:
            return 0.0

        return (
            2 * self.precision * self.recall / denominator
        )

    @property
    def false_positive_rate(self) -> float:
        denominator = self.false_positive + self.true_negative
        return self.false_positive / denominator if denominator else 0.0

    def report(self) -> dict:
        return {
            "true_positive": self.true_positive,
            "false_positive": self.false_positive,
            "false_negative": self.false_negative,
            "true_negative": self.true_negative,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "false_positive_rate": round(
                self.false_positive_rate, 4
            )
        }


# ============================================================
# 2. DETECTION RULES
# ============================================================

@dataclass
class DetectionRule:
    rule_id: str
    name: str
    detection_type: DetectionType
    severity: Severity
    confidence: float
    condition: Callable[[SecurityEvent], bool]
    enabled: bool = True

    def evaluate(self, event: SecurityEvent) -> bool:
        if not self.enabled:
            return False

        return bool(self.condition(event))


class RuleRegistry:
    def __init__(self):
        self.rules: dict[str, DetectionRule] = {}

    def register(self, rule: DetectionRule):
        if rule.rule_id in self.rules:
            raise ValueError(
                f"Duplicate rule: {rule.rule_id}"
            )

        self.rules[rule.rule_id] = rule

    def get_enabled_rules(self):
        return [
            rule
            for rule in self.rules.values()
            if rule.enabled
        ]


# ============================================================
# 3. BEHAVIORAL BASELINES
# ============================================================

@dataclass
class BehaviorProfile:
    user: str
    event_type: str
    observations: list[float] = field(default_factory=list)

    def train(self, values: list[float]):
        if not values:
            raise ValueError("Training observations cannot be empty")

        if any(value < 0 for value in values):
            raise ValueError("Observations cannot be negative")

        self.observations = list(values)

    @property
    def mean(self) -> float:
        return statistics.mean(self.observations)

    @property
    def standard_deviation(self) -> float:
        if len(self.observations) < 2:
            return 0.0

        return statistics.stdev(self.observations)

    def z_score(self, value: float) -> float:
        deviation = self.standard_deviation

        if deviation == 0:
            return 0.0 if value == self.mean else float("inf")

        return (value - self.mean) / deviation


class BehavioralDetector:
    def __init__(self, threshold: float = 3.0):
        if threshold <= 0:
            raise ValueError("Threshold must be positive")

        self.threshold = threshold
        self.profiles: dict[tuple[str, str], BehaviorProfile] = {}

    def add_profile(
        self,
        user: str,
        event_type: str,
        observations: list[float]
    ):
        profile = BehaviorProfile(user, event_type)
        profile.train(observations)

        self.profiles[(user, event_type)] = profile

    def evaluate(self, event: SecurityEvent):
        key = (event.user, event.event_type)
        profile = self.profiles.get(key)

        if profile is None:
            return False, 0.0, "No behavioral baseline"

        value = float(event.features.get("bytes_out", 0))
        score = profile.z_score(value)

        detected = score >= self.threshold

        return (
            detected,
            score,
            f"Behavioral deviation: z-score={score:.2f}"
        )


# ============================================================
# 4. SLIDING-WINDOW DETECTION
# ============================================================

class SlidingWindowDetector:
    def __init__(
        self,
        threshold: int = 5,
        window_minutes: int = 5
    ):
        if threshold < 1 or window_minutes < 1:
            raise ValueError("Invalid sliding-window configuration")

        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

        self.events = defaultdict(deque)

    def evaluate(self, event: SecurityEvent):
        if event.event_type != "authentication_failure":
            return False, 0

        key = event.source_ip
        queue = self.events[key]

        cutoff = event.timestamp - self.window

        while queue and queue[0] < cutoff:
            queue.popleft()

        queue.append(event.timestamp)

        return len(queue) >= self.threshold, len(queue)


# ============================================================
# 5. ALERT DEDUPLICATION
# ============================================================

class AlertDeduplicator:
    def __init__(self, cooldown_minutes: int = 10):
        if cooldown_minutes < 0:
            raise ValueError("Cooldown cannot be negative")

        self.cooldown = timedelta(minutes=cooldown_minutes)
        self.last_alert: dict[tuple[str, str], datetime] = {}

    def allow(self, event: SecurityEvent, rule_id: str) -> bool:
        key = (event.user, rule_id)

        previous = self.last_alert.get(key)

        if previous is not None:
            if event.timestamp - previous < self.cooldown:
                return False

        self.last_alert[key] = event.timestamp
        return True


# ============================================================
# 6. DETECTION ENGINE
# ============================================================

class DetectionEngine:
    def __init__(self):
        self.registry = RuleRegistry()
        self.behavioral = BehavioralDetector(threshold=2.5)

        self.window_detector = SlidingWindowDetector(
            threshold=5,
            window_minutes=5
        )

        self.deduplicator = AlertDeduplicator(
            cooldown_minutes=10
        )

        self.detections: list[Detection] = []
        self._sequence = 0

    def add_rule(self, rule: DetectionRule):
        self.registry.register(rule)

    def _create_detection(
        self,
        event: SecurityEvent,
        rule_id: str,
        detection_type: DetectionType,
        severity: Severity,
        confidence: float,
        reason: str
    ):
        if not self.deduplicator.allow(event, rule_id):
            logger.debug(
                "Suppressed duplicate alert for %s",
                event.event_id
            )
            return None

        self._sequence += 1

        detection = Detection(
            detection_id=f"DET-{self._sequence:05d}",
            event_id=event.event_id,
            rule_id=rule_id,
            detection_type=detection_type,
            severity=severity,
            confidence=confidence,
            reason=reason,
            detected_at=event.timestamp
        )

        self.detections.append(detection)
        return detection

    def process(self, event: SecurityEvent):
        generated = []

        # Signature and contextual rule evaluation.
        for rule in self.registry.get_enabled_rules():
            try:
                if rule.evaluate(event):
                    detection = self._create_detection(
                        event,
                        rule.rule_id,
                        rule.detection_type,
                        rule.severity,
                        rule.confidence,
                        f"Rule matched: {rule.name}"
                    )

                    if detection:
                        generated.append(detection)

            except (TypeError, ValueError, KeyError) as error:
                logger.error(
                    "Rule %s failed on event %s: %s",
                    rule.rule_id,
                    event.event_id,
                    error
                )

        # Stateful authentication burst detection.
        triggered, count = self.window_detector.evaluate(event)

        if triggered:
            detection = self._create_detection(
                event,
                "AUTH-BURST-001",
                DetectionType.THRESHOLD,
                Severity.HIGH,
                0.95,
                f"{count} authentication failures within five minutes"
            )

            if detection:
                generated.append(detection)

        # User-specific behavioral anomaly detection.
        if event.event_type == "data_transfer":
            triggered, score, reason = self.behavioral.evaluate(event)

            if triggered:
                confidence = min(
                    0.99,
                    0.70 + max(0.0, score) * 0.05
                )

                detection = self._create_detection(
                    event,
                    "BEHAVIOR-EXFIL-001",
                    DetectionType.BEHAVIORAL,
                    Severity.CRITICAL,
                    confidence,
                    reason
                )

                if detection:
                    generated.append(detection)

        return generated


# ============================================================
# 7. DETECTION PERFORMANCE EVALUATION
# ============================================================

class DetectionEvaluator:
    @staticmethod
    def evaluate(
        events: list[SecurityEvent],
        detections: list[Detection],
        malicious_event_ids: set[str]
    ) -> EvaluationResult:

        event_ids = {event.event_id for event in events}

        if not malicious_event_ids.issubset(event_ids):
            raise ValueError(
                "Ground-truth labels reference unknown events"
            )

        predicted = {
            detection.event_id
            for detection in detections
        }

        actual = malicious_event_ids

        tp = len(predicted & actual)
        fp = len(predicted - actual)
        fn = len(actual - predicted)
        tn = len(event_ids - (predicted | actual))

        return EvaluationResult(
            true_positive=tp,
            false_positive=fp,
            false_negative=fn,
            true_negative=tn
        )


# ============================================================
# 8. THRESHOLD CALIBRATION
# ============================================================

class ThresholdCalibrator:
    @staticmethod
    def evaluate_thresholds(
        values: list[float],
        labels: list[bool],
        thresholds: list[float]
    ) -> list[dict]:

        if len(values) != len(labels):
            raise ValueError("Values and labels must have equal length")

        if not values:
            raise ValueError("Evaluation dataset cannot be empty")

        if not thresholds:
            raise ValueError("At least one threshold is required")

        results = []

        for threshold in thresholds:
            predictions = [
                value >= threshold
                for value in values
            ]

            tp = sum(p and y for p, y in zip(predictions, labels))
            fp = sum(p and not y for p, y in zip(predictions, labels))
            fn = sum(not p and y for p, y in zip(predictions, labels))
            tn = sum(not p and not y for p, y in zip(predictions, labels))

            metrics = EvaluationResult(tp, fp, fn, tn)

            results.append({
                "threshold": threshold,
                **metrics.report()
            })

        return results


# ============================================================
# 9. REALISTIC SECURITY SCENARIO
# ============================================================

def create_engine() -> DetectionEngine:
    engine = DetectionEngine()

    engine.add_rule(
        DetectionRule(
            rule_id="PRIV-001",
            name="Privileged access from unmanaged device",
            detection_type=DetectionType.SIGNATURE,
            severity=Severity.HIGH,
            confidence=0.98,
            condition=lambda event: (
                event.event_type == "privileged_access"
                and event.features.get("managed_device") is False
            )
        )
    )

    engine.add_rule(
        DetectionRule(
            rule_id="MALWARE-001",
            name="Known malicious file hash",
            detection_type=DetectionType.SIGNATURE,
            severity=Severity.CRITICAL,
            confidence=0.999,
            condition=lambda event: (
                event.event_type == "file_execution"
                and event.features.get("malicious_hash") is True
            )
        )
    )

    engine.behavioral.add_profile(
        user="analyst01",
        event_type="data_transfer",
        observations=[
            100, 110, 95, 105, 115, 100, 108, 98,
            102, 112, 97, 104, 109, 101
        ]
    )

    return engine


def build_events() -> list[SecurityEvent]:
    base = datetime(
        2026, 12, 1, 8, 0,
        tzinfo=timezone.utc
    )

    events = []

    def add(
        event_id,
        minute,
        user,
        ip,
        event_type,
        features
    ):
        events.append(
            SecurityEvent(
                event_id=event_id,
                timestamp=base + timedelta(minutes=minute),
                user=user,
                source_ip=ip,
                event_type=event_type,
                features=features
            )
        )

    add(
        "EVT-001", 0, "admin01", "10.0.0.5",
        "privileged_access",
        {"managed_device": True}
    )

    add(
        "EVT-002", 1, "admin02", "10.0.0.9",
        "privileged_access",
        {"managed_device": False}
    )

    add(
        "EVT-003", 2, "analyst01", "10.0.0.12",
        "data_transfer",
        {"bytes_out": 108}
    )

    add(
        "EVT-004", 3, "analyst01", "10.0.0.12",
        "data_transfer",
        {"bytes_out": 500}
    )

    add(
        "EVT-005", 4, "user01", "192.0.2.10",
        "authentication_success",
        {}
    )

    add(
        "EVT-006", 5, "user02", "198.51.100.20",
        "file_execution",
        {"malicious_hash": True}
    )

    add(
        "EVT-007", 6, "user03", "203.0.113.10",
        "file_execution",
        {"malicious_hash": False}
    )

    # Five failures from the same source within five minutes.
    for number in range(8):
        add(
            f"EVT-{number + 8:03d}",
            10 + number,
            "unknown_user",
            "203.0.113.55",
            "authentication_failure",
            {}
        )

    add(
        "EVT-016", 25, "user04", "192.0.2.50",
        "authentication_success",
        {}
    )

    return events


def run_demo():
    engine = create_engine()
    events = build_events()

    for event in events:
        engine.process(event)

    malicious = {
        "EVT-002",
        "EVT-004",
        "EVT-006",
        "EVT-012"
    }

    metrics = DetectionEvaluator.evaluate(
        events,
        engine.detections,
        malicious
    )

    print("\nDETECTION ENGINEERING REPORT")
    print("=" * 55)

    print("\nGenerated detections:")

    for detection in engine.detections:
        print(
            f"{detection.detection_id} | "
            f"{detection.event_id} | "
            f"{detection.rule_id} | "
            f"{detection.severity.value} | "
            f"{detection.reason}"
        )

    print("\nEvaluation metrics:")
    print(json.dumps(metrics.report(), indent=4))

    calibration = ThresholdCalibrator.evaluate_thresholds(
        values=[1, 2, 3, 4, 5, 6, 7, 8],
        labels=[
            False, False, False, True,
            False, True, True, True
        ],
        thresholds=[3, 4, 5, 6]
    )

    print("\nThreshold calibration:")
    print(json.dumps(calibration, indent=4))

    print("\nDetection counts by severity:")

    counts = defaultdict(int)

    for detection in engine.detections:
        counts[detection.severity.value] += 1

    print(dict(counts))


# ============================================================
# 10. AUTOMATED TESTS
# ============================================================

class DetectionTests(unittest.TestCase):

    def test_precision(self):
        result = EvaluationResult(8, 2, 2, 18)
        self.assertAlmostEqual(result.precision, 0.8)

    def test_recall(self):
        result = EvaluationResult(8, 2, 2, 18)
        self.assertAlmostEqual(result.recall, 0.8)

    def test_f1(self):
        result = EvaluationResult(8, 2, 2, 18)
        self.assertAlmostEqual(result.f1_score, 0.8)

    def test_invalid_confidence(self):
        with self.assertRaises(ValueError):
            Detection(
                "D1", "E1", "R1",
                DetectionType.SIGNATURE,
                Severity.HIGH,
                1.5,
                "Invalid",
                datetime.now(timezone.utc)
            )

    def test_baseline_anomaly(self):
        detector = BehavioralDetector(threshold=2.0)

        detector.add_profile(
            "user1",
            "data_transfer",
            [10, 11, 9, 10, 12, 8]
        )

        event = SecurityEvent(
            "E1",
            datetime.now(timezone.utc),
            "user1",
            "10.0.0.1",
            "data_transfer",
            {"bytes_out": 100}
        )

        detected, score, _ = detector.evaluate(event)

        self.assertTrue(detected)
        self.assertGreater(score, 2.0)

    def test_unknown_behavior_profile(self):
        detector = BehavioralDetector()

        event = SecurityEvent(
            "E2",
            datetime.now(timezone.utc),
            "unknown",
            "10.0.0.1",
            "data_transfer",
            {"bytes_out": 100}
        )

        detected, _, _ = detector.evaluate(event)
        self.assertFalse(detected)

    def test_sliding_window(self):
        detector = SlidingWindowDetector(3, 5)

        timestamp = datetime.now(timezone.utc)

        results = []

        for index in range(3):
            event = SecurityEvent(
                f"E{index}",
                timestamp + timedelta(minutes=index),
                "user",
                "10.0.0.5",
                "authentication_failure",
                {}
            )

            results.append(detector.evaluate(event)[0])

        self.assertEqual(results, [False, False, True])

    def test_threshold_calibration(self):
        results = ThresholdCalibrator.evaluate_thresholds(
            [1, 2, 3],
            [False, True, True],
            [2]
        )

        self.assertEqual(results[0]["true_positive"], 2)
        self.assertEqual(results[0]["false_positive"], 0)

    def test_empty_evaluation(self):
        with self.assertRaises(ValueError):
            ThresholdCalibrator.evaluate_thresholds(
                [], [], [1]
            )


if __name__ == "__main__":
    print("Running detection engineering simulation...")
    run_demo()

    print("\nRunning automated tests...")
    unittest.main(argv=["detection_engineering.py"], exit=False)
