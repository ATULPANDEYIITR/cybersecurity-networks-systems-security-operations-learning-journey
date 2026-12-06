#!/usr/bin/env python3
"""
IDS/IPS Network Security Monitoring Engine

Implements:
- Signature-based intrusion detection
- Statistical anomaly detection
- Network sensor management
- Rule creation, validation, activation and retirement
- Alert classification and correlation
- IPS blocking decisions
- Event logging and JSON persistence
- Automated validation tests

Python 3.10+
Standard library only.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import re
import statistics
import time
import uuid

from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
LOGGER = logging.getLogger("network_security")


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DetectionType(str, Enum):
    SIGNATURE = "SIGNATURE"
    ANOMALY = "ANOMALY"
    POLICY = "POLICY"


class Action(str, Enum):
    ALERT = "ALERT"
    BLOCK = "BLOCK"
    LOG = "LOG"


class SensorStatus(str, Enum):
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"


@dataclass(frozen=True)
class NetworkEvent:
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    payload: str = ""
    bytes_transferred: int = 0
    packets: int = 1
    timestamp: float = field(default_factory=time.time)
    sensor_id: str = "sensor-001"

    def validate(self) -> None:
        try:
            ipaddress.ip_address(self.source_ip)
            ipaddress.ip_address(self.destination_ip)
        except ValueError as exc:
            raise ValueError("Invalid IP address") from exc

        if not 0 <= self.source_port <= 65535:
            raise ValueError("Invalid source port")

        if not 0 <= self.destination_port <= 65535:
            raise ValueError("Invalid destination port")

        if self.protocol.upper() not in {"TCP", "UDP", "ICMP"}:
            raise ValueError("Unsupported network protocol")

        if self.bytes_transferred < 0 or self.packets < 0:
            raise ValueError("Traffic measurements cannot be negative")

        if self.timestamp <= 0:
            raise ValueError("Invalid timestamp")


@dataclass
class DetectionRule:
    rule_id: str
    name: str
    pattern: str
    severity: Severity
    action: Action
    enabled: bool = True
    description: str = ""

    def validate(self) -> None:
        if not self.rule_id or not self.name:
            raise ValueError("Rule ID and name are required")

        if not self.pattern or len(self.pattern) > 500:
            raise ValueError("Invalid detection pattern")

        try:
            re.compile(self.pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError("Invalid regular expression") from exc


@dataclass
class Sensor:
    sensor_id: str
    name: str
    network: str
    status: SensorStatus = SensorStatus.ACTIVE
    events_processed: int = 0

    def validate(self) -> None:
        ipaddress.ip_network(self.network, strict=False)


@dataclass
class Alert:
    alert_id: str
    event_id: str
    rule_id: str
    detection_type: DetectionType
    severity: Severity
    source_ip: str
    destination_ip: str
    description: str
    recommended_action: Action
    timestamp: float
    blocked: bool = False


class RuleManager:
    """Maintains validated detection rules."""

    def __init__(self) -> None:
        self.rules: dict[str, DetectionRule] = {}

    def add(self, rule: DetectionRule) -> None:
        rule.validate()

        if rule.rule_id in self.rules:
            raise ValueError("Duplicate rule ID")

        self.rules[rule.rule_id] = rule

    def update(self, rule_id: str, **changes: Any) -> None:
        if rule_id not in self.rules:
            raise KeyError("Rule not found")

        allowed = {"name", "pattern", "severity", "action",
                   "enabled", "description"}

        if not set(changes).issubset(allowed):
            raise ValueError("Unsupported rule field")

        candidate = DetectionRule(
            rule_id=rule_id,
            **{
                **asdict(self.rules[rule_id]),
                **changes,
                "rule_id": rule_id
            }
        )
        candidate.validate()
        self.rules[rule_id] = candidate

    def remove(self, rule_id: str) -> None:
        if rule_id not in self.rules:
            raise KeyError("Rule not found")
        del self.rules[rule_id]

    def active_rules(self) -> list[DetectionRule]:
        return [rule for rule in self.rules.values() if rule.enabled]


class SensorManager:
    def __init__(self) -> None:
        self.sensors: dict[str, Sensor] = {}

    def register(self, sensor: Sensor) -> None:
        sensor.validate()

        if sensor.sensor_id in self.sensors:
            raise ValueError("Sensor already registered")

        self.sensors[sensor.sensor_id] = sensor

    def authorize(self, event: NetworkEvent) -> Sensor:
        sensor = self.sensors.get(event.sensor_id)

        if sensor is None or sensor.status != SensorStatus.ACTIVE:
            raise PermissionError("Sensor unavailable")

        if ipaddress.ip_address(event.source_ip) not in ipaddress.ip_network(
            sensor.network, strict=False
        ):
            raise PermissionError("Source outside sensor network")

        return sensor


class SignatureDetector:
    """Matches network payloads against enabled detection signatures."""

    def detect(
        self,
        event: NetworkEvent,
        rules: list[DetectionRule]
    ) -> list[tuple[DetectionRule, str]]:
        findings = []

        for rule in rules:
            if re.search(
                rule.pattern,
                event.payload,
                re.IGNORECASE
            ):
                findings.append((rule, "Signature matched"))

        return findings


class AnomalyDetector:
    """
    Uses a rolling statistical baseline for traffic volume.

    A minimum sample count prevents decisions based on an
    insufficient baseline.
    """

    def __init__(
        self,
        window_size: int = 50,
        minimum_samples: int = 10,
        z_threshold: float = 3.0
    ) -> None:
        if window_size < minimum_samples or minimum_samples < 2:
            raise ValueError("Invalid anomaly detector configuration")

        if z_threshold <= 0:
            raise ValueError("Z threshold must be positive")

        self.window_size = window_size
        self.minimum_samples = minimum_samples
        self.z_threshold = z_threshold
        self.history: dict[str, deque[int]] = defaultdict(
            lambda: deque(maxlen=window_size)
        )

    def detect(self, event: NetworkEvent) -> Optional[float]:
        key = f"{event.sensor_id}:{event.source_ip}"
        samples = self.history[key]
        score = None

        if len(samples) >= self.minimum_samples:
            mean = statistics.mean(samples)
            deviation = statistics.pstdev(samples)

            if deviation > 0:
                score = (event.bytes_transferred - mean) / deviation
            elif event.bytes_transferred > mean:
                score = math.inf

        samples.append(event.bytes_transferred)

        if score is not None and score > self.z_threshold:
            return score

        return None


class IntrusionPreventionEngine:
    def __init__(
        self,
        rules: RuleManager,
        sensors: SensorManager,
        anomaly_detector: AnomalyDetector
    ) -> None:
        self.rules = rules
        self.sensors = sensors
        self.signature_detector = SignatureDetector()
        self.anomaly_detector = anomaly_detector
        self.alerts: list[Alert] = []
        self.blocked_ips: set[str] = set()
        self.processed_events = 0

    def process(self, event: NetworkEvent) -> list[Alert]:
        event.validate()
        sensor = self.sensors.authorize(event)

        if event.source_ip in self.blocked_ips:
            LOGGER.warning("Traffic received from blocked source")
            return []

        sensor.events_processed += 1
        self.processed_events += 1

        event_id = str(uuid.uuid4())
        new_alerts = []

        for rule, reason in self.signature_detector.detect(
            event, self.rules.active_rules()
        ):
            alert = self._create_alert(
                event, event_id, rule.rule_id,
                DetectionType.SIGNATURE,
                rule.severity, reason, rule.action
            )
            new_alerts.append(alert)

        anomaly_score = self.anomaly_detector.detect(event)

        if anomaly_score is not None:
            alert = self._create_alert(
                event, event_id, "ANOMALY-001",
                DetectionType.ANOMALY,
                Severity.HIGH,
                f"Traffic volume anomaly: z-score={anomaly_score:.2f}",
                Action.ALERT
            )
            new_alerts.append(alert)

        self.alerts.extend(new_alerts)

        for alert in new_alerts:
            if alert.recommended_action == Action.BLOCK:
                self.blocked_ips.add(event.source_ip)
                alert.blocked = True

        return new_alerts

    @staticmethod
    def _create_alert(
        event: NetworkEvent,
        event_id: str,
        rule_id: str,
        detection_type: DetectionType,
        severity: Severity,
        description: str,
        action: Action
    ) -> Alert:
        return Alert(
            alert_id=str(uuid.uuid4()),
            event_id=event_id,
            rule_id=rule_id,
            detection_type=detection_type,
            severity=severity,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            description=description,
            recommended_action=action,
            timestamp=time.time()
        )

    def statistics(self) -> dict[str, Any]:
        by_severity = Counter(a.severity.value for a in self.alerts)
        by_type = Counter(a.detection_type.value for a in self.alerts)

        return {
            "events_processed": self.processed_events,
            "total_alerts": len(self.alerts),
            "blocked_ips": sorted(self.blocked_ips),
            "severity_distribution": dict(by_severity),
            "detection_distribution": dict(by_type)
        }

    def export_alerts(self, filename: str) -> None:
        path = Path(filename)

        if path.suffix.lower() != ".json":
            raise ValueError("Only JSON export is supported")

        # Atomic replacement avoids exposing partially written reports.
        temporary = path.with_suffix(".tmp")

        try:
            temporary.write_text(
                json.dumps(
                    [asdict(alert) for alert in self.alerts],
                    indent=2
                ),
                encoding="utf-8"
            )
            temporary.replace(path)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise


def build_engine() -> IntrusionPreventionEngine:
    rules = RuleManager()

    rules.add(DetectionRule(
        rule_id="SIG-001",
        name="SQL Injection Indicator",
        pattern=r"(union\s+select|or\s+1\s*=\s*1)",
        severity=Severity.CRITICAL,
        action=Action.BLOCK,
        description="Detects common SQL injection payload indicators"
    ))

    rules.add(DetectionRule(
        rule_id="SIG-002",
        name="Command Injection Indicator",
        pattern=r"(;\s*(?:cat|wget|curl)\s|/bin/sh)",
        severity=Severity.HIGH,
        action=Action.ALERT,
        description="Detects suspicious command execution patterns"
    ))

    rules.add(DetectionRule(
        rule_id="SIG-003",
        name="Directory Traversal",
        pattern=r"\.\./",
        severity=Severity.HIGH,
        action=Action.ALERT
    ))

    sensors = SensorManager()
    sensors.register(Sensor(
        "sensor-001",
        "Internal Network Sensor",
        "10.0.0.0/24"
    ))

    return IntrusionPreventionEngine(
        rules,
        sensors,
        AnomalyDetector()
    )


def run_tests() -> None:
    engine = build_engine()

    valid = NetworkEvent(
        "10.0.0.10", "10.0.0.20",
        51000, 443, "TCP",
        payload="normal HTTPS request",
        bytes_transferred=500
    )

    assert engine.process(valid) == []

    malicious = NetworkEvent(
        "10.0.0.15", "10.0.0.20",
        51001, 443, "TCP",
        payload="' OR 1=1 --",
        bytes_transferred=700
    )

    alerts = engine.process(malicious)

    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL
    assert alerts[0].blocked
    assert "10.0.0.15" in engine.blocked_ips

    try:
        NetworkEvent(
            "invalid-ip", "10.0.0.20",
            10, 443, "TCP"
        ).validate()
        raise AssertionError("Invalid IP was accepted")
    except ValueError:
        pass

    try:
        engine.process(NetworkEvent(
            "192.168.1.10", "10.0.0.20",
            1000, 443, "TCP",
            sensor_id="sensor-001"
        ))
        raise AssertionError("Unauthorized network was accepted")
    except PermissionError:
        pass

    print("All validation tests passed.")


def main() -> None:
    engine = build_engine()

    # Normal traffic.
    for size in [500, 520, 490, 510, 505, 515, 495, 525, 500, 510]:
        engine.process(NetworkEvent(
            "10.0.0.30", "10.0.0.20",
            50000, 443, "TCP",
            payload="GET /health HTTP/1.1",
            bytes_transferred=size
        ))

    # Signature-based detection.
    attack = NetworkEvent(
        "10.0.0.40", "10.0.0.20",
        52000, 443, "TCP",
        payload="GET /login?id=1 UNION SELECT password FROM users",
        bytes_transferred=800
    )

    for alert in engine.process(attack):
        print(
            f"ALERT {alert.severity.value}: "
            f"{alert.description}; action={alert.recommended_action.value}"
        )

    # An unusually large transfer after a stable baseline.
    for _ in range(12):
        engine.process(NetworkEvent(
            "10.0.0.50", "10.0.0.20",
            53000, 443, "TCP",
            bytes_transferred=1000
        ))

    anomaly_event = NetworkEvent(
        "10.0.0.50", "10.0.0.20",
        53000, 443, "TCP",
        bytes_transferred=100000
    )

    for alert in engine.process(anomaly_event):
        print(f"ANOMALY: {alert.description}")

    print("\nSecurity monitoring statistics:")
    print(json.dumps(engine.statistics(), indent=2))

    engine.export_alerts("ids_alerts.json")
    run_tests()


if __name__ == "__main__":
    main()
