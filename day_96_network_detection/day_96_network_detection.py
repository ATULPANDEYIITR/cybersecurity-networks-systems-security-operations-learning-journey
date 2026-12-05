#!/usr/bin/env python3
"""
Network Detection Engine
Detects network scanning, beaconing, DNS anomalies, unusual protocols,
and suspicious connections using standard-library Python.

Runtime: Python 3.10+
Dependencies: Standard library only.
"""

from __future__ import annotations

import ipaddress
import math
import statistics
import unittest
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Iterable


class DetectionType(Enum):
    PORT_SCAN = "port_scan"
    HOST_SCAN = "host_scan"
    BEACONING = "beaconing"
    DNS_ANOMALY = "dns_anomaly"
    UNUSUAL_PROTOCOL = "unusual_protocol"
    SUSPICIOUS_CONNECTION = "suspicious_connection"


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class NetworkEvent:
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    bytes_sent: int = 0
    bytes_received: int = 0
    dns_query: str | None = None
    connection_allowed: bool = True

    def validate(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError("Timestamp must include a timezone.")

        for address in (self.source_ip, self.destination_ip):
            ipaddress.ip_address(address)

        if not 1 <= self.source_port <= 65535:
            raise ValueError("Invalid source port.")

        if not 1 <= self.destination_port <= 65535:
            raise ValueError("Invalid destination port.")

        if self.protocol not in {"TCP", "UDP", "ICMP", "DNS", "HTTP",
                                 "HTTPS", "SSH", "OTHER"}:
            raise ValueError("Unsupported protocol.")

        if self.bytes_sent < 0 or self.bytes_received < 0:
            raise ValueError("Traffic byte counts cannot be negative.")

        if self.dns_query is not None:
            if len(self.dns_query) > 253:
                raise ValueError("DNS query exceeds maximum length.")


@dataclass
class DetectionAlert:
    detection_type: DetectionType
    severity: Severity
    source_ip: str
    description: str
    evidence: dict
    timestamp: datetime


@dataclass
class DetectionConfig:
    port_scan_threshold: int = 10
    host_scan_threshold: int = 10
    scan_window_seconds: int = 60
    beacon_min_events: int = 5
    beacon_interval_tolerance: float = 0.20
    dns_max_length: int = 70
    dns_entropy_threshold: float = 3.5
    suspicious_ports: set[int] = field(
        default_factory=lambda: {4444, 5555, 6667, 31337, 12345}
    )
    allowed_protocols: set[str] = field(
        default_factory=lambda: {"TCP", "UDP", "ICMP", "DNS",
                                 "HTTP", "HTTPS", "SSH"}
    )


class NetworkDetectionEngine:
    def __init__(self, config: DetectionConfig | None = None):
        self.config = config or DetectionConfig()
        self.events: list[NetworkEvent] = []
        self.alerts: list[DetectionAlert] = []
        self.source_destinations = defaultdict(set)
        self.source_ports = defaultdict(set)
        self.destination_ports = defaultdict(set)
        self.connection_times = defaultdict(list)
        self.dns_queries = defaultdict(set)
        self.alert_keys = set()

    @staticmethod
    def entropy(value: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not value:
            return 0.0

        length = len(value)
        frequencies = defaultdict(int)

        for character in value.lower():
            frequencies[character] += 1

        return -sum(
            (count / length) * math.log2(count / length)
            for count in frequencies.values()
        )

    def emit(
        self,
        detection_type: DetectionType,
        severity: Severity,
        source_ip: str,
        description: str,
        evidence: dict,
        timestamp: datetime,
    ) -> None:
        # Suppress duplicate alerts for the same source and detection type.
        key = (detection_type, source_ip, description)

        if key in self.alert_keys:
            return

        self.alert_keys.add(key)

        self.alerts.append(
            DetectionAlert(
                detection_type=detection_type,
                severity=severity,
                source_ip=source_ip,
                description=description,
                evidence=evidence,
                timestamp=timestamp,
            )
        )

    def detect_scanning(self, event: NetworkEvent) -> None:
        source = event.source_ip
        cutoff = event.timestamp - timedelta(
            seconds=self.config.scan_window_seconds
        )

        # Maintain recent events for time-window calculations.
        recent = [
            item for item in self.events
            if item.source_ip == source and item.timestamp >= cutoff
        ]

        ports = {item.destination_port for item in recent}
        hosts = {item.destination_ip for item in recent}

        if len(ports) >= self.config.port_scan_threshold:
            self.emit(
                DetectionType.PORT_SCAN,
                Severity.HIGH,
                source,
                "Multiple destination ports contacted in a short period.",
                {"unique_ports": len(ports), "ports": sorted(ports)},
                event.timestamp,
            )

        if len(hosts) >= self.config.host_scan_threshold:
            self.emit(
                DetectionType.HOST_SCAN,
                Severity.HIGH,
                source,
                "Multiple destination hosts contacted in a short period.",
                {"unique_hosts": len(hosts), "hosts": sorted(hosts)},
                event.timestamp,
            )

    def detect_beaconing(self, event: NetworkEvent) -> None:
        key = (event.source_ip, event.destination_ip, event.destination_port)

        times = self.connection_times[key]
        times.append(event.timestamp)

        if len(times) < self.config.beacon_min_events:
            return

        intervals = [
            (times[index] - times[index - 1]).total_seconds()
            for index in range(1, len(times))
        ]

        if any(interval <= 0 for interval in intervals):
            return

        average = statistics.mean(intervals)

        if average == 0:
            return

        deviation = statistics.pstdev(intervals)
        coefficient = deviation / average

        if coefficient <= self.config.beacon_interval_tolerance:
            self.emit(
                DetectionType.BEACONING,
                Severity.HIGH,
                event.source_ip,
                "Repeated connections with unusually regular intervals.",
                {
                    "destination": event.destination_ip,
                    "destination_port": event.destination_port,
                    "average_interval_seconds": round(average, 2),
                    "coefficient_of_variation": round(coefficient, 4),
                    "observations": len(times),
                },
                event.timestamp,
            )

    def detect_dns_anomaly(self, event: NetworkEvent) -> None:
        if not event.dns_query:
            return

        domain = event.dns_query.lower().rstrip(".")

        try:
            if len(domain) > 253 or not domain:
                raise ValueError("Invalid DNS domain length.")

            labels = domain.split(".")

            if any(
                not label or len(label) > 63
                or label.startswith("-") or label.endswith("-")
                or not all(c.isalnum() or c == "-" for c in label)
                for label in labels
            ):
                raise ValueError("Invalid DNS label.")

        except ValueError:
            self.emit(
                DetectionType.DNS_ANOMALY,
                Severity.MEDIUM,
                event.source_ip,
                "Malformed DNS query observed.",
                {"query": domain},
                event.timestamp,
            )
            return

        leftmost = labels[0]
        entropy = self.entropy(leftmost)

        suspicious = (
            len(domain) > self.config.dns_max_length
            or entropy >= self.config.dns_entropy_threshold
            or len(leftmost) > 45
        )

        if suspicious:
            self.emit(
                DetectionType.DNS_ANOMALY,
                Severity.HIGH,
                event.source_ip,
                "DNS query has suspicious length or character entropy.",
                {
                    "query": domain,
                    "query_length": len(domain),
                    "leftmost_label_entropy": round(entropy, 3),
                },
                event.timestamp,
            )

    def detect_protocol_anomaly(self, event: NetworkEvent) -> None:
        if event.protocol not in self.config.allowed_protocols:
            self.emit(
                DetectionType.UNUSUAL_PROTOCOL,
                Severity.MEDIUM,
                event.source_ip,
                "Protocol is outside the configured allowlist.",
                {"protocol": event.protocol},
                event.timestamp,
            )

    def detect_suspicious_connection(self, event: NetworkEvent) -> None:
        if event.destination_port in self.config.suspicious_ports:
            self.emit(
                DetectionType.SUSPICIOUS_CONNECTION,
                Severity.HIGH,
                event.source_ip,
                "Connection targets a configured suspicious port.",
                {
                    "destination": event.destination_ip,
                    "destination_port": event.destination_port,
                    "protocol": event.protocol,
                },
                event.timestamp,
            )

        if not event.connection_allowed:
            self.emit(
                DetectionType.SUSPICIOUS_CONNECTION,
                Severity.MEDIUM,
                event.source_ip,
                "Network connection was denied by an enforcement control.",
                {
                    "destination": event.destination_ip,
                    "destination_port": event.destination_port,
                },
                event.timestamp,
            )

    def process(self, event: NetworkEvent) -> list[DetectionAlert]:
        event.validate()

        previous_count = len(self.alerts)

        self.events.append(event)

        self.source_destinations[event.source_ip].add(
            event.destination_ip
        )
        self.source_ports[event.source_ip].add(event.source_port)
        self.destination_ports[event.source_ip].add(
            event.destination_port
        )

        self.detect_scanning(event)
        self.detect_beaconing(event)
        self.detect_dns_anomaly(event)
        self.detect_protocol_anomaly(event)
        self.detect_suspicious_connection(event)

        return self.alerts[previous_count:]

    def process_batch(
        self, events: Iterable[NetworkEvent]
    ) -> list[DetectionAlert]:
        for event in sorted(events, key=lambda item: item.timestamp):
            self.process(event)

        return self.alerts

    def report(self) -> dict:
        summary = defaultdict(int)

        for alert in self.alerts:
            summary[alert.detection_type.value] += 1

        return {
            "events_processed": len(self.events),
            "alerts_generated": len(self.alerts),
            "alerts_by_type": dict(summary),
            "severity_distribution": {
                severity.value: sum(
                    alert.severity == severity for alert in self.alerts
                )
                for severity in Severity
            },
        }


def create_demo_events() -> list[NetworkEvent]:
    base = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
    events = []

    # Port scanning pattern.
    for index in range(12):
        events.append(
            NetworkEvent(
                base + timedelta(seconds=index * 2),
                "192.0.2.10",
                "198.51.100.20",
                40000 + index,
                1000 + index,
                "TCP",
            )
        )

    # Periodic outbound connections.
    for index in range(7):
        events.append(
            NetworkEvent(
                base + timedelta(minutes=2, seconds=index * 30),
                "192.0.2.30",
                "203.0.113.50",
                45000,
                443,
                "HTTPS",
            )
        )

    # DNS anomaly.
    events.append(
        NetworkEvent(
            base + timedelta(minutes=6),
            "192.0.2.40",
            "198.51.100.53",
            53000,
            53,
            "DNS",
            dns_query="a8x9k2m4p7q1v6z3b5n8.example.com",
        )
    )

    # Unusual protocol and suspicious destination port.
    events.append(
        NetworkEvent(
            base + timedelta(minutes=7),
            "192.0.2.50",
            "203.0.113.90",
            42000,
            4444,
            "OTHER",
        )
    )

    # Ordinary traffic.
    events.append(
        NetworkEvent(
            base + timedelta(minutes=8),
            "192.0.2.60",
            "203.0.113.10",
            51000,
            443,
            "HTTPS",
        )
    )

    return sorted(events, key=lambda item: item.timestamp)


class DetectionTests(unittest.TestCase):
    def test_invalid_ip(self):
        event = NetworkEvent(
            datetime.now(timezone.utc),
            "invalid",
            "198.51.100.1",
            40000,
            443,
            "TCP",
        )

        with self.assertRaises(ValueError):
            event.validate()

    def test_entropy(self):
        self.assertEqual(NetworkDetectionEngine.entropy("aaaa"), 0.0)
        self.assertAlmostEqual(
            NetworkDetectionEngine.entropy("abcd"), 2.0
        )

    def test_port_scan(self):
        engine = NetworkDetectionEngine(
            DetectionConfig(port_scan_threshold=3)
        )

        base = datetime.now(timezone.utc)

        for index in range(3):
            engine.process(
                NetworkEvent(
                    base + timedelta(seconds=index),
                    "192.0.2.10",
                    "198.51.100.1",
                    40000 + index,
                    1000 + index,
                    "TCP",
                )
            )

        self.assertTrue(
            any(a.detection_type == DetectionType.PORT_SCAN
                for a in engine.alerts)
        )

    def test_negative_bytes_rejected(self):
        event = NetworkEvent(
            datetime.now(timezone.utc),
            "192.0.2.1",
            "198.51.100.1",
            40000,
            443,
            "TCP",
            bytes_sent=-1,
        )

        with self.assertRaises(ValueError):
            event.validate()


def main() -> None:
    print("=" * 65)
    print("NETWORK DETECTION ENGINE")
    print("=" * 65)

    engine = NetworkDetectionEngine()
    engine.process_batch(create_demo_events())

    for alert in engine.alerts:
        print(
            f"\n[{alert.severity.value.upper()}] "
            f"{alert.detection_type.value}"
        )
        print(f"Source: {alert.source_ip}")
        print(f"Description: {alert.description}")
        print(f"Evidence: {alert.evidence}")

    print("\nREPORT")
    print(engine.report())

    print("\nRUNNING TESTS")
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(
            DetectionTests
        )
    )

    if not result.wasSuccessful():
        raise SystemExit(1)


if __name__ == "__main__":
    main()
