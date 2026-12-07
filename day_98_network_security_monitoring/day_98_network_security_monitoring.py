#!/usr/bin/env python3
"""
Network Security Monitoring: Connections, DNS, HTTP, TLS Metadata,
Files, and Protocol Behavior.

Self-contained network telemetry simulator and defensive monitoring engine.
Uses only the Python standard library.

Run:
    python network_security_monitor.py
    python network_security_monitor.py --json
    python network_security_monitor.py --self-test
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import re
import statistics
import sys
import unittest

from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
LOGGER = logging.getLogger("network-security-monitor")


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"


class EventType(str, Enum):
    CONNECTION = "CONNECTION"
    DNS = "DNS"
    HTTP = "HTTP"
    TLS = "TLS"
    FILE = "FILE"
    PROTOCOL = "PROTOCOL"


@dataclass(frozen=True)
class NetworkEvent:
    event_id: str
    timestamp: datetime
    event_type: EventType
    source_ip: str
    destination_ip: str
    protocol: Protocol
    source_port: int
    destination_port: int
    bytes_sent: int = 0
    bytes_received: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Alert:
    alert_id: str
    timestamp: str
    severity: Severity
    category: str
    source_ip: str
    destination_ip: str
    description: str
    evidence: dict[str, Any]


@dataclass
class MonitorStatistics:
    events_processed: int = 0
    alerts_generated: int = 0
    invalid_events: int = 0
    duplicate_events: int = 0


class ValidationError(ValueError):
    pass


def validate_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {value}") from exc


def validate_domain(value: str) -> str:
    domain = value.lower().rstrip(".")

    if len(domain) > 253 or not domain:
        raise ValidationError("Invalid DNS domain length")

    labels = domain.split(".")

    if any(
        not label
        or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValidationError(f"Invalid domain: {value}")

    return domain


def validate_event(event: NetworkEvent) -> None:
    validate_ip(event.source_ip)
    validate_ip(event.destination_ip)

    if not event.event_id.strip():
        raise ValidationError("Event ID cannot be empty")

    if event.timestamp.tzinfo is None:
        raise ValidationError("Timestamp must be timezone-aware")

    if not 0 <= event.source_port <= 65535:
        raise ValidationError("Invalid source port")

    if not 0 <= event.destination_port <= 65535:
        raise ValidationError("Invalid destination port")

    if event.bytes_sent < 0 or event.bytes_received < 0:
        raise ValidationError("Traffic volume cannot be negative")

    if not isinstance(event.metadata, dict):
        raise ValidationError("Metadata must be a dictionary")


class ThreatIntelligence:
    """Local defensive indicators; production systems require trusted feeds."""

    def __init__(self) -> None:
        self.malicious_ips = {
            "198.51.100.66",
            "203.0.113.99",
        }
        self.suspicious_domains = {
            "malware.example",
            "command-control.example",
        }
        self.suspicious_hashes = {
            "a" * 64,
            "b" * 64,
        }

    def check_ip(self, address: str) -> bool:
        return address in self.malicious_ips

    def check_domain(self, domain: str) -> bool:
        return domain in self.suspicious_domains

    def check_hash(self, digest: str) -> bool:
        return digest.lower() in self.suspicious_hashes


class AlertEngine:
    def __init__(self) -> None:
        self.alerts: list[Alert] = []
        self._counter = 0

    def emit(
        self,
        severity: Severity,
        category: str,
        source: str,
        destination: str,
        description: str,
        evidence: dict[str, Any],
    ) -> Alert:
        self._counter += 1

        alert = Alert(
            alert_id=f"ALT-{self._counter:05d}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            severity=severity,
            category=category,
            source_ip=source,
            destination_ip=destination,
            description=description,
            evidence=evidence,
        )

        self.alerts.append(alert)
        return alert


class NetworkSecurityMonitor:
    def __init__(
        self,
        connection_threshold: int = 5,
        dns_threshold: int = 8,
        window_size: int = 60,
    ) -> None:
        if connection_threshold < 1 or dns_threshold < 1:
            raise ValueError("Thresholds must be positive")

        if window_size < 1:
            raise ValueError("Window size must be positive")

        self.connection_threshold = connection_threshold
        self.dns_threshold = dns_threshold
        self.window_size = window_size

        self.intelligence = ThreatIntelligence()
        self.alert_engine = AlertEngine()
        self.statistics = MonitorStatistics()

        self.seen_events: set[str] = set()
        self.connection_history: dict[str, deque] = defaultdict(deque)
        self.dns_history: dict[str, deque] = defaultdict(deque)
        self.domain_history: dict[str, Counter] = defaultdict(Counter)
        self.protocol_counts = Counter()
        self.destination_counts = Counter()
        self.source_counts = Counter()

        self.http_methods = Counter()
        self.http_status_codes = Counter()
        self.tls_versions = Counter()
        self.file_hashes = Counter()

        self.last_event_time: datetime | None = None

    def _prune(
        self,
        history: deque,
        current: datetime,
    ) -> None:
        while history and (
            current - history[0]
        ).total_seconds() > self.window_size:
            history.popleft()

    def process(self, event: NetworkEvent) -> list[Alert]:
        validate_event(event)

        if event.event_id in self.seen_events:
            self.statistics.duplicate_events += 1
            return []

        self.seen_events.add(event.event_id)

        if (
            self.last_event_time is not None
            and event.timestamp < self.last_event_time
        ):
            LOGGER.warning("Out-of-order event received: %s", event.event_id)

        self.last_event_time = max(
            self.last_event_time or event.timestamp,
            event.timestamp,
        )

        self.statistics.events_processed += 1

        initial_alert_count = len(self.alert_engine.alerts)

        self.source_counts[event.source_ip] += 1
        self.destination_counts[event.destination_ip] += 1
        self.protocol_counts[event.protocol.value] += 1

        if self.intelligence.check_ip(event.destination_ip):
            self.alert_engine.emit(
                Severity.CRITICAL,
                "THREAT_INTELLIGENCE_IP",
                event.source_ip,
                event.destination_ip,
                "Connection to a locally listed suspicious IP",
                {"event_id": event.event_id},
            )

        if event.event_type == EventType.CONNECTION:
            self._analyze_connection(event)

        elif event.event_type == EventType.DNS:
            self._analyze_dns(event)

        elif event.event_type == EventType.HTTP:
            self._analyze_http(event)

        elif event.event_type == EventType.TLS:
            self._analyze_tls(event)

        elif event.event_type == EventType.FILE:
            self._analyze_file(event)

        elif event.event_type == EventType.PROTOCOL:
            self._analyze_protocol(event)

        generated = self.alert_engine.alerts[initial_alert_count:]
        self.statistics.alerts_generated += len(generated)

        return generated

    def _analyze_connection(self, event: NetworkEvent) -> None:
        history = self.connection_history[event.source_ip]
        self._prune(history, event.timestamp)
        history.append(event.timestamp)

        if len(history) >= self.connection_threshold:
            self.alert_engine.emit(
                Severity.MEDIUM,
                "CONNECTION_BURST",
                event.source_ip,
                event.destination_ip,
                "High connection frequency within the monitoring window",
                {
                    "connection_count": len(history),
                    "window_seconds": self.window_size,
                },
            )

        if event.destination_port in {4444, 5555, 6667, 31337}:
            self.alert_engine.emit(
                Severity.HIGH,
                "SUSPICIOUS_DESTINATION_PORT",
                event.source_ip,
                event.destination_ip,
                "Connection to a monitored high-risk destination port",
                {"destination_port": event.destination_port},
            )

        if event.bytes_sent > 10_000_000:
            self.alert_engine.emit(
                Severity.MEDIUM,
                "HIGH_OUTBOUND_VOLUME",
                event.source_ip,
                event.destination_ip,
                "Unusually large outbound traffic volume",
                {"bytes_sent": event.bytes_sent},
            )

    def _analyze_dns(self, event: NetworkEvent) -> None:
        domain = validate_domain(
            str(event.metadata.get("query", ""))
        )

        history = self.dns_history[event.source_ip]
        self._prune(history, event.timestamp)
        history.append(event.timestamp)

        self.domain_history[event.source_ip][domain] += 1

        if self.intelligence.check_domain(domain):
            self.alert_engine.emit(
                Severity.CRITICAL,
                "SUSPICIOUS_DNS_DOMAIN",
                event.source_ip,
                event.destination_ip,
                "DNS query matched a local suspicious-domain indicator",
                {"domain": domain},
            )

        if len(history) >= self.dns_threshold:
            self.alert_engine.emit(
                Severity.MEDIUM,
                "DNS_QUERY_BURST",
                event.source_ip,
                event.destination_ip,
                "High DNS query frequency",
                {"query_count": len(history)},
            )

        if len(domain) > 100:
            self.alert_engine.emit(
                Severity.HIGH,
                "LONG_DNS_NAME",
                event.source_ip,
                event.destination_ip,
                "Unusually long DNS query name",
                {"domain_length": len(domain)},
            )

        if len(domain.split(".")[0]) >= 45:
            self.alert_engine.emit(
                Severity.MEDIUM,
                "DNS_TUNNELING_INDICATOR",
                event.source_ip,
                event.destination_ip,
                "Long DNS label requires investigation for possible tunneling",
                {"domain": domain},
            )

    def _analyze_http(self, event: NetworkEvent) -> None:
        method = str(event.metadata.get("method", "")).upper()

        allowed_methods = {
            "GET", "POST", "PUT", "DELETE",
            "PATCH", "HEAD", "OPTIONS",
        }

        if method not in allowed_methods:
            raise ValidationError(f"Unsupported HTTP method: {method}")

        status = int(event.metadata.get("status", 200))

        if not 100 <= status <= 599:
            raise ValidationError("Invalid HTTP status code")

        self.http_methods[method] += 1
        self.http_status_codes[status] += 1

        if method in {"CONNECT", "TRACE"}:
            self.alert_engine.emit(
                Severity.MEDIUM,
                "HTTP_METHOD_ANOMALY",
                event.source_ip,
                event.destination_ip,
                "HTTP method requires policy verification",
                {"method": method},
            )

        host = event.metadata.get("host")

        if host:
            host = validate_domain(str(host))

            if self.intelligence.check_domain(host):
                self.alert_engine.emit(
                    Severity.CRITICAL,
                    "HTTP_SUSPICIOUS_HOST",
                    event.source_ip,
                    event.destination_ip,
                    "HTTP hostname matched a local suspicious indicator",
                    {"host": host},
                )

        if status >= 500:
            self.alert_engine.emit(
                Severity.LOW,
                "HTTP_SERVER_ERROR",
                event.source_ip,
                event.destination_ip,
                "HTTP server returned an error status",
                {"status": status},
            )

    def _analyze_tls(self, event: NetworkEvent) -> None:
        version = str(event.metadata.get("version", "UNKNOWN"))
        cipher = str(event.metadata.get("cipher", "UNKNOWN"))

        self.tls_versions[version] += 1

        if version in {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}:
            self.alert_engine.emit(
                Severity.HIGH,
                "WEAK_TLS_VERSION",
                event.source_ip,
                event.destination_ip,
                "Deprecated TLS protocol version observed",
                {"version": version},
            )

        if version == "UNKNOWN":
            self.alert_engine.emit(
                Severity.LOW,
                "UNKNOWN_TLS_VERSION",
                event.source_ip,
                event.destination_ip,
                "TLS version metadata is unavailable",
                {},
            )

        if not cipher or cipher == "UNKNOWN":
            self.alert_engine.emit(
                Severity.LOW,
                "TLS_CIPHER_UNAVAILABLE",
                event.source_ip,
                event.destination_ip,
                "TLS cipher metadata is unavailable",
                {},
            )

    def _analyze_file(self, event: NetworkEvent) -> None:
        digest = str(event.metadata.get("sha256", "")).lower()

        if not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValidationError("File event requires a valid SHA-256 hash")

        self.file_hashes[digest] += 1

        if self.intelligence.check_hash(digest):
            self.alert_engine.emit(
                Severity.CRITICAL,
                "MALICIOUS_FILE_HASH",
                event.source_ip,
                event.destination_ip,
                "File hash matched a local suspicious indicator",
                {"sha256": digest},
            )

        size = int(event.metadata.get("size", 0))

        if size < 0:
            raise ValidationError("File size cannot be negative")

        if size > 100_000_000:
            self.alert_engine.emit(
                Severity.MEDIUM,
                "LARGE_FILE_TRANSFER",
                event.source_ip,
                event.destination_ip,
                "Large file transfer requires review",
                {"size_bytes": size},
            )

    def _analyze_protocol(self, event: NetworkEvent) -> None:
        flags = event.metadata.get("flags", [])

        if not isinstance(flags, list):
            raise ValidationError("Protocol flags must be a list")

        flag_set = set(flags)

        if {"SYN", "FIN"} <= flag_set:
            self.alert_engine.emit(
                Severity.HIGH,
                "TCP_FLAG_ANOMALY",
                event.source_ip,
                event.destination_ip,
                "TCP SYN and FIN flags observed together",
                {"flags": sorted(flag_set)},
            )

        if {"SYN", "RST"} <= flag_set:
            self.alert_engine.emit(
                Severity.MEDIUM,
                "TCP_RESET_ANOMALY",
                event.source_ip,
                event.destination_ip,
                "TCP SYN and RST flags observed together",
                {"flags": sorted(flag_set)},
            )

    def dashboard(self) -> dict[str, Any]:
        severity_counts = Counter(
            alert.severity.value
            for alert in self.alert_engine.alerts
        )

        return {
            "statistics": asdict(self.statistics),
            "protocol_counts": dict(self.protocol_counts),
            "http_methods": dict(self.http_methods),
            "tls_versions": dict(self.tls_versions),
            "top_sources": self.source_counts.most_common(5),
            "top_destinations": self.destination_counts.most_common(5),
            "severity_counts": dict(severity_counts),
            "alerts": [
                {
                    **asdict(alert),
                    "severity": alert.severity.value,
                }
                for alert in self.alert_engine.alerts
            ],
        }

    def export_json(self, output: Path) -> None:
        output = output.resolve()

        payload = json.dumps(
            self.dashboard(),
            indent=2,
            default=str,
        )

        temporary = output.with_suffix(output.suffix + ".tmp")

        try:
            temporary.write_text(payload, encoding="utf-8")
            temporary.replace(output)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise


def create_sample_events() -> list[NetworkEvent]:
    now = datetime.now(timezone.utc)

    def event(
        event_id: str,
        event_type: EventType,
        source: str,
        destination: str,
        protocol: Protocol,
        source_port: int,
        destination_port: int,
        metadata: dict[str, Any] | None = None,
        sent: int = 500,
        received: int = 1000,
        offset: int = 0,
    ) -> NetworkEvent:
        return NetworkEvent(
            event_id=event_id,
            timestamp=now.replace(
                microsecond=0
            ),
            event_type=event_type,
            source_ip=source,
            destination_ip=destination,
            protocol=protocol,
            source_port=source_port,
            destination_port=destination_port,
            bytes_sent=sent,
            bytes_received=received,
            metadata=metadata or {},
        )

    events = [
        event(
            "EVT-001", EventType.CONNECTION,
            "10.0.0.10", "203.0.113.20",
            Protocol.TCP, 50001, 443,
        ),
        event(
            "EVT-002", EventType.DNS,
            "10.0.0.10", "10.0.0.53",
            Protocol.UDP, 53001, 53,
            {"query": "example.com"},
        ),
        event(
            "EVT-003", EventType.HTTP,
            "10.0.0.10", "203.0.113.20",
            Protocol.TCP, 50002, 80,
            {
                "method": "GET",
                "host": "example.com",
                "status": 200,
            },
        ),
        event(
            "EVT-004", EventType.TLS,
            "10.0.0.10", "203.0.113.20",
            Protocol.TCP, 50003, 443,
            {
                "version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
            },
        ),
        event(
            "EVT-005", EventType.FILE,
            "10.0.0.10", "203.0.113.20",
            Protocol.TCP, 50004, 443,
            {
                "sha256": "c" * 64,
                "size": 1024,
            },
        ),
        event(
            "EVT-006", EventType.CONNECTION,
            "10.0.0.11", "198.51.100.66",
            Protocol.TCP, 50100, 4444,
        ),
        event(
            "EVT-007", EventType.DNS,
            "10.0.0.12", "10.0.0.53",
            Protocol.UDP, 53002, 53,
            {"query": "malware.example"},
        ),
        event(
            "EVT-008", EventType.TLS,
            "10.0.0.13", "203.0.113.25",
            Protocol.TCP, 50101, 443,
            {
                "version": "TLSv1.0",
                "cipher": "UNKNOWN",
            },
        ),
        event(
            "EVT-009", EventType.HTTP,
            "10.0.0.14", "203.0.113.30",
            Protocol.TCP, 50102, 80,
            {
                "method": "POST",
                "host": "example.com",
                "status": 503,
            },
        ),
        event(
            "EVT-010", EventType.PROTOCOL,
            "10.0.0.15", "203.0.113.40",
            Protocol.TCP, 50103, 443,
            {"flags": ["SYN", "FIN"]},
        ),
    ]

    for index in range(5):
        events.append(
            event(
                f"EVT-CONN-{index}",
                EventType.CONNECTION,
                "10.0.0.20",
                "203.0.113.50",
                Protocol.TCP,
                51000 + index,
                443,
            )
        )

    return events


class MonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.monitor = NetworkSecurityMonitor(
            connection_threshold=3,
            dns_threshold=3,
        )

    def test_valid_event(self) -> None:
        event = create_sample_events()[0]
        self.assertEqual(self.monitor.process(event), [])
        self.assertEqual(self.monitor.statistics.events_processed, 1)

    def test_duplicate_event(self) -> None:
        event = create_sample_events()[0]
        self.monitor.process(event)
        self.monitor.process(event)
        self.assertEqual(self.monitor.statistics.duplicate_events, 1)

    def test_invalid_ip(self) -> None:
        event = create_sample_events()[0]
        invalid = NetworkEvent(
            **{
                **asdict(event),
                "source_ip": "invalid",
            }
        )

        with self.assertRaises(ValidationError):
            self.monitor.process(invalid)

    def test_suspicious_ip(self) -> None:
        event = create_sample_events()[5]
        alerts = self.monitor.process(event)
        self.assertTrue(
            any(a.severity == Severity.CRITICAL for a in alerts)
        )

    def test_dns_indicator(self) -> None:
        event = create_sample_events()[6]
        alerts = self.monitor.process(event)
        self.assertTrue(
            any(a.category == "SUSPICIOUS_DNS_DOMAIN" for a in alerts)
        )

    def test_file_hash_validation(self) -> None:
        event = create_sample_events()[4]
        invalid = NetworkEvent(
            **{
                **asdict(event),
                "metadata": {"sha256": "bad"},
            }
        )

        with self.assertRaises(ValidationError):
            self.monitor.process(invalid)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Network security monitoring simulator"
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Export monitoring results to JSON",
    )

    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Execute built-in validation tests",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("network_security_report.json"),
    )

    args = parser.parse_args()

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(
            MonitorTests
        )
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    monitor = NetworkSecurityMonitor()

    for event in create_sample_events():
        try:
            monitor.process(event)
        except (ValidationError, ValueError) as exc:
            monitor.statistics.invalid_events += 1
            LOGGER.error("Rejected event %s: %s", event.event_id, exc)

    report = monitor.dashboard()

    print(json.dumps(report, indent=2, default=str))

    if args.json:
        try:
            monitor.export_json(args.output)
            print(f"\nReport exported to {args.output.resolve()}")
        except OSError as exc:
            LOGGER.error("Report export failed: %s", exc)
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
