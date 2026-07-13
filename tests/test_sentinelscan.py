"""Tests for SentinelScan codebase.

Provides unit and integration tests covering CLI parsing, validation,
scanning, service finger-printing, database persistence, and reporting.
"""

import csv
import json
import os
import sqlite3
import tempfile
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from sentinelscan.__main__ import parse_arguments, parse_ports
from sentinelscan.analysis.banner import BannerGrabber
from sentinelscan.analysis.service import ServiceIdentifier
from sentinelscan.analysis.version import VersionExtractor
from sentinelscan.analysis.vulnerability import VulnerabilityAnalyzer
from sentinelscan.config.settings import Config
from sentinelscan.database import models, repository
from sentinelscan.database.ports import PortDatabase
from sentinelscan.reports.csv_report import CSVReportGenerator
from sentinelscan.reports.html import HTMLReportGenerator
from sentinelscan.reports.json_report import JSONReportGenerator
from sentinelscan.scanner.tcp import TCPScanner
from sentinelscan.scanner.thread_manager import ThreadManager
from sentinelscan.scanner.udp import UDPScanner
from sentinelscan.utils.target import (
    is_valid_hostname,
    is_valid_ipv4,
    is_valid_ipv6,
    validate_target_strict,
)

# ── TARGET VALIDATION TESTS ──────────────────────────────────────────────────


def test_target_validation_ipv4() -> None:
    """Verify IPv4 validation logic."""
    assert is_valid_ipv4("127.0.0.1") is True
    assert is_valid_ipv4("8.8.8.8") is True
    assert is_valid_ipv4("256.256.256.256") is False
    assert is_valid_ipv4("abc") is False
    assert is_valid_ipv4(None) is False


def test_target_validation_ipv6() -> None:
    """Verify IPv6 validation logic."""
    assert is_valid_ipv6("::1") is True
    assert is_valid_ipv6("2001:db8::8a2e:370:7334") is True
    assert is_valid_ipv6("127.0.0.1") is False
    assert is_valid_ipv6("g::1") is False


def test_target_validation_hostname() -> None:
    """Verify hostname validation logic."""
    assert is_valid_hostname("example.com") is True
    assert is_valid_hostname("localhost") is True
    assert is_valid_hostname("sub-domain.example.co.uk") is True
    assert is_valid_hostname("-example.com") is False
    assert is_valid_hostname("example..com") is False
    assert is_valid_hostname("toolong" * 40) is False


def test_validate_target_strict() -> None:
    """Verify validate_target_strict raises proper exceptions."""
    # Valid targets should not raise exceptions
    validate_target_strict("127.0.0.1")
    validate_target_strict("::1")
    validate_target_strict("example.com")

    # Invalid IPv4
    with pytest.raises(ValueError, match="Invalid IPv4 Address"):
        validate_target_strict("192.168.1.999")

    # Invalid IPv6
    with pytest.raises(ValueError, match="Invalid IPv6 Address"):
        validate_target_strict("2001:db8::g123")

    # Invalid hostname
    with pytest.raises(ValueError, match="Invalid Hostname"):
        validate_target_strict("invalid_hostname#")


# ── CONFIGURATION & SETTINGS TESTS ───────────────────────────────────────────


def test_settings_load_env() -> None:
    """Test loading configuration from environment variables."""
    with patch.dict(
        os.environ,
        {
            "SENTINELSCAN_TIMEOUT": "5.5",
            "SENTINELSCAN_THREADS": "25",
            "SENTINELSCAN_REPORT_DIR": "custom_reports",
            "SENTINELSCAN_LOG_LEVEL": "DEBUG",
            "SENTINELSCAN_DB_PATH": "custom_reports/scan.db",
        },
    ):
        config = Config.load()
        assert config.default_timeout == 5.5
        assert config.default_thread_count == 25
        assert config.report_dir == "custom_reports"
        assert config.log_level == "DEBUG"
        assert config.db_path == "custom_reports/scan.db"


# ── SCANNER & ORCHESTRATION TESTS ────────────────────────────────────────────


@patch("socket.getaddrinfo")
@patch("socket.socket")
def test_tcp_scanner_open_port(mock_socket_class: Any, mock_getaddrinfo: Any) -> None:
    """Test TCP scanner on an open port."""
    mock_getaddrinfo.return_value = [(2, 1, 6, "", ("127.0.0.1", 80))]
    mock_socket = MagicMock()
    mock_socket.connect_ex.return_value = 0  # 0 indicates open/success
    mock_socket_class.return_value.__enter__.return_value = mock_socket

    scanner = TCPScanner(target="127.0.0.1")
    res = scanner.scan_port(80)
    assert res["state"] == "open"
    assert res["port"] == 80


@patch("socket.getaddrinfo")
@patch("socket.socket")
def test_tcp_scanner_closed_port(mock_socket_class: Any, mock_getaddrinfo: Any) -> None:
    """Test TCP scanner on a closed port."""
    mock_getaddrinfo.return_value = [(2, 1, 6, "", ("127.0.0.1", 81))]
    mock_socket = MagicMock()
    mock_socket.connect_ex.return_value = 10061  # Connection refused
    mock_socket_class.return_value.__enter__.return_value = mock_socket

    scanner = TCPScanner(target="127.0.0.1")
    res = scanner.scan_port(81)
    assert res["state"] == "closed"


@patch("socket.getaddrinfo")
@patch("socket.socket")
def test_udp_scanner_open_filtered(mock_socket_class: Any, mock_getaddrinfo: Any) -> None:
    """Test UDP scanner when target times out (often open|filtered)."""
    mock_getaddrinfo.return_value = [(2, 2, 17, "", ("127.0.0.1", 53))]
    mock_socket = MagicMock()
    mock_socket.recvfrom.side_effect = TimeoutError()
    mock_socket_class.return_value.__enter__.return_value = mock_socket

    scanner = UDPScanner(target="127.0.0.1")
    res = scanner.scan_port(53)
    assert res["state"] == "open|filtered"


@patch("socket.getaddrinfo")
@patch("socket.socket")
def test_udp_scanner_closed(mock_socket_class: Any, mock_getaddrinfo: Any) -> None:
    """Test UDP scanner when ConnectionResetError occurs (closed)."""
    mock_getaddrinfo.return_value = [(2, 2, 17, "", ("127.0.0.1", 53))]
    mock_socket = MagicMock()
    mock_socket.recvfrom.side_effect = ConnectionResetError()
    mock_socket_class.return_value.__enter__.return_value = mock_socket

    scanner = UDPScanner(target="127.0.0.1")
    res = scanner.scan_port(53)
    assert res["state"] == "closed"


def test_thread_manager() -> None:
    """Verify ThreadManager executes tasks and sorts results."""

    def dummy_task(x: Any) -> dict[str, Any]:
        return {"port": x, "state": "open"}

    tm = ThreadManager(max_workers=2)
    results = tm.execute_tasks(dummy_task, [80, 22, 443])
    assert len(results) == 3
    # Check if results are sorted by port
    assert results[0]["port"] == 22
    assert results[1]["port"] == 80
    assert results[2]["port"] == 443


# ── SERVICE, BANNER & VULNERABILITY ANALYSIS ───────────────────────────────


def test_service_identifier() -> None:
    """Test ServiceIdentifier ports lookup mapping."""
    sid = ServiceIdentifier()
    assert sid.identify_service(22) == "ssh"
    assert sid.identify_service(80) == "http"
    assert sid.identify_service(443) == "https"
    assert sid.identify_service(9999) == "Unknown"


@patch("socket.getaddrinfo")
@patch("socket.socket")
def test_banner_grabber_grab(mock_socket_class: Any, mock_getaddrinfo: Any) -> None:
    """Test BannerGrabber sockets reading banners."""
    mock_getaddrinfo.return_value = [(2, 1, 6, "", ("127.0.0.1", 22))]
    mock_socket = MagicMock()
    mock_socket.recv.return_value = b"SSH-2.0-OpenSSH_9.2p1 Debian"
    mock_socket_class.return_value.__enter__.return_value = mock_socket

    bg = BannerGrabber(timeout=1.0)
    banner = bg.grab_banner("127.0.0.1", 22)
    assert banner == "SSH-2.0-OpenSSH_9.2p1 Debian"


def test_version_extractor() -> None:
    """Test VersionExtractor parses products and versions from banner strings."""
    ve = VersionExtractor()

    # Test SSH Banner regex
    res1 = ve.extract_version("SSH-2.0-OpenSSH_9.2p1 Debian")
    assert res1["service"] == "OpenSSH"
    assert res1["version"] == "9.2p1"
    assert res1["vendor"] == "Debian"

    # Test HTTP Banner regex
    res2 = ve.extract_version("Server: nginx/1.24.0")
    assert res2["service"] == "nginx"
    assert res2["version"] == "1.24.0"

    # Test FTP Banner regex
    res3 = ve.extract_version("220 vsftpd 3.0.3")
    assert res3["service"] == "vsftpd"
    assert res3["version"] == "3.0.3"


def test_vulnerability_analyzer() -> None:
    """Test VulnerabilityAnalyzer returns correct risk labels and elevates outdated versions."""
    va = VulnerabilityAnalyzer()

    # Generic service
    res1 = va.analyze_service("telnet")
    assert res1["risk_level"] == "High"

    # Outdated versions should elevate risk
    res2 = va.analyze_service("http", "1.0")
    assert res2["risk_level"] == "Medium"
    assert "outdated" in res2["description"].lower()


# ── THREAT DATABASE TESTS ───────────────────────────────────────────────────


def test_port_database() -> None:
    """Test lookup properties of PortDatabase."""
    db = PortDatabase()
    info = db.get_port_info(22, "tcp")
    assert info["service"] == "ssh"
    assert info["risk_level"] == "Info"
    assert info["cvss"] == 0.0
    assert info["mitre_attack"] == "T1021.004 Remote Services: SSH"

    # Test critical ports override
    info2 = db.get_port_info(3389, "tcp")
    assert info2["risk_level"] == "Critical"
    assert info2["cvss"] == 9.5


# ── SQLITE PERSISTENCE TESTS ────────────────────────────────────────────────


def test_sqlite_repository() -> None:
    """Test SQLite model creation, scans creation, results persistence, and cascades."""
    # Use in-memory SQLite database for test suite isolation
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON;")
    models.create_tables(conn)

    # Mock get_connection and close_connection for test suite isolation
    with (
        patch("sentinelscan.database.repository.get_connection") as mock_conn,
        patch("sentinelscan.database.repository.close_connection"),
    ):
        mock_conn.return_value = conn

        # 1. Create a scan entry
        scan_id = repository.create_scan(
            target="127.0.0.1",
            scan_type="TCP",
            started_at="2026-07-04 12:00:00",
            finished_at="2026-07-04 12:01:00",
            duration=60.0,
            security_score=90,
        )
        assert scan_id == 1

        # 2. Save a scan result
        repository.save_scan_result(
            scan_id=scan_id,
            port=80,
            protocol="TCP",
            state="open",
            service="http",
            banner="Apache/2.4.58",
            version="2.4.58",
            risk="Low",
            cvss=2.5,
            mitre="T1190",
            recommendation="Enable HTTPS",
        )

        # 3. Save report paths
        repository.save_report(
            scan_id=scan_id,
            json_path="/tmp/scan.json",
            csv_path=None,
            html_path=None,
            created_at="2026-07-04 12:01:00",
        )

        # 4. Fetch and assert scan history
        history = repository.get_scan_history()
        assert len(history) == 1
        assert history[0]["target"] == "127.0.0.1"
        assert history[0]["security_score"] == 90

        # 5. Fetch and assert results
        results = repository.get_scan_results(scan_id)
        assert len(results) == 1
        assert results[0]["port"] == 80
        assert results[0]["service"] == "http"

        # 6. Delete scan cascading checks
        repository.delete_scan(scan_id)
        assert len(repository.get_scan_history()) == 0
        assert len(repository.get_scan_results(scan_id)) == 0

    conn.close()


# ── REPORT EXPORTS TESTS ─────────────────────────────────────────────────────


def test_json_report_generation() -> None:
    """Verify JSON report generation content."""
    results = [
        {
            "target": "127.0.0.1",
            "port": 80,
            "protocol": "TCP",
            "state": "open",
            "service": "http",
            "banner": "Server: nginx/1.24.0",
            "version": "1.24.0",
            "vendor": "nginx",
            "product": "nginx",
            "os_info": "Unknown",
            "confidence": "High",
            "risk_level": "Low",
            "cvss": 2.5,
            "mitre_attack": "T1190",
            "description": "Plaintext traffic",
            "recommendation": "Use HTTPS",
            "_meta": {"duration": 1.25, "security_score": 95, "global_risk": "Good"},
        }
    ]

    with tempfile.TemporaryDirectory() as tmpdir:
        report_path = os.path.join(tmpdir, "report.json")
        generator = JSONReportGenerator()
        success = generator.generate_report(results, report_path)

        assert success is True
        assert os.path.exists(report_path)

        with open(report_path, encoding="utf-8") as f:
            data = json.load(f)
            assert data["metadata"]["security_score"] == 95
            assert len(data["targets"]) == 1
            assert data["targets"][0]["open_ports"][0]["port"] == 80


def test_csv_report_generation() -> None:
    """Verify CSV report rows and header generation."""
    results = [
        {
            "target": "127.0.0.1",
            "port": 22,
            "protocol": "TCP",
            "state": "open",
            "service": "ssh",
            "version": "9.2p1",
            "os_info": "Debian",
            "product": "OpenSSH",
            "confidence": "High",
            "cvss": 0.0,
            "risk_level": "Info",
            "mitre_attack": "T1021.004",
            "recommendation": "Keys only",
        }
    ]

    with tempfile.TemporaryDirectory() as tmpdir:
        report_path = os.path.join(tmpdir, "report.csv")
        generator = CSVReportGenerator()
        success = generator.generate_report(results, report_path)

        assert success is True
        assert os.path.exists(report_path)

        with open(report_path, encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == 1
            assert rows[0]["Target"] == "127.0.0.1"
            assert rows[0]["Port"] == "22"
            assert rows[0]["Service"] == "ssh"
            assert rows[0]["Version"] == "9.2p1"


def test_html_report_generation() -> None:
    """Verify HTML report generator writes HTML content."""
    results = [
        {
            "target": "127.0.0.1",
            "port": 443,
            "protocol": "TCP",
            "state": "open",
            "service": "https",
            "banner": "HTTPS Banner",
            "version": "Unknown",
            "vendor": "Unknown",
            "product": "Unknown",
            "os_info": "Unknown",
            "confidence": "Low",
            "risk_level": "Low",
            "cvss": 2.5,
            "mitre_attack": "T1190",
            "description": "Secure connection",
            "recommendation": "Configure ciphers",
            "_meta": {"duration": 0.8, "security_score": 100, "global_risk": "Excellent"},
        }
    ]

    with tempfile.TemporaryDirectory() as tmpdir:
        report_path = os.path.join(tmpdir, "report.html")
        generator = HTMLReportGenerator()
        success = generator.generate_report(results, report_path)

        assert success is True
        assert os.path.exists(report_path)

        with open(report_path, encoding="utf-8") as f:
            content = f.read()
            assert "<!DOCTYPE html>" in content
            assert "SentinelScan" in content
            assert "127.0.0.1" in content
            assert "443" in content


# ── CLI & PARSER TESTS ───────────────────────────────────────────────────────


def test_ports_parsing() -> None:
    """Verify parse_ports returns clean sorted lists."""
    assert parse_ports("80") == [80]
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("80-83") == [80, 81, 82, 83]

    # Duplicates are eliminated
    assert parse_ports("80,80-82") == [80, 81, 82]


def test_arguments_parsing() -> None:
    """Verify parse_arguments reads positional arguments and options correctly."""
    test_args = ["sentinelscan", "10.0.0.1", "-p", "80", "-t", "5.0", "-w", "20", "-b", "--udp"]
    with patch("sys.argv", test_args):
        args = parse_arguments()
        assert args.target == "10.0.0.1"
        assert args.ports == "80"
        assert args.timeout == 5.0
        assert args.workers == 20
        assert args.banner is True
        assert args.udp is True
