# Changelog

All notable changes to the SentinelScan project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-07-06

### Added
- Core TCP Connect Scanner (`scanner/tcp.py`) and UDP Port Probing (`scanner/udp.py`) with support for concurrent scans via ThreadPoolExecutor (`scanner/thread_manager.py`).
- Active banner grabbing and OS detection engine (`analysis/banner.py`, `analysis/version.py`).
- Static port intelligence mapping with CVSS scores and MITRE ATT&CK techniques (`database/ports.py`).
- Offline vulnerability analyzer matching exposed services and version criteria (`analysis/vulnerability.py`).
- SQLite persistence repository cascade-tracking historical scans, open ports, and reports (`database/sqlite.py`, `database/models.py`, `database/repository.py`).
- Standardized exports supporting JSON structured dumps, CSV with UTF-8 BOM encoding, and interactive dark-themed HTML dashboards (`reports/json_report.py`, `reports/csv_report.py`, `reports/html.py`).
- Comprehensive unit and integration test suite coverage with 21 tests (`tests/test_sentinelscan.py`).

### Changed
- Refactored `ServiceIdentifier` to dynamically load port mappings from `PortDatabase`, eliminating duplicate mappings.
- Re-routed runtime databases (`sentinelscan.db`), log files (`sentinelscan.log`), and generated reports into the git-ignored `output/` directory for cleaner version control.

### Removed
- Unused runtime dependencies `jinja2` and `pyyaml` from build configs.
- Root `config/` legacy folder and files.

---
[1.0.0]: https://github.com/LalitBairwa/SentinelScan/releases/tag/v1.0.0
