# 🛡️ SentinelScan

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg?style=for-the-badge&logo=python)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)
[![Status: v1.0](https://img.shields.io/badge/Status-v1.0-brightgreen.svg?style=for-the-badge)]()

> **Advanced Network Security Assessment Tool** — a modular, offline-capable Python port scanner with threat intelligence, MITRE ATT&CK mapping, and professional reporting.

---

## ⚡ Features

| Feature | Module | Status |
|---|---|---|
| TCP Connect Scanning | `scanner/tcp.py` | ✅ Complete |
| UDP Port Probing | `scanner/udp.py` | ✅ Complete |
| Concurrent Thread Pool | `scanner/thread_manager.py` | ✅ Complete |
| Banner Grabbing (HTTP/S, SSH, FTP, SMTP, POP3, IMAP) | `analysis/banner.py` | ✅ Complete |
| Service Detection | `analysis/service.py` | ✅ Complete |
| Version Fingerprinting | `analysis/version.py` | ✅ Complete |
| Offline Vulnerability Engine | `analysis/vulnerability.py` | ✅ Complete |
| Port Intelligence Database (285+ ports) | `database/ports.py` | ✅ Complete |
| MITRE ATT&CK Mapping | `database/ports.py` | ✅ Complete |
| Security Scoring (0-100) | `__main__.py` | ✅ Complete |
| JSON Report | `reports/json_report.py` | ✅ Complete |
| CSV Report | `reports/csv_report.py` | ✅ Complete |
| HTML Dashboard Report | `reports/html.py` | ✅ Complete |
| Rich Terminal UI (with fallback) | `__main__.py` | ✅ Complete |
| Environment-based Configuration | `config/settings.py` | ✅ Complete |

---

## 📁 Project Structure

```text
SentinelScan/
├── src/sentinelscan/
│   ├── __init__.py            # Package metadata
│   ├── __main__.py            # CLI entry point & orchestrator
│   ├── config/
│   │   └── settings.py        # Environment-based configuration
│   ├── scanner/
│   │   ├── tcp.py             # TCP Connect scanner
│   │   ├── udp.py             # UDP scanner
│   │   └── thread_manager.py  # Concurrent thread pool executor
│   ├── analysis/
│   │   ├── banner.py          # Multi-protocol banner grabbing
│   │   ├── service.py         # Dynamic port-to-service lookup
│   │   ├── version.py         # Regex-based version fingerprinting
│   │   └── vulnerability.py   # Offline vulnerability analysis
│   ├── database/
│   │   └── ports.py           # 285+ port intelligence database
│   ├── reports/
│   │   ├── json_report.py     # Structured JSON export
│   │   ├── csv_report.py      # CSV export with UTF-8 BOM
│   │   └── html.py            # Dark-themed HTML dashboard
│   └── utils/
│       ├── target.py          # IPv4/IPv6/hostname validation
│       └── logger.py          # Rich-aware logging setup
├── tests/                     # Unit and integration tests
├── output/                    # Generated output directory (reports, DB, logs)
├── requirements.txt
├── pyproject.toml
├── .gitignore
├── LICENSE
└── README.md
```

---

## 🚀 Quick Start

**Requirements**: Python 3.10+

```bash
# 1. Clone the repository
git clone https://github.com/LalitBairwa/SentinelScan.git
cd SentinelScan

# 2. Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS

# 3. Install dependencies
pip install -e .[dev]

# 4. Run a scan
python -m src.sentinelscan 192.168.1.1 -p 1-1000 -b
```

---

## 📖 Usage

```bash
# Basic TCP scan
python -m src.sentinelscan 10.0.0.1 -p 80,443

# Full scan with banner grabbing and all reports
python -m src.sentinelscan 10.0.0.1 -p 1-1024 -b --json output/report.json --csv output/report.csv --html output/report.html

# UDP scan
python -m src.sentinelscan 10.0.0.1 -p 53,161 --udp

# Adjust concurrency and timeout
python -m src.sentinelscan 10.0.0.1 -p 1-65535 -w 50 -t 0.5

# Verbose/debug output
python -m src.sentinelscan 10.0.0.1 -p 80 -v
```

### CLI Options

| Flag | Description | Default |
|---|---|---|
| `target` | Target IP address or hostname | *(required)* |
| `-p, --ports` | Ports to scan (e.g., `80,443` or `1-1000`) | `80,443` |
| `-t, --timeout` | Socket timeout in seconds | `2.0` |
| `-w, --workers` | Maximum concurrent threads | `10` |
| `-b, --banner` | Enable banner grabbing on open ports | Off |
| `-v, --verbose` | Enable debug-level logging | Off |
| `--udp` | Perform UDP scan instead of TCP | Off |
| `--json PATH` | Save JSON report to file | — |
| `--csv PATH` | Save CSV report to file | — |
| `--html PATH` | Save HTML report to file | — |

### Environment Variables

| Variable | Description | Default |
|---|---|---|
| `SENTINELSCAN_TIMEOUT` | Default socket timeout | `2.0` |
| `SENTINELSCAN_THREADS` | Default thread count | `10` |
| `SENTINELSCAN_REPORT_DIR` | Report output directory | `output` |
| `SENTINELSCAN_LOG_LEVEL` | Log level (DEBUG/INFO/WARNING/ERROR) | `INFO` |

---

## ⚠️ Legal Notice

> Only scan networks and systems **you own** or have **explicit written authorization** to test.
> Unauthorized port scanning is illegal in most jurisdictions.

---

## 🤝 Contributing

Contributions are welcome via pull requests. Please ensure:

1. All existing tests pass
2. New code includes type hints and Google-style docstrings
3. No breaking changes to the CLI interface

## 📝 License

MIT License — see [LICENSE](LICENSE) for details.
