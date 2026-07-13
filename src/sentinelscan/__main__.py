"""Main entry point for SentinelScan.

Provides command-line interface parsing, application initialization,
and orchestration of the scanning process.
"""

import os
import sys

# Ensure the parent 'src' directory is on sys.path for direct script execution
# (e.g., `python -m sentinelscan`) when the package is not pip-installed.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import argparse  # noqa: E402
import logging  # noqa: E402
import platform  # noqa: E402
import time  # noqa: E402
from typing import Any, Optional  # noqa: E402

console: Optional["Console"] = None
RICH_AVAILABLE = False
try:
    from rich import box
    from rich.columns import Columns
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
        TimeRemainingColumn,
    )
    from rich.table import Table
    from rich.text import Text

    console = Console()
    RICH_AVAILABLE = True
except ImportError:
    pass

try:
    from sentinelscan.analysis.banner import BannerGrabber
    from sentinelscan.analysis.service import ServiceIdentifier
    from sentinelscan.config.settings import settings
    from sentinelscan.database.ports import PortDatabase
    from sentinelscan.reports.csv_report import CSVReportGenerator
    from sentinelscan.reports.html import HTMLReportGenerator
    from sentinelscan.reports.json_report import JSONReportGenerator
    from sentinelscan.scanner.tcp import TCPScanner
    from sentinelscan.scanner.thread_manager import ThreadManager
    from sentinelscan.scanner.udp import UDPScanner
    from sentinelscan.utils.logger import setup_logger
    from sentinelscan.utils.target import validate_target_strict
except ImportError as e:
    print(
        f"Critical error: Failed to import internal modules. Ensure you are running from the root source directory. ({e})"
    )
    sys.exit(1)


def parse_ports(port_arg: str) -> list[int]:
    """Parses a comma-separated port string or range into a list of integers.

    Args:
        port_arg: The port argument string (e.g., '80,443' or '1-100').

    Returns:
        list: A list of unique port integers.
    """
    ports: set[int] = set()
    if not port_arg:
        return [80, 443]

    try:
        parts = port_arg.split(",")
        for p in parts:
            part = p.strip()
            if "-" in part:
                start, end = map(int, part.split("-"))
                if start > end or start < 1 or end > 65535:
                    raise ValueError(f"Invalid port range: {part}")
                ports.update(range(start, end + 1))
            else:
                port = int(part)
                if port < 1 or port > 65535:
                    raise ValueError(f"Invalid port number: {port}")
                ports.add(port)
        return sorted(list(ports))
    except ValueError as e:
        print(f"Error parsing ports: {e}")
        sys.exit(1)


def parse_arguments() -> argparse.Namespace:
    """Parses command-line arguments.

    Returns:
        argparse.Namespace: The parsed arguments.
    """
    parser = argparse.ArgumentParser(
        description="SentinelScan - Advanced Network Security Assessment Tool",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument("target", help="Target IP address or hostname to scan")
    parser.add_argument(
        "-p",
        "--ports",
        default="80,443",
        help="Ports to scan (e.g., 80,443 or 1-1000). Default: 80,443",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=settings.default_timeout,
        help=f"Socket timeout in seconds. Default: {settings.default_timeout}",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=settings.default_thread_count,
        help=f"Maximum concurrent worker threads. Default: {settings.default_thread_count}",
    )
    parser.add_argument(
        "-b", "--banner", action="store_true", help="Enable banner grabbing on open ports"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose/debug logging")
    parser.add_argument("--udp", action="store_true", help="Perform UDP scan instead of TCP")

    parser.add_argument("--json", help="Path to save JSON report")
    parser.add_argument("--csv", help="Path to save CSV report")
    parser.add_argument("--html", help="Path to save HTML report")

    return parser.parse_args()


def display_banner() -> None:
    """Displays the startup banner with system information."""
    if console is None:
        print("SentinelScan v1.0.0 - Advanced Network Security Assessment Tool")
        return

    python_version = sys.version.split()[0]
    ascii_art = r"""
   _____            __  _            ___________
  / ___/___  ____  / /_(_)___  ___  / / ___/ ___/_________ _____
  \__ \/ _ \/ __ \/ __/ / __ \/ _ \/ /\__ \\__ \/ ___/ __ `/ __ \
 ___/ /  __/ / / / /_/ / / / /  __/ /___/ /__/ / /__/ /_/ / / / /
/____/\___/_/ /_/\__/_/_/ /_/\___/_//____/____/\___/\__,_/_/ /_/
    """

    meta_text = Text()
    meta_text.append(
        f"Version: 1.0.0 | OS: {platform.system()} | Python: {python_version}\n",
        style="cyan",
    )
    meta_text.append(
        "Advanced Threat Intelligence & Port Security Assessment",
        style="bold green",
    )

    panel = Panel(
        Text(ascii_art, style="bold bright_green") + Text("\n") + meta_text,
        border_style="purple",
        title="[bold cyan]Initialization[/bold cyan]",
        subtitle="[bold yellow]System Ready[/bold yellow]",
        box=box.DOUBLE,
    )
    console.print(panel)
    console.print()


def display_results(
    results: list[dict[str, Any]],
    duration: float = 0.0,
    score: int = 100,
    risk_level: str = "Excellent",
) -> None:
    """Displays scan results to standard output using Rich if available.

    Args:
        results: The list of scan result dictionaries.
        duration: Time taken to scan in seconds.
        score: Security score (0-100).
        risk_level: The mapped global risk level.
    """
    open_ports = [r for r in results if r.get("state") == "open"]

    c_risk = sum(1 for r in open_ports if str(r.get("risk_level")).lower() == "critical")
    h_risk = sum(1 for r in open_ports if str(r.get("risk_level")).lower() == "high")
    m_risk = sum(1 for r in open_ports if str(r.get("risk_level")).lower() == "medium")
    l_risk = sum(1 for r in open_ports if str(r.get("risk_level")).lower() == "low")

    if console is None:
        print("\n" + "=" * 140)
        print("SENTINELSCAN SECURITY REPORT".center(140))
        print("=" * 140)
        print("\n[SCAN SUMMARY]")
        print(f"Elapsed Time    : {duration:.2f} seconds")
        print(f"Open Ports      : {len(open_ports)}")
        print(f"Security Score  : {score}/100")
        print(f"Risk Level      : {risk_level.upper()}")
        print("\n[RISK SUMMARY]")
        print(f"Critical: {c_risk} | High: {h_risk} | Medium: {m_risk} | Low: {l_risk}\n")

        if not open_ports:
            print("\nNo open ports found on the target.")
        else:
            print(f"\nFound {len(open_ports)} open port(s):\n")
            print(
                f"{'PORT':<8} {'PROTO':<6} {'SERVICE':<15} {'CVSS':<6} {'RISK':<9} {'MITRE ATT&CK':<25} {'DESCRIPTION':<30} {'RECOMMENDATION'}"
            )
            print("-" * 140)
            for r in open_ports:
                port = str(r.get("port", ""))
                proto = str(r.get("protocol", "TCP")).upper()
                service = str(r.get("service", ""))
                cvss = str(r.get("cvss", "0.0"))
                risk = str(r.get("risk_level", "Info"))
                mitre = str(r.get("mitre_attack", "N/A"))
                if len(mitre) > 23:
                    mitre = mitre[:20] + "..."
                desc = str(r.get("description", ""))
                if len(desc) > 28:
                    desc = desc[:25] + "..."
                rec = str(r.get("recommendation", ""))
                print(
                    f"{port:<8} {proto:<6} {service:<15} {cvss:<6} {risk:<9} {mitre:<25} {desc:<30} {rec}"
                )
        print("\n" + "=" * 140 + "\n")
        return

    # Rich UI Rendering
    console.print()

    # Summary Grid
    summary_text = (
        f"[bold cyan]Elapsed Time:[/bold cyan] {duration:.2f}s\n"
        f"[bold cyan]Total Ports:[/bold cyan]  {len(results)}\n"
        f"[bold cyan]Open Ports:[/bold cyan]   {len(open_ports)}\n"
        f"[bold cyan]Security Score:[/bold cyan] [bold bright_white]{score}/100[/bold bright_white]\n"
    )

    risk_color = "bright_green"
    if risk_level == "Critical":
        risk_color = "bright_red"
    elif risk_level == "Poor":
        risk_color = "red"
    elif risk_level == "Moderate":
        risk_color = "yellow"

    summary_text += f"[bold cyan]Global Risk:[/bold cyan]  [bold {risk_color}]{risk_level.upper()}[/bold {risk_color}]"

    risk_stats = (
        f"[bold bright_red]Critical:[/bold bright_red] {c_risk}\n"
        f"[bold red]High:[/bold red]     {h_risk}\n"
        f"[bold yellow]Medium:[/bold yellow]   {m_risk}\n"
        f"[bold cyan]Low:[/bold cyan]      {l_risk}"
    )

    # Columns already imported at module level
    panels = Columns(
        [
            Panel(
                summary_text, title="[bold]Scan Summary[/bold]", border_style="cyan", padding=(1, 2)
            ),
            Panel(
                risk_stats, title="[bold]Risk Breakdown[/bold]", border_style="red", padding=(1, 2)
            ),
        ]
    )
    console.print(panels)
    console.print()

    if not open_ports:
        console.print(
            Panel(
                "[bold green]No open ports found on the target. System is secure.[/bold green]",
                border_style="green",
            )
        )
        return

    # Results Table
    table = Table(
        title="[bold white]Detailed Exposure Analysis[/bold white]",
        box=box.SIMPLE_HEAVY,
        header_style="bold magenta",
    )
    table.add_column("Port", justify="right", style="cyan", no_wrap=True)
    table.add_column("Proto", style="magenta")
    table.add_column("Service", style="green")
    table.add_column("Risk", justify="center")
    table.add_column("CVSS", justify="center")
    table.add_column("MITRE", style="dim")
    table.add_column("Description")

    for r in open_ports:
        risk_str = str(r.get("risk_level", "Info"))
        r_col = "green"
        if risk_str == "Critical":
            r_col = "bright_red"
        elif risk_str == "High":
            r_col = "red"
        elif risk_str == "Medium":
            r_col = "yellow"
        elif risk_str == "Low":
            r_col = "cyan"

        cvss_val = float(r.get("cvss", 0.0))
        cvss_str = f"[{r_col}]{cvss_val:.1f}[/{r_col}]"

        mitre = str(r.get("mitre_attack", "N/A"))
        if len(mitre) > 20:
            mitre = mitre[:17] + "..."

        table.add_row(
            str(r.get("port", "")),
            str(r.get("protocol", "TCP")).upper(),
            str(r.get("service", "")).upper(),
            f"[bold {r_col}]{risk_str}[/bold {r_col}]",
            cvss_str,
            mitre,
            str(r.get("description", "")),
        )

    console.print(table)


def main() -> None:
    """Main application execution flow."""
    args = parse_arguments()
    log_level = (
        logging.DEBUG if args.verbose else getattr(logging, settings.log_level, logging.INFO)
    )
    logger = setup_logger(
        level=log_level, log_file=os.path.join(settings.report_dir, "sentinelscan.log")
    )

    display_banner()
    logger.info("Initializing SentinelScan...")

    try:
        validate_target_strict(args.target)
    except ValueError as ve:
        if RICH_AVAILABLE and console:
            console.print(f"\n[bold red]Error:[/bold red] {ve}")
        else:
            print(f"\n{ve}")
        sys.exit(1)

    ports_to_scan = parse_ports(args.ports)
    logger.info("Target: %s", args.target)
    logger.info("Ports to scan: %d port(s)", len(ports_to_scan))

    scanner: TCPScanner | UDPScanner
    if args.udp:
        scanner = UDPScanner(target=args.target, timeout=args.timeout)
        protocol = "UDP"
    else:
        scanner = TCPScanner(target=args.target, timeout=args.timeout)
        protocol = "TCP"

    thread_manager = ThreadManager(max_workers=args.workers)
    service_id = ServiceIdentifier()
    port_db = PortDatabase()
    banner_grabber = BannerGrabber(timeout=args.timeout) if args.banner and not args.udp else None

    logger.info("Starting %s scan with %d max workers...", protocol, args.workers)
    start_time = time.time()
    try:
        if RICH_AVAILABLE and console:
            with Progress(
                SpinnerColumn(spinner_name="dots", style="bold cyan"),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(complete_style="green", finished_style="bold green"),
                "[progress.percentage]{task.percentage:>3.0f}%",
                TimeElapsedColumn(),
                TimeRemainingColumn(),
                console=console,
            ) as progress:
                scan_task = progress.add_task(
                    f"[bold blue]Scanning {args.target}[/bold blue]", total=len(ports_to_scan)
                )

                def update_progress(item: Any) -> None:
                    progress.update(
                        scan_task,
                        advance=1,
                        description=f"[bold blue]Scanning {args.target}[/bold blue] [dim]({item})[/dim]",
                    )

                raw_results = thread_manager.execute_tasks(
                    scanner.scan_port, ports_to_scan, progress_callback=update_progress
                )
        else:
            raw_results = thread_manager.execute_tasks(scanner.scan_port, ports_to_scan)
    except KeyboardInterrupt:
        logger.warning("Scan aborted by user.")
        sys.exit(0)
    except Exception as e:
        logger.critical("Fatal error during scan: %s", e)
        sys.exit(1)

    duration = time.time() - start_time
    logger.info("Processing scan results...")
    final_results = []
    security_score = 100

    for result in raw_results:
        port = result.get("port", 0)
        state = result.get("state", "unknown")

        service = result.get("service")
        if not service or service == "unknown":
            service = service_id.identify_service(port)
        result["service"] = service
        result["banner"] = ""
        result["protocol"] = protocol
        result["version"] = "Unknown"
        result["vendor"] = "Unknown"
        result["product"] = "Unknown"
        result["os_info"] = "Unknown"
        result["confidence"] = "Low"

        port_info = port_db.get_port_info(port, protocol)
        result["description"] = port_info.get("description", "Unrecognized Service")
        result["risk_level"] = port_info.get("risk_level", "Info")
        result["recommendation"] = port_info.get("recommendation", "Investigate appropriately.")
        result["cvss"] = port_info.get("cvss", 0.0)
        result["mitre_attack"] = port_info.get("mitre_attack", "N/A")

        if state == "open":
            if banner_grabber:
                logger.debug("Grabbing banner for port %d...", port)
                banner = banner_grabber.grab_banner(args.target, port)
                if banner:
                    result["banner"] = banner
                    # Parse version info once
                    from sentinelscan.analysis.version import VersionExtractor

                    version_extractor = VersionExtractor()
                    v_data = version_extractor.extract_version(banner)
                    result["version"] = v_data.get("version", "Unknown")
                    result["vendor"] = v_data.get("vendor", "Unknown")
                    result["product"] = v_data.get("product", "Unknown")
                    result["os_info"] = v_data.get("os_info", "Unknown")
                    result["confidence"] = v_data.get("confidence", "Low")

                    # Vulnerability check
                    from sentinelscan.analysis.vulnerability import VulnerabilityAnalyzer

                    vuln_analyzer = VulnerabilityAnalyzer()
                    vuln_info = vuln_analyzer.analyze_service(service, result["version"])
                    if (
                        vuln_info.get("risk_level") != "Info"
                        or "outdated" in vuln_info.get("description", "").lower()
                    ):
                        result["risk_level"] = vuln_info["risk_level"]
                        result["description"] = vuln_info["description"]
                        result["recommendation"] = vuln_info["recommendation"]
                        cvss_mapping = {
                            "Critical": 9.5,
                            "High": 8.5,
                            "Medium": 5.5,
                            "Low": 2.5,
                            "Info": 0.0,
                        }
                        result["cvss"] = cvss_mapping.get(result["risk_level"], 0.0)

            # Impact score calculation based on final risk level
            risk_val = result["risk_level"].lower()
            if risk_val == "critical":
                security_score -= 30
            elif risk_val == "high":
                security_score -= 20
            elif risk_val == "medium":
                security_score -= 10
            elif risk_val == "low":
                security_score -= 5

        final_results.append(result)

    security_score = max(0, security_score)

    # Map Global Risk Level
    global_risk = "Critical"
    if security_score == 100:
        global_risk = "Excellent"
    elif security_score >= 90:
        global_risk = "Good"
    elif security_score >= 70:
        global_risk = "Moderate"
    elif security_score >= 40:
        global_risk = "Poor"

    if final_results:
        final_results[0]["_meta"] = {
            "duration": round(duration, 2),
            "security_score": security_score,
            "global_risk": global_risk,
        }

    display_results(final_results, duration, security_score, global_risk)

    if args.json:
        logger.info("Generating JSON report...")
        JSONReportGenerator().generate_report(final_results, args.json)

    if args.csv:
        logger.info("Generating CSV report...")
        CSVReportGenerator().generate_report(final_results, args.csv)

    if args.html:
        logger.info("Generating HTML report...")
        HTMLReportGenerator().generate_report(final_results, args.html)

    # Save scan history to SQLite database
    logger.info("Saving scan history to SQLite database...")
    try:
        from datetime import datetime

        from sentinelscan.database import repository

        # 1. Create scan record
        started_at_str = datetime.fromtimestamp(start_time).strftime("%Y-%m-%d %H:%M:%S")
        finished_at_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        scan_id = repository.create_scan(
            target=args.target,
            scan_type=protocol,
            started_at=started_at_str,
            finished_at=finished_at_str,
            duration=round(duration, 2),
            security_score=security_score,
        )

        # 2. Save all scan results
        for result in final_results:
            banner = result.get("banner", "")
            extracted_version = result.get("version", "Unknown")

            repository.save_scan_result(
                scan_id=scan_id,
                port=int(result.get("port", 0)),
                protocol=result.get("protocol", protocol),
                state=str(result.get("state", "unknown")),
                service=result.get("service"),
                banner=banner,
                version=extracted_version,
                risk=result.get("risk_level"),
                cvss=result.get("cvss"),
                mitre=result.get("mitre_attack"),
                recommendation=result.get("recommendation"),
            )

        # 3. Save generated report paths
        json_path = os.path.abspath(args.json) if args.json else None
        csv_path = os.path.abspath(args.csv) if args.csv else None
        html_path = os.path.abspath(args.html) if args.html else None

        repository.save_report(
            scan_id=scan_id,
            json_path=json_path,
            csv_path=csv_path,
            html_path=html_path,
            created_at=finished_at_str,
        )
        logger.info("Successfully persisted scan history to database (Scan ID: %d).", scan_id)
    except Exception as e:
        logger.error("Failed to save scan history to SQLite: %s", e)

    logger.info("SentinelScan execution completed.")


if __name__ == "__main__":
    main()
