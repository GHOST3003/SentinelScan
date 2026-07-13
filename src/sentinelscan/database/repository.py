"""SQLite database repository for SentinelScan.

Contains functions to perform database operations including creating,
retrieving, and deleting scan records, scan results, and report paths.
No SQL queries should exist outside this file.
"""

import logging
import sqlite3
from typing import Any

from sentinelscan.database.sqlite import close_connection, get_connection

logger = logging.getLogger(__name__)


def create_scan(
    target: str,
    scan_type: str,
    started_at: str,
    finished_at: str,
    duration: float,
    security_score: int,
) -> int:
    """Creates a new scan record in the scans table.

    Args:
        target: The target host IP or hostname.
        scan_type: The type of scan (e.g., 'TCP', 'UDP').
        started_at: Start time of the scan.
        finished_at: End time of the scan.
        duration: The total duration in seconds.
        security_score: The calculated security score.

    Returns:
        int: The ID of the newly created scan record.
    """
    conn = get_connection()
    try:
        with conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO scans (target, scan_type, started_at, finished_at, duration, security_score)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (target, scan_type, started_at, finished_at, duration, security_score),
            )
            scan_id = cursor.lastrowid
            if scan_id is None:
                raise sqlite3.Error("Failed to retrieve database row insertion ID.")
            logger.debug("Successfully created scan entry in database with ID: %d", scan_id)
            return scan_id
    except sqlite3.Error as e:
        logger.error("Failed to create scan record: %s", e)
        raise
    finally:
        close_connection(conn)


def save_scan_result(
    scan_id: int,
    port: int,
    protocol: str,
    state: str,
    service: str | None = None,
    banner: str | None = None,
    version: str | None = None,
    risk: str | None = None,
    cvss: float | None = None,
    mitre: str | None = None,
    recommendation: str | None = None,
) -> None:
    """Saves a scan result associated with a scan ID.

    Args:
        scan_id: The ID of the scan record.
        port: The port number.
        protocol: The protocol (e.g., 'TCP', 'UDP').
        state: State of the port (e.g., 'open', 'closed').
        service: Detected service name.
        banner: Banner grabbed from the port.
        version: Extracted service version.
        risk: Risk rating of the port service.
        cvss: CVSS score.
        mitre: MITRE ATT&CK mapping.
        recommendation: Security recommendation.
    """
    conn = get_connection()
    try:
        with conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO scan_results (
                    scan_id, port, protocol, state, service, banner, version, risk, cvss, mitre, recommendation
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    port,
                    protocol,
                    state,
                    service,
                    banner,
                    version,
                    risk,
                    cvss,
                    mitre,
                    recommendation,
                ),
            )
            logger.debug("Successfully saved scan result for port %s", port)
    except sqlite3.Error as e:
        logger.error("Failed to save scan result for port %s: %s", port, e)
        raise
    finally:
        close_connection(conn)


def save_report(
    scan_id: int,
    json_path: str | None = None,
    csv_path: str | None = None,
    html_path: str | None = None,
    created_at: str = "",
) -> None:
    """Saves report file paths associated with a scan ID.

    Args:
        scan_id: The ID of the scan record.
        json_path: Path to the JSON report.
        csv_path: Path to the CSV report.
        html_path: Path to the HTML report.
        created_at: Creation timestamp.
    """
    conn = get_connection()
    try:
        with conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO reports (scan_id, json_path, csv_path, html_path, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (scan_id, json_path, csv_path, html_path, created_at),
            )
            logger.debug("Successfully saved report paths for scan %s", scan_id)
    except sqlite3.Error as e:
        logger.error("Failed to save report details for scan %s: %s", scan_id, e)
        raise
    finally:
        close_connection(conn)


def get_scan_history() -> list[dict[str, Any]]:
    """Retrieves all scans in descending order of start time.

    Returns:
        List[Dict[str, Any]]: A list of scan record dictionaries.
    """
    conn = get_connection()
    conn.row_factory = sqlite3.Row
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, target, scan_type, started_at, finished_at, duration, security_score
            FROM scans
            ORDER BY started_at DESC
            """
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as e:
        logger.error("Failed to retrieve scan history: %s", e)
        raise
    finally:
        close_connection(conn)


def get_scan_results(scan_id: int) -> list[dict[str, Any]]:
    """Retrieves all scan results for a specific scan ID.

    Args:
        scan_id: The ID of the scan.

    Returns:
        List[Dict[str, Any]]: A list of scan result dictionaries.
    """
    conn = get_connection()
    conn.row_factory = sqlite3.Row
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, scan_id, port, protocol, state, service, banner, version, risk, cvss, mitre, recommendation
            FROM scan_results
            WHERE scan_id = ?
            ORDER BY port ASC
            """,
            (scan_id,),
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as e:
        logger.error("Failed to retrieve scan results for scan %s: %s", scan_id, e)
        raise
    finally:
        close_connection(conn)


def delete_scan(scan_id: int) -> bool:
    """Deletes a scan record. All associated scan results and reports are cascade-deleted.

    Args:
        scan_id: The ID of the scan.

    Returns:
        bool: True if a record was deleted, False otherwise.
    """
    conn = get_connection()
    try:
        with conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            deleted = cursor.rowcount > 0
            logger.debug("Deleted scan ID %s: %s", scan_id, deleted)
            return deleted
    except sqlite3.Error as e:
        logger.error("Failed to delete scan ID %s: %s", scan_id, e)
        raise
    finally:
        close_connection(conn)


def list_reports() -> list[dict[str, Any]]:
    """Retrieves all generated reports along with target and scan type information.

    Returns:
        List[Dict[str, Any]]: A list of report dictionaries with scan details.
    """
    conn = get_connection()
    conn.row_factory = sqlite3.Row
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT r.id, r.scan_id, r.json_path, r.csv_path, r.html_path, r.created_at, s.target, s.scan_type
            FROM reports r
            JOIN scans s ON r.scan_id = s.id
            ORDER BY r.created_at DESC
            """
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as e:
        logger.error("Failed to list reports: %s", e)
        raise
    finally:
        close_connection(conn)
