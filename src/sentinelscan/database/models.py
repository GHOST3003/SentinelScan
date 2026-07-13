"""SQLite database tables definition and creation for SentinelScan.

Defines the scans, scan_results, and reports tables and handles
creating them if they do not exist.
"""

import logging
import sqlite3

logger = logging.getLogger(__name__)


def create_tables(conn: sqlite3.Connection) -> None:
    """Creates SQLite tables if they do not already exist.

    Args:
        conn: An active sqlite3.Connection object.
    """
    cursor = conn.cursor()

    try:
        # Create scans table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                duration REAL NOT NULL,
                security_score INTEGER NOT NULL
            );
        """)

        # Create scan_results table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                state TEXT NOT NULL,
                service TEXT,
                banner TEXT,
                version TEXT,
                risk TEXT,
                cvss REAL,
                mitre TEXT,
                recommendation TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            );
        """)

        # Create reports table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                json_path TEXT,
                csv_path TEXT,
                html_path TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            );
        """)

        conn.commit()
        logger.debug("Database tables verified/created successfully.")
    except sqlite3.Error as e:
        logger.error("Failed to create database tables: %s", e)
        conn.rollback()
        raise
