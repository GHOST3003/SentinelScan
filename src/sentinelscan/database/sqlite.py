"""SQLite database connection manager for SentinelScan.

Provides functions to open and close connections, enable foreign keys,
and ensure the database directory exists.
"""

import logging
import os
import sqlite3

from sentinelscan.config.settings import settings

logger = logging.getLogger(__name__)

# Default path is configured in settings
DEFAULT_DB_PATH = settings.db_path


def get_connection(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Opens a connection to the SQLite database.

    Enables foreign keys and ensures the parent directory exists.
    Creates the database and tables automatically if missing.

    Args:
        db_path: The path to the SQLite database file.

    Returns:
        sqlite3.Connection: The SQLite database connection.
    """
    db_dir = os.path.dirname(os.path.abspath(db_path))
    if db_dir and not os.path.exists(db_dir):
        try:
            os.makedirs(db_dir, exist_ok=True)
            logger.debug("Created database directory: %s", db_dir)
        except OSError as e:
            logger.error("Failed to create database directory %s: %s", db_dir, e)
            raise

    try:
        conn = sqlite3.connect(db_path)
        # Enable foreign key constraints
        conn.execute("PRAGMA foreign_keys = ON;")

        # Dynamically import create_tables to initialize tables if they don't exist
        from sentinelscan.database.models import create_tables

        create_tables(conn)

        return conn
    except sqlite3.Error as e:
        logger.error("Failed to connect to SQLite database at %s: %s", db_path, e)
        raise


def close_connection(conn: sqlite3.Connection) -> None:
    """Closes the provided SQLite database connection.

    Args:
        conn: The SQLite connection to close.
    """
    if conn:
        try:
            conn.close()
        except sqlite3.Error as e:
            logger.error("Error closing database connection: %s", e)
