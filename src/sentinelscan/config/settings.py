"""Configuration settings module for SentinelScan.

Provides application-wide configuration settings with defaults that can be
overridden by environment variables.
"""

import logging
import os
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class Config:
    """Application configuration settings."""

    default_timeout: float = 2.0
    default_thread_count: int = 10
    report_dir: str = "output"
    log_level: str = "INFO"
    db_path: str = "output/sentinelscan.db"

    @classmethod
    def load(cls) -> "Config":
        """Loads configuration from environment variables, falling back to defaults.

        Returns:
            Config: A populated configuration object.
        """
        timeout_env = os.environ.get("SENTINELSCAN_TIMEOUT")
        threads_env = os.environ.get("SENTINELSCAN_THREADS")
        report_env = os.environ.get("SENTINELSCAN_REPORT_DIR")
        log_env = os.environ.get("SENTINELSCAN_LOG_LEVEL")
        db_env = os.environ.get("SENTINELSCAN_DB_PATH")

        config = cls()

        if timeout_env:
            try:
                config.default_timeout = float(timeout_env)
            except ValueError:
                logger.warning(
                    "Invalid SENTINELSCAN_TIMEOUT value: %s. Using default: %s",
                    timeout_env,
                    config.default_timeout,
                )

        if threads_env:
            try:
                config.default_thread_count = int(threads_env)
                config.default_thread_count = max(config.default_thread_count, 1)
            except ValueError:
                logger.warning(
                    "Invalid SENTINELSCAN_THREADS value: %s. Using default: %s",
                    threads_env,
                    config.default_thread_count,
                )

        if report_env:
            config.report_dir = report_env
            config.db_path = os.path.join(config.report_dir, "sentinelscan.db")

        if db_env:
            config.db_path = db_env

        if log_env:
            config.log_level = log_env.upper()

        return config


# Global settings instance
settings = Config.load()
