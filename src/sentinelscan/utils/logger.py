"""Logging utility module for SentinelScan.

Provides functionality to configure application-wide logging with both
console and file handlers, configurable levels, and timestamped entries.
"""

import logging
import os
import sys


def setup_logger(
    name: str = "sentinelscan", level: int = logging.INFO, log_file: str = "sentinelscan.log"
) -> logging.Logger:
    """Configures and returns a logger instance.

    Args:
        name: The name of the logger.
        level: The logging level (e.g., logging.INFO, logging.DEBUG).
        log_file: The path to the log file. If directory doesn't exist,
                  it will attempt to create it.

    Returns:
        logging.Logger: The configured logger instance.
    """
    logger = logging.getLogger(name)

    if logger.hasHandlers():
        return logger

    logger.setLevel(level)
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)s - %(name)s - %(levelname)s - %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )

    console_handler: logging.Handler

    # Attempt to use RichHandler for pretty console logging
    try:
        from rich.logging import RichHandler

        console_handler = RichHandler(rich_tracebacks=True, markup=True)
        console_handler.setLevel(level)
        # RichHandler provides its own formatting, so we use a simpler format
        console_formatter = logging.Formatter(fmt="%(message)s")
        console_handler.setFormatter(console_formatter)
    except ImportError:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(level)
        console_handler.setFormatter(formatter)

    logger.addHandler(console_handler)

    if log_file:
        try:
            log_dir = os.path.dirname(os.path.abspath(log_file))
            if log_dir and not os.path.exists(log_dir):
                os.makedirs(log_dir, exist_ok=True)

            file_handler = logging.FileHandler(log_file, mode="a", encoding="utf-8")
            file_handler.setLevel(level)
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        except OSError as e:
            logger.error("Failed to setup file logging to %s: %s", log_file, e)

    return logger
