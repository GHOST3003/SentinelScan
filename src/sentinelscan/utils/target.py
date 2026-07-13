"""Target validation utility functions for SentinelScan.

Provides helper functions for validating IPv4 addresses, IPv6 addresses,
and hostnames independently.
"""

import ipaddress
import logging
import re
from typing import Any

logger = logging.getLogger(__name__)


def is_valid_ipv4(ip_address: Any) -> bool:
    """Validates if the provided string is a valid IPv4 address.

    Args:
        ip_address: The string to validate.

    Returns:
        bool: True if it is a valid IPv4 address, False otherwise.
    """
    if not isinstance(ip_address, str):
        return False

    try:
        ip = ipaddress.ip_address(ip_address)
        return isinstance(ip, ipaddress.IPv4Address)
    except ValueError:
        return False


def is_valid_ipv6(ip_address: Any) -> bool:
    """Validates if the provided string is a valid IPv6 address.

    Args:
        ip_address: The string to validate.

    Returns:
        bool: True if it is a valid IPv6 address, False otherwise.
    """
    if not isinstance(ip_address, str):
        return False

    try:
        ip = ipaddress.ip_address(ip_address)
        return isinstance(ip, ipaddress.IPv6Address)
    except ValueError:
        return False


def is_valid_hostname(hostname: Any) -> bool:
    """Validates if the provided string is a valid hostname.

    Args:
        hostname: The string to validate.

    Returns:
        bool: True if it is a valid hostname, False otherwise.
    """
    if not isinstance(hostname, str) or not hostname or len(hostname) > 255:
        return False

    if hostname[-1] == ".":
        hostname = hostname[:-1]

    allowed = re.compile(r"(?!-)[A-Z\d-]{1,63}(?<!-)$", re.IGNORECASE)
    return all(allowed.match(x) for x in hostname.split("."))


def is_valid_target(target: Any) -> bool:
    """Validates if a target string is a valid IPv4, IPv6, or hostname.

    Args:
        target: The target string to validate.

    Returns:
        bool: True if the target is valid, False otherwise.
    """
    if not target or not isinstance(target, str):
        logger.warning("Target must be a non-empty string.")
        return False

    if is_valid_ipv4(target):
        return True

    if is_valid_ipv6(target):
        return True

    if is_valid_hostname(target):
        return True

    logger.error("Target validation failed for: %s", target)
    return False


def validate_target_strict(target: str) -> None:
    """Validates the target and raises ValueError with a specific message if invalid.

    Args:
        target: The target string to validate (IPv4, IPv6, or hostname).

    Raises:
        ValueError: If the target is not a valid IPv4, IPv6, or hostname.
    """
    if not target or not isinstance(target, str):
        raise ValueError("Invalid Hostname")

    if re.match(r"^[0-9\.]+$", target):
        if not is_valid_ipv4(target):
            raise ValueError("Invalid IPv4 Address")
    elif ":" in target:
        if not is_valid_ipv6(target):
            raise ValueError("Invalid IPv6 Address")
    elif not is_valid_hostname(target):
        raise ValueError("Invalid Hostname")
