"""Service identification module for SentinelScan.

Provides functionality to identify common network services based on port numbers
using an internal mapping.
"""

import logging

from sentinelscan.database.ports import PortDatabase

logger = logging.getLogger(__name__)


class ServiceIdentifier:
    """Class to identify network services from port numbers."""

    # Dynamically populate internal mapping from PortDatabase for backward compatibility
    COMMON_SERVICES = {
        port: info["service"]
        for (port, proto), info in PortDatabase._DB.items()
        if proto == "tcp" and info["service"] != "unknown"
    }

    def __init__(self) -> None:
        """Initializes the ServiceIdentifier."""
        self._db = PortDatabase()

    def identify_service(self, port: int) -> str:
        """Identifies the service name associated with a given port.

        Args:
            port: The port number to lookup (1-65535).

        Returns:
            str: The mapped service name or 'Unknown' if unmapped.
        """
        if not isinstance(port, int) or port < 1 or port > 65535:
            logger.error("Invalid port number for service identification: %s", port)
            return "Unknown"

        # Try to resolve using PortDatabase (supporting both TCP/UDP default)
        info = self._db.get_port_info(port, "tcp")
        if info.get("service") != "unknown":
            return str(info["service"])

        return "Unknown"
