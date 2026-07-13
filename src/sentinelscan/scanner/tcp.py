"""TCP scanning module for SentinelScan.

Provides functionality for scanning single or multiple TCP ports
sequentially without multithreading.
"""

import logging
import socket
from typing import Any

logger = logging.getLogger(__name__)


class TCPScanner:
    """TCP Port Scanner.

    Handles sequential scanning of individual ports, multiple ports,
    and port ranges on a specified target.
    """

    def __init__(self, target: str, timeout: float = 1.0) -> None:
        """Initializes the TCPScanner.

        Args:
            target: The target IP address or hostname to scan.
            timeout: The timeout for socket connection in seconds.
        """
        self.target = target
        self.timeout = float(timeout)

    def scan_port(self, port: int) -> dict[str, Any]:
        """Scans a single TCP port on the target.

        Args:
            port: The TCP port number to scan (1-65535).

        Returns:
            dict: A structured result containing port status.
        """
        if port < 1 or port > 65535:
            logger.error("Invalid port number: %s", port)
            return {"target": self.target, "port": port, "state": "error", "service": "unknown"}

        result: dict[str, Any] = {
            "target": self.target,
            "port": port,
            "state": "closed",
            "service": "unknown",
        }

        try:
            result["service"] = socket.getservbyport(port, "tcp")
        except OSError:
            pass

        # Resolve target to support both IPv4 and IPv6
        family = socket.AF_INET
        sockaddr: Any = (self.target, port)
        try:
            addrinfo = socket.getaddrinfo(self.target, port, type=socket.SOCK_STREAM)
            if addrinfo:
                family, _, _, _, sockaddr = addrinfo[0]
        except socket.gaierror:
            logger.error("Hostname resolution failed for target: %s", self.target)
            result["state"] = "error"
            return result

        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                status = sock.connect_ex(sockaddr)
                if status == 0:
                    result["state"] = "open"
                elif status in (11, 10060, 110):
                    result["state"] = "filtered"
                else:
                    result["state"] = "closed"
        except OSError as e:
            logger.debug("Socket error on port %d: %s", port, e)
            result["state"] = "error"

        return result

    def scan_ports(self, ports: list[int]) -> list[dict[str, Any]]:
        """Scans multiple TCP ports sequentially.

        Args:
            ports: A list of TCP port numbers to scan.

        Returns:
            list: A list of structured results for each scanned port.
        """
        results = []
        for port in sorted(set(ports)):
            results.append(self.scan_port(port))

        return results

    def scan_port_range(self, start_port: int, end_port: int) -> list[dict[str, Any]]:
        """Scans a range of TCP ports sequentially.

        Args:
            start_port: The starting port number.
            end_port: The ending port number (inclusive).

        Returns:
            list: A list of structured results for each scanned port.
        """
        if start_port > end_port or start_port < 1 or end_port > 65535:
            logger.error("Invalid port range: %d-%d", start_port, end_port)
            return []

        ports = list(range(start_port, end_port + 1))
        return self.scan_ports(ports)
