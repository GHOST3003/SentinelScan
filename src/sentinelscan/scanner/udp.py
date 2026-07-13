"""UDP scanning module for SentinelScan.

Provides functionality for scanning single or multiple UDP ports
sequentially without multithreading.
"""

import logging
import socket
from typing import Any

logger = logging.getLogger(__name__)


class UDPScanner:
    """UDP Port Scanner.

    Handles sequential scanning of individual ports and multiple ports
    on a specified target.
    """

    def __init__(self, target: str, timeout: float = 2.0) -> None:
        """Initializes the UDPScanner.

        Args:
            target: The target IP address or hostname to scan.
            timeout: The timeout for socket connection in seconds.
        """
        self.target = target
        self.timeout = float(timeout)

    def scan_port(self, port: int) -> dict[str, Any]:
        """Scans a single UDP port on the target.

        Args:
            port: The UDP port number to scan (1-65535).

        Returns:
            dict: A structured result containing port status.
        """
        if port < 1 or port > 65535:
            logger.error("Invalid port number: %s", port)
            return {"target": self.target, "port": port, "state": "error", "service": "unknown"}

        result: dict[str, Any] = {
            "target": self.target,
            "port": port,
            "state": "open|filtered",
            "service": "unknown",
        }

        try:
            result["service"] = socket.getservbyport(port, "udp")
        except OSError:
            pass

        # Resolve target to support both IPv4 and IPv6
        family = socket.AF_INET
        sockaddr: Any = (self.target, port)
        try:
            addrinfo = socket.getaddrinfo(self.target, port, type=socket.SOCK_DGRAM)
            if addrinfo:
                family, _, _, _, sockaddr = addrinfo[0]
        except socket.gaierror:
            logger.error("Hostname resolution failed for target: %s", self.target)
            result["state"] = "error"
            return result

        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)

                # Send an empty UDP packet to trigger a response or ICMP error
                sock.sendto(b"", sockaddr)

                try:
                    sock.recvfrom(1024)
                    # If we receive data back, the port is open
                    result["state"] = "open"
                except TimeoutError:
                    # No response often means open|filtered for UDP
                    result["state"] = "open|filtered"
                except ConnectionResetError:
                    # ICMP port unreachable typically raises ConnectionResetError
                    result["state"] = "closed"
        except OSError as e:
            logger.debug("Socket error on UDP port %d: %s", port, e)
            result["state"] = "error"

        return result

    def scan_ports(self, ports: list[int]) -> list[dict[str, Any]]:
        """Scans multiple UDP ports sequentially.

        Args:
            ports: A list of UDP port numbers to scan.

        Returns:
            list: A list of structured results for each scanned port.
        """
        results = []
        for port in sorted(set(ports)):
            results.append(self.scan_port(port))

        return results
