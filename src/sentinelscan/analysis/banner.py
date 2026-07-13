"""Banner grabbing module for SentinelScan.

Provides functionality to connect to a service and retrieve its banner
for version and service identification.
"""

import logging
import socket
import ssl
from typing import Any

logger = logging.getLogger(__name__)


class BannerGrabber:
    """Class to perform banner grabbing on open ports."""

    def __init__(self, timeout: float = 2.0, max_bytes: int = 1024) -> None:
        """Initializes the BannerGrabber.

        Args:
            timeout: The maximum time to wait for a connection or data in seconds.
            max_bytes: The maximum number of bytes to read from the socket.
        """
        self.timeout = float(timeout)
        self.max_bytes = max_bytes
        self.ssl_context = ssl.create_default_context()
        self.ssl_context.check_hostname = False
        self.ssl_context.verify_mode = ssl.CERT_NONE

    def grab_banner(self, target: str, port: int, payload: bytes | None = None) -> str | None:
        """Attempts to grab the banner from the specified target and port.

        Args:
            target: The IP address or hostname of the target.
            port: The TCP port number.
            payload: Optional bytes to send after connecting (e.g., for HTTP).

        Returns:
            The decoded banner string if successful, None otherwise.
        """
        if not isinstance(port, int) or port < 1 or port > 65535:
            logger.error("Invalid port number: %s", port)
            return None

        if not target or not isinstance(target, str):
            logger.error("Invalid target specified.")
            return None

        ssl_ports = {443, 465, 993, 995, 8443}
        http_ports = {80, 443, 8080, 8443}

        use_ssl = port in ssl_ports

        # Resolve target to support both IPv4 and IPv6
        family = socket.AF_INET
        sockaddr: Any = (target, port)
        try:
            addrinfo = socket.getaddrinfo(target, port, type=socket.SOCK_STREAM)
            if not addrinfo:
                logger.error("Could not resolve address for target: %s", target)
                return None
            family, _, _, _, sockaddr = addrinfo[0]
        except socket.gaierror as e:
            logger.error("Hostname resolution failed for target: %s: %s", target, e)
            return None

        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(sockaddr)

                conn = sock
                if use_ssl:
                    try:
                        conn = self.ssl_context.wrap_socket(sock)
                    except ssl.SSLError as e:
                        logger.debug("SSL handshake failed on port %d: %s", port, e)
                        return None

                # Determine protocol-specific payload if none provided
                if payload is None:
                    if port in http_ports:
                        req = f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
                        payload = req.encode("utf-8")
                    else:
                        payload = b""

                if payload:
                    try:
                        conn.sendall(payload)
                    except Exception as e:
                        logger.debug("Failed to send payload on port %d: %s", port, e)

                banner_bytes = b""
                try:
                    banner_bytes = conn.recv(self.max_bytes)
                except TimeoutError:
                    pass

                if banner_bytes:
                    return banner_bytes.decode("utf-8", errors="replace").strip()

        except TimeoutError:
            logger.debug("Timeout while grabbing banner from %s:%d", target, port)
        except ConnectionRefusedError:
            logger.debug("Connection refused by %s:%d", target, port)
        except OSError as e:
            logger.debug("OS error grabbing banner from %s:%d: %s", target, port, e)
        except Exception as e:
            logger.error("Unexpected error grabbing banner from %s:%d: %s", target, port, e)

        return None
