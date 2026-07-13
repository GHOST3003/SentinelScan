"""Version extraction module for SentinelScan.

Provides functionality to parse service banners and extract
structured version, service, and vendor information.
"""

import logging
import re

logger = logging.getLogger(__name__)


class VersionExtractor:
    """Class to extract version details from service banners."""

    def __init__(self) -> None:
        """Initializes the VersionExtractor with robust regex patterns."""
        self.patterns = [
            # SSH banners (e.g., SSH-2.0-OpenSSH_9.2p1 Debian)
            re.compile(
                r"^SSH-\d+\.\d+-(?P<service>[a-zA-Z0-9]+)[_-](?P<version>[\d\.\w]+)(?:\s+(?P<vendor>.*))?",
                re.IGNORECASE,
            ),
            # HTTP Server headers (e.g., Server: Microsoft-IIS/10.0, Server: Apache/2.4.58 (Ubuntu))
            re.compile(
                r"Server:\s*(?P<service>[a-zA-Z0-9\s-]+?)[/_](?P<version>[\d\.\w]+)(?:\s*\((?P<os_info>[^\)]+)\))?",
                re.IGNORECASE,
            ),
            # FTP / SMTP generic (e.g., 220 ProFTPD 1.3.5e Server)
            re.compile(
                r"220[ -]+(?:.*?[\s\(])?(?P<service>[a-zA-Z0-9-]+)\s+(?P<version>[\d\.\w]+)",
                re.IGNORECASE,
            ),
            # Generic slash/underscore separated (e.g., Apache/2.4.58, nginx/1.24, OpenSSH_9.2, Microsoft IIS/10)
            re.compile(r"(?P<service>[a-zA-Z0-9\s-]+?)[/_](?P<version>[\d\.\w]+)", re.IGNORECASE),
            # Generic space separated (e.g., vsftpd 3.0.3)
            re.compile(
                r"(?P<service>[a-zA-Z0-9-]+)\s+(?P<version>\d+\.\d+(?:\.\d+)?)", re.IGNORECASE
            ),
        ]

    def extract_version(self, banner: str | None) -> dict[str, str]:
        """Parses a banner string and extracts version details.

        Args:
            banner: The raw banner string retrieved from a service.

        Returns:
            dict: A dictionary containing extracted 'service', 'version',
                  and 'vendor' keys. Values default to 'Unknown' if not found.
        """
        result = {
            "service": "Unknown",
            "version": "Unknown",
            "vendor": "Unknown",
            "product": "Unknown",
            "os_info": "Unknown",
            "confidence": "Low",
        }

        if not banner or not isinstance(banner, str):
            logger.debug("Provided banner is empty or invalid.")
            return result

        banner = banner.strip()

        for pattern in self.patterns:
            match = pattern.search(banner)
            if match:
                extracted = match.groupdict()
                service = extracted.get("service") or "Unknown"
                version = extracted.get("version") or "Unknown"
                vendor = extracted.get("vendor") or "Unknown"
                product = extracted.get("product") or "Unknown"
                os_info = extracted.get("os_info") or "Unknown"

                # Clean up any trailing spaces
                service = service.strip()
                version = version.strip()
                vendor = vendor.strip()
                product = product.strip()
                os_info = os_info.strip()

                # Attempt to split known compound formats like "Microsoft IIS"
                if " " in service:
                    parts = service.split(" ", 1)
                    if parts[0].lower() in ["microsoft", "cisco", "vmware", "oracle", "ibm"]:
                        vendor = parts[0]
                        service = parts[1]

                # Attempt to map known vendors if still unknown
                if vendor == "Unknown" or not vendor:
                    s_lower = service.lower()
                    if "apache" in s_lower:
                        vendor = "Apache"
                    elif "nginx" in s_lower:
                        vendor = "nginx"
                    elif "openssh" in s_lower:
                        vendor = "OpenBSD"
                    elif "iis" in s_lower:
                        vendor = "Microsoft"

                result["service"] = service
                result["version"] = version
                result["vendor"] = vendor if vendor != "Unknown" else "Unknown"
                result["product"] = product if product != "Unknown" else service
                result["os_info"] = os_info if os_info != "Unknown" else "Unknown"
                result["confidence"] = "High"

                logger.debug("Successfully extracted version info from banner.")
                break
        else:
            logger.debug("Could not match banner against known patterns: %s...", banner[:30])

        return result
