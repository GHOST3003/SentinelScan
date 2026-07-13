"""CSV reporting module for SentinelScan.

Provides functionality to export structured scan results to a CSV file
with explicit headers, intelligence data, and UTF-8 handling.
"""

import csv
import logging
import os
from typing import Any

logger = logging.getLogger(__name__)


class CSVReportGenerator:
    """Class to export scan results to CSV format."""

    def __init__(self) -> None:
        """Initializes the CSVReportGenerator."""
        pass

    def generate_report(self, results: list[dict[str, Any]], output_path: str) -> bool:
        """Exports scan results to a CSV file.

        Args:
            results: A list of dictionaries containing scan results.
            output_path: The file path where the CSV report should be saved.

        Returns:
            bool: True if export was successful, False otherwise.
        """
        if not output_path or not isinstance(output_path, str):
            logger.error("A valid output path must be provided.")
            return False

        output_dir = os.path.dirname(os.path.abspath(output_path))
        if output_dir and not os.path.exists(output_dir):
            try:
                os.makedirs(output_dir, exist_ok=True)
            except OSError as e:
                logger.error("Failed to create output directory %s: %s", output_dir, e)
                return False

        headers = [
            "Target",
            "Port",
            "Protocol",
            "Status",
            "Service",
            "Product",
            "Version",
            "OS Info",
            "Confidence",
            "CVSS",
            "Risk",
            "MITRE ATT&CK",
            "Recommendation",
        ]

        try:
            with open(output_path, "w", newline="", encoding="utf-8-sig") as csvfile:
                writer = csv.DictWriter(csvfile, fieldnames=headers)
                writer.writeheader()
                for row in results:
                    version = row.get("version", "Unknown")
                    os_info = row.get("os_info", "Unknown")
                    product = row.get("product", "Unknown")
                    confidence = row.get("confidence", "Low")

                    clean_row = {
                        "Target": row.get("target", "Unknown"),
                        "Port": row.get("port", ""),
                        "Protocol": row.get("protocol", "TCP").upper(),
                        "Status": str(row.get("state", "unknown")).upper(),
                        "Service": row.get("service", "unknown"),
                        "Product": product,
                        "Version": version,
                        "OS Info": os_info,
                        "Confidence": confidence,
                        "CVSS": row.get("cvss", 0.0),
                        "Risk": row.get("risk_level", "Info"),
                        "MITRE ATT&CK": row.get("mitre_attack", "N/A"),
                        "Recommendation": row.get("recommendation", ""),
                    }
                    writer.writerow(clean_row)

            logger.info("Successfully saved CSV report to %s", output_path)
            return True
        except PermissionError:
            logger.error("Permission denied when writing to %s", output_path)
            return False
        except OSError as e:
            logger.error("IO Error while writing CSV report: %s", e)
            return False
        except Exception as e:
            logger.error("Unexpected error saving CSV report: %s", e)
            return False
