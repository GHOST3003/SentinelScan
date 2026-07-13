"""JSON reporting module for SentinelScan.

Provides functionality to export structured scan results to a JSON file
with pretty formatting and proper error handling.
"""

import json
import logging
import os
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)


class JSONReportGenerator:
    """Class to export scan results to JSON format."""

    def __init__(self, indent: int = 4) -> None:
        """Initializes the JSONReportGenerator.

        Args:
            indent: The indentation level for pretty-printing JSON.
        """
        self.indent = indent

    def generate_report(self, results: list[dict[str, Any]], output_path: str) -> bool:
        """Exports scan results to a structured nested JSON file.

        Args:
            results: A list of dictionaries containing scan results.
            output_path: The file path where the JSON report should be saved.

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

        meta = results[0].get("_meta", {}) if results else {}
        duration = meta.get("duration", 0.0)
        security_score = meta.get("security_score", 100)
        global_risk = meta.get("global_risk", "Excellent")

        targets_dict: dict[str, dict[str, Any]] = {}

        # Group by target
        for r in results:
            target = r.get("target", "Unknown")
            if target not in targets_dict:
                targets_dict[target] = {"ip_address": target, "open_ports": []}

            if r.get("state") == "open":
                banner = r.get("banner", "")

                port_data = {
                    "port": r.get("port"),
                    "protocol": r.get("protocol", "TCP"),
                    "service": r.get("service", "unknown"),
                    "state": r.get("state"),
                    "banner": banner,
                    "version": r.get("version", "Unknown"),
                    "vendor": r.get("vendor", "Unknown"),
                    "product": r.get("product", "Unknown"),
                    "os_info": r.get("os_info", "Unknown"),
                    "confidence": r.get("confidence", "Low"),
                    "risk": r.get("risk_level", "Info"),
                    "cvss": r.get("cvss", 0.0),
                    "mitre_attack": r.get("mitre_attack", "N/A"),
                    "description": r.get("description", ""),
                    "recommendation": r.get("recommendation", ""),
                }
                targets_dict[target]["open_ports"].append(port_data)

        # Build clean nested JSON structure
        report_data = {
            "metadata": {
                "timestamp": datetime.now().isoformat(),
                "scan_duration_seconds": duration,
                "security_score": security_score,
                "global_risk": global_risk,
                "total_targets": len(set(r.get("target") for r in results if r.get("target"))),
                "total_ports_scanned": len(results),
                "total_open_ports": sum(1 for r in results if r.get("state") == "open"),
            },
            "targets": list(targets_dict.values()),
            "raw_results": results,  # Kept for backward compatibility
        }

        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=self.indent, ensure_ascii=False)
            logger.info("Successfully saved JSON report to %s", output_path)
            return True
        except PermissionError:
            logger.error("Permission denied when writing to %s", output_path)
            return False
        except OSError as e:
            logger.error("IO Error while writing JSON report: %s", e)
            return False
        except TypeError as e:
            logger.error("Data serialization error (invalid JSON format): %s", e)
            return False
        except Exception as e:
            logger.error("Unexpected error saving JSON report: %s", e)
            return False
