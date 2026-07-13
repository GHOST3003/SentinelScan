"""HTML reporting module for SentinelScan.

Provides functionality to generate professional, responsive, dark-themed HTML
reports from scan results.
"""

import logging
import os
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)


class HTMLReportGenerator:
    """Class to generate professional HTML reports from scan data."""

    def __init__(self) -> None:
        """Initializes the HTML report generator with dark theme CSS."""
        self.css = """
        :root {
            --bg-color: #0b0f19;
            --surface-color: #131a28;
            --surface-hover: #1c263b;
            --text-primary: #f1f5f9;
            --text-secondary: #94a3b8;
            --accent-color: #0ea5e9;
            --border-color: #1e293b;

            /* Risk Colors */
            --risk-high: #ef4444;
            --risk-high-bg: rgba(239, 68, 68, 0.1);
            --risk-medium: #f59e0b;
            --risk-medium-bg: rgba(245, 158, 11, 0.1);
            --risk-low: #eab308;
            --risk-low-bg: rgba(234, 179, 8, 0.1);
            --risk-info: #3b82f6;
            --risk-info-bg: rgba(59, 130, 246, 0.1);

            /* State Colors */
            --state-open: #10b981;
            --state-open-bg: rgba(16, 185, 129, 0.1);
            --state-closed: #64748b;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            background-color: var(--bg-color); color: var(--text-primary);
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            line-height: 1.6; padding: 0; margin: 0;
            -webkit-font-smoothing: antialiased;
            background-image: radial-gradient(circle at top right, rgba(14, 165, 233, 0.05) 0%, transparent 40%),
                              radial-gradient(circle at bottom left, rgba(239, 68, 68, 0.05) 0%, transparent 40%);
            min-height: 100vh;
        }

        .container { max-width: 1400px; margin: 0 auto; padding: 2rem; }

        /* Header & Logo */
        header {
            display: flex; align-items: center; justify-content: space-between;
            margin: -2rem -2rem 2.5rem -2rem; padding: 2rem;
            background: linear-gradient(135deg, rgba(30,41,59,0.8), rgba(15,23,42,0.9));
            border-bottom: 1px solid var(--border-color);
            box-shadow: 0 4px 20px rgba(0,0,0,0.2);
            backdrop-filter: blur(10px);
        }

        .logo-container { display: flex; align-items: center; gap: 1rem; }
        .logo-icon { color: var(--accent-color); width: 45px; height: 45px; filter: drop-shadow(0 0 8px rgba(14, 165, 233, 0.5)); }
        .logo-text h1 { font-size: 2.2rem; font-weight: 700; letter-spacing: -0.025em; margin-bottom: 0.1rem;
                        background: linear-gradient(to right, #fff, #94a3b8); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
        .logo-text p { color: var(--text-secondary); font-size: 0.95rem; font-weight: 500; }

        .report-meta { text-align: right; color: var(--text-secondary); font-size: 0.9rem; background: rgba(0,0,0,0.3); padding: 0.75rem 1rem; border-radius: 8px; border: 1px solid rgba(255,255,255,0.05); }

        /* Summary Dashboard */
        .dashboard-title { font-size: 1.25rem; font-weight: 600; margin-bottom: 1rem; color: var(--text-primary); }

        .dashboard {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1.5rem; margin-bottom: 3rem;
        }

        .stat-card {
            background-color: rgba(19, 26, 40, 0.7); border: 1px solid var(--border-color);
            border-radius: 1rem; padding: 1.5rem; position: relative; overflow: hidden;
            transition: all 0.3s ease;
            backdrop-filter: blur(12px);
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }

        .stat-card:hover { transform: translateY(-5px); box-shadow: 0 12px 30px -10px rgba(0, 0, 0, 0.5); border-color: rgba(255,255,255,0.1); }
        .stat-card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem; }
        .stat-card h3 { color: var(--text-secondary); font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; margin: 0; }
        .stat-card svg.icon { width: 24px; height: 24px; opacity: 0.7; }
        .stat-card .value { font-size: 2.75rem; font-weight: 700; color: var(--text-primary); line-height: 1; }

        /* Risk Colors for Cards */
        .card-high .value { color: var(--risk-high); }
        .card-medium .value { color: var(--risk-medium); }
        .card-low .value { color: var(--risk-low); }
        .card-total .value { color: var(--accent-color); }

        /* Table Layout */
        .table-section { margin-bottom: 3rem; }
        .table-wrapper {
            background-color: rgba(19, 26, 40, 0.8); border: 1px solid var(--border-color);
            border-radius: 1rem; overflow-x: auto; box-shadow: 0 4px 20px rgba(0,0,0,0.15);
            backdrop-filter: blur(10px);
        }

        table { width: 100%; border-collapse: collapse; text-align: left; }
        th, td { padding: 1rem 1.5rem; border-bottom: 1px solid var(--border-color); vertical-align: top; }

        th {
            background-color: rgba(0, 0, 0, 0.2); font-weight: 600; color: var(--text-secondary);
            text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; white-space: nowrap;
        }

        tr:last-child td { border-bottom: none; }
        tr:hover td { background-color: var(--surface-hover); }

        /* Typography in Table */
        .strong { font-weight: 600; color: var(--text-primary); }
        .small-text { font-size: 0.85rem; color: var(--text-secondary); margin-top: 0.25rem; }
        .mono { font-family: 'Consolas', 'Monaco', monospace; font-size: 0.85rem; background: rgba(0,0,0,0.3); padding: 0.2rem 0.4rem; border-radius: 4px; }

        /* Badges */
        .badge {
            display: inline-flex; align-items: center; justify-content: center;
            padding: 0.25rem 0.6rem; border-radius: 9999px; font-size: 0.75rem;
            font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; border: 1px solid transparent;
        }

        .badge-open { background-color: var(--state-open-bg); color: var(--state-open); border-color: rgba(16, 185, 129, 0.2); }
        .badge-closed { background-color: rgba(100, 116, 139, 0.1); color: var(--state-closed); border-color: rgba(100, 116, 139, 0.2); }

        .risk-High { background-color: var(--risk-high-bg); color: var(--risk-high); border-color: rgba(239, 68, 68, 0.2); }
        .risk-Medium { background-color: var(--risk-medium-bg); color: var(--risk-medium); border-color: rgba(245, 158, 11, 0.2); }
        .risk-Low { background-color: var(--risk-low-bg); color: var(--risk-low); border-color: rgba(234, 179, 8, 0.2); }
        .risk-Info { background-color: var(--risk-info-bg); color: var(--risk-info); border-color: rgba(59, 130, 246, 0.2); }

        /* Recommendations Block */
        .rec-block { margin-top: 0.5rem; padding: 0.75rem; background-color: rgba(0,0,0,0.2); border-left: 3px solid var(--accent-color); border-radius: 0 0.25rem 0.25rem 0; }
        .rec-title { font-size: 0.75rem; text-transform: uppercase; color: var(--text-secondary); margin-bottom: 0.25rem; font-weight: 600; }
        .rec-text { font-size: 0.85rem; color: var(--text-primary); }

        /* Responsive */
        @media (max-width: 1024px) {
            .dashboard { grid-template-columns: repeat(2, 1fr); }
        }

        @media (max-width: 768px) {
            header { flex-direction: column; text-align: center; gap: 1rem; }
            .report-meta { text-align: center; }

            table, thead, tbody, th, td, tr { display: block; }
            th { display: none; }
            tr { border-bottom: 4px solid var(--bg-color); }
            td { display: flex; flex-direction: column; gap: 0.5rem; padding: 1rem; }
            td::before {
                content: attr(data-label); font-weight: 600; color: var(--text-secondary);
                text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em;
                border-bottom: 1px solid var(--border-color); padding-bottom: 0.25rem; margin-bottom: 0.25rem;
            }
        }
        """

    def generate_report(self, results: list[dict[str, Any]], output_path: str) -> bool:
        """Generates an HTML report from scan results and saves it to a file.

        Args:
            results: A list of dictionaries containing scan results.
            output_path: The file path to save the HTML report.

        Returns:
            bool: True if the report was generated successfully, False otherwise.
        """

        if not output_path or not isinstance(output_path, str):
            logger.error("Output file path must be a valid string.")
            return False

        output_dir = os.path.dirname(os.path.abspath(output_path))
        if output_dir and not os.path.exists(output_dir):
            try:
                os.makedirs(output_dir, exist_ok=True)
            except OSError as e:
                logger.error("Failed to create output directory %s: %s", output_dir, e)
                return False

        try:
            html_content = self._build_html(results)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            logger.info("HTML report successfully generated at %s", output_path)
            return True
        except OSError as e:
            logger.error("Failed to write HTML report to %s: %s", output_path, e)
            return False
        except Exception as e:
            logger.error("Unexpected error generating HTML report: %s", e)
            return False

    def _build_html(self, results: list[dict[str, Any]]) -> str:
        """Constructs the complete HTML document string."""
        timestamp = datetime.now().strftime("%B %d, %Y &bull; %H:%M:%S")

        # Calculate statistics
        len(results)
        open_ports = [r for r in results if r.get("state") == "open"]
        len(open_ports)
        len(set(r.get("target") for r in results if r.get("target")))

        meta = results[0].get("_meta", {}) if results else {}
        duration = meta.get("duration", 0.0)
        security_score = meta.get("security_score", 100)
        global_risk = meta.get("global_risk", "Excellent")

        # Risk Distribution
        c_risk = sum(1 for r in open_ports if str(r.get("risk_level")).lower() == "critical")
        high_risk = sum(1 for r in open_ports if str(r.get("risk_level")).lower() == "high")
        medium_risk = sum(1 for r in open_ports if str(r.get("risk_level")).lower() == "medium")
        sum(1 for r in open_ports if str(r.get("risk_level")).lower() == "low")

        html = [
            "<!DOCTYPE html>",
            "<html lang='en'>",
            "<head>",
            "    <meta charset='UTF-8'>",
            "    <meta name='viewport' content='width=device-width, initial-scale=1.0'>",
            "    <title>SentinelScan Security Report</title>",
            "    <link href='https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap' rel='stylesheet'>",
            "    <style>",
            self.css,
            "    </style>",
            "</head>",
            "<body>",
            "    <div class='container'>",
            "        <header>",
            "            <div class='logo-container'>",
            "                <svg class='logo-icon' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'>",
            "                    <path d='M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'></path>",
            "                    <path d='M12 8v4'></path><path d='M12 16h.01'></path>",
            "                </svg>",
            "                <div class='logo-text'>",
            "                    <h1>SentinelScan</h1>",
            "                    <p>Advanced Threat Intelligence & Port Security Assessment</p>",
            "                </div>",
            "            </div>",
            "            <div class='report-meta'>",
            f"                <p><strong>Generated On:</strong><br>{timestamp}</p>",
            "            </div>",
            "        </header>",
            "        <h2 class='dashboard-title'>Executive Summary</h2>",
            "        <div class='dashboard'>",
            "            <div class='stat-card card-total'>",
            "                <div class='stat-card-header'>",
            "                    <h3>Security Score</h3>",
            "                    <svg class='icon' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2'><path d='M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'></path></svg>",
            "                </div>",
            f"                <div class='value'>{security_score}</div>",
            f"                <div style='margin-top: 8px; font-size: 0.9em;'>Risk Level: <strong style='color: var(--accent-color);'>{global_risk}</strong></div>",
            "            </div>",
            "            <div class='stat-card card-high'>",
            "                <div class='stat-card-header'>",
            "                    <h3>Critical & High Risk</h3>",
            "                    <svg class='icon' viewBox='0 0 24 24' fill='none' stroke='var(--risk-high)' stroke-width='2'><circle cx='12' cy='12' r='10'></circle><line x1='12' y1='8' x2='12' y2='12'></line><line x1='12' y1='16' x2='12.01' y2='16'></line></svg>",
            "                </div>",
            f"                <div class='value'>{c_risk + high_risk}</div>",
            "            </div>",
            "            <div class='stat-card card-medium'>",
            "                <div class='stat-card-header'>",
            "                    <h3>Medium Risk Exposures</h3>",
            "                    <svg class='icon' viewBox='0 0 24 24' fill='none' stroke='var(--risk-medium)' stroke-width='2'><path d='M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z'></path><line x1='12' y1='9' x2='12' y2='13'></line><line x1='12' y1='17' x2='12.01' y2='17'></line></svg>",
            "                </div>",
            f"                <div class='value'>{medium_risk}</div>",
            "            </div>",
            "            <div class='stat-card card-low'>",
            "                <div class='stat-card-header'>",
            "                    <h3>Scan Duration</h3>",
            "                    <svg class='icon' viewBox='0 0 24 24' fill='none' stroke='var(--text-secondary)' stroke-width='2'><circle cx='12' cy='12' r='10'></circle><polyline points='12 6 12 12 16 14'></polyline></svg>",
            "                </div>",
            f"                <div class='value' style='color: var(--text-primary);'>{duration}s</div>",
            "            </div>",
            "        </div>",
            "        <h2 class='dashboard-title'>Detailed Open Port Analysis</h2>",
            "        <div class='table-section'>",
            "            <div class='table-wrapper'>",
            "                <table>",
            "                    <thead>",
            "                        <tr>",
            "                            <th>Target Details</th>",
            "                            <th>Service Identity</th>",
            "                            <th>Risk Assessment</th>",
            "                            <th>Intelligence & Recommendations</th>",
            "                        </tr>",
            "                    </thead>",
            "                    <tbody>",
        ]

        if not open_ports:
            html.append(
                "                        <tr><td colspan='4' style='text-align:center; padding: 4rem; color: var(--success); font-weight: 600;'>No open ports or exposures detected. Secure!</td></tr>"
            )
        else:
            for result in open_ports:
                target = str(result.get("target", "Unknown"))
                port = str(result.get("port", "N/A"))
                proto = str(result.get("protocol", "TCP")).upper()
                service = str(result.get("service", "unknown"))
                banner = str(result.get("banner", "")).strip()
                risk = str(result.get("risk_level", "Info"))
                cvss = float(result.get("cvss", 0.0))
                mitre = str(result.get("mitre_attack", "N/A"))
                desc = str(result.get("description", "No description available."))
                rec = str(result.get("recommendation", "N/A"))

                # Get pre-parsed structured version info
                version_info = result.get("version", "")
                if version_info == "Unknown":
                    version_info = ""
                vendor_info = result.get("vendor", "")
                if vendor_info == "Unknown":
                    vendor_info = ""
                os_info = result.get("os_info", "")
                if os_info == "Unknown":
                    os_info = ""
                product_info = result.get("product", "")
                if product_info == "Unknown" or product_info.lower() == service.lower():
                    product_info = ""
                confidence = result.get("confidence", "Low")

                # Sanitize HTML
                target = self._escape_html(target)
                port = self._escape_html(port)
                proto = self._escape_html(proto)
                service = self._escape_html(service)
                banner = self._escape_html(banner)
                risk = self._escape_html(risk)
                desc = self._escape_html(desc)
                rec = self._escape_html(rec)

                html.append("                        <tr>")

                # Column 1: Target Details
                html.append("                            <td data-label='Target Details'>")
                html.append(f"                                <div class='strong'>{target}</div>")
                html.append(
                    f"                                <div class='small-text'>Port: <strong>{port}</strong> / {proto}</div>"
                )
                html.append(
                    "                                <div style='margin-top:0.5rem;'><span class='badge badge-open'>OPEN</span></div>"
                )
                html.append("                            </td>")

                # Column 2: Service Identity
                html.append("                            <td data-label='Service Identity'>")
                html.append(
                    f"                                <div class='strong'>{service.upper()}</div>"
                )
                if version_info or vendor_info or os_info or product_info:
                    html.append("                                <div class='small-text'>")
                    if vendor_info:
                        html.append(
                            f"Vendor: <strong>{self._escape_html(vendor_info)}</strong><br>"
                        )
                    if product_info:
                        html.append(
                            f"Product: <strong>{self._escape_html(product_info)}</strong><br>"
                        )
                    if version_info:
                        html.append(
                            f"Version: <strong>{self._escape_html(version_info)}</strong><br>"
                        )
                    if os_info:
                        html.append(f"OS: <strong>{self._escape_html(os_info)}</strong><br>")
                    html.append(f"Confidence: <strong>{confidence}</strong>")
                    html.append("                                </div>")
                if banner:
                    truncated = banner if len(banner) < 60 else banner[:57] + "..."
                    html.append(
                        f"                                <div class='mono' style='margin-top:0.5rem;' title='{banner}'>{truncated}</div>"
                    )
                html.append("                            </td>")

                # Column 3: Risk Assessment
                html.append("                            <td data-label='Risk Assessment'>")
                html.append(
                    f"                                <div style='margin-bottom:0.5rem;'><span class='badge risk-{risk}'>{risk} Risk</span></div>"
                )
                html.append(
                    f"                                <div class='small-text'>CVSS Base: <strong>{cvss:.1f}</strong></div>"
                )
                html.append("                            </td>")

                # Column 4: Intelligence & Recommendations
                html.append("                            <td data-label='Actionable Intelligence'>")
                if mitre != "N/A":
                    html.append(
                        f"                                <div style='font-size: 0.85em; color: var(--accent); margin-bottom: 5px;'>MITRE: {self._escape_html(mitre)}</div>"
                    )
                html.append(
                    f"                                <div class='small-text' style='color: var(--text-primary); margin-bottom: 0.5rem;'>{desc}</div>"
                )
                html.append("                                <div class='rec-block'>")
                html.append(
                    "                                    <div class='rec-title'>Recommendation</div>"
                )
                html.append(
                    f"                                    <div class='rec-text'>{rec}</div>"
                )
                html.append("                                </div>")
                html.append("                            </td>")

                html.append("                        </tr>")

        html.extend(
            [
                "                    </tbody>",
                "                </table>",
                "            </div>",
                "        </div>",
                "    </div>",
                "</body>",
                "</html>",
            ]
        )

        return "\n".join(html)

    def _escape_html(self, text: str) -> str:
        """Escapes basic HTML characters to prevent XSS."""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )
