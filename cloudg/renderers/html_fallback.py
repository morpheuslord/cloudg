"""The plain HTML page written when the report template cannot be used.

:class:`~cloudg.renderers.html_report.HTMLReportGenerator` falls back to this
page when ``report.html.j2`` is missing or fails to render, so a scan always
leaves a readable report behind. It shows the headline counts and a findings
table, without charts, maps or scripts.

Every value is HTML-escaped: titles, resource IDs and remediation text come
from scanner output.
"""

from __future__ import annotations

from html import escape
from typing import Any

__all__ = ["FallbackReport"]

# Inline style of the severity cell, by severity
_SEVERITY_STYLE = {
    "CRITICAL": "color:#E74C3C;font-weight:bold",
    "HIGH": "color:#E67E22;font-weight:bold",
    "MEDIUM": "color:#F1C40F",
    "LOW": "color:#3498DB",
    "INFO": "color:#95A5A6",
}

# Everything up to the body: it holds no data, only the page's styles
_HEAD = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CloudG Security Report</title>
<style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: 'Inter', -apple-system, sans-serif; background: #0F172A; color: #E2E8F0; }
    .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
    h1 { color: #F8FAFC; margin-bottom: 8px; font-size: 28px; }
    .subtitle { color: #94A3B8; margin-bottom: 30px; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 30px; }
    .card {
        background: #1E293B; border-radius: 12px; padding: 20px;
        border: 1px solid #334155;
    }
    .card h3 { color: #94A3B8; font-size: 12px; text-transform: uppercase; letter-spacing: 1px; }
    .card .value { font-size: 36px; font-weight: 700; color: #F8FAFC; margin-top: 8px; }
    .card.critical .value { color: #EF4444; }
    .card.high .value { color: #F97316; }
    .card.medium .value { color: #EAB308; }
    table {
        width: 100%; border-collapse: collapse; background: #1E293B;
        border-radius: 12px; overflow: hidden; margin-top: 20px;
    }
    th { background: #334155; color: #94A3B8; padding: 12px 16px; text-align: left; font-size: 12px; text-transform: uppercase; letter-spacing: 1px; }
    td { padding: 12px 16px; border-bottom: 1px solid #334155; font-size: 14px; }
    tr:hover { background: #334155; }
    code { background: #334155; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
    h2 { color: #F8FAFC; margin: 30px 0 10px; }
</style>
</head>
<body>
"""


class FallbackReport:
    """A self-contained page from the template data of one report."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def render(self) -> str:
        """The whole page as one HTML string."""
        data = self._data
        findings_rows = self._rows()
        scan_id = escape(str(data["scan_id"]))
        provider = escape(str(data["provider"]))
        account_id = escape(str(data["account_id"]))
        return (
            _HEAD
            + f"""<div class="container">
    <h1>☁️ CloudG Security Report</h1>
    <p class="subtitle">Scan ID: {scan_id} | Provider: {provider} | Account: {account_id}</p>

    <div class="cards">
        <div class="card"><h3>Total Assets</h3><div class="value">{data["total_assets"]}</div></div>
        <div class="card"><h3>Total Findings</h3><div class="value">{data["total_findings"]}</div></div>
        <div class="card critical"><h3>Critical</h3><div class="value">{data["severity_counts"].get("CRITICAL", 0)}</div></div>
        <div class="card high"><h3>High</h3><div class="value">{data["severity_counts"].get("HIGH", 0)}</div></div>
        <div class="card medium"><h3>Medium</h3><div class="value">{data["severity_counts"].get("MEDIUM", 0)}</div></div>
    </div>

    <h2>Security Findings</h2>
    <table>
        <thead><tr><th>Severity</th><th>Title</th><th>Resource</th><th>Source</th><th>Remediation</th></tr></thead>
        <tbody>{findings_rows}</tbody>
    </table>
</div>
</body>
</html>"""
        )

    def _rows(self) -> str:
        """One table row per finding, in the order the findings came in."""
        return "".join(self._row(finding) for finding in self._data["findings"])

    @staticmethod
    def _row(finding: dict[str, Any]) -> str:
        sev = str(finding.get("severity", "INFO"))
        resource = finding.get("resource_arn") or finding.get("resource_id") or ""
        remediation = str(finding.get("remediation") or "")[:100]
        return f"""
                <tr>
                    <td style="{_SEVERITY_STYLE.get(sev, "")}">{escape(sev)}</td>
                    <td>{escape(str(finding.get("title") or ""))}</td>
                    <td><code>{escape(str(resource))}</code></td>
                    <td>{escape(str(finding.get("source_tool") or ""))}</td>
                    <td>{escape(remediation)}</td>
                </tr>"""
