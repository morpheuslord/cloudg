"""CSV export of findings (findings.csv), one row per finding.

Made for auditors who open the file in Excel or a spreadsheet tool, so
the columns are fixed, lists are joined with ``;``, the file is UTF-8 with
a byte order mark (Excel then reads non-ASCII text correctly), and any
cell that a spreadsheet would run as a formula gets a leading ``'``.
"""

from __future__ import annotations

import csv
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from cloudg.renderers.sarif import check_id
from cloudg.schema.models import CloudAsset, Finding, ScanResult

logger = logging.getLogger(__name__)

#: Column order of findings.csv. New columns are only ever added at the end.
CSV_COLUMNS: tuple[str, ...] = (
    "id",
    "severity",
    "risk_score",
    "status",
    "title",
    "provider",
    "account_id",
    "region",
    "resource_id",
    "resource_arn",
    "resource_type",
    "scanners",
    "check_id",
    "compliance_frameworks",
    "remediation",
    "detected_at",
)

# A cell starting with one of these is run as a formula by Excel, LibreOffice
# and Google Sheets (CSV injection), so it is written with a leading quote.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class CSVExporter:
    """Exports the findings of a scan result to findings.csv.

    Suppressed findings are kept, with ``status`` set to ``suppressed``.
    Provider, account, region and resource type come from the asset the
    finding points at (by id, then by ARN) and are empty when the scan
    collected no such asset, as after `cloudg ingest`.
    """

    def __init__(self, output_dir: str = ".") -> None:
        self._output_dir = Path(output_dir)

    def export(self, scan_result: ScanResult, filename: str = "findings.csv") -> Path:
        """Write findings.csv and return its path."""
        self._output_dir.mkdir(parents=True, exist_ok=True)
        output_path = self._output_dir / filename
        with open(output_path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, quoting=csv.QUOTE_MINIMAL)
            writer.writeheader()
            writer.writerows(self.rows(scan_result))
        logger.info("Exported findings CSV to %s", output_path)
        return output_path

    def rows(self, scan_result: ScanResult) -> Iterator[dict[str, str]]:
        """One row per finding, every cell already made safe for a spreadsheet."""
        by_id = {a.id: a for a in scan_result.assets}
        by_arn = {a.arn: a for a in scan_result.assets if a.arn}
        for finding in scan_result.findings:
            asset = by_id.get(finding.resource_id) or by_arn.get(finding.resource_arn or "")
            yield {name: self._cell(value) for name, value in self._row(finding, asset).items()}

    @staticmethod
    def _row(finding: Finding, asset: CloudAsset | None) -> dict[str, Any]:
        """The raw values of one finding's row, in column order."""
        where: dict[str, Any] = (
            {
                "provider": asset.provider.value,
                "account_id": asset.account_id,
                "region": asset.region,
                "arn": asset.arn,
                "type": asset.asset_type.value,
            }
            if asset
            else {}
        )
        return {
            "id": finding.id,
            "severity": finding.severity.value,
            "risk_score": finding.risk_score,
            "status": "suppressed" if finding.is_suppressed else "open",
            "title": finding.title,
            "provider": where.get("provider"),
            "account_id": where.get("account_id"),
            "region": where.get("region"),
            "resource_id": finding.resource_id,
            "resource_arn": finding.resource_arn or where.get("arn"),
            "resource_type": where.get("type"),
            # A finding merged across scanners has "prowler, scoutsuite"
            "scanners": [t.strip() for t in finding.source_tool.split(",") if t.strip()],
            "check_id": check_id(finding),
            "compliance_frameworks": finding.compliance_frameworks,
            "remediation": finding.remediation,
            "detected_at": finding.detected_at.isoformat(),
        }

    @staticmethod
    def _cell(value: Any) -> str:
        """Text of one cell: lists joined with ``;``, None as empty, formulas defused."""
        if value is None:
            return ""
        text = ";".join(str(v) for v in value) if isinstance(value, list) else str(value)
        return "'" + text if text.startswith(_FORMULA_PREFIXES) else text
