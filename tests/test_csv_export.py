"""Tests for the CSV findings export (findings.csv) and its wiring into
`cloudg report`, `cloudg ingest`, `cloudg gate`, `cloudg run` and the engine."""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from cloudg.cli import cli
from cloudg.config import REPORT_FORMATS, CloudGConfig
from cloudg.renderers.csv_export import CSV_COLUMNS, CSVExporter
from cloudg.renderers.json_export import JSONExporter
from cloudg.schema.models import (
    AssetType,
    CloudAsset,
    CloudProvider,
    Finding,
    ScanResult,
    Severity,
)

ARN = "arn:aws:s3:::data-bucket"
FIXTURE = Path(__file__).parent / "fixtures" / "ci" / "findings.json"


def _asset(**overrides: Any) -> CloudAsset:
    fields: dict[str, Any] = {
        "id": "bucket-1",
        "arn": ARN,
        "name": "data-bucket",
        "asset_type": AssetType.S3_BUCKET,
        "provider": CloudProvider.AWS,
        "region": "us-east-1",
        "account_id": "111111111111",
    }
    fields.update(overrides)
    return CloudAsset(**fields)


def _finding(**overrides: Any) -> Finding:
    fields: dict[str, Any] = {
        "id": "f-1",
        "resource_id": "bucket-1",
        "resource_arn": ARN,
        "severity": Severity.HIGH,
        "title": "S3 bucket is public",
        "description": "d",
        "remediation": "Block public access.",
        "source_tool": "prowler",
        "source_finding_id": "s3_bucket_public_access",
        "compliance_frameworks": ["CIS-AWS-3.0", "PCI-DSS"],
        "detected_at": datetime(2026, 11, 1, 6, 0, 0),
    }
    fields.update(overrides)
    return Finding(**fields)


def _result(findings: list[Finding], assets: list[CloudAsset] | None = None) -> ScanResult:
    return ScanResult(assets=[_asset()] if assets is None else assets, findings=findings)


def _rows(result: ScanResult) -> list[dict[str, str]]:
    return list(CSVExporter().rows(result))


def _read(path: Path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def invoke(*args: str) -> Any:
    return CliRunner().invoke(cli, list(args), catch_exceptions=False)


# ── Rows ─────────────────────────────────────────────────────────────


class TestRows:
    def test_columns_are_stable(self) -> None:
        assert CSV_COLUMNS == (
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

    def test_one_full_row(self) -> None:
        (row,) = _rows(_result([_finding()]))
        assert row == {
            "id": "f-1",
            "severity": "HIGH",
            "risk_score": "7.5",
            "status": "open",
            "title": "S3 bucket is public",
            "provider": "AWS",
            "account_id": "111111111111",
            "region": "us-east-1",
            "resource_id": "bucket-1",
            "resource_arn": ARN,
            "resource_type": "S3_BUCKET",
            "scanners": "prowler",
            "check_id": "s3_bucket_public_access",
            "compliance_frameworks": "CIS-AWS-3.0;PCI-DSS",
            "remediation": "Block public access.",
            "detected_at": "2026-11-01T06:00:00",
        }

    def test_row_keys_follow_the_column_order(self) -> None:
        (row,) = _rows(_result([_finding()]))
        assert tuple(row) == CSV_COLUMNS

    def test_suppressed_status(self) -> None:
        (row,) = _rows(_result([_finding(is_suppressed=True)]))
        assert row["status"] == "suppressed"

    def test_merged_scanners_are_semicolon_joined(self) -> None:
        (row,) = _rows(_result([_finding(source_tool="prowler, scoutsuite,  ,checkov")]))
        assert row["scanners"] == "prowler;scoutsuite;checkov"

    def test_prowler_finding_id_gives_the_check_name(self) -> None:
        long_id = "prowler-aws-s3_bucket_public_access-111111111111-us-east-1-data-bucket"
        (row,) = _rows(_result([_finding(source_finding_id=long_id)]))
        assert row["check_id"] == "s3_bucket_public_access"

    def test_check_id_falls_back_to_the_title(self) -> None:
        (row,) = _rows(_result([_finding(source_finding_id=None, title="Root has no MFA!")]))
        assert row["check_id"] == "root-has-no-mfa"

    def test_asset_found_by_arn_when_the_id_differs(self) -> None:
        (row,) = _rows(_result([_finding(resource_id=ARN)]))
        assert row["region"] == "us-east-1"
        assert row["resource_type"] == "S3_BUCKET"

    def test_missing_asset_and_optional_fields_are_empty(self) -> None:
        finding = _finding(
            resource_id="gone",
            resource_arn=None,
            remediation=None,
            compliance_frameworks=[],
        )
        (row,) = _rows(_result([finding], assets=[]))
        for column in (
            "provider",
            "account_id",
            "region",
            "resource_arn",
            "resource_type",
            "remediation",
            "compliance_frameworks",
        ):
            assert row[column] == "", column

    def test_asset_without_account(self) -> None:
        (row,) = _rows(_result([_finding()], assets=[_asset(account_id=None)]))
        assert row["account_id"] == ""

    def test_arn_taken_from_the_asset_when_the_finding_has_none(self) -> None:
        (row,) = _rows(_result([_finding(resource_arn=None)]))
        assert row["resource_arn"] == ARN

    def test_cvss_changes_the_risk_score(self) -> None:
        (row,) = _rows(_result([_finding(cvss_score=9.5)]))
        assert row["risk_score"] == "8.5"

    def test_no_findings_no_rows(self) -> None:
        assert _rows(_result([])) == []


# ── Formula injection ────────────────────────────────────────────────


class TestFormulaInjection:
    @pytest.mark.parametrize(
        "payload",
        [
            '=HYPERLINK("http://evil","x")',
            "+1+1",
            "-2+3",
            "@SUM(A1:A2)",
            "\t=1+1",
            "\r=1+1",
            "=cmd|' /C calc'!A0",
            "==",
            "=",
        ],
    )
    def test_dangerous_first_characters_are_quoted(self, payload: str) -> None:
        (row,) = _rows(_result([_finding(title=payload, remediation=payload)]))
        assert row["title"] == "'" + payload
        assert row["remediation"] == "'" + payload

    def test_every_column_is_guarded(self) -> None:
        finding = _finding(
            id="=id",
            resource_id="+res",
            resource_arn="-arn",
            source_tool="@tool",
            source_finding_id="=check",
            compliance_frameworks=["=CIS", "PCI"],
        )
        (row,) = _rows(_result([finding], assets=[]))
        assert row["id"] == "'=id"
        assert row["resource_id"] == "'+res"
        assert row["resource_arn"] == "'-arn"
        assert row["scanners"] == "'@tool"
        assert row["check_id"] == "'=check"
        assert row["compliance_frameworks"] == "'=CIS;PCI"

    @pytest.mark.parametrize("safe", ["a=b", " =1", "1-2", "e@mail", "", "'=already"])
    def test_harmless_text_is_untouched(self, safe: str) -> None:
        (row,) = _rows(_result([_finding(title=safe)]))
        assert row["title"] == safe

    def test_cell_values(self) -> None:
        assert CSVExporter._cell(None) == ""
        assert CSVExporter._cell([]) == ""
        assert CSVExporter._cell(["a", 1]) == "a;1"
        assert CSVExporter._cell(["-x"]) == "'-x"
        assert CSVExporter._cell(7.5) == "7.5"
        assert CSVExporter._cell(-1) == "'-1"


# ── The file ─────────────────────────────────────────────────────────


class TestExport:
    def test_writes_header_and_rows(self, tmp_path: Path) -> None:
        path = CSVExporter(str(tmp_path)).export(_result([_finding(), _finding(id="f-2")]))
        assert path == tmp_path / "findings.csv"
        rows = _read(path)
        assert [r["id"] for r in rows] == ["f-1", "f-2"]

    def test_empty_findings_gives_a_header_only(self, tmp_path: Path) -> None:
        path = CSVExporter(str(tmp_path)).export(_result([]))
        text = path.read_bytes().decode("utf-8-sig")
        assert text == ",".join(CSV_COLUMNS) + "\r\n"

    def test_utf8_with_bom(self, tmp_path: Path) -> None:
        path = CSVExporter(str(tmp_path)).export(_result([_finding(title="Bücket ☁️ 公开")]))
        raw = path.read_bytes()
        assert raw.startswith(b"\xef\xbb\xbf")
        assert _read(path)[0]["title"] == "Bücket ☁️ 公开"

    def test_commas_quotes_and_newlines_round_trip(self, tmp_path: Path) -> None:
        tricky = 'Line one, with comma\nline "two"\r\nand a ; semicolon'
        path = CSVExporter(str(tmp_path)).export(
            _result([_finding(title=tricky, remediation='Say "no"')])
        )
        (row,) = _read(path)
        assert row["title"] == tricky
        assert row["remediation"] == 'Say "no"'

    def test_creates_the_directory_and_takes_a_filename(self, tmp_path: Path) -> None:
        out = tmp_path / "a" / "b"
        path = CSVExporter(str(out)).export(_result([_finding()]), filename="audit.csv")
        assert path == out / "audit.csv"
        assert len(_read(path)) == 1

    def test_overwrites_an_older_file(self, tmp_path: Path) -> None:
        exporter = CSVExporter(str(tmp_path))
        exporter.export(_result([_finding(), _finding(id="f-2")]))
        path = exporter.export(_result([]))
        assert _read(path) == []

    def test_output_dir_that_is_a_file_fails(self, tmp_path: Path) -> None:
        blocker = tmp_path / "file"
        blocker.write_text("x")
        with pytest.raises(OSError):
            CSVExporter(str(blocker)).export(_result([_finding()]))

    def test_thousand_findings(self, tmp_path: Path) -> None:
        findings = [_finding(id=f"f-{i}") for i in range(1000)]
        assert len(_read(CSVExporter(str(tmp_path)).export(_result(findings)))) == 1000


# ── CLI and engine wiring ────────────────────────────────────────────


class TestWiring:
    def test_csv_is_a_known_report_format(self) -> None:
        assert "csv" in REPORT_FORMATS
        cfg = CloudGConfig.model_validate({"report": {"formats": ["CSV", "json"]}})
        assert cfg.report.formats == ["csv", "json"]

    def test_csv_is_off_by_default(self) -> None:
        assert "csv" not in CloudGConfig().report.formats

    def test_report_format_csv(self, tmp_path: Path) -> None:
        out = tmp_path / "out"
        result = invoke("report", "-i", str(FIXTURE), "-o", str(out), "--format", "csv")
        assert result.exit_code == 0, result.output
        assert sorted(p.name for p in out.iterdir()) == ["findings.csv"]
        rows = _read(out / "findings.csv")
        assert len(rows) == json.loads(FIXTURE.read_text())["summary"]["total_findings"]
        assert {r["provider"] for r in rows} == {"AWS"}

    def test_report_all_includes_csv(self, tmp_path: Path) -> None:
        out = tmp_path / "out"
        result = invoke("report", "-i", str(FIXTURE), "-o", str(out))
        assert result.exit_code == 0, result.output
        assert (out / "findings.csv").exists()
        assert "CSV" in result.output

    def test_report_csv_may_share_the_input_directory(self, tmp_path: Path) -> None:
        src = tmp_path / "findings.json"
        src.write_text(FIXTURE.read_text())
        result = invoke("report", "-i", str(src), "-o", str(tmp_path), "--format", "csv")
        assert result.exit_code == 0, result.output
        assert (tmp_path / "findings.csv").exists()

    def test_report_from_raw_findings(self, tmp_path: Path) -> None:
        raw = tmp_path / "raw-findings.json"
        raw.write_text(json.dumps([_finding().model_dump(mode="json")]))
        result = invoke("report", "-i", str(raw), "-o", str(tmp_path / "o"), "--format", "csv")
        assert result.exit_code == 0, result.output
        (row,) = _read(tmp_path / "o" / "findings.csv")
        assert row["provider"] == ""  # raw findings carry no assets

    def test_report_rejects_unknown_format(self, tmp_path: Path) -> None:
        result = CliRunner().invoke(cli, ["report", "-i", str(FIXTURE), "--format", "xlsx"])
        assert result.exit_code == 2

    def test_ingest_format_csv(self, tmp_path: Path) -> None:
        trivy = tmp_path / "trivy.json"
        trivy.write_text(
            json.dumps(
                {
                    "ArtifactName": "app:1",
                    "Results": [
                        {
                            "Target": "app:1",
                            "Vulnerabilities": [
                                {
                                    "VulnerabilityID": "CVE-2026-0001",
                                    "PkgName": "openssl",
                                    "Severity": "CRITICAL",
                                    "Title": "=1+1 overflow",
                                }
                            ],
                        }
                    ],
                }
            )
        )
        out = tmp_path / "out"
        result = invoke("ingest", "--trivy", str(trivy), "-o", str(out), "--format", "csv")
        assert result.exit_code == 0, result.output
        assert not (out / "findings.json").exists()
        rows = _read(out / "findings.csv")
        assert rows and all(not r["title"].startswith("=") for r in rows)

    def test_gate_csv(self, tmp_path: Path) -> None:
        target = tmp_path / "nested" / "gate.csv"
        result = invoke("gate", "-i", str(FIXTURE), "--fail-on", "never", "--csv", str(target))
        assert result.exit_code == 0, result.output
        assert len(_read(target)) == 4
        assert "CSV" in result.output

    def test_gate_without_csv_writes_none(self, tmp_path: Path) -> None:
        src = tmp_path / "findings.json"
        src.write_text(FIXTURE.read_text())
        invoke("gate", "-i", str(src), "--fail-on", "never")
        assert not list(tmp_path.glob("*.csv"))

    def test_gate_still_fails_and_writes_csv(self, tmp_path: Path) -> None:
        from cloudg.gate import EXIT_GATE_FAILED

        target = tmp_path / "gate.csv"
        result = invoke("gate", "-i", str(FIXTURE), "--fail-on", "low", "--csv", str(target))
        assert result.exit_code == EXIT_GATE_FAILED
        assert target.exists()

    def test_run_render_phase_writes_csv_when_listed(self, tmp_path: Path) -> None:
        from cloudg.cli_run_helpers import _render_run_reports

        cfg = CloudGConfig.model_validate({"report": {"formats": ["csv"]}})
        result = _result([_finding()])
        _render_run_reports(result, {"nodes": [], "links": []}, [], [], tmp_path, cfg)
        assert sorted(p.name for p in tmp_path.iterdir()) == ["findings.csv"]

    def test_engine_writes_csv_when_listed(self, tmp_path: Path) -> None:
        from cloudg.api import CloudGEngine

        engine = CloudGEngine(CloudGConfig.model_validate({"report": {"formats": ["csv"]}}))
        paths = engine._write_reports(_result([_finding()]), tmp_path)
        assert paths == {"csv": tmp_path / "findings.csv"}

    def test_csv_matches_findings_json(self, tmp_path: Path) -> None:
        result = _result([_finding(), _finding(id="f-2", severity=Severity.LOW)])
        data = json.loads(JSONExporter(str(tmp_path)).export(result).read_text())
        rows = _read(CSVExporter(str(tmp_path)).export(result))
        assert [r["id"] for r in rows] == [f["id"] for f in data["findings"]]
