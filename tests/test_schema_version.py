"""Tests for the schema_version stamp: the SchemaVersion class, every JSON
file that carries it, and every reader that has to tolerate it."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from cloudg.cli import cli
from cloudg.schema.models import (
    AssetType,
    CloudAsset,
    CloudProvider,
    EdgeType,
    Finding,
    NetworkEdge,
    ScanResult,
    Severity,
)
from cloudg.schema.versioning import (
    OUTPUT_SCHEMA,
    SCHEMA_VERSION,
    SCHEMA_VERSION_KEY,
    SchemaVersion,
)

LOGGER = "cloudg.schema.versioning"
FIXTURE = Path(__file__).parent / "fixtures" / "ci" / "findings.json"


def _assets() -> list[CloudAsset]:
    return [
        CloudAsset(
            id=f"i-{n}",
            arn=f"arn:aws:ec2:us-east-1:111111111111:instance/i-{n}",
            name=f"web-{n}",
            asset_type=AssetType.EC2,
            provider=CloudProvider.AWS,
            region="us-east-1",
            account_id="111111111111",
        )
        for n in (1, 2)
    ]


def _finding() -> Finding:
    return Finding(
        resource_id="i-1",
        resource_arn="arn:aws:ec2:us-east-1:111111111111:instance/i-1",
        severity=Severity.HIGH,
        title="Open port",
        description="d",
        source_tool="prowler",
        compliance_frameworks=["CIS"],
    )


def _inventory() -> Any:
    from cloudg.inventory.mapper_result import InventoryResult

    edge = NetworkEdge(source_id="i-1", target_id="i-2", edge_type=EdgeType.CONTAINS)
    return InventoryResult(
        assets=_assets(),
        edges=[edge],
        providers=["aws"],
        organization={"organization_id": "o-1", "accounts": {}, "ous": {}},
    )


def _restamp(path: Path, version: Any) -> None:
    """Rewrite a JSON file with another schema_version (or none, for _MISSING)."""
    data = json.loads(path.read_text())
    data.pop(SCHEMA_VERSION_KEY, None)
    if version is not _MISSING:
        data = {SCHEMA_VERSION_KEY: version, **data}
    path.write_text(json.dumps(data))


_MISSING = object()


def invoke(*args: str) -> Any:
    return CliRunner().invoke(cli, list(args), catch_exceptions=False)


def _version_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == LOGGER]


# ── SchemaVersion ────────────────────────────────────────────────────


class TestSchemaVersion:
    def test_current_version(self) -> None:
        assert SCHEMA_VERSION == "1.0"
        assert SCHEMA_VERSION_KEY == "schema_version"
        assert OUTPUT_SCHEMA.version == "1.0"
        assert OUTPUT_SCHEMA.major == 1

    @pytest.mark.parametrize(
        ("value", "parsed"),
        [
            ("1.0", (1, 0)),
            ("1.12", (1, 12)),
            ("10.3", (10, 3)),
            ("1", None),
            ("1.0.0", None),
            ("v1.0", None),
            (" 1.0", None),
            ("1.0\n", None),
            ("", None),
            ("abc", None),
            ("١.٠", None),  # Arabic-Indic digits are not a version
            (1.0, None),
            (1, None),
            (None, None),
            (["1.0"], None),
            ("9" * 5000 + ".0", None),  # would overflow int() digit limits
            ("123456.654321", (123456, 654321)),
        ],
    )
    def test_parse(self, value: Any, parsed: tuple[int, int] | None) -> None:
        assert SchemaVersion.parse(value) == parsed

    @pytest.mark.parametrize("bad", ["1", "one", "", "1.0.0"])
    def test_constructor_rejects_a_bad_version(self, bad: str) -> None:
        with pytest.raises(ValueError):
            SchemaVersion(bad)

    def test_stamp_puts_the_version_first(self) -> None:
        stamped = OUTPUT_SCHEMA.stamp({"b": 1, "a": 2})
        assert list(stamped) == ["schema_version", "b", "a"]
        assert stamped["schema_version"] == "1.0"

    def test_stamp_does_not_change_the_input(self) -> None:
        data = {"a": 1}
        OUTPUT_SCHEMA.stamp(data)
        assert data == {"a": 1}

    def test_stamp_replaces_an_old_stamp(self) -> None:
        stamped = OUTPUT_SCHEMA.stamp({"a": 1, "schema_version": "0.1"})
        assert stamped == {"schema_version": "1.0", "a": 1}
        assert list(stamped)[0] == "schema_version"

    def test_stamp_empty_dict(self) -> None:
        assert OUTPUT_SCHEMA.stamp({}) == {"schema_version": "1.0"}

    @pytest.mark.parametrize("value", [[1, 2], [], "text", None, 3])
    def test_stamp_leaves_non_objects_alone(self, value: Any) -> None:
        assert OUTPUT_SCHEMA.stamp(value) == value

    def test_custom_version_and_key(self) -> None:
        v = SchemaVersion("2.3", key="format")
        assert v.stamp({"x": 1}) == {"format": "2.3", "x": 1}

    @pytest.mark.parametrize("version", ["1.0", "1.1", "1.99"])
    def test_read_same_major_is_silent(
        self, version: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            data = OUTPUT_SCHEMA.read({"schema_version": version, "a": 1, "new_field": 2})
        assert data == {"a": 1, "new_field": 2}  # unknown fields are kept, not rejected
        assert _version_warnings(caplog) == []

    def test_read_without_stamp_is_silent(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            assert OUTPUT_SCHEMA.read({"a": 1}) == {"a": 1}
        assert _version_warnings(caplog) == []

    @pytest.mark.parametrize("version", ["2.0", "0.9", "99.0", "1", "x.y", 1, None, ["1.0"], {}])
    def test_read_unknown_major_or_garbage_warns(
        self, version: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            data = OUTPUT_SCHEMA.read({"schema_version": version, "a": 1}, "some.json")
        assert data == {"a": 1}
        (message,) = _version_warnings(caplog)
        assert "some.json" in message
        assert "1.x" in message

    def test_warning_does_not_echo_a_huge_value(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            OUTPUT_SCHEMA.read({"schema_version": "9" * 10_000})
        (message,) = _version_warnings(caplog)
        assert len(message) < 200

    @pytest.mark.parametrize("value", [[{"a": 1}], [], "text", None, 5])
    def test_read_leaves_non_objects_alone(self, value: Any) -> None:
        assert OUTPUT_SCHEMA.read(value) == value


# ── Writers ──────────────────────────────────────────────────────────


class TestWriters:
    def test_findings_json(self, tmp_path: Path) -> None:
        from cloudg.renderers.json_export import JSONExporter

        path = JSONExporter(str(tmp_path)).export(ScanResult(findings=[_finding()]))
        data = json.loads(path.read_text())
        assert list(data)[0] == "schema_version"
        assert data["schema_version"] == "1.0"
        assert {"metadata", "summary", "assets", "findings", "compliance", "edges", "graph"} <= set(
            data
        )

    def test_inventory_files(self, tmp_path: Path) -> None:
        paths = _inventory().export(tmp_path)
        for key in ("map", "graph", "dependencies", "organization"):
            data = json.loads(paths[key].read_text())
            assert data["schema_version"] == "1.0", key
        assert paths["graphml"].read_text().startswith("<?xml")

    def test_asset_and_compliance_maps(self, tmp_path: Path) -> None:
        from cloudg.config import CloudGConfig
        from cloudg.inventory.mapper import InventoryMapper

        paths = InventoryMapper(CloudGConfig()).export_merged(_inventory(), [_finding()], tmp_path)
        asset_map = json.loads(paths["asset_map"].read_text())
        compliance_map = json.loads(paths["compliance_map"].read_text())
        assert asset_map["schema_version"] == compliance_map["schema_version"] == "1.0"
        assert compliance_map["frameworks"]["CIS"]["findings"] == 1

    def test_rag_index_but_not_the_chunks(self, tmp_path: Path) -> None:
        from cloudg.graph.builder import GraphBuilder
        from cloudg.graph.rag_export import RAGExporter

        builder = GraphBuilder()
        graph = builder.build(_assets(), [])
        paths = RAGExporter().export_all(_assets(), [], graph, output_dir=tmp_path)
        assert json.loads(paths["index"].read_text())["schema_version"] == "1.0"
        for line in paths["chunks"].read_text().splitlines():
            assert "schema_version" not in json.loads(line)

    def test_raw_findings_stays_a_list(self, tmp_path: Path) -> None:
        from cloudg.cli import _write_raw_findings

        path = _write_raw_findings([_finding()], tmp_path)
        assert isinstance(json.loads(path.read_text()), list)

    def test_collect_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import cloudg.cli as cli_module

        async def fake_collect(provider: str, resolver: Any, kwargs: Any) -> dict[str, Any]:
            return {"assets": [a.model_dump(mode="json") for a in _assets()], "edges": []}

        monkeypatch.setattr(cli_module, "_collect_inventory", fake_collect)
        result = invoke("collect", "-p", "aws", "-o", str(tmp_path))
        assert result.exit_code == 0, result.output
        data = json.loads((tmp_path / "inventory-aws.json").read_text())
        assert data["schema_version"] == "1.0"
        assert len(data["assets"]) == 2

    def test_deps_json(self, tmp_path: Path) -> None:
        _inventory().export(tmp_path)
        overview = json.loads(invoke("deps", "--json", "-m", str(tmp_path)).stdout)
        tree = json.loads(invoke("deps", "i-1", "--json", "-m", str(tmp_path)).stdout)
        assert overview["schema_version"] == tree["schema_version"] == "1.0"
        assert tree["asset"]["name"] == "web-1"

    def test_gate_json(self) -> None:
        result = invoke("gate", "-i", str(FIXTURE), "--fail-on", "never", "--json")
        data = json.loads(result.stdout)
        assert data["schema_version"] == "1.0"
        assert data["passed"] is True

    def test_sarif_keeps_its_own_version(self, tmp_path: Path) -> None:
        from cloudg.renderers.sarif import build_sarif

        doc = build_sarif(ScanResult(findings=[_finding()]))
        assert "schema_version" not in doc
        assert doc["version"] == "2.1.0"


# ── Readers ──────────────────────────────────────────────────────────


class TestReaders:
    def _findings_json(self, tmp_path: Path, version: Any) -> Path:
        from cloudg.renderers.json_export import JSONExporter

        path = JSONExporter(str(tmp_path)).export(
            ScanResult(scan_id="scan-1", assets=_assets(), findings=[_finding()])
        )
        _restamp(path, version)
        return path

    @pytest.mark.parametrize("version", ["1.0", "1.7", _MISSING])
    def test_report_reads_known_versions_quietly(
        self, tmp_path: Path, version: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        src = self._findings_json(tmp_path / "in", version)
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            result = invoke(
                "report", "-i", str(src), "-o", str(tmp_path / "out"), "--format", "json"
            )
        assert result.exit_code == 0, result.output
        assert _version_warnings(caplog) == []
        data = json.loads((tmp_path / "out" / "findings.json").read_text())
        assert data["metadata"]["scan_id"] == "scan-1"
        assert data["schema_version"] == "1.0"  # rewritten with this cloudg's version

    @pytest.mark.parametrize("version", ["2.0", "0.1", "banana", 2])
    def test_report_warns_on_unknown_major_and_still_reads(
        self, tmp_path: Path, version: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        src = self._findings_json(tmp_path / "in", version)
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            result = invoke(
                "report", "-i", str(src), "-o", str(tmp_path / "out"), "--format", "json"
            )
        assert result.exit_code == 0, result.output
        assert len(_version_warnings(caplog)) == 1
        assert len(json.loads((tmp_path / "out" / "findings.json").read_text())["findings"]) == 1

    def test_report_on_the_unstamped_ci_fixture(self, tmp_path: Path) -> None:
        assert "schema_version" not in json.loads(FIXTURE.read_text())
        result = invoke("report", "-i", str(FIXTURE), "-o", str(tmp_path), "--format", "json")
        assert result.exit_code == 0, result.output

    def test_report_on_a_stamped_raw_list_is_still_an_error_free_list(self, tmp_path: Path) -> None:
        raw = tmp_path / "raw-findings.json"
        raw.write_text(json.dumps([_finding().model_dump(mode="json")]))
        result = invoke("report", "-i", str(raw), "-o", str(tmp_path / "o"), "--format", "json")
        assert result.exit_code == 0, result.output

    def test_report_on_only_a_version_is_an_empty_report(self, tmp_path: Path) -> None:
        src = tmp_path / "findings.json"
        src.write_text('{"schema_version": "1.0"}')
        result = invoke("report", "-i", str(src), "-o", str(tmp_path / "o"), "--format", "json")
        assert result.exit_code == 0, result.output
        assert json.loads((tmp_path / "o" / "findings.json").read_text())["findings"] == []

    def test_gate_reads_a_newer_major(self, tmp_path: Path, caplog) -> None:
        src = self._findings_json(tmp_path, "3.0")
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            result = invoke("gate", "-i", str(src), "--fail-on", "high")
        assert result.exit_code == 4  # still evaluated: one HIGH finding
        assert _version_warnings(caplog)

    @pytest.mark.parametrize("version", ["1.0", "1.4", _MISSING, "2.0"])
    def test_inventory_load(self, tmp_path: Path, version: Any, caplog) -> None:
        from cloudg.inventory.mapper_result import InventoryResult

        paths = _inventory().export(tmp_path)
        _restamp(paths["map"], version)
        _restamp(paths["organization"], version)
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            loaded = InventoryResult.load(tmp_path)
        assert len(loaded.assets) == 2
        assert loaded.organization == {"organization_id": "o-1", "accounts": {}, "ous": {}}
        assert len(_version_warnings(caplog)) == (2 if version == "2.0" else 0)

    def test_inventory_round_trip_does_not_nest_the_stamp(self, tmp_path: Path) -> None:
        from cloudg.inventory.mapper_result import InventoryResult

        _inventory().export(tmp_path / "a")
        InventoryResult.load(tmp_path / "a").export(tmp_path / "b")
        org = json.loads((tmp_path / "b" / "inventory-organization.json").read_text())
        assert org == {"schema_version": "1.0", "organization_id": "o-1", "accounts": {}, "ous": {}}

    def test_scan_assets(self, tmp_path: Path, caplog) -> None:
        from cloudg.cli_helpers import _load_scan_assets

        paths = _inventory().export(tmp_path)
        _restamp(paths["map"], "5.0")
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            assert len(_load_scan_assets(str(tmp_path))) == 2
        assert _version_warnings(caplog)

    def test_map_findings_merge(self, tmp_path: Path) -> None:
        from cloudg.cli_inventory import _load_findings

        src = self._findings_json(tmp_path, "1.2")
        raw = tmp_path / "raw.json"
        raw.write_text(json.dumps([_finding().model_dump(mode="json")]))
        assert len(_load_findings((str(src), str(raw)))) == 2

    @pytest.mark.parametrize("version", ["1.0", _MISSING, "2.0"])
    def test_mcp_dataset_loading(self, tmp_path: Path, version: Any, caplog) -> None:
        from cloudg.mcp.state.loading import load_dataset_file

        src = self._findings_json(tmp_path / "report", version)
        _inventory().export(tmp_path / "inv")
        _restamp(tmp_path / "inv" / "inventory-map.json", version)
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            report = load_dataset_file(src, "r")
            inventory = load_dataset_file(tmp_path / "inv", "i")
        assert report.kind == "report" and len(report.findings) == 1
        assert inventory.kind == "inventory" and len(inventory.assets) == 2
        expected = 2 if version == "2.0" else 0
        assert len(_version_warnings(caplog)) == expected

    def test_mcp_detects_stamped_files(self, tmp_path: Path) -> None:
        from cloudg.mcp.state.loading import detect_kind

        src = self._findings_json(tmp_path / "report", "1.0")
        paths = _inventory().export(tmp_path / "inv")
        assert detect_kind(src) == "report"
        assert detect_kind(paths["map"]) == "inventory"
