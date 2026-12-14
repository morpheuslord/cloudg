"""The analysis section in `cloudg run` and `cloudg map`, and the collector wiring.

The default-off proof: with no ``analysis`` section, and with one whose
switches are all false, the run and map output directories hold the same
files with the same findings. Turning a switch on adds new files only.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from cloudg.cli import cli
from cloudg.cli_paths import (
    ATTACK_PATHS_FILE,
    IDENTITY_GRAPH_FILE,
    PATHS_FINDINGS_FILE,
    apply_analysis_flags,
    plan_from_config,
    write_configured_analysis,
)
from cloudg.coverage import CollectionCoverage, ServiceStatus
from cloudg.config import AnalysisConfig, AWSConfig, CloudGConfig, load_config
from cloudg.identity import engine
from tests.test_i1_estates import aws_estate

ANALYSIS_FILES = {IDENTITY_GRAPH_FILE, ATTACK_PATHS_FILE, PATHS_FINDINGS_FILE}
ALL_OFF = (
    "analysis:\n  identity_paths: false\n  attack_paths: false\n"
    "  port_reachability: false\n  known_accounts_file: null\n  max_hops: 8\n  top_k: 10\n"
)
# Values that change on every run: timestamps, the scan id, run-local paths
_VOLATILE = {
    "detected_at",
    "collected_at",
    "started_at",
    "completed_at",
    "scan_id",
    "generated_at",
    "timestamp",
    "duration_ms",
    "elapsed_s",
}


def invoke(*args: str) -> Any:
    return CliRunner().invoke(cli, list(args), catch_exceptions=False)


def _config(tmp_path: Path, text: str) -> str:
    path = tmp_path / "config.yaml"
    path.write_text(text)
    return str(path)


def _stable(value: Any) -> Any:
    if isinstance(value, dict):
        # Compliance results get a random uuid4 id on every run
        drop = _VOLATILE | ({"id"} if "framework" in value else set())
        return {k: _stable(v) for k, v in value.items() if k not in drop}
    if isinstance(value, list):
        return [_stable(v) for v in value]
    return value


def _listing(directory: Path) -> list[str]:
    return sorted(str(p.relative_to(directory)) for p in directory.rglob("*"))


def _findings(directory: Path) -> Any:
    return _stable(json.loads((directory / "findings.json").read_text()))


# ── cloudg run ──


@pytest.fixture
def fake_collection(monkeypatch):
    import cloudg.collectors.multi as multi

    assets, edges = aws_estate()

    async def fake_collect_all(self):
        cov = CollectionCoverage(provider="aws", region="us-east-1", account_id="111111111111")
        cov.record("aws_full", ServiceStatus.SUCCESS, asset_count=len(assets))
        return list(assets), list(edges), [cov]

    monkeypatch.setattr(multi.MultiAccountCollector, "collect_all", fake_collect_all)


def _run(out: Path, *extra: str, config: str | None = None) -> Any:
    head = ["-c", config] if config else []
    args = [*head, "run", "-p", "aws", "--scanners", "", "--no-ontology", "--no-rag-export"]
    return invoke(*args, "-o", str(out), *extra)


def test_run_is_unchanged_with_the_section_absent_or_off(tmp_path, fake_collection) -> None:
    absent, off = tmp_path / "absent", tmp_path / "off"
    first = _run(absent)
    second = _run(off, config=_config(tmp_path, ALL_OFF))
    assert first.exit_code == second.exit_code == 0, first.output
    assert _listing(absent) == _listing(off)
    assert not ANALYSIS_FILES & set(_listing(absent))
    assert _findings(absent) == _findings(off)
    assert "Opt-in analysis" not in first.output + second.output


def test_run_flags_add_new_files_only(tmp_path, fake_collection) -> None:
    off, on = tmp_path / "off", tmp_path / "on"
    assert _run(off).exit_code == 0
    result = _run(on, "--attack-paths", "--port-reachability")
    assert result.exit_code == 0, result.output
    added = set(_listing(on)) - set(_listing(off))
    assert added == {ATTACK_PATHS_FILE, PATHS_FINDINGS_FILE}  # identity graph not asked for
    assert _findings(on) == _findings(off)
    rules = {
        f["source_finding_id"]
        for f in json.loads((on / PATHS_FINDINGS_FILE).read_text())["findings"]
    }
    assert {"CLOUDG-PATH-001", "CLOUDG-NET-001"} <= rules
    assert not any(r.startswith("CLOUDG-IAM-") for r in rules)


def test_run_config_switch_and_flag_override(tmp_path, fake_collection) -> None:
    cfg = _config(tmp_path, "analysis:\n  identity_paths: true\n")
    on = tmp_path / "on"
    assert _run(on, config=cfg).exit_code == 0
    assert ANALYSIS_FILES - {ATTACK_PATHS_FILE} <= set(_listing(on))
    assert ATTACK_PATHS_FILE not in _listing(on)
    overridden = tmp_path / "overridden"
    assert _run(overridden, "--no-identity-paths", config=cfg).exit_code == 0
    assert not ANALYSIS_FILES & set(_listing(overridden))


# ── cloudg map ──


class _FakeMapper:
    def __init__(self, cfg, tagging_sweep=None):
        self.cfg = cfg

    def map_inventory_sync(self):
        from cloudg.inventory import InventoryResult

        assets, edges = aws_estate()
        return InventoryResult(
            assets=assets, edges=edges, providers=["aws"], regions={"aws": ["us-east-1"]}
        )


@pytest.fixture
def fake_mapper(monkeypatch):
    import cloudg.inventory

    monkeypatch.setattr(cloudg.inventory, "InventoryMapper", _FakeMapper)


def _map(out: Path, *extra: str, config: str | None = None) -> Any:
    head = ["-c", config] if config else []
    return invoke(*head, "map", "-o", str(out), *extra)


def _map_files(directory: Path) -> dict[str, Any]:
    return {
        name: _stable(json.loads((directory / name).read_text()))
        for name in _listing(directory)
        if name.endswith(".json")
    }


def test_map_is_unchanged_with_the_section_absent_or_off(tmp_path, fake_mapper) -> None:
    absent, off = tmp_path / "absent", tmp_path / "off"
    assert _map(absent).exit_code == 0
    assert _map(off, config=_config(tmp_path, ALL_OFF)).exit_code == 0
    assert _listing(absent) == _listing(off)
    assert not ANALYSIS_FILES & set(_listing(absent))
    assert _map_files(absent) == _map_files(off)


def test_map_with_every_switch_matches_cloudg_paths(tmp_path, fake_mapper) -> None:
    off, on = tmp_path / "off", tmp_path / "on"
    assert _map(off).exit_code == 0
    cfg = "analysis:\n  identity_paths: true\n  attack_paths: true\n  port_reachability: true\n"
    result = _map(on, config=_config(tmp_path, cfg))
    assert result.exit_code == 0, result.output
    assert set(_listing(on)) - set(_listing(off)) == ANALYSIS_FILES
    existing = _map_files(off)
    assert {k: v for k, v in _map_files(on).items() if k in existing} == existing
    # `cloudg paths` on the map output writes the same documents
    again = tmp_path / "again"
    assert invoke("paths", "-i", str(on), "-o", str(again), "--ports").exit_code == 0
    for name in (IDENTITY_GRAPH_FILE, ATTACK_PATHS_FILE):
        assert (again / name).read_bytes() == (on / name).read_bytes()


# ── the hook ──


def test_hook_does_nothing_while_off(tmp_path) -> None:
    assets, edges = aws_estate()
    assert write_configured_analysis(CloudGConfig(), assets, edges, tmp_path) is None
    assert write_configured_analysis(object(), assets, edges, tmp_path) is None
    assert list(tmp_path.iterdir()) == []


def test_hook_failure_is_reported_not_raised(tmp_path, monkeypatch, caplog) -> None:
    def boom(assets, edges, opts):
        raise RuntimeError("bad metadata")

    monkeypatch.setitem(engine._DERIVERS, "aws", boom)
    cfg = CloudGConfig(analysis=AnalysisConfig(identity_paths=True))
    assets, edges = aws_estate()
    assert write_configured_analysis(cfg, assets, edges, tmp_path) is None
    assert "aws identity analysis failed" in caplog.text
    assert list(tmp_path.iterdir()) == []


def test_plan_from_config_and_flags(tmp_path) -> None:
    vendors = tmp_path / "known.yaml"
    vendors.write_text("- name: Vendor\n  accounts: ['999999999999']\n")
    analysis = AnalysisConfig(
        attack_paths=True, known_accounts_file=str(vendors), max_hops=3, top_k=4
    )
    plan = plan_from_config(analysis)
    assert (plan.identity, plan.attack_paths, plan.ports) == (False, True, False)
    assert plan.identity_options.known_accounts == {"999999999999": "Vendor"}
    assert (plan.path_options.k, plan.path_options.max_hops) == (4, 3)
    cfg = CloudGConfig()
    apply_analysis_flags(cfg, {"identity_paths": True, "attack_paths": None})
    assert cfg.analysis.identity_paths is True and cfg.analysis.attack_paths is False
    assert cfg.analysis.enabled


def test_shipped_config_and_defaults_are_off() -> None:
    shipped = load_config(Path(__file__).resolve().parents[1] / "config.yaml")
    assert shipped.analysis == AnalysisConfig() == CloudGConfig().analysis
    assert shipped.aws.iam_policy_documents is False
    assert AWSConfig().iam_policy_documents is False


# ── collector wiring (W8 network edges, W3 policy documents) ──


def _multi_collector(**aws: Any) -> Any:
    from cloudg.collectors.multi import MultiAccountCollector
    from cloudg.inventory.aws_deep import AWSDeepInventoryCollector

    cfg = CloudGConfig(aws=AWSConfig(**aws))
    overrides = {"aws": AWSDeepInventoryCollector}
    plain = MultiAccountCollector(cfg)._build_aws_collector(object(), "us-east-1", "1", True)
    deep = MultiAccountCollector(cfg, overrides)._build_aws_collector(
        object(), "us-east-1", "1", True
    )
    return plain, deep


def test_multi_collector_options_are_off_by_default() -> None:
    from cloudg.inventory.aws_services.identity import IdentityCollectorsMixin

    plain, deep = _multi_collector()
    assert plain.extended_network_edges is False and deep.extended_network_edges is False
    assert deep._iam_policy_documents is False
    assert "_iam_policy_documents" not in vars(deep)
    assert not hasattr(plain, "_iam_policy_documents")
    assert IdentityCollectorsMixin._iam_policy_documents is False


def test_multi_collector_options_switch_on() -> None:
    from cloudg.inventory.aws_services.identity import IdentityCollectorsMixin

    plain, deep = _multi_collector(extended_network_edges=True, iam_policy_documents=True)
    assert plain.extended_network_edges is True and deep.extended_network_edges is True
    assert deep._iam_policy_documents is True
    assert not hasattr(plain, "_iam_policy_documents")  # the run collector has no IAM documents
    assert IdentityCollectorsMixin._iam_policy_documents is False  # class default untouched


def test_deep_inventory_option() -> None:
    from cloudg.inventory.aws_deep import AWSDeepInventoryCollector, DeepInventoryOptions

    assert DeepInventoryOptions().iam_policy_documents is False
    on = AWSDeepInventoryCollector(object(), iam_policy_documents=True)
    off = AWSDeepInventoryCollector(object())
    assert on._iam_policy_documents is True and off._iam_policy_documents is False


def test_collect_command_collector_gets_network_edges() -> None:
    from types import SimpleNamespace

    from cloudg.cli_helpers import _build_collector

    class _Resolver:
        def resolve_aws(self, **kw: Any) -> Any:
            return SimpleNamespace(session=object(), region="us-east-1", account_id="1")

    kwargs = {"profile": None, "region": None, "subscription_id": None, "project_id": None}
    off = _build_collector("aws", _Resolver(), cfg=CloudGConfig(), **kwargs)
    on_cfg = CloudGConfig(aws=AWSConfig(extended_network_edges=True))
    on = _build_collector("aws", _Resolver(), cfg=on_cfg, **kwargs)
    assert off.extended_network_edges is False and on.extended_network_edges is True
