"""c3-paths: the attack-path, diff and `cloudg paths` modules after their split.

attack_paths.py, diff.py and cli_paths.py were cut into private helper
modules so each stays under Codacy's 500-line file limit, and the ranked
search gained :class:`PathSearchOptions` so it takes fewer than nine
parameters. These tests pin what callers rely on: every public name still
imports from the module it always came from, the search settings behave the
same however they are passed, and the target classes and log names are
unchanged.
"""

from __future__ import annotations

import ast
import dataclasses
import inspect
import json
import logging
import re
from pathlib import Path

import pytest

from cloudg import _cli_paths_input, cli_paths
from cloudg.graph import (
    _attack_paths_graph,
    _attack_paths_model,
    _attack_paths_search,
    _diff_load,
    attack_paths,
    diff,
)
from tests import test_w2_attack_paths as w2
from tests.test_w7_diff import _estate

ATTACK_PATHS_NAMES = (
    "CROWN_JEWEL_TAG",
    "DEFAULT_LIKELIHOODS",
    "IMPACT_BY_CLASS",
    "LAYER_IDENTITY",
    "LAYER_INVENTORY",
    "LAYER_NETWORK",
    "MAX_HOPS",
    "MAX_K",
    "PRINCIPAL_TYPES",
    "RULE_INTERNET_TO_CROWN_JEWEL",
    "RULE_PRINCIPAL_TO_TIER_ZERO",
    "AttackPathReport",
    "ChokePoint",
    "ExposureReport",
    "PathEdge",
    "RankedPath",
    "choke_points",
    "classify_target",
    "combine_graphs",
    "dominator_choke_points",
    "edge_likelihood",
    "find_ranked_attack_paths",
    "internet_sources",
    "path_findings",
    "principal_sources",
    "rank_attack_paths",
    "select_crown_jewels",
    "severity_for_score",
    "tier_zero_exposure",
)
DIFF_NAMES = (
    "ASSET_FIELDS",
    "DIFF_SCHEMA",
    "EDGE_FIELDS",
    "REACHABILITY_TOOL",
    "Snapshot",
    "SnapshotDiff",
    "by_severity",
    "diff_snapshots",
    "load_snapshot",
    "snapshot_key",
)
CLI_PATHS_NAMES = (
    "ATTACK_PATHS_FILE",
    "EXIT_ANALYSIS_FAILED",
    "EXIT_BAD_INPUT",
    "EXIT_PATH_FINDINGS",
    "IDENTITY_GRAPH_FILE",
    "PATHS_FINDINGS_FILE",
    "REACHABILITY_EXACT_FILE",
    "AnalysisOutputs",
    "AnalysisPlan",
    "LoadedInventory",
    "analyse",
    "analysis_flag_options",
    "apply_analysis_flags",
    "load_inventory",
    "paths",
    "plan_from_config",
    "show_outputs",
    "summary_counts",
    "write_configured_analysis",
    "write_outputs",
)


# ── public names stay where they were ──


@pytest.mark.parametrize(
    ("module", "names"),
    [(attack_paths, ATTACK_PATHS_NAMES), (diff, DIFF_NAMES), (cli_paths, CLI_PATHS_NAMES)],
)
def test_every_public_name_still_imports_from_the_original_module(module, names) -> None:
    missing = [name for name in names if not hasattr(module, name)]
    assert missing == []
    assert set(names) <= set(module.__all__)


def test_new_public_name_is_exported() -> None:
    assert "PathSearchOptions" in attack_paths.__all__
    assert attack_paths.PathSearchOptions is _attack_paths_model.PathSearchOptions
    assert "PathSearchSettings" in attack_paths.__all__
    settings = attack_paths.PathSearchSettings.__annotations__
    fields = [f.name for f in dataclasses.fields(attack_paths.PathSearchOptions)]
    assert list(settings) == fields  # the keywords stay in step with the options


def test_re_exports_are_the_same_objects() -> None:
    assert attack_paths.rank_attack_paths is _attack_paths_search.rank_attack_paths
    assert attack_paths.combine_graphs is _attack_paths_graph.combine_graphs
    assert attack_paths.RankedPath is _attack_paths_model.RankedPath
    assert diff.Snapshot is _diff_load.Snapshot
    assert diff.load_snapshot is _diff_load.load_snapshot
    assert diff.EDGE_FIELDS == ("port_range", "protocol", "cidr", "direction", "relationship")
    assert cli_paths.load_inventory is _cli_paths_input.load_inventory


def test_private_helpers_the_tests_use_still_resolve() -> None:
    assert attack_paths._ENTRY_ATTR == "internet_entry"
    assert callable(attack_paths._path_id)
    assert callable(attack_paths._weighted_view)


# ── search options ──


def _graph_sources_targets():
    graph = w2._combined()
    sources = sorted(set(attack_paths.internet_sources(graph)) | {"dev-user"})
    return graph, sources, attack_paths.select_crown_jewels(graph)


def _paths_json(report) -> list:
    return [p.to_json() for p in report.paths]


def test_ranked_search_takes_at_most_eight_parameters() -> None:
    for func in (attack_paths.rank_attack_paths, attack_paths.find_ranked_attack_paths):
        assert len(inspect.signature(func).parameters) <= 8


def test_search_options_defaults_are_the_search_defaults() -> None:
    opts = attack_paths.PathSearchOptions()
    assert (opts.k, opts.max_hops, opts.time_budget_s) == (10, 8, 30.0)
    assert (opts.likelihoods, opts.per_target, opts.max_results) == (None, True, 500)
    with pytest.raises(dataclasses.FrozenInstanceError):
        opts.k = 3  # type: ignore[misc]


def test_options_and_keywords_give_the_same_report() -> None:
    graph, sources, targets = _graph_sources_targets()
    by_keyword = attack_paths.rank_attack_paths(
        graph, sources, targets, k=3, max_hops=5, per_target=False
    )
    options = attack_paths.PathSearchOptions(k=3, max_hops=5, per_target=False)
    by_options = attack_paths.rank_attack_paths(graph, sources, targets, options=options)
    assert by_keyword.paths and _paths_json(by_keyword) == _paths_json(by_options)
    found = attack_paths.find_ranked_attack_paths(graph, sources, targets, options=options)
    assert [p.to_json() for p in found] == _paths_json(by_options)


def test_default_options_match_no_options() -> None:
    graph, sources, targets = _graph_sources_targets()
    plain = attack_paths.rank_attack_paths(graph, sources, targets)
    explicit = attack_paths.rank_attack_paths(
        graph, sources, targets, options=attack_paths.PathSearchOptions()
    )
    assert _paths_json(plain) == _paths_json(explicit)


def test_keyword_overrides_the_options_field() -> None:
    graph, sources, targets = _graph_sources_targets()
    options = attack_paths.PathSearchOptions(k=0, max_results=500)
    capped = attack_paths.rank_attack_paths(graph, sources, targets, options=options, max_results=1)
    assert len(capped.paths) == 1 and capped.truncated
    assert options.max_results == 500  # the caller's options are not changed


def test_unknown_keyword_and_bad_limits_still_raise() -> None:
    graph, sources, targets = _graph_sources_targets()
    with pytest.raises(TypeError):
        attack_paths.rank_attack_paths(graph, sources, targets, top=3)
    with pytest.raises(ValueError):
        attack_paths.rank_attack_paths(
            graph, sources, targets, options=attack_paths.PathSearchOptions(k=-1)
        )
    with pytest.raises(TypeError):
        attack_paths.rank_attack_paths(graph, sources, targets, 3)  # still keyword-only


def test_options_likelihood_overrides_apply() -> None:
    graph, sources, targets = _graph_sources_targets()
    hidden = {key: 0.0 for key in attack_paths.DEFAULT_LIKELIHOODS}
    options = attack_paths.PathSearchOptions(likelihoods=hidden)
    assert attack_paths.rank_attack_paths(graph, sources, targets, options=options).paths == []


# ── target classes ──


def test_impact_by_class_is_unchanged() -> None:
    assert list(attack_paths.IMPACT_BY_CLASS.items()) == [
        ("tier_zero", 10.0),
        ("admin", 10.0),
        ("crown_jewel", 9.0),
        ("secret_store", 8.0),
        ("data_store", 8.0),
        ("selected_type", 7.0),
        ("other", 5.0),
    ]


def test_secret_store_class_name_reaches_the_report() -> None:
    graph, sources, targets = _graph_sources_targets()
    secret_node = sorted(targets)[0]
    report = attack_paths.rank_attack_paths(graph, sources, {secret_node: "secret_store"}, k=0)
    assert report.paths
    for path in report.paths:
        assert path.to_json()["target_class"] == "secret_store"
        assert path.impact == 8.0


# Bandit's B105 pattern: a string assigned to, or used as a dict key under,
# a name like these reads as a hard-coded credential
_CREDENTIAL_NAME = re.compile(r"pass|pwd|token|secret", re.IGNORECASE)


@pytest.mark.parametrize(
    "module",
    [attack_paths, _attack_paths_model, _attack_paths_graph, _attack_paths_search],
)
def test_no_credential_like_dict_keys(module) -> None:
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    flagged = [
        key.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Dict)
        for key in node.keys
        if isinstance(key, ast.Constant)
        and isinstance(key.value, str)
        and _CREDENTIAL_NAME.search(key.value)
    ]
    assert flagged == []


# ── log names ──


def test_loader_warnings_keep_their_logger_names(tmp_path: Path, caplog) -> None:
    assets, edges = _estate()
    doc = {
        "assets": [a.model_dump(mode="json") for a in assets] + [{"name": "x", "asset_type": "?"}],
        "edges": [e.model_dump(mode="json") for e in edges],
    }
    path = tmp_path / "inventory-map.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        cli_paths.load_inventory(path)
    names = {r.name for r in caplog.records if "cannot read" in r.getMessage()}
    assert names == {"cloudg.cli_paths", "cloudg.graph.diff"}
