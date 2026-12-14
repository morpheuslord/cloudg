"""`cloudg paths`: identity edges, ranked attack paths and port exposure.

Reads an output directory (or one of its inventory files) that `cloudg run`
or `cloudg map` wrote, runs the opt-in analyses of
:mod:`cloudg.identity.engine` on it and writes three new files next to it:

- ``identity-graph.json``: the derived "who can become whom" edges of every
  provider (AWS IAM, Azure RBAC and Entra, GCP IAM) and the tier zero nodes;
- ``attack-paths.json``: the ranked attack paths, choke points and the share
  of principals that can reach tier zero, plus, with ``--ports``, the ports
  the internet reaches on each node;
- ``paths-findings.json``: the ``CLOUDG-IAM-*``, ``CLOUDG-PATH-*`` and
  ``CLOUDG-NET-001`` findings;
- with ``--exact``, ``reachability-exact.json``: the port walk refined by
  each provider's rule order and deny rules (definite, possible and
  blocked traffic per node), and its ``CLOUDG-NET-002`` findings in
  paths-findings.json.

Nothing existing is read for writing or changed: findings.json and the
other outputs stay as they were. The same analyses run inside `cloudg run`
and `cloudg map` when the ``analysis`` section of config.yaml (or their
``--identity-paths`` / ``--attack-paths`` / ``--port-reachability`` /
``--exact-reachability`` flags) turns them on; :func:`write_configured_analysis` is that hook, and it does
nothing at all while every switch is off.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import click
import networkx as nx
from rich.markup import escape

from cloudg import ui
from cloudg.gate import SEVERITY_ORDER, THRESHOLD_CHOICES, parse_threshold
from cloudg.identity.engine import (
    DEFAULT_MAX_HOPS,
    DEFAULT_TIME_BUDGET_S,
    DEFAULT_TOP_K,
    SUPPORTED_PROVIDERS,
    AttackPathOptions,
    AttackPathResult,
    CombinedIdentityGraph,
    ExactReachabilityResult,
    IdentityAnalysisError,
    IdentityOptions,
    PortReachabilityResult,
    sort_findings,
    sorted_json,
)
from cloudg.schema.models import AssetType, CloudAsset, Finding, NetworkEdge
from cloudg.schema.versioning import OUTPUT_SCHEMA

logger = logging.getLogger(__name__)

__all__ = [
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
]

IDENTITY_GRAPH_FILE = "identity-graph.json"
ATTACK_PATHS_FILE = "attack-paths.json"
PATHS_FINDINGS_FILE = "paths-findings.json"
REACHABILITY_EXACT_FILE = "reachability-exact.json"

#: Exit status with --fail-on when a path finding is at or above the threshold
EXIT_PATH_FINDINGS = 1
#: Exit status when the input cannot be read (as `cloudg diff`)
EXIT_BAD_INPUT = 2
#: Exit status when one provider's analysis raised
EXIT_ANALYSIS_FAILED = 3

_PATH_RULE_PREFIX = "CLOUDG-PATH-"
_CONSOLE_TOP = 15

# Files tried, in order, for the assets and edges of an output directory:
# the same order cloudg.graph.diff.load_snapshot reads the graph in
_MODEL_FILES = ("findings.json", "inventory-map.json")
_COLLECT_FILES = ("inventory-aws.json", "inventory-azure.json", "inventory-gcp.json")

# Config switches and the run / map flags that override them
_FLAG_FIELDS = ("identity_paths", "attack_paths", "port_reachability", "exact_reachability")


# ─────────────────────────────────────────────────────────────────────
# Input
# ─────────────────────────────────────────────────────────────────────


@dataclass
class LoadedInventory:
    """Assets, edges and the inventory graph read from one input."""

    assets: list[CloudAsset]
    edges: list[NetworkEdge]
    graph: nx.DiGraph
    source: str


def _read_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as fh:
        return OUTPUT_SCHEMA.read(json.load(fh), path)


def _models(raw: Iterable[Any], model: type, drop: tuple[str, ...] = ()) -> list[Any]:
    """``raw`` validated as ``model``; unreadable entries are skipped and counted."""
    from pydantic import ValidationError

    out: list[Any] = []
    skipped = 0
    for item in raw:
        if isinstance(item, dict):
            item = {k: v for k, v in item.items() if k not in drop}
        try:
            out.append(model.model_validate(item))
        except ValidationError:
            skipped += 1
    if skipped:
        logger.warning("Skipped %d %s entries this cloudg cannot read", skipped, model.__name__)
    return out


def _models_of(data: Any) -> tuple[list[CloudAsset], list[NetworkEdge]] | None:
    """Assets and edges of a findings.json, inventory map or collect file."""
    if not isinstance(data, dict) or not data.get("assets"):
        return None
    assets = _models(data.get("assets") or [], CloudAsset, ("display_id",))
    edges = _models(data.get("edges") or [], NetworkEdge)
    return assets, edges


def _models_in_dir(path: Path) -> tuple[list[CloudAsset], list[NetworkEdge], list[Path]] | None:
    for name in _MODEL_FILES:
        candidate = path / name
        if candidate.is_file():
            found = _models_of(_read_json(candidate))
            if found is not None:
                return found[0], found[1], [candidate]
    assets: list[CloudAsset] = []
    edges: list[NetworkEdge] = []
    files = [path / n for n in _COLLECT_FILES if (path / n).is_file()]
    for file in files:
        found = _models_of(_read_json(file))
        if found is not None:
            assets += found[0]
            edges += found[1]
    return (assets, edges, files) if assets else None


def load_inventory(source: str | Path) -> LoadedInventory:
    """Assets, edges and graph of an output directory or inventory file.

    A directory gives its models from ``findings.json`` when that holds
    assets, else ``inventory-map.json``, else the ``inventory-<provider>.json``
    files of `cloudg collect` merged. The graph is read with
    :func:`cloudg.graph.diff.load_snapshot` from the same file, so node ids
    are the asset ids the identity layer uses.

    Raises:
        ValueError: the input holds no assets.
        OSError: a file cannot be read.
    """
    from cloudg.graph.diff import load_snapshot

    path = Path(source)
    if path.is_dir():
        found = _models_in_dir(path)
    else:
        models = _models_of(_read_json(path))
        found = (models[0], models[1], [path]) if models else None
    if found is None:
        raise ValueError(f"{path}: no assets found (expected a cloudg run or map output)")
    assets, edges, files = found
    if len(files) == 1:
        graph = load_snapshot(files[0]).graph
    else:
        graph = load_snapshot(path).graph
    return LoadedInventory(assets, edges, graph, " + ".join(str(f) for f in files))


# ─────────────────────────────────────────────────────────────────────
# Analysis
# ─────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class AnalysisPlan:
    """Which analyses to run and with what settings.

    The identity graph is derived whenever ``identity`` or ``attack_paths``
    is on (paths run over it); ``identity`` decides whether
    ``identity-graph.json`` and the ``CLOUDG-IAM-*`` findings are written.
    ``exact`` adds the provider-exact refinement and implies ``ports``: it
    refines the port walk, which then runs and is written too.
    """

    identity: bool = True
    attack_paths: bool = True
    ports: bool = False
    providers: tuple[str, ...] | None = None
    identity_options: IdentityOptions = field(default_factory=IdentityOptions)
    path_options: AttackPathOptions = field(default_factory=AttackPathOptions)
    exact: bool = False

    @property
    def port_walk(self) -> bool:
        """True when the port walk runs: asked for, or needed by ``exact``."""
        return self.ports or self.exact

    def parameters(self) -> dict[str, Any]:
        """The settings, as recorded in attack-paths.json.

        ``exact`` is recorded only when it is on, so attack-paths.json is
        byte-for-byte what it was for every run that does not ask for it.
        """
        opts = self.path_options
        params = {
            "attack_paths": self.attack_paths,
            "crown_jewels": sorted(opts.crown_jewels),
            "identity": self.identity,
            "k": opts.k,
            "max_hops": opts.max_hops,
            "ports": self.port_walk,
            "providers": list(self.providers) if self.providers is not None else None,
            "target_types": sorted(opts.target_types),
            "time_budget_s": opts.time_budget_s,
        }
        if self.exact:
            params["exact"] = True
        return params


@dataclass
class AnalysisOutputs:
    """What one analysis run produced."""

    plan: AnalysisPlan
    identity: CombinedIdentityGraph | None = None
    identity_findings: list[Finding] = field(default_factory=list)
    attack: AttackPathResult | None = None
    ports: PortReachabilityResult | None = None
    exact: ExactReachabilityResult | None = None

    @property
    def findings(self) -> list[Finding]:
        """Every new finding, sorted by rule, resource and id."""
        items = list(self.identity_findings)
        for result in (self.attack, self.ports, self.exact):
            if result is not None:
                items += result.findings
        return sort_findings({f.id: f for f in items}.values())

    def documents(self) -> dict[str, Any]:
        """File name to the JSON document written for it (stamped, keys sorted)."""
        docs: dict[str, Any] = {}
        if self.plan.identity and self.identity is not None:
            body = {"providers": self.identity.providers, **self.identity.to_json()}
            docs[IDENTITY_GRAPH_FILE] = OUTPUT_SCHEMA.stamp(sorted_json(body))
        if self.attack is not None or self.ports is not None:
            body = {"parameters": self.plan.parameters()}
            if self.attack is not None:
                body.update(self.attack.to_json())
            if self.ports is not None:
                body["port_reachability"] = self.ports.to_json()
            docs[ATTACK_PATHS_FILE] = OUTPUT_SCHEMA.stamp(sorted_json(body))
        if self.exact is not None:
            docs[REACHABILITY_EXACT_FILE] = OUTPUT_SCHEMA.stamp(self.exact.to_json())
        findings = self.findings
        counts = Counter(f.severity.value for f in findings)
        body = {
            "counts": {s.value: counts.get(s.value, 0) for s in reversed(SEVERITY_ORDER)},
            "findings": [f.model_dump(mode="json") for f in findings],
        }
        docs[PATHS_FINDINGS_FILE] = OUTPUT_SCHEMA.stamp(body)
        return docs


def analyse(
    assets: Sequence[CloudAsset],
    edges: Sequence[NetworkEdge],
    graph: nx.DiGraph,
    plan: AnalysisPlan,
) -> AnalysisOutputs:
    """Run the analyses ``plan`` asks for. The inputs are not modified.

    Raises :class:`~cloudg.identity.engine.IdentityAnalysisError` (naming
    the provider) when a provider's identity analysis fails.
    """
    from cloudg.identity import engine

    out = AnalysisOutputs(plan=plan)
    if plan.identity or plan.attack_paths:
        out.identity = engine.build_identity_graph(
            assets, edges, providers=plan.providers, options=plan.identity_options
        )
    if plan.identity and out.identity is not None:
        out.identity_findings = engine.identity_findings(
            out.identity, assets, options=plan.identity_options
        )
    if plan.attack_paths:
        out.attack = engine.run_attack_paths(graph, out.identity, options=plan.path_options)
    if plan.port_walk:
        out.ports = engine.run_port_reachability(graph)
    if plan.exact and out.ports is not None:
        out.exact = engine.run_exact_reachability(graph, assets, tier_a=out.ports.tier)
    return out


def write_outputs(outputs: AnalysisOutputs, output_dir: str | Path) -> dict[str, Path]:
    """Write the analysis files into ``output_dir``; returns file name -> path."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for name, data in outputs.documents().items():
        path = out_dir / name
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)
        written[name] = path
    return written


# ─────────────────────────────────────────────────────────────────────
# Console
# ─────────────────────────────────────────────────────────────────────


def _label(graph: Any, node: str) -> str:
    attrs = graph.nodes.get(node, {}) if graph is not None else {}
    return str(attrs.get("name") or attrs.get("arn") or node)


_SUMMARY_LABELS = {
    "providers": "Providers",
    "identity_edges": "Identity edges",
    "tier_zero_nodes": "Tier zero nodes",
    "identity_findings": "Identity findings",
    "attack_paths": "Attack paths",
    "path_findings": "Path findings",
    "tier_zero_exposure_share": "Principals reaching tier zero (%)",
    "truncated": "Search truncated",
    "port_findings": "Port findings",
    "exact_definite_nodes": "Nodes definitely reached",
    "exact_findings": "Exact port findings",
}


def _identity_counts(outputs: AnalysisOutputs) -> dict[str, Any]:
    counts: dict[str, Any] = {}
    if outputs.identity is not None:
        counts["providers"] = outputs.identity.providers
        counts["identity_edges"] = outputs.identity.graph.number_of_edges()
        counts["tier_zero_nodes"] = len(outputs.identity.tier_zero)
    if outputs.plan.identity:
        counts["identity_findings"] = len(outputs.identity_findings)
    return counts


def summary_counts(outputs: AnalysisOutputs) -> dict[str, Any]:
    """What the run found, keyed for machines (``--json``) and for the table."""
    counts = _identity_counts(outputs)
    if outputs.attack is not None:
        counts["attack_paths"] = len(outputs.attack.report.paths)
        counts["path_findings"] = len(outputs.attack.findings)
        counts["tier_zero_exposure_share"] = outputs.attack.exposure.share
        counts["truncated"] = outputs.attack.report.truncated
    if outputs.ports is not None:
        counts["port_findings"] = len(outputs.ports.findings)
    if outputs.exact is not None:
        counts["exact_definite_nodes"] = outputs.exact.counts()["definite_nodes"]
        counts["exact_findings"] = len(outputs.exact.findings)
    return counts


def _summary_rows(outputs: AnalysisOutputs) -> dict[str, Any]:
    rows: dict[str, Any] = {}
    for key, value in summary_counts(outputs).items():
        if isinstance(value, list):
            value = ", ".join(value) or "-"
        elif isinstance(value, bool):
            value = "yes" if value else "no"
        rows[_SUMMARY_LABELS[key]] = value
    return rows


def _choke_label(graph: Any, choke: Any) -> str:
    if choke.kind != "edge":
        return _label(graph, choke.id)
    return f"{_label(graph, choke.source)} -> {_label(graph, choke.target)} [{choke.label}]"


def _show_paths(result: AttackPathResult) -> None:
    graph = result.graph
    rows = [
        [
            p.score,
            _label(graph, p.source),
            _label(graph, p.target),
            p.target_class,
            p.hops,
        ]
        for p in result.report.paths[:_CONSOLE_TOP]
    ]
    ui.ranked_table("Top attack paths", ["Score", "From", "To", "Target", "Hops"], rows)
    chokes = [
        [c.kind, _choke_label(graph, c), c.path_count, f"{c.share}%"]
        for c in result.choke_points[:10]
    ]
    ui.ranked_table("Choke points", ["Kind", "Node or edge", "Paths", "Share"], chokes)


def show_outputs(outputs: AnalysisOutputs, written: dict[str, Path]) -> None:
    """Print the summary table, the top paths and the files written."""
    ui.stats_table("Analysis Summary", _summary_rows(outputs))
    if outputs.attack is not None:
        _show_paths(outputs.attack)
    labels = {
        IDENTITY_GRAPH_FILE: "Identity graph",
        ATTACK_PATHS_FILE: "Attack paths",
        PATHS_FINDINGS_FILE: "Analysis findings",
        REACHABILITY_EXACT_FILE: "Exact reachability",
    }
    for name, path in written.items():
        ui.artifact(labels[name], path)


# ─────────────────────────────────────────────────────────────────────
# Config (cloudg run / cloudg map)
# ─────────────────────────────────────────────────────────────────────


def _known_accounts(path: str | None) -> dict[str, str] | None:
    if not path:
        return None
    from cloudg.identity.aws_trust import load_known_accounts

    return load_known_accounts(path)


def plan_from_config(analysis: Any) -> AnalysisPlan:
    """The plan the ``analysis`` section of config.yaml asks for."""
    return AnalysisPlan(
        identity=bool(analysis.identity_paths),
        attack_paths=bool(analysis.attack_paths),
        ports=bool(analysis.port_reachability),
        identity_options=IdentityOptions(
            known_accounts=_known_accounts(analysis.known_accounts_file)
        ),
        path_options=AttackPathOptions(k=analysis.top_k, max_hops=analysis.max_hops),
        exact=bool(getattr(analysis, "exact_reachability", False)),
    )


def analysis_flag_options(func: Callable[..., Any]) -> Callable[..., Any]:
    """Add the opt-in ``--identity-paths``, ``--attack-paths``,
    ``--port-reachability`` and ``--exact-reachability`` flags to a command
    (unset: the config decides)."""
    specs = (
        ("identity_paths", "identity edges and CLOUDG-IAM-* findings"),
        ("attack_paths", "ranked attack paths and CLOUDG-PATH-* findings"),
        ("port_reachability", "port-aware exposure and CLOUDG-NET-001 findings"),
        (
            "exact_reachability",
            "provider-exact exposure (reachability-exact.json, implies the port walk) "
            "and CLOUDG-NET-002 findings",
        ),
    )
    for name, what in reversed(specs):
        flag = name.replace("_", "-")
        func = click.option(
            f"--{flag}/--no-{flag}",
            name,
            default=None,
            help=f"Also write {what} to new files in the output directory "
            f"(see `cloudg paths`) [default: analysis.{name} in config.yaml, else off]",
        )(func)
    return func


def apply_analysis_flags(cfg: Any, kwargs: dict[str, Any]) -> None:
    """Copy the run / map analysis flags that were given into ``cfg.analysis``."""
    for name in _FLAG_FIELDS:
        value = kwargs.get(name)
        if value is not None:
            setattr(cfg.analysis, name, bool(value))


def write_configured_analysis(
    cfg: Any,
    assets: Sequence[CloudAsset],
    edges: Sequence[NetworkEdge],
    output_dir: str | Path,
) -> dict[str, Path] | None:
    """The `cloudg run` / `cloudg map` hook: run the analyses config turns on.

    Returns None, and does nothing at all (no import, no file, no output),
    when every switch of ``cfg.analysis`` is off, which is the default. A
    failure is reported on the console and in the log and leaves the run's
    other outputs and exit status alone, since they were already written.
    """
    analysis = getattr(cfg, "analysis", None)
    if analysis is None or not analysis.enabled:
        return None
    ui.phase("Opt-in analysis", "identity edges, attack paths, port exposure")
    try:
        from cloudg.graph.builder import GraphBuilder

        graph = GraphBuilder(max_nodes_warn=0).build(list(assets), list(edges))
        outputs = analyse(assets, edges, graph, plan_from_config(analysis))
        written = write_outputs(outputs, output_dir)
    except Exception as exc:  # opt-in extra: report it, keep the run's own result
        logger.exception("Opt-in analysis failed")
        ui.error_panel("Opt-in analysis failed", exc)
        return None
    show_outputs(outputs, written)
    return written


# ─────────────────────────────────────────────────────────────────────
# PATHS command
# ─────────────────────────────────────────────────────────────────────


def _target_types(values: Iterable[str]) -> tuple[str, ...]:
    known = {t.value for t in AssetType}
    picked = []
    for value in values:
        name = value.strip().upper()
        if name not in known:
            raise click.BadParameter(f"unknown asset type {value!r}", param_hint="--target-type")
        picked.append(name)
    return tuple(sorted(set(picked)))


def _plan_from_options(opts: dict[str, Any]) -> AnalysisPlan:
    providers = tuple(sorted({p.lower() for p in opts["provider"]})) or None
    return AnalysisPlan(
        identity=True,
        attack_paths=True,
        ports=bool(opts["ports"]),
        exact=bool(opts.get("exact")),
        providers=providers,
        identity_options=IdentityOptions(known_accounts=_known_accounts(opts["known_accounts"])),
        path_options=AttackPathOptions(
            k=opts["top"],
            max_hops=opts["max_hops"],
            time_budget_s=opts["time_budget"],
            crown_jewels=tuple(sorted(set(opts["crown_jewels"]))),
            target_types=_target_types(opts["target_types"]),
        ),
    )


def _load_or_exit(ctx: click.Context, source: Path) -> LoadedInventory:
    try:
        return load_inventory(source)
    except (OSError, ValueError, SyntaxError, nx.NetworkXError) as exc:
        ui.error_panel("Could not read the inventory", exc)
        ctx.exit(EXIT_BAD_INPUT)
        raise  # unreachable: ctx.exit raises


def _plan_or_exit(ctx: click.Context, opts: dict[str, Any]) -> AnalysisPlan:
    import yaml

    try:
        return _plan_from_options(opts)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        ui.error_panel("Could not read --known-accounts", exc)
        ctx.exit(EXIT_BAD_INPUT)
        raise


def _analyse_or_exit(
    ctx: click.Context, inventory: LoadedInventory, plan: AnalysisPlan
) -> AnalysisOutputs:
    try:
        return analyse(inventory.assets, inventory.edges, inventory.graph, plan)
    except IdentityAnalysisError as exc:
        ui.error_panel(f"{exc.provider.upper()} analysis failed", exc)
        ctx.exit(EXIT_ANALYSIS_FAILED)
        raise


def _blocking(findings: Iterable[Finding], fail_on: str) -> list[Finding]:
    """Path findings at or above ``fail_on`` (none for ``never``)."""
    threshold = parse_threshold(fail_on)
    if threshold is None:
        return []
    floor = SEVERITY_ORDER.index(threshold)
    return [
        f
        for f in findings
        if (f.source_finding_id or "").startswith(_PATH_RULE_PREFIX)
        and SEVERITY_ORDER.index(f.severity) >= floor
        and not f.is_suppressed
    ]


def _json_summary(outputs: AnalysisOutputs, written: dict[str, Path]) -> dict[str, Any]:
    attack = outputs.attack.to_json() if outputs.attack is not None else {}
    return OUTPUT_SCHEMA.stamp(
        {
            "files": {name: str(path) for name, path in sorted(written.items())},
            "findings": [f.model_dump(mode="json") for f in outputs.findings],
            "paths": attack.get("paths", []),
            "summary": sorted_json(summary_counts(outputs)),
        }
    )


@click.command()
@click.option(
    "-i",
    "--input",
    "input_path",
    default="./reports",
    show_default=True,
    type=click.Path(exists=True, path_type=Path),
    help="Output directory of `cloudg run` or `cloudg map`, or one of its files "
    "(findings.json, inventory-map.json, inventory-<provider>.json)",
)
@click.option(
    "-o",
    "--output-dir",
    default=None,
    type=click.Path(file_okay=False, path_type=Path),
    help="Where to write the analysis files [default: the input directory]",
)
@click.option(
    "-p",
    "--provider",
    type=click.Choice(SUPPORTED_PROVIDERS, case_sensitive=False),
    multiple=True,
    help="Derive identity edges for this provider only. Repeatable [default: every "
    "provider in the inventory]",
)
@click.option(
    "-k",
    "--top",
    type=click.IntRange(0, 50),
    default=DEFAULT_TOP_K,
    show_default=True,
    help="Most likely attack paths kept besides the best path per target",
)
@click.option(
    "--max-hops",
    type=click.IntRange(1, 16),
    default=DEFAULT_MAX_HOPS,
    show_default=True,
    help="Longest attack path, in moves",
)
@click.option(
    "--target-type",
    "target_types",
    multiple=True,
    help="Also treat assets of this type (e.g. S3_BUCKET) as crown jewels. Repeatable.",
)
@click.option(
    "--crown-jewel",
    "crown_jewels",
    multiple=True,
    help="Also treat this asset (id or ARN) as a crown jewel. Repeatable.",
)
@click.option(
    "--ports",
    is_flag=True,
    help="Add the port-aware exposure walk (CLOUDG-NET-001)",
)
@click.option(
    "--exact",
    is_flag=True,
    help="Also evaluate each provider's rule order and deny rules on the port walk "
    "(implies --ports): writes reachability-exact.json and CLOUDG-NET-002 findings",
)
@click.option(
    "--known-accounts",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Known vendor AWS accounts (fwd:cloudsec known_aws_accounts YAML), kept out of "
    "CLOUDG-IAM-005",
)
@click.option(
    "--time-budget",
    type=click.FloatRange(min=0),
    default=DEFAULT_TIME_BUDGET_S,
    show_default=True,
    help="Seconds the path search may take before it stops and marks the result truncated",
)
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON on stdout")
@click.option(
    "--fail-on",
    type=click.Choice(THRESHOLD_CHOICES, case_sensitive=False),
    default="never",
    show_default=True,
    help="Exit with status 1 when an attack path finding (CLOUDG-PATH-*) is at or above "
    "this severity",
)
@click.pass_context
def paths(ctx: click.Context, **opts: Any) -> None:
    """Derive identity edges and rank attack paths over a saved inventory.

    Reads the output of `cloudg run` or `cloudg map` and writes three new
    files: identity-graph.json (who can become whom, per AWS IAM, Azure RBAC
    and Entra, GCP IAM), attack-paths.json (ranked paths from internet entry
    points and principals to crown jewels, choke points, tier zero
    exposure) and paths-findings.json (CLOUDG-IAM-*, CLOUDG-PATH-* and, with
    --ports, CLOUDG-NET-001). --exact adds reachability-exact.json and
    CLOUDG-NET-002. Existing files are left as they are.

    Path likelihoods rank paths; they are not calibrated probabilities.

    Exits 0; with --fail-on, 1 when an attack path finding is at or above
    that severity. Status 2 means the input could not be read, 3 that a
    provider's analysis failed.

    \b
        cloudg paths -i reports
        cloudg paths -i reports/inventory-map.json --ports -k 20
        cloudg paths -i reports --exact
        cloudg paths -i reports --crown-jewel arn:aws:s3:::payroll --fail-on high
    """
    ui.section("Identity and Attack Paths")
    source: Path = opts["input_path"]
    inventory = _load_or_exit(ctx, source)
    plan = _plan_or_exit(ctx, opts)
    ui.detail(f"input: {escape(inventory.source)}")
    outputs = _analyse_or_exit(ctx, inventory, plan)
    output_dir = opts["output_dir"] or (source if source.is_dir() else source.parent)
    written = write_outputs(outputs, output_dir)
    show_outputs(outputs, written)
    if opts["as_json"]:
        click.echo(json.dumps(_json_summary(outputs, written), indent=2, default=str))
    blocking = _blocking(outputs.findings, opts["fail_on"])
    if blocking:
        ui.fail(f"{len(blocking)} attack path finding(s) at {opts['fail_on']} or above")
        ctx.exit(EXIT_PATH_FINDINGS)
