"""`cloudg diff`: compare two snapshots and report new or closed exposure.

The command object is standalone; the root group registers it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import click
import networkx as nx
from rich.markup import escape

from cloudg import ui
from cloudg.graph.diff import SnapshotDiff, by_severity, diff_snapshots

# Exit status with --fail-on-new-exposure when the diff holds regressions
EXIT_REGRESSIONS = 1
# Exit status when an input cannot be read (click uses 2 for usage errors too)
EXIT_BAD_INPUT = 2

_SEVERITY_CHOICES = ("critical", "high", "medium", "low", "info")
_CONSOLE_TOP = 25


def _compute(ctx: click.Context, old: Path, new: Path) -> SnapshotDiff:
    try:
        return diff_snapshots(old, new)
    except (OSError, ValueError, SyntaxError, nx.NetworkXError) as exc:
        ui.error_panel("Could not read a snapshot", exc)
        ctx.exit(EXIT_BAD_INPUT)
        raise  # unreachable: ctx.exit raises


def _cause_text(item: dict[str, Any]) -> str:
    causes = item.get("cause_edges", [])
    if not causes:
        return "-"
    first = causes[0]
    more = f" (+{len(causes) - 1})" if len(causes) > 1 else ""
    return f"{first['edge_type']} {first['source']} -> {first['target']}{more}"


def _show(result: SnapshotDiff) -> None:
    ui.detail(f"old: {escape(result.old_source)}")
    ui.detail(f"new: {escape(result.new_source)}")
    ui.stats_table("Changes", {k.replace("_", " "): v for k, v in result.summary.items()})
    exposed = [
        [i["key"], i["asset_type"], i["severity"], _cause_text(i)]
        for i in by_severity(result.newly_exposed)[:_CONSOLE_TOP]
    ]
    ui.ranked_table("Newly exposed", ["Asset", "Type", "Severity", "Cause"], exposed)
    widened = [
        [
            f"{i['source']} -> {i['target']}",
            i["edge_type"],
            ", ".join(i["added_ports"]),
            i["severity"],
        ]
        for i in by_severity(result.widened_ports)[:_CONSOLE_TOP]
    ]
    ui.ranked_table("Widened ports", ["Rule", "Type", "Added ports", "Severity"], widened)
    findings = [
        [i["title"], i["severity"], i["source_tool"], i["resource"]]
        for i in by_severity(result.new_findings)[:_CONSOLE_TOP]
    ]
    ui.ranked_table("New findings", ["Finding", "Severity", "Tool", "Resource"], findings)
    if not result.findings_compared:
        ui.skip("Findings not compared: one snapshot has no findings")


def _write_output(result: SnapshotDiff, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    markdown = output.suffix.lower() in (".md", ".markdown")
    text = result.to_markdown() if markdown else result.to_json() + "\n"
    output.write_text(text, encoding="utf-8")
    ui.artifact("Diff", output)


def _verdict(ctx: click.Context, result: SnapshotDiff, opts: dict[str, Any]) -> None:
    regressions = result.regressions(opts["min_severity"])
    if not regressions:
        ui.success(f"No new exposure at {opts['min_severity']} or above")
        return
    message = f"{len(regressions)} regressions at {opts['min_severity']} or above"
    if opts["fail_on_new_exposure"]:
        ui.fail(message)
        ctx.exit(EXIT_REGRESSIONS)
    ui.warn(message)


@click.command()
@click.argument("old", type=click.Path(exists=True, path_type=Path))
@click.argument("new", type=click.Path(exists=True, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Print the diff as JSON on stdout")
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Also write the diff to this file: Markdown when it ends in .md, JSON otherwise",
)
@click.option(
    "--fail-on-new-exposure",
    is_flag=True,
    help="Exit with status 1 when something became exposed, a rule opened more ports, "
    "or a new finding appeared, at --min-severity or above",
)
@click.option(
    "--min-severity",
    type=click.Choice(_SEVERITY_CHOICES, case_sensitive=False),
    default="info",
    show_default=True,
    help="Lowest severity of a change that counts as a regression",
)
@click.pass_context
def diff(ctx: click.Context, old: Path, new: Path, **opts: Any) -> None:
    """Compare two snapshots and report new or closed internet exposure.

    OLD and NEW are output directories of `cloudg run` or `cloudg map`, or
    one of their files: findings.json, inventory-map.json,
    inventory-graph.json, inventory-<provider>.json, topology.graphml or
    inventory-map.graphml. Assets are matched by ARN (or a key built from
    provider, account, region, type and name), never by the random ids a
    collection assigns, so two runs of the same account line up.

    The report lists added, removed and changed assets and edges, rules
    that open more ports, assets that became or stopped being reachable
    from the internet (with the new edges that caused it), and new or
    resolved findings when both sides have findings.

    Exits 0; with --fail-on-new-exposure, 1 when there are regressions at
    --min-severity or above. Status 2 means an input could not be read.

    \b
        cloudg diff reports-monday reports-tuesday
        cloudg diff old/topology.graphml new/topology.graphml --json
        cloudg diff before after -o diff.md --fail-on-new-exposure --min-severity high
    """
    console = ui.console
    restore = console.stderr
    if opts["as_json"]:
        # stdout carries the JSON document only
        console.stderr = True
    try:
        ui.section("Snapshot Diff")
        result = _compute(ctx, old, new)
        _show(result)
        if opts["output"]:
            _write_output(result, opts["output"])
        if opts["as_json"]:
            click.echo(result.to_json())
        _verdict(ctx, result, opts)
    finally:
        console.stderr = restore
