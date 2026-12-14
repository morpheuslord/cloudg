"""Builders for every golden snapshot.

Each builder returns plain JSON data describing one part of cloudg's public
behaviour as it is today. ``SNAPSHOTS`` maps a golden file name to its
builder and comparison mode (see :mod:`tests.compat._harness`). The tests
and ``regen.py`` both use this table, so a snapshot cannot drift between
what is written and what is checked.
"""

from __future__ import annotations

import asyncio
import csv
import enum
import importlib
import inspect
import io
import json
import logging
import os
import pkgutil
import tempfile
import tomllib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click
from click.testing import CliRunner
from pydantic import BaseModel

import cloudg
from tests.compat import _fixtures as fx
from tests.compat._harness import REPO_ROOT, REQUIRED, jsonable, redact, stable_repr

# ── helpers ──────────────────────────────────────────────────────────


@contextmanager
def _clean_env() -> Iterator[None]:
    """Run without the CLOUDG_* variables that change configuration."""
    saved = {
        k: v for k, v in os.environ.items() if k.startswith("CLOUDG_") and k != "CLOUDG_CACHE_DIR"
    }
    for key in saved:
        del os.environ[key]
    try:
        yield
    finally:
        os.environ.update(saved)


@contextmanager
def _tmpdir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="cloudg-compat-") as tmp:
        yield Path(tmp).resolve()


def _invoke(group: click.Command, args: list[str]) -> Any:
    """Invoke a command as a fresh process would: no inherited log handlers."""
    root = logging.getLogger()
    saved = list(root.handlers)
    root.handlers.clear()
    try:
        with _clean_env():
            return CliRunner().invoke(group, args, catch_exceptions=False)
    finally:
        root.handlers[:] = saved


def _replacements(tmp: Path) -> dict[str, str]:
    return {str(tmp): "<tmp>", cloudg.__version__: "<version>"}


# ── 1. CLI surface ───────────────────────────────────────────────────


def _param(param: click.Parameter) -> dict[str, Any]:
    info = param.to_info_dict()
    for key in ("help", "prompt", "name"):
        info.pop(key, None)
    if not info.get("is_flag"):
        info.pop("flag_value", None)
    return jsonable(info)


def _command(cmd: click.Command, name: str, parent: click.Context | None = None) -> dict[str, Any]:
    ctx = click.Context(cmd, info_name=name, parent=parent)
    out: dict[str, Any] = {
        "kind": "group" if isinstance(cmd, click.Group) else "command",
        "hidden": bool(cmd.hidden),
        "deprecated": bool(cmd.deprecated),
        "params": {},
    }
    for param in cmd.get_params(ctx):
        key = param.name or "/".join(param.opts)
        out["params"][key] = _param(param)
    if isinstance(cmd, click.Group):
        out["commands"] = {
            sub: _command(cmd.get_command(ctx, sub), sub, ctx)  # type: ignore[arg-type]
            for sub in cmd.list_commands(ctx)
        }
    # ``params`` is a call-signature key in the comparator; store options as ``options``.
    out["options"] = out.pop("params")
    return out


def cli_surface() -> dict[str, Any]:
    from cloudg.cli import cli

    return _command(cli, "cloudg")


def mcp_cli_surface() -> dict[str, Any]:
    from cloudg.mcp import cli as mcp_cli

    return {
        "main": _signature(mcp_cli.main),
        "group": _command(mcp_cli.mcp_group, "cloudg-mcp"),
    }


def packaging() -> dict[str, Any]:
    """Console scripts, plugin entry points and extras from pyproject.toml."""
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    return {
        "name": project["name"],
        "scripts": project.get("scripts", {}),
        "entry_points": project.get("entry-points", {}),
        "extras": sorted(project.get("optional-dependencies", {})),
        "requires_python": project.get("requires-python"),
    }


# ── 2. Enums and models ──────────────────────────────────────────────


def _enum_members(cls: type[enum.Enum]) -> list[list[Any]]:
    return [[m.name, jsonable(m.value)] for m in cls]


def schema_enums() -> dict[str, Any]:
    from cloudg.schema import models

    return {
        name: _enum_members(obj)
        for name, obj in sorted(vars(models).items())
        if inspect.isclass(obj) and issubclass(obj, enum.Enum) and obj.__module__ == models.__name__
    }


def _model_fields(cls: type[BaseModel]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for name, info in cls.model_fields.items():
        entry: dict[str, Any] = {"required": info.is_required(), "alias": info.alias}
        if info.default_factory is not None:
            entry["default"] = "<factory>"
        elif not info.is_required():
            entry["default"] = jsonable(info.default)
        fields[name] = entry
    computed = sorted(getattr(cls, "model_computed_fields", {}) or {})
    return {"fields": fields, "computed": {c: True for c in computed}}


def schema_models() -> dict[str, Any]:
    from cloudg.schema import models

    return {
        name: _model_fields(obj)
        for name, obj in sorted(vars(models).items())
        if inspect.isclass(obj) and issubclass(obj, BaseModel) and obj.__module__ == models.__name__
    }


# ── 3. Config ────────────────────────────────────────────────────────


def config_defaults() -> dict[str, Any]:
    from cloudg.config import CloudGConfig

    with _clean_env():
        return jsonable(CloudGConfig().model_dump(mode="json"))


def config_yaml() -> dict[str, Any]:
    """The shipped config.yaml, loaded."""
    from cloudg.config import load_config

    with _clean_env():
        return jsonable(load_config(str(REPO_ROOT / "config.yaml")).model_dump(mode="json"))


def config_models() -> dict[str, Any]:
    """Every pydantic model in cloudg.config: field names, defaults, required-ness."""
    from cloudg import config

    return {
        name: _model_fields(obj)
        for name, obj in sorted(vars(config).items())
        if inspect.isclass(obj) and issubclass(obj, BaseModel) and obj.__module__ == config.__name__
    }


# ── 4. Public Python API ─────────────────────────────────────────────


def _all_modules() -> list[str]:
    names = ["cloudg"]
    for info in pkgutil.walk_packages(cloudg.__path__, "cloudg."):
        if info.name.endswith("__main__"):
            continue
        names.append(info.name)
    return sorted(names)


def module_exports() -> dict[str, Any]:
    """``__all__`` of every cloudg module that defines one."""
    out: dict[str, Any] = {}
    for name in _all_modules():
        module = importlib.import_module(name)
        exported = getattr(module, "__all__", None)
        if exported is not None:
            out[name] = {"__all__": sorted(exported)}
    return out


def _signature(obj: Any) -> dict[str, Any]:
    try:
        sig = inspect.signature(obj)
    except (TypeError, ValueError):
        return {"params": "<no signature>"}
    params = []
    for p in sig.parameters.values():
        default = REQUIRED if p.default is inspect.Parameter.empty else stable_repr(p.default)
        params.append({"name": p.name, "kind": p.kind.name, "default": default})
    return {"params": params}


def _describe_class(cls: type) -> dict[str, Any]:
    if issubclass(cls, enum.Enum):
        return {"kind": "enum", "members": {m.name: jsonable(m.value) for m in cls}}
    out: dict[str, Any] = {"kind": "class", "init": _signature(cls)}
    if issubclass(cls, BaseModel):
        out["kind"] = "model"
        out["fields"] = _model_fields(cls)["fields"]
    methods: dict[str, Any] = {}
    attributes: dict[str, str] = {}
    for name, value in vars(cls).items():
        if name.startswith("_"):
            continue
        if isinstance(value, (staticmethod, classmethod)):
            methods[name] = {"binding": type(value).__name__, **_signature(value.__func__)}
        elif inspect.isfunction(value):
            methods[name] = {"binding": "method", **_signature(value)}
        elif isinstance(value, property) or type(value).__name__ == "cached_property":
            attributes[name] = "property"
    out["methods"] = methods
    out["properties"] = attributes
    return out


API_PACKAGES = (
    "cloudg",
    "cloudg.api",
    "cloudg.api_results",
    "cloudg.config",
    "cloudg.exceptions",
    "cloudg.gate",
    "cloudg.ingest",
    "cloudg.inventory",
    "cloudg.schema.models",
    "cloudg.schema.versioning",
)
API_PREFIXES = ("cloudg.graph.", "cloudg.collectors.", "cloudg.renderers.")


def _api_modules() -> list[str]:
    return [
        name
        for name in _all_modules()
        if name in API_PACKAGES
        or name in ("cloudg.graph", "cloudg.collectors", "cloudg.renderers")
        or name.startswith(API_PREFIXES)
    ]


def api_signatures() -> dict[str, Any]:
    """Signatures of public functions and classes (and their public methods)."""
    out: dict[str, Any] = {}
    for name in _api_modules():
        module = importlib.import_module(name)
        exported = set(getattr(module, "__all__", ()))
        entries: dict[str, Any] = {}
        for attr, value in sorted(vars(module).items()):
            if attr.startswith("_") and attr not in exported:
                continue
            own = getattr(value, "__module__", None) == name
            if not (own or attr in exported):
                continue
            if inspect.isclass(value):
                entries[attr] = _describe_class(value)
            elif inspect.isfunction(value) or inspect.isbuiltin(value):
                entries[attr] = {"kind": "function", **_signature(value)}
        out[name] = entries
    return out


# ── 5. Behaviour: reachability ───────────────────────────────────────


def _finding(f: Any) -> dict[str, Any]:
    return jsonable(
        f.model_dump(
            mode="json",
            include={
                "id",
                "resource_id",
                "resource_arn",
                "severity",
                "title",
                "description",
                "evidence",
                "remediation",
                "source_tool",
                "source_finding_id",
                "compliance_frameworks",
                "cvss_score",
            },
        )
    )


def reachability_constants() -> dict[str, Any]:
    from cloudg.graph import reachability as r

    return {
        "RULES": {
            "RULE_OPEN_PORT": r.RULE_OPEN_PORT,
            "RULE_SENSITIVE_EXPOSURE": r.RULE_SENSITIVE_EXPOSURE,
            "RULE_UNEXPECTED_EXPOSURE": r.RULE_UNEXPECTED_EXPOSURE,
        },
        "SENSITIVE_PORTS": {str(k): v for k, v in sorted(r.SENSITIVE_PORTS.items())},
        "SENSITIVE_ASSET_TYPES": sorted(t.value for t in r.SENSITIVE_ASSET_TYPES),
        "EXPECTED_EXPOSED_TYPES": sorted(t.value for t in r.EXPECTED_EXPOSED_TYPES),
        "NON_RESOURCE_TYPES": sorted(str(getattr(t, "value", t)) for t in r.NON_RESOURCE_TYPES),
        "ROUTING_CONSTRUCT_TYPES": sorted(
            str(getattr(t, "value", t)) for t in r.ROUTING_CONSTRUCT_TYPES
        ),
        "RULE_CONTAINER_TYPES": sorted(str(getattr(t, "value", t)) for t in r.RULE_CONTAINER_TYPES),
        "INTERNET_CIDRS": sorted(r.INTERNET_CIDRS),
        "finding_id_example": r.finding_id(r.RULE_OPEN_PORT, "arn:aws:example"),
    }


def _reachability_of(assets: list[Any], edges: list[Any]) -> dict[str, Any]:
    from cloudg.graph.builder import GraphBuilder
    from cloudg.graph.reachability import ReachabilityAnalyzer, network_flow_graph

    builder = GraphBuilder()
    graph = builder.build(assets, edges)
    analyzer = ReachabilityAnalyzer(graph)
    entry = sorted(analyzer.internet_entry_points())
    flow = network_flow_graph(graph)
    exposed = sorted(analyzer.find_internet_exposed())
    findings = [_finding(f) for f in analyzer.generate_findings()]
    blast = {}
    for node in sorted(graph.nodes):
        result = analyzer.compute_blast_radius(node)
        blast[node] = {
            "reachable_nodes": sorted(result["reachable_nodes"]),
            "depth": result["depth"],
            "risk_score": result["risk_score"],
        }
    return {
        "graph": {
            "nodes": {
                n: jsonable({k: v for k, v in sorted(d.items()) if k != "collected_at"})
                for n, d in sorted(graph.nodes(data=True))
            },
            "edges": sorted(
                [[u, v, jsonable(dict(sorted(d.items())))] for u, v, d in graph.edges(data=True)],
                key=lambda e: (e[0], e[1]),
            ),
        },
        "internet_entry_points": entry,
        "internet_exposed": exposed,
        "flow_edges": sorted(
            [[u, v, jsonable(dict(sorted(d.items())))] for u, v, d in flow.edges(data=True)],
            key=lambda e: (e[0], e[1]),
        ),
        "findings": findings,
        "blast_radius": blast,
        "lateral_movement_paths": sorted(builder.find_lateral_movement_paths()),
    }


def reachability() -> dict[str, Any]:
    out = {name: _reachability_of(a, e) for name, (a, e) in fx.scenarios().items()}
    from cloudg.graph.builder import GraphBuilder

    builder = GraphBuilder()
    builder.build(fx.estate_assets(), fx.estate_edges())
    out["estate"]["attack_paths"] = {
        f"{s}->{t}": sorted(builder.find_attack_paths(s, t, max_depth=d))
        for s, t, d in (
            ("0.0.0.0/0", "orders-db", 10),
            ("0.0.0.0/0", "artifacts-bucket", 10),
            ("web-1", "artifacts-bucket", 3),
            ("bastion", "orders-db", 10),
            ("missing", "orders-db", 10),
        )
    }
    out["estate"]["centrality_keys"] = sorted(builder.compute_centrality())
    return out


# ── 5b. Behaviour: output files ──────────────────────────────────────


def _json_file(path: Path, replacements: dict[str, str]) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, Any] = {"content": redact(data, replacements)}
    if isinstance(data, dict):
        out["key_order"] = list(data)
    return out


def _csv_file(path: Path, replacements: dict[str, str]) -> dict[str, Any]:
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    header, body = rows[0], rows[1:]
    return {
        "bom": raw.startswith(b"\xef\xbb\xbf"),
        "header": header,
        "rows": [redact(dict(zip(header, row, strict=False)), replacements) for row in body],
    }


def _describe_outputs(root: Path, replacements: dict[str, str]) -> dict[str, Any]:
    """File list of ``root`` and the content of each JSON/CSV/JSONL file."""
    files: dict[str, Any] = {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        if suffix == ".json":
            files[rel] = _json_file(path, replacements)
        elif suffix == ".csv":
            files[rel] = _csv_file(path, replacements)
        elif suffix == ".jsonl":
            lines = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x]
            files[rel] = {
                "lines": len(lines),
                "keys": sorted({k for line in lines for k in line}),
            }
        else:
            head = path.read_bytes()[:64].decode("utf-8", "replace").lstrip().lower()
            files[rel] = {"present": True, "starts_with": head[:9]}
    return {"files": sorted(files), "content": files}


def report_outputs() -> dict[str, Any]:
    """`cloudg report` on the CI fixture, for every --format."""
    from cloudg.cli import cli

    out: dict[str, Any] = {}
    for fmt in ("json", "csv", "html", "svg", "all"):
        with _tmpdir() as tmp:
            res = _invoke(
                cli, ["report", "-i", str(fx.CI_FINDINGS), "-o", str(tmp), "--format", fmt]
            )
            entry = _describe_outputs(tmp, _replacements(tmp))
            entry["exit_code"] = res.exit_code
            if fmt != "all":
                entry.pop("content")
            out[fmt] = entry
    return out


def ingest_outputs() -> dict[str, Any]:
    """`cloudg ingest` on one native report per scanner, for every --format."""
    from cloudg.cli import cli

    out: dict[str, Any] = {}
    for fmt in ("json", "csv", "html", "all"):
        with _tmpdir() as tmp:
            reports = fx.write_scanner_reports(tmp / "in")
            args = ["ingest", "-o", str(tmp / "out"), "--format", fmt]
            for tool, path in reports.items():
                args += [f"--{tool}", str(path)]
            res = _invoke(cli, args)
            entry = _describe_outputs(tmp / "out", _replacements(tmp))
            entry["exit_code"] = res.exit_code
            if fmt != "all":
                entry.pop("content")
            out[fmt] = entry
    return out


def gate_results() -> dict[str, Any]:
    """`cloudg gate` exit codes and --json verdicts on the CI fixture."""
    from cloudg.cli import cli
    from cloudg.gate import EXIT_GATE_FAILED, THRESHOLD_CHOICES

    out: dict[str, Any] = {
        "EXIT_GATE_FAILED": EXIT_GATE_FAILED,
        "THRESHOLD_CHOICES": list(THRESHOLD_CHOICES),
        "runs": {},
    }
    fixture = str(fx.CI_FINDINGS)
    cases: dict[str, list[str]] = {"default": []}
    for level in THRESHOLD_CHOICES:
        cases[f"fail-on={level}"] = ["--fail-on", level]
    cases["fail-on=high,max=2"] = ["--fail-on", "high", "--max", "2"]
    cases["fail-on=critical,max=1"] = ["--fail-on", "critical", "--max", "1"]
    cases["fail-on=never,min-assets=3"] = ["--fail-on", "never", "--min-assets", "3"]
    cases["fail-on=never,min-assets=2"] = ["--fail-on", "never", "--min-assets", "2"]
    for name, extra in cases.items():
        plain = _invoke(cli, ["gate", "-i", fixture, *extra])
        as_json = _invoke(cli, ["gate", "-i", fixture, *extra, "--json"])
        out["runs"][name] = {
            "exit_code": plain.exit_code,
            "json_exit_code": as_json.exit_code,
            "json": json.loads(as_json.stdout),
        }
    with _tmpdir() as tmp:
        missing = _invoke(cli, ["gate", "-i", str(tmp / "missing.json")])
        out["runs"]["missing-input"] = {"exit_code": missing.exit_code}
        res = _invoke(
            cli,
            [
                "gate",
                "-i",
                fixture,
                "--fail-on",
                "never",
                "--sarif",
                str(tmp / "cloudg.sarif"),
                "--csv",
                str(tmp / "findings.csv"),
                "--summary",
                str(tmp / "summary.md"),
            ],
        )
        repl = _replacements(tmp)
        out["extras"] = {
            "exit_code": res.exit_code,
            "sarif": redact(json.loads((tmp / "cloudg.sarif").read_text("utf-8")), repl),
            "csv": _csv_file(tmp / "findings.csv", repl),
            "summary": (tmp / "summary.md").read_text("utf-8").splitlines(),
        }
    return out


COMMUNITY_PREFIX = "community::"


def _without_communities(analyze: dict[str, Any]) -> dict[str, Any]:
    """Take the Louvain community count out of the RAG numbers.

    cloudg's community detection runs Louvain without a fixed seed, so the
    number of community chunks differs between runs on the same graph (3 or
    4 on the estate). Pinning it would make the test flaky without pinning
    anything users rely on. Every count that includes community chunks is
    rewritten as "<count without communities> + communities", and the
    community chunk ids collapse to one ``community::<n>`` entry, so entity
    and relation-group chunks are still pinned exactly.
    """
    index = analyze["content"].get("rag_metadata_index.json", {}).get("content", {})
    communities = index.get("community_chunks")
    if not isinstance(communities, int):
        return analyze

    def _rest(total: int) -> str:
        return f"{total - communities} + communities"

    index["community_chunks"] = "<n>" if communities else 0
    index["total_chunks"] = _rest(index["total_chunks"])
    ids = [c for c in index.get("chunk_ids", []) if not c.startswith(COMMUNITY_PREFIX)]
    index["chunk_ids"] = ([f"{COMMUNITY_PREFIX}<n>"] if communities else []) + ids
    analyze["result"]["rag_chunk_count"] = _rest(analyze["result"]["rag_chunk_count"])
    jsonl = analyze["content"].get("rag_chunks.jsonl")
    if jsonl:
        jsonl["lines"] = _rest(jsonl["lines"])
    return analyze


def analysis_outputs() -> dict[str, Any]:
    """CloudGEngine.analyze() (graph, ontology, RAG, Terraform) on the estate,
    plus InventoryResult.export() and JSONExporter on the same estate."""
    from cloudg.api import CloudGEngine
    from cloudg.config import CloudGConfig
    from cloudg.inventory import InventoryResult
    from cloudg.renderers.json_export import JSONExporter
    from cloudg.schema.models import ScanResult

    assets, edges, findings = fx.estate_assets(), fx.estate_edges(), fx.findings()
    out: dict[str, Any] = {}
    with _clean_env(), _tmpdir() as tmp:
        engine = CloudGEngine(CloudGConfig())
        result = asyncio.run(engine.analyze(assets, edges, findings, output_dir=tmp / "analysis"))
        repl = _replacements(tmp)
        files = _describe_outputs(tmp / "analysis", repl)
        out["analyze"] = _without_communities(
            {
                "result": {
                    "graph_nodes": result.graph_nodes,
                    "graph_edges": result.graph_edges,
                    "ontology_triples": result.ontology_triples,
                    "rag_chunk_count": result.rag_chunk_count,
                    "terraform_paths": sorted(result.terraform_paths),
                    "attack_paths": sorted(result.attack_paths),
                    "reachability_findings": [_finding(f) for f in result.reachability_findings],
                },
                "files": files["files"],
                "content": {
                    name: value
                    for name, value in files["content"].items()
                    if name.endswith((".json", ".jsonl"))
                },
            }
        )

        inv = InventoryResult(
            assets=assets,
            edges=edges,
            providers=["aws"],
            regions={"aws": ["us-east-1"]},
        )
        paths = inv.export(tmp / "inventory")
        out["inventory_export"] = {
            "keys": sorted(paths),
            **_describe_outputs(tmp / "inventory", repl),
        }

        scan = ScanResult(
            scan_id="compat",
            assets=assets,
            edges=edges,
            findings=findings,
            started_at=fx.COLLECTED_AT,
            completed_at=fx.COLLECTED_AT,
        )
        JSONExporter(output_dir=str(tmp / "json")).export(scan)
        out["json_export"] = _describe_outputs(tmp / "json", repl)
    return out


# ── 5c. Behaviour: MCP catalog ───────────────────────────────────────


def _schema(schema: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": schema.get("type"),
        "properties": schema.get("properties", {}),
        "required": sorted(schema.get("required", [])),
        "additionalProperties": schema.get("additionalProperties", "<unset>"),
    }


def _layer_catalog(layer: Any) -> dict[str, Any]:
    tools = {}
    for tool in layer.tools_wire():
        meta = tool.get("_meta", {})
        tools[tool["name"]] = {
            "title": tool.get("title"),
            "inputSchema": _schema(tool.get("inputSchema", {})),
            "annotations": tool.get("annotations", {}),
            "category": meta.get("cloudg/category"),
            "sensitivity": meta.get("cloudg/sensitivity"),
        }
    resources = {
        r["uri"]: {"name": r["name"], "mimeType": r.get("mimeType")} for r in layer.resources_wire()
    }
    templates = {
        r["uriTemplate"]: {"name": r["name"], "mimeType": r.get("mimeType")}
        for r in layer.resource_templates_wire()
    }
    prompts = {
        p["name"]: {
            "arguments": {
                a["name"]: {"required": bool(a.get("required"))} for a in p.get("arguments", [])
            }
        }
        for p in layer.prompts_wire()
    }
    return {
        "tools": tools,
        "resources": resources,
        "resource_templates": templates,
        "prompts": prompts,
    }


def mcp_catalog() -> dict[str, Any]:
    from cloudg.config import CloudGConfig
    from cloudg.mcp.layer import CloudGMCPLayer
    from cloudg.mcp.state import Workspace
    from cloudg.schema.models import AssetType

    out: dict[str, Any] = {}
    with _clean_env(), _tmpdir() as tmp:
        ws = Workspace(CloudGConfig(), allowed_roots=[tmp], output_dir=tmp / "out")
        default = CloudGMCPLayer(workspace=ws)
        out["policy=default"] = _layer_catalog(default)
        out["policy=open"] = _layer_catalog(CloudGMCPLayer(policy="open", workspace=ws))

        async def _read(uri: str) -> Any:
            contents = await default.read_resource(uri)
            return json.loads(contents[0].text)

        async def _tool(name: str, args: dict[str, Any]) -> Any:
            res = await default.call_tool(name, args)
            assert not res.is_error, (name, res.content[0].text[:300] if res.content else "")
            return res.structured

        out["describe_schema"] = asyncio.run(_tool("describe_schema", {}))
        out["explain_edge_type"] = {
            e: asyncio.run(_tool("explain_edge_type", {"edge_type": e}))
            for e in out["describe_schema"]["edge_types"]
        }
        out["explain_asset_type"] = {
            t: asyncio.run(_tool("explain_asset_type", {"asset_type": t}))
            for t in sorted(a.value for a in AssetType)
        }
        for uri in (
            "cloudg://schema/edge-types",
            "cloudg://schema/asset-types",
            "cloudg://schema/relation-types",
        ):
            out[uri] = asyncio.run(_read(uri))
    return jsonable(out)


# ── registry ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Snapshot:
    build: Callable[[], Any]
    mode: str  # "exact" or "compatible"
    about: str


SNAPSHOTS: dict[str, Snapshot] = {
    "cli_surface": Snapshot(cli_surface, "compatible", "cloudg commands, options, defaults"),
    "mcp_cli_surface": Snapshot(mcp_cli_surface, "compatible", "cloudg-mcp entry point"),
    "packaging": Snapshot(packaging, "compatible", "console scripts, entry points, extras"),
    "schema_enums": Snapshot(schema_enums, "exact", "Enum members in cloudg.schema.models"),
    "schema_models": Snapshot(schema_models, "compatible", "pydantic models' fields"),
    "config_defaults": Snapshot(config_defaults, "compatible", "CloudGConfig() defaults"),
    "config_yaml": Snapshot(config_yaml, "compatible", "the shipped config.yaml, loaded"),
    "config_models": Snapshot(config_models, "compatible", "config models' fields"),
    "module_exports": Snapshot(module_exports, "compatible", "__all__ of every module"),
    "api_signatures": Snapshot(api_signatures, "compatible", "public call signatures"),
    "reachability_constants": Snapshot(
        reachability_constants, "exact", "reachability rule ids, port and type sets"
    ),
    "reachability": Snapshot(reachability, "compatible", "exposure, findings, blast radius"),
    "report_outputs": Snapshot(report_outputs, "compatible", "cloudg report files"),
    "ingest_outputs": Snapshot(ingest_outputs, "compatible", "cloudg ingest files"),
    "gate_results": Snapshot(gate_results, "compatible", "cloudg gate exit codes and output"),
    "analysis_outputs": Snapshot(analysis_outputs, "compatible", "analyze/export files"),
    "mcp_catalog": Snapshot(mcp_catalog, "compatible", "MCP tools/resources/prompts"),
}


def build(name: str) -> Any:
    """Build snapshot ``name`` as it would be stored (JSON round-tripped)."""
    data = SNAPSHOTS[name].build()
    return json.loads(json.dumps(jsonable(data), sort_keys=True))
