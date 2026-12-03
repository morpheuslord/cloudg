"""HTML interactive report generator using Jinja2."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from cloudg.renderers.html_fallback import FallbackReport
from cloudg.renderers.iso_scene import build_scene
from cloudg.schema.models import ScanResult

logger = logging.getLogger(__name__)

# Template directory candidates: the packaged directory ships in the
# wheel, the rest keep old checkouts and Docker layouts working
_TEMPLATE_DIR_CANDIDATES = [
    Path(__file__).parent.parent / "templates",  # packaged: cloudg/templates
    Path(__file__).parent.parent.parent / "templates",  # legacy repo-root layout
    Path("/app/templates"),  # legacy Docker runtime
    Path("./templates"),  # CWD fallback
]


# JavaScript libraries the report uses. With inline_js (the default) the
# vendored copies in cloudg/templates/vendor are embedded in the page so it
# works offline; otherwise the page loads the same builds from the CDN,
# pinned and checked with Subresource Integrity. See vendor/NOTICE.
_VENDOR_DIR = Path(__file__).parent.parent / "templates" / "vendor"
VENDORED_LIBRARIES: dict[str, dict[str, str]] = {
    "chartjs": {
        "file": "chart.umd.js",
        "cdn": "https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.js",
        "integrity": "sha384-FcQlsUOd0TJjROrBxhJdUhXTUgNJQxTMcxZe6nHbaEfFL1zjQ+bq/uRoBQxb0KMo",
    },
    "d3": {
        "file": "d3.min.js",
        "cdn": "https://cdn.jsdelivr.net/npm/d3@7.9.0/dist/d3.min.js",
        "integrity": "sha384-CjloA8y00+1SDAUkjs099PVfnY2KmDC2BZnws9kh8D/lX1s46w6EPhpXdqMfjK6i",
    },
}


# The isometric map's drawing engines and the Hairline figures built on them,
# as paths under the templates directory. They have no CDN build, so they are
# always inlined; without them the report shows the 2D map only.
MAP_ENGINES: dict[str, str] = {
    "isokit": "vendor/iso-kit.js",  # Anatomy iso-kit (MIT): camera, solids, shading
    "hairline": "vendor/hairline-kernel.js",  # Hairline kernel (MIT): line figures, springs
    "figures": "figures/empty-tray.js",  # cloudg's empty-state tray, a Hairline figure
}

# Figures end with hairline({...}); the report collects them instead of mounting them
_FIGURE_HOST = (
    "var hairline = function (spec) {"
    " (window.HAIRLINE_FIGURES = window.HAIRLINE_FIGURES || {})[spec.name] = spec; };\n"
)

_VPC_TYPES = ("VPC", "VNET")
_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def script_json(value: Any) -> str:
    """JSON for embedding in an HTML ``<script>`` element.

    ``json.dumps`` leaves ``</script>`` and ``<!--`` as they are, so a
    finding title holding them would end the script element early and let
    the rest run as markup. ``<``, ``>``, ``&`` and ``'`` are written as
    ``\\u`` escapes instead, which JavaScript reads back as the same
    characters (the approach of Jinja's ``tojson`` filter).
    """
    return (
        json.dumps(value, default=str)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("'", "\\u0027")
    )


def _load_vendored_scripts() -> dict[str, str] | None:
    """Source of every vendored library, or None when one cannot be inlined."""
    sources: dict[str, str] = {}
    for name, lib in VENDORED_LIBRARIES.items():
        path = _VENDOR_DIR / lib["file"]
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning(
                "Vendored %s not found (%s); report.html will load it from the CDN", name, exc
            )
            return None
        lowered = text.lower()
        if "</script" in lowered or "<!--" in lowered:
            logger.warning(
                "Vendored %s cannot be inlined safely; report.html will load it from the CDN",
                name,
            )
            return None
        sources[name] = text
    return sources


def _load_map_engines() -> dict[str, str]:
    """Source of the map's drawing engines; {} when one is missing or unsafe."""
    sources: dict[str, str] = {}
    for name, file in MAP_ENGINES.items():
        try:
            text = (_VENDOR_DIR.parent / file).read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning("Map engine %s not found (%s); report.html shows the 2D map", name, exc)
            return {}
        lowered = text.lower()
        if "</script" in lowered or "<!--" in lowered:
            logger.warning("Map engine %s cannot be inlined safely; showing the 2D map", name)
            return {}
        sources[name] = text
    if "figures" in sources:
        # Each figure gets its own scope: its top-level names (HL's, destructured)
        # would otherwise clash with the report's own script
        sources["figures"] = _FIGURE_HOST + "(function () {\n" + sources["figures"] + "\n})();\n"
    return sources


def _resolve_template_dir() -> Path:
    """Find the first template directory that contains report.html.j2."""
    for candidate in _TEMPLATE_DIR_CANDIDATES:
        if (candidate / "report.html.j2").exists():
            return candidate
    # Fall back to first candidate (will trigger fallback report)
    return _TEMPLATE_DIR_CANDIDATES[0]


class HTMLReportGenerator:
    """Generates a self-contained interactive HTML report.

    Features:
    - An animated isometric map of the estate (see :mod:`cloudg.renderers.iso_scene`),
      with a D3 tree and force layout one toggle away
    - A posture summary, a top-risks list and a filterable findings table
    - An asset inventory table
    - Chart.js severity, resource and compliance charts
    - A compliance scorecard and per-finding detail panels
    """

    def __init__(
        self,
        template_dir: str | None = None,
        output_dir: str = ".",
        inline_js: bool = True,
    ) -> None:
        """
        Args:
            template_dir: Directory holding report.html.j2 (default: the
                packaged templates).
            output_dir: Where the report is written.
            inline_js: Embed Chart.js and D3 in the page so it works
                offline (report.inline_js). False loads them from
                cdn.jsdelivr.net instead, which makes the file about
                480 KB smaller.
        """
        self._template_dir = Path(template_dir) if template_dir else _resolve_template_dir()
        self._output_dir = Path(output_dir)
        self._inline_js = inline_js

    def generate(
        self,
        scan_result: ScanResult,
        graph_json: dict[str, Any] | None = None,
        filename: str = "report.html",
    ) -> Path:
        """Generate the HTML report.

        Args:
            scan_result: Normalised scan results.
            graph_json: D3.js graph data for topology visualisation.
            filename: Output filename.

        Returns:
            Path to the generated HTML file.
        """
        self._output_dir.mkdir(parents=True, exist_ok=True)
        output_path = self._output_dir / filename

        # Prepare template data
        template_data = self._prepare_data(scan_result, graph_json)
        template_data.update(self._script_data())

        # Render template. Autoescape is on for every template: the file is
        # report.html.j2, which select_autoescape(["html"]) did not match.
        if self._template_dir.exists():
            env = Environment(
                loader=FileSystemLoader(str(self._template_dir)),
                autoescape=True,
            )
            try:
                template = env.get_template("report.html.j2")
                html = template.render(**template_data)
            except Exception as exc:
                logger.warning("Template rendering failed, using fallback: %s", exc)
                html = self._fallback_report(template_data)
        else:
            logger.warning("Template directory not found, using fallback report")
            html = self._fallback_report(template_data)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        logger.info("Generated HTML report at %s", output_path)
        return output_path

    def _script_data(self) -> dict[str, Any]:
        """Template data for the Chart.js and D3 script elements."""
        sources = _load_vendored_scripts() if self._inline_js else None
        return {
            "inline_js": sources is not None,
            "vendored_js": sources or {},
            "cdn_js": VENDORED_LIBRARIES,
            "map_js": _load_map_engines(),
        }

    def _prepare_data(
        self,
        scan_result: ScanResult,
        graph_json: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Prepare data for template rendering.

        Most values go to the page twice: as they are, for the template's
        own markup, and as ``<name>_json`` for its scripts.
        """
        findings_per_resource = self._count_findings_per_resource(scan_result)
        summary = self._summarise_estate(scan_result, findings_per_resource)
        data: dict[str, Any] = {
            "summary": summary,
            "summary_json": script_json(summary),
            "top_risks_json": script_json(self._top_risks(scan_result)),
            "scene_json": script_json(self._scene(scan_result, graph_json)),
            "scan_id": scan_result.scan_id,
            "provider": scan_result.provider.value if scan_result.provider else "Multi-Cloud",
            "account_id": scan_result.account_id or "N/A",
            "started_at": str(scan_result.started_at),
            "completed_at": str(scan_result.completed_at),
            "total_assets": len(scan_result.assets),
            "total_findings": len(scan_result.findings),
        }
        paired = {
            "severity_counts": self._count_severities(scan_result),
            "resource_types": self._count_resource_types(scan_result),
            "source_tools": self._count_source_tools(scan_result),
            "compliance_summary": self._summarise_compliance(scan_result),
            "findings": [f.model_dump(mode="json") for f in scan_result.findings],
            "assets": [a.model_dump(exclude={"raw_data"}, mode="json") for a in scan_result.assets],
        }
        for name, value in paired.items():
            data[name] = value
            data[f"{name}_json"] = script_json(value)
        # The D3 graph also shows findings and frameworks as nodes of their own
        enriched_graph = self._enrich_graph_with_findings(
            graph_json or {"nodes": [], "links": []}, scan_result
        )
        data["graph_json"] = script_json(enriched_graph)
        data["hierarchy_json"] = script_json(
            self._build_hierarchy(scan_result, findings_per_resource)
        )
        data["findings_per_resource_json"] = script_json(findings_per_resource)
        return data

    def _scene(self, scan_result: ScanResult, graph_json: dict[str, Any] | None) -> dict[str, Any]:
        """The isometric map's scene, or the reason it could not be laid out."""
        try:
            return build_scene(scan_result, graph_json)
        except Exception as exc:  # the map must never cost the reader the report
            logger.warning("Isometric map could not be laid out: %s", exc)
            return {"error": str(exc)}

    def _summarise_estate(
        self,
        scan_result: ScanResult,
        findings_per_resource: dict[str, dict[str, int]],
    ) -> dict[str, Any]:
        """The headline numbers above the map: providers, accounts, exposure and so on."""
        assets = scan_result.assets
        return {
            "providers": sorted({a.provider.value for a in assets}),
            "accounts": sorted({a.account_id for a in assets if a.account_id}),
            "regions": sorted({a.region for a in assets if a.region and a.region != "global"}),
            "exposed": sum(1 for a in assets if a.is_internet_exposed),
            "clean": self._count_clean(scan_result, findings_per_resource),
            "edges": len(scan_result.edges),
            "version": _version(),
        }

    def _count_clean(
        self,
        scan_result: ScanResult,
        findings_per_resource: dict[str, dict[str, int]],
    ) -> int:
        """How many assets have no finding against them, by id or by ARN."""
        return sum(
            1
            for a in scan_result.assets
            if not findings_per_resource.get(a.id) and not findings_per_resource.get(a.arn or "")
        )

    def _top_risks(self, scan_result: ScanResult) -> list[int]:
        """Indexes of the six worst findings: highest severity, then highest risk score."""
        findings = scan_result.findings
        return sorted(
            range(len(findings)),
            key=lambda i: (
                _SEVERITY_RANK.get(findings[i].severity.value, 5),
                -(findings[i].risk_score or 0),
            ),
        )[:6]

    def _count_severities(self, scan_result: ScanResult) -> dict[str, int]:
        """Count findings per severity level."""
        severity_counts: dict[str, int] = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        }
        for finding in scan_result.findings:
            severity_counts[finding.severity.value] = (
                severity_counts.get(finding.severity.value, 0) + 1
            )
        return severity_counts

    def _count_resource_types(self, scan_result: ScanResult) -> dict[str, int]:
        """Count assets per resource type."""
        resource_types: dict[str, int] = {}
        for asset in scan_result.assets:
            resource_types[asset.asset_type.value] = (
                resource_types.get(asset.asset_type.value, 0) + 1
            )
        return resource_types

    def _count_source_tools(self, scan_result: ScanResult) -> dict[str, int]:
        """Count findings per source tool."""
        source_tools: dict[str, int] = {}
        for finding in scan_result.findings:
            source_tools[finding.source_tool] = source_tools.get(finding.source_tool, 0) + 1
        return source_tools

    def _summarise_compliance(self, scan_result: ScanResult) -> dict[str, dict[str, int]]:
        """Count pass/fail results per compliance framework."""
        compliance_summary: dict[str, dict[str, int]] = {}
        for result in scan_result.compliance:
            if result.framework not in compliance_summary:
                compliance_summary[result.framework] = {"pass": 0, "fail": 0}  # nosec B105 - status counters
            if result.status.value == "PASS":
                compliance_summary[result.framework]["pass"] += 1
            else:
                compliance_summary[result.framework]["fail"] += 1
        return compliance_summary

    def _count_findings_per_resource(self, scan_result: ScanResult) -> dict[str, dict[str, int]]:
        """Count findings per resource, broken down by severity."""
        findings_per_resource: dict[str, dict[str, int]] = {}
        for finding in scan_result.findings:
            rid = finding.resource_id or finding.resource_arn or ""
            if rid not in findings_per_resource:
                findings_per_resource[rid] = {
                    "total": 0,
                    "CRITICAL": 0,
                    "HIGH": 0,
                    "MEDIUM": 0,
                    "LOW": 0,
                    "INFO": 0,
                }
            findings_per_resource[rid]["total"] += 1
            findings_per_resource[rid][finding.severity.value] += 1
        return findings_per_resource

    def _build_hierarchy(
        self,
        scan_result: ScanResult,
        findings_per_resource: dict[str, dict[str, int]],
    ) -> dict[str, Any]:
        """Build hierarchical tree: Account → Region → VPC → Subnet → Resources."""
        # Group assets by region → VPC → subnet
        regions, ungrouped = self._group_assets_by_location(scan_result, findings_per_resource)

        # Build tree structure
        tree: dict[str, Any] = {
            "name": scan_result.account_id or "Cloud Account",
            "type": "account",
            "children": [],
        }
        for region_name, vpcs in sorted(regions.items()):
            region_node: dict[str, Any] = {"name": region_name, "type": "region", "children": []}
            for vpc_name, subnets in sorted(vpcs.items()):
                vpc_node: dict[str, Any] = {"name": vpc_name, "type": "vpc", "children": []}
                for subnet_name, resources in sorted(subnets.items()):
                    if subnet_name == "_vpc_meta":
                        continue
                    subnet_node: dict[str, Any] = {
                        "name": subnet_name,
                        "type": "subnet",
                        "children": resources,
                    }
                    vpc_node["children"].append(subnet_node)
                region_node["children"].append(vpc_node)
            tree["children"].append(region_node)

        if ungrouped:
            tree["children"].append(
                {"name": "Global / Ungrouped", "type": "global", "children": ungrouped}
            )

        return tree

    def _group_assets_by_location(
        self,
        scan_result: ScanResult,
        findings_per_resource: dict[str, dict[str, int]],
    ) -> tuple[dict[str, dict[str, dict[str, list[dict[str, Any]]]]], list[dict[str, Any]]]:
        """Group assets by region → VPC → subnet, collecting ungrouped assets separately."""
        from collections import defaultdict

        regions: dict[str, dict[str, dict[str, list[dict[str, Any]]]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(list))
        )
        ungrouped: list[dict[str, Any]] = []

        for asset in scan_result.assets:
            asset_data = self._asset_tree_data(asset, findings_per_resource)
            location = self._location_of(asset)
            if location is None:
                ungrouped.append(asset_data)
                continue
            vpc_key, subnet_key = location
            vpc = regions[asset.region or "global"][vpc_key]
            if asset.asset_type.value in _VPC_TYPES:
                vpc["_vpc_meta"] = []  # a VPC's own entry replaces any earlier one
            vpc[subnet_key].append(asset_data)

        return regions, ungrouped

    @staticmethod
    def _location_of(asset: Any) -> tuple[str, str] | None:
        """The (VPC, subnet) keys an asset files under, or None when it names neither."""
        vpc_id = asset.metadata.get("vpc_id", "")
        subnet_id = asset.metadata.get("subnet_id", "")
        if asset.asset_type.value in _VPC_TYPES:
            return asset.metadata.get("vpc_id", asset.name), "_vpc_meta"
        if asset.asset_type.value == "SUBNET":
            return vpc_id or "_no_vpc", subnet_id or asset.name
        if vpc_id or subnet_id:
            return vpc_id or "_no_vpc", subnet_id or "_no_subnet"
        return None

    def _asset_tree_data(
        self,
        asset: Any,
        findings_per_resource: dict[str, dict[str, int]],
    ) -> dict[str, Any]:
        """Shape one asset into the dict used by hierarchy tree leaves."""
        return {
            "id": asset.id,
            "name": asset.name,
            "type": asset.asset_type.value,
            "arn": asset.arn or "",
            "internet_exposed": asset.is_internet_exposed,
            "findings": findings_per_resource.get(
                asset.id, findings_per_resource.get(asset.arn or "", {})
            ),
        }

    def _enrich_graph_with_findings(
        self,
        graph: dict[str, Any],
        scan_result: ScanResult,
    ) -> dict[str, Any]:
        """Inject findings + compliance frameworks as visible nodes in the D3 graph.

        - Each finding becomes a SecurityFinding node linked to its resource via FINDING_AFFECTS
        - Each compliance framework becomes a ComplianceFramework node linked via COMPLIANCE_GOVERNS
        """
        nodes = list(graph.get("nodes", []))
        links = list(graph.get("links", []))
        existing_ids = {n.get("id") for n in nodes}

        arn_to_node_id = self._map_arns_to_node_ids(nodes)

        # Track compliance frameworks for dedup
        fw_nodes_added: set[str] = set()

        for finding in scan_result.findings:
            finding_id = f"finding_{finding.id}"
            if finding_id in existing_ids:
                continue

            # Finding node
            nodes.append(self._finding_node(finding_id, finding))
            existing_ids.add(finding_id)

            # FINDING_AFFECTS edge → resource
            target_id = arn_to_node_id.get(finding.resource_arn or "") or arn_to_node_id.get(
                finding.resource_id or ""
            )
            if target_id:
                links.append(
                    {
                        "source": finding_id,
                        "target": target_id,
                        "relation": "FINDING_AFFECTS",
                        "severity": finding.severity.value,
                    }
                )

            # Compliance framework nodes + COMPLIANCE_GOVERNS edges
            self._add_framework_nodes(
                finding, finding_id, nodes, links, existing_ids, fw_nodes_added
            )

        return {"nodes": nodes, "links": links}

    def _map_arns_to_node_ids(self, nodes: list[dict[str, Any]]) -> dict[str, str]:
        """Map resource ARNs → node IDs for connecting findings."""
        arn_to_node_id: dict[str, str] = {}
        for n in nodes:
            if n.get("arn"):
                arn_to_node_id[n["arn"]] = n["id"]
            arn_to_node_id[n.get("id", "")] = n["id"]
        return arn_to_node_id

    def _finding_node(self, finding_id: str, finding: Any) -> dict[str, Any]:
        """Build a SecurityFinding node dict for the D3 graph."""
        return {
            "id": finding_id,
            "name": (finding.title or "")[:60],
            "type": "SECURITY_FINDING",
            "severity": finding.severity.value,
            "source_tool": finding.source_tool,
            "risk_score": finding.risk_score,
            "is_external": False,
            "is_internet_exposed": False,
            "region": "",
            "arn": "",
        }

    def _add_framework_nodes(
        self,
        finding: Any,
        finding_id: str,
        nodes: list[dict[str, Any]],
        links: list[dict[str, Any]],
        existing_ids: set[str],
        fw_nodes_added: set[str],
    ) -> None:
        """Add ComplianceFramework nodes and COMPLIANCE_GOVERNS edges for a finding."""
        for fw in finding.compliance_frameworks or []:
            fw_id = f"compliance_{fw}"
            if fw_id not in fw_nodes_added:
                nodes.append(
                    {
                        "id": fw_id,
                        "name": fw,
                        "type": "COMPLIANCE_FRAMEWORK",
                        "severity": "",
                        "source_tool": "",
                        "risk_score": 0,
                        "is_external": False,
                        "is_internet_exposed": False,
                        "region": "",
                        "arn": "",
                    }
                )
                fw_nodes_added.add(fw_id)
                existing_ids.add(fw_id)

            # COMPLIANCE_GOVERNS → finding
            links.append(
                {
                    "source": fw_id,
                    "target": finding_id,
                    "relation": "COMPLIANCE_GOVERNS",
                }
            )

    def _fallback_report(self, data: dict[str, Any]) -> str:
        """A simple HTML report for when the Jinja2 template is missing or fails.

        See :class:`~cloudg.renderers.html_fallback.FallbackReport`; every
        value on it is HTML-escaped.
        """
        return FallbackReport(data).render()


def _version() -> str:
    try:
        from cloudg import __version__

        return __version__
    except ImportError:  # pragma: no cover
        return ""
