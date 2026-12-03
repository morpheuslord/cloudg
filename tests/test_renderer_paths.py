"""Edge paths of the report renderers' smaller pieces.

The golden tests pin the output for the sample estate; these walk the
branches that estate never takes: missing assets, self references, links the
3D map has to skip, odd metadata and empty or malformed findings.
"""

from __future__ import annotations

import pytest

from cloudg.renderers import iso_catalog, iso_scene
from cloudg.renderers.html_fallback import FallbackReport
from cloudg.renderers.html_report import HTMLReportGenerator
from cloudg.renderers.iso_layout import CELL, GAP, TILE_PAD, Box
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


def _asset(aid: str, kind: AssetType, region: str = "us-east-1", **kw) -> CloudAsset:
    return CloudAsset(
        id=aid,
        name=kw.pop("name", aid),
        asset_type=kind,
        provider=CloudProvider.AWS,
        region=region,
        account_id="1",
        **kw,
    )


def _finding(rid: str, severity: Severity, **kw) -> Finding:
    return Finding(
        resource_id=rid,
        severity=severity,
        title=kw.pop("title", f"{severity.value} on {rid}"),
        description="d",
        source_tool=kw.pop("source_tool", "t"),
        **kw,
    )


# ---------------------------------------------------------------------------
# iso_scene and its two helper modules
# ---------------------------------------------------------------------------


class TestCatalogReexports:
    def test_scene_module_hands_out_the_catalog_functions(self):
        assert iso_scene.category_of is iso_catalog.category_of
        assert iso_scene.edge_family is iso_catalog.edge_family

    def test_every_category_has_a_shape(self):
        categories = {category for category, _ in iso_catalog._CATEGORY_RULES} | {"other"}
        assert categories <= set(iso_catalog.SHAPES)

    def test_every_family_has_a_lift(self):
        families = set(iso_catalog._EDGE_FAMILIES.values()) | {"exposure", "data"}
        assert families <= set(iso_catalog.FAMILY_LIFT)


class TestEmitAsset:
    def test_a_box_without_an_asset_is_a_clear_error_not_an_assert(self):
        builder = iso_scene._SceneBuilder(ScanResult(), None)
        box = Box("a:ghost", "asset", "ghost")
        with pytest.raises(ValueError, match="a:ghost"):
            builder._emit_asset(box, 0.0, "AWS", "r:x")
        assert builder.nodes == []

    def test_findings_by_arn_count_when_the_id_has_none(self):
        asset = _asset("i-1", AssetType.EC2, arn="arn:i-1")
        scan = ScanResult(
            assets=[asset],
            findings=[_finding("other", Severity.LOW, resource_arn="arn:i-1")],
        )
        node = iso_scene.build_scene(scan)["nodes"][0]
        assert node["findings"] == {"LOW": 1}
        assert node["worst"] == "LOW"

    def test_an_asset_with_no_findings_has_no_worst(self):
        node = iso_scene.build_scene(ScanResult(assets=[_asset("i-1", AssetType.EC2)]))["nodes"][0]
        assert node["findings"] == {}
        assert node["worst"] is None


class TestContainment:
    def test_metadata_naming_itself_falls_back_to_the_vpc(self):
        vpc = _asset("vpc-1", AssetType.VPC)
        subnet = _asset(
            "sub-1", AssetType.SUBNET, metadata={"subnet_id": "sub-1", "vpc_id": "vpc-1"}
        )
        parent = iso_scene._containment([vpc, subnet], [], {"vpc-1": vpc, "sub-1": subnet})
        assert parent == {"sub-1": "vpc-1"}

    @pytest.mark.parametrize(
        "metadata",
        [{}, {"subnet_id": None, "vpc_id": ""}, {"subnet_id": "nowhere"}, {"vpc_id": 0}],
    )
    def test_missing_empty_or_unknown_refs_give_no_parent(self, metadata):
        vpc = _asset("vpc-1", AssetType.VPC)
        vm = _asset("i-1", AssetType.EC2, metadata=metadata)
        assert iso_scene._containment([vpc, vm], [], {"vpc-1": vpc, "i-1": vm}) == {}

    def test_a_contains_edge_wins_over_metadata(self):
        a, b = _asset("vpc-a", AssetType.VPC), _asset("vpc-b", AssetType.VPC)
        vm = _asset("i-1", AssetType.EC2, metadata={"vpc_id": "vpc-b"})
        edges = [{"type": "CONTAINS", "source": "vpc-a", "target": "i-1"}]
        by_id = {x.id: x for x in (a, b, vm)}
        assert iso_scene._containment([a, b, vm], edges, by_id) == {"i-1": "vpc-a"}

    def test_contains_edges_from_non_networks_or_unknown_ends_are_ignored(self):
        vm, disk = _asset("i-1", AssetType.EC2), _asset("vol-1", AssetType.EBS_VOLUME)
        edges = [
            {"type": "CONTAINS", "source": "i-1", "target": "vol-1"},
            {"type": "CONTAINS", "source": "ghost", "target": "vol-1"},
            {"type": "ROUTE", "source": "i-1", "target": "vol-1"},
        ]
        assert iso_scene._containment([vm, disk], edges, {"i-1": vm, "vol-1": disk}) == {}


class TestNormaliseEdges:
    def _model_edges(self):
        return [NetworkEdge(source_id="a", target_id="b", edge_type=EdgeType.ROUTE)]

    @pytest.mark.parametrize("graph", [None, {}, {"links": []}, {"nodes": [1]}])
    def test_without_graph_links_the_scan_edges_are_used(self, graph):
        edges = iso_scene._normalise_edges(graph, self._model_edges())
        assert edges == [
            {
                "source": "a",
                "target": "b",
                "type": "ROUTE",
                "relationship": None,
                "port_range": None,
                "protocol": None,
                "description": "",
            }
        ]

    def test_finding_links_are_dropped_and_typed_links_kept(self):
        graph = {
            "links": [
                {"source": "f", "target": "a", "relation": "FINDING_AFFECTS"},
                {"source": "a", "target": "b", "relation": "X", "type": "ROUTE"},
                {"source": 1, "target": 2, "relationship": "", "description": None},
            ]
        }
        edges = iso_scene._normalise_edges(graph, self._model_edges())
        assert [(e["source"], e["type"]) for e in edges] == [("a", "ROUTE"), ("1", "REFERENCES")]
        assert edges[1]["relationship"] is None
        assert edges[1]["description"] == ""


class TestSceneParts:
    @pytest.mark.parametrize(
        "kind, expected",
        [
            (AssetType.VPC, "network"),
            (AssetType.VNET, "network"),
            (AssetType.SUBNET, "subnet"),
            (AssetType.EC2, None),
        ],
    )
    def test_container_kind(self, kind, expected):
        assert iso_scene._container_kind(_asset("x", kind)) == expected

    @pytest.mark.parametrize("ext", ["0.0.0.0/0", "::/0", "internet", "INTERNET", "10.0.0.0/0"])
    def test_internet_ends_become_the_mast(self, ext):
        node = iso_scene._SceneBuilder._external_node(ext, 100.0, 50.0, 3)
        assert node == {
            "id": ext,
            "x": 100.0,
            "y": 50.0,
            "z": 0.0,
            "w": 14,
            "d": 14,
            "h": 34,
            "name": ext,
            "kind": "internet",
        }

    def test_other_externals_line_up_beside_the_mast(self):
        node = iso_scene._SceneBuilder._external_node("999999999999", 100.0, 50.0, 2)
        assert list(node) == ["id", "x", "y", "z", "w", "d", "h", "name", "kind"]
        assert (node["x"], node["kind"], node["h"]) == (184.0, "external", 8)

    def test_externals_count_only_non_internet_ends(self):
        vm = _asset("i-1", AssetType.EC2)
        edges = [
            NetworkEdge(source_id="acct-a", target_id="i-1", edge_type=EdgeType.REFERENCES),
            NetworkEdge(
                source_id="0.0.0.0/0", target_id="i-1", edge_type=EdgeType.INTERNET_EXPOSED
            ),
            NetworkEdge(source_id="acct-b", target_id="i-1", edge_type=EdgeType.REFERENCES),
            NetworkEdge(source_id="acct-a", target_id="i-1", edge_type=EdgeType.REFERENCES),
        ]
        scene = iso_scene.build_scene(ScanResult(assets=[vm], edges=edges))
        externals = {e["id"]: e for e in scene["externals"]}
        assert list(externals) == ["acct-a", "0.0.0.0/0", "acct-b"]
        assert externals["acct-b"]["x"] - externals["acct-a"]["x"] == 22.0
        repeated = [t for t in scene["traces"] if t["source"] == "acct-a"]
        assert len(repeated) == 1 and repeated[0]["count"] == 2

    def test_self_loops_and_dangling_edges_draw_no_trace(self):
        vm = _asset("i-1", AssetType.EC2, arn="arn:i-1")
        edges = [
            NetworkEdge(source_id="i-1", target_id="arn:i-1", edge_type=EdgeType.REFERENCES),
            NetworkEdge(source_id="i-1", target_id="i-1", edge_type=EdgeType.CONTAINS),
        ]
        assert iso_scene.build_scene(ScanResult(assets=[vm], edges=edges))["traces"] == []

    def test_deck_traces_float_above_ground_traces(self):
        vm = _asset("i-1", AssetType.EC2)
        db = _asset("db-1", AssetType.RDS_INSTANCE)
        role = _asset("r-1", AssetType.IAM_ROLE, region="global")
        edges = [
            NetworkEdge(source_id="i-1", target_id="db-1", edge_type=EdgeType.ROUTE),
            NetworkEdge(source_id="i-1", target_id="r-1", edge_type=EdgeType.ASSUMES_ROLE),
        ]
        scene = iso_scene.build_scene(ScanResult(assets=[vm, db, role], edges=edges))
        ground, deck = scene["traces"]
        deck_z = scene["decks"][0]["z"]
        assert max(p[2] for p in ground["points"]) < deck_z
        assert min(p[2] for p in deck["points"][1:-1]) > deck_z
        assert scene["bounds"]["z"][1] == max(p[2] for p in deck["points"])


class TestBoxPacking:
    def test_an_empty_container_still_gets_one_cell(self):
        box = Box("p", "provider", "p")
        box.size()
        assert (box.w, box.d) == (CELL + GAP * 2, CELL + GAP * 2)

    def test_loose_assets_beside_containers_get_a_zone(self):
        net = Box("n", "network", "n", children=[Box("a1", "asset", "a1")])
        loose = Box("a2", "asset", "a2")
        region = Box("r", "region", "r", children=[net, loose])
        region.size()
        kinds = [c.kind for c in region.children]
        assert kinds == ["network", "zone"]
        zone = region.children[1]
        assert zone.children == [loose] and zone.meta["pad"] == TILE_PAD

    def test_place_moves_children_by_the_parent_pad(self):
        child = Box("a", "asset", "a")
        parent = Box("s", "subnet", "s", children=[child])
        parent.size()
        parent.place(10.0, 20.0)
        assert (child.x, child.y) == (10.0 + TILE_PAD, 20.0 + TILE_PAD)


# ---------------------------------------------------------------------------
# html_report and html_fallback
# ---------------------------------------------------------------------------


class TestLocationGrouping:
    @pytest.mark.parametrize(
        "kind, name, metadata, expected",
        [
            (AssetType.VPC, "main", {"vpc_id": "vpc-1"}, ("vpc-1", "_vpc_meta")),
            (AssetType.VNET, "hub", {}, ("hub", "_vpc_meta")),
            (AssetType.SUBNET, "s1", {}, ("_no_vpc", "s1")),
            (AssetType.SUBNET, "s1", {"vpc_id": "v", "subnet_id": "sub"}, ("v", "sub")),
            (AssetType.EC2, "vm", {"subnet_id": "sub"}, ("_no_vpc", "sub")),
            (AssetType.EC2, "vm", {"vpc_id": "v"}, ("v", "_no_subnet")),
            (AssetType.EC2, "vm", {"vpc_id": "", "subnet_id": ""}, None),
            (AssetType.S3_BUCKET, "b", {}, None),
        ],
    )
    def test_location_of(self, kind, name, metadata, expected):
        asset = _asset("x", kind, name=name, metadata=metadata)
        assert HTMLReportGenerator._location_of(asset) == expected

    def test_a_second_vpc_with_the_same_id_replaces_the_first(self):
        first = _asset("a", AssetType.VPC, metadata={"vpc_id": "v"})
        vm = _asset("i", AssetType.EC2, metadata={"vpc_id": "v", "subnet_id": "s"})
        second = _asset("b", AssetType.VPC, metadata={"vpc_id": "v"})
        regions, ungrouped = HTMLReportGenerator()._group_assets_by_location(
            ScanResult(assets=[first, vm, second]), {}
        )
        vpc = regions["us-east-1"]["v"]
        assert [x["id"] for x in vpc["_vpc_meta"]] == ["b"]
        assert [x["id"] for x in vpc["s"]] == ["i"]
        assert ungrouped == []


class TestPreparedSummary:
    def test_top_risks_rank_by_severity_then_score_and_stop_at_six(self):
        severities = [Severity.LOW, Severity.CRITICAL, Severity.INFO, Severity.HIGH] * 2
        findings = [_finding(f"r{i}", s) for i, s in enumerate(severities)]
        findings[5] = _finding("r5", Severity.CRITICAL, cvss_score=10.0)
        top = HTMLReportGenerator()._top_risks(ScanResult(findings=findings))
        # The scored critical first, then ties in the order the findings came in
        assert top == [5, 1, 3, 7, 0, 4]

    def test_top_risks_of_no_findings_is_empty(self):
        assert HTMLReportGenerator()._top_risks(ScanResult()) == []

    def test_clean_count_matches_by_id_or_arn(self):
        assets = [
            _asset("a", AssetType.EC2),
            _asset("b", AssetType.EC2, arn="arn:b"),
            _asset("c", AssetType.EC2),
        ]
        counts = {"a": {"total": 1}, "arn:b": {"total": 2}}
        assert HTMLReportGenerator()._count_clean(ScanResult(assets=assets), counts) == 1

    def test_findings_without_a_resource_mark_every_arnless_asset(self):
        # Existing behaviour: such findings are counted under "", which is
        # also the lookup key for an asset that has no ARN
        assets = [_asset("a", AssetType.EC2), _asset("b", AssetType.EC2, arn="arn:b")]
        counts = {"": {"total": 1}}
        assert HTMLReportGenerator()._count_clean(ScanResult(assets=assets), counts) == 1

    def test_summary_leaves_out_global_regions_and_missing_accounts(self):
        assets = [
            _asset("a", AssetType.EC2, is_internet_exposed=True),
            _asset("r", AssetType.IAM_ROLE, region="global"),
            CloudAsset(id="z", name="z", asset_type=AssetType.EC2, provider=CloudProvider.GCP),
        ]
        summary = HTMLReportGenerator()._summarise_estate(ScanResult(assets=assets), {})
        assert summary["providers"] == ["AWS", "GCP"]
        assert summary["accounts"] == ["1"]
        assert summary["regions"] == ["us-east-1"]
        assert (summary["exposed"], summary["clean"], summary["edges"]) == (1, 3, 0)

    def test_every_json_twin_matches_its_value(self):
        scan = ScanResult(
            assets=[_asset("a", AssetType.EC2)], findings=[_finding("a", Severity.HIGH)]
        )
        data = HTMLReportGenerator()._prepare_data(scan, None)
        for name in (
            "severity_counts",
            "resource_types",
            "source_tools",
            "compliance_summary",
            "findings",
            "assets",
        ):
            assert f"{name}_json" in data
            assert list(data).index(f"{name}_json") == list(data).index(name) + 1


class TestFallbackReport:
    def _data(self, findings):
        return {
            "findings": findings,
            "scan_id": "s<1>",
            "provider": "AWS",
            "account_id": "N/A",
            "total_assets": 0,
            "total_findings": len(findings),
            "severity_counts": {},
        }

    def test_no_findings_gives_an_empty_table_and_zero_cards(self):
        html = FallbackReport(self._data([])).render()
        assert "<tbody></tbody>" in html
        assert html.count('<div class="value">0</div>') == 5
        assert "s&lt;1&gt;" in html

    def test_styles_are_plain_css_not_doubled_braces(self):
        html = FallbackReport(self._data([])).render()
        assert html.startswith('<!DOCTYPE html>\n<html lang="en">')
        assert "* { margin: 0; padding: 0; box-sizing: border-box; }" in html
        assert "{{" not in html and "}}" not in html
        assert html.endswith("</html>")

    def test_odd_findings_render_safely(self):
        rows = [
            {"severity": "WEIRD", "title": None, "remediation": "x" * 150},
            {},
            {"severity": "CRITICAL", "resource_id": "<b>", "source_tool": "&"},
        ]
        html = FallbackReport(self._data(rows)).render()
        assert '<td style="">WEIRD</td>' in html
        assert "x" * 100 + "</td>" in html and "x" * 101 not in html
        assert '<td style="color:#95A5A6">INFO</td>' in html
        assert "<code>&lt;b&gt;</code>" in html and "<td>&amp;</td>" in html

    def test_generator_delegates_to_the_fallback_page(self):
        data = self._data([{"severity": "HIGH", "title": "t"}])
        assert HTMLReportGenerator()._fallback_report(data) == FallbackReport(data).render()

    def test_missing_keys_in_the_data_are_a_key_error(self):
        with pytest.raises(KeyError):
            FallbackReport({"findings": []}).render()
