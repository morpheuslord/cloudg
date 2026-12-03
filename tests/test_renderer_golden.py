"""Golden checks for the report renderers.

The isometric scene and the HTML report's template data are refactored now
and then for readability. These tests pin their exact output for the sample
estate, key order included, so a refactor that changes a single number or
moves a key shows up here. If you change the output on purpose, print the new
hashes with ``_digest`` and update the constants in the same commit.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

import pytest

from cloudg.graph.builder import GraphBuilder
from cloudg.renderers.html_report import HTMLReportGenerator
from cloudg.renderers.iso_scene import build_scene
from cloudg.schema.models import ScanResult
from tests.mcp.fixtures import sample_estate

SCENE_WITH_GRAPH = "bad372daa3120a70ec3b4edc709842a5b61add05825de69eb982a74c3da05305"
SCENE_WITHOUT_GRAPH = "84e9eb2ee166c88be41b41c739c6eaf0128673823353921ab73d265b598c6855"
PREPARED_DATA = "500eeddcf78123dffb92ea16b682406bbcd7f33b89e9276ab1c21782c9ac6229"
FALLBACK_HTML = "43cf2903e3ee85ec3f4e5fa2de9830b556fcdfb95f448db217b473202a2bf6f8"


def _digest(value: Any) -> str:
    """sha256 of the value as JSON, keeping key order so reordering counts too."""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture(scope="module")
def estate() -> tuple[ScanResult, dict[str, Any]]:
    """The sample estate with fixed scan id and times, plus its graph export."""
    inv = sample_estate.build_inventory()
    scan = ScanResult(
        assets=inv.assets,
        edges=inv.edges,
        findings=sample_estate.findings(),
        compliance=sample_estate.compliance(),
        scan_id="golden",
        started_at=datetime(2026, 1, 15),
        completed_at=datetime(2026, 1, 15, 1),
    )
    graph = GraphBuilder()
    graph.build(inv.assets, inv.edges)
    return scan, graph.to_d3_json()


class TestSceneGolden:
    def test_scene_with_graph_is_unchanged(self, estate):
        scan, graph = estate
        assert _digest(build_scene(scan, graph)) == SCENE_WITH_GRAPH

    def test_scene_without_graph_is_unchanged(self, estate):
        scan, _ = estate
        assert _digest(build_scene(scan)) == SCENE_WITHOUT_GRAPH

    def test_scene_is_stable_across_calls(self, estate):
        scan, graph = estate
        assert json.dumps(build_scene(scan, graph)) == json.dumps(build_scene(scan, graph))


class TestReportGolden:
    def test_prepared_data_is_unchanged(self, estate):
        scan, graph = estate
        data = HTMLReportGenerator(output_dir="unused")._prepare_data(scan, graph)
        assert _digest(data) == PREPARED_DATA

    def test_fallback_html_is_unchanged(self, estate):
        scan, graph = estate
        generator = HTMLReportGenerator(output_dir="unused")
        html = generator._fallback_report(generator._prepare_data(scan, graph))
        assert _digest(html) == FALLBACK_HTML
