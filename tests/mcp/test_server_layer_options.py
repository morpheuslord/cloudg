"""Tests for :class:`cloudg.mcp.server.LayerBuildOptions` and the keyword
form of :func:`cloudg.mcp.server.create_layer_from_options` it replaced."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from cloudg.mcp.server import LayerBuildOptions, create_layer_from_options
from tests.mcp._adapter_testkit import _permissive_policy, build_registry


def _names(layer: object) -> set[str]:
    return set(layer.registry.tools)  # type: ignore[attr-defined]


def test_keywords_and_dataclass_build_the_same_layer() -> None:
    policy = _permissive_policy()
    by_keywords = create_layer_from_options(
        registry=build_registry(), policy=policy, prefix="cg_", read_only=True
    )
    options = LayerBuildOptions(
        registry=build_registry(), policy=policy, prefix="cg_", read_only=True
    )
    by_options = create_layer_from_options(options)
    assert _names(by_keywords) == _names(by_options)
    assert by_options.prefix == "cg_" == by_keywords.prefix
    assert "touch" not in _names(by_options)  # read-only drops the writer


def test_keywords_override_the_dataclass_and_extras_reach_the_layer() -> None:
    options = LayerBuildOptions(registry=build_registry(), policy=_permissive_policy(), prefix="a_")
    layer = create_layer_from_options(options, prefix="b_", name="named")
    assert (layer.prefix, layer.name) == ("b_", "named")
    assert options.prefix == "a_" and options.layer_kwargs == {}  # the original is untouched


def test_build_merges_layer_keywords() -> None:
    base = LayerBuildOptions(layer_kwargs={"name": "first"})
    merged = LayerBuildOptions.build(base, {"name": "second", "prefix": "x_", "metrics": False})
    assert merged.layer_kwargs == {"name": "second"}
    assert (merged.prefix, merged.metrics) == ("x_", False)
    assert LayerBuildOptions.build(None, {}) == LayerBuildOptions()


def test_options_are_frozen() -> None:
    options = LayerBuildOptions()
    with pytest.raises(dataclasses.FrozenInstanceError):
        options.prefix = "x_"  # type: ignore[misc]


def test_bad_inputs() -> None:
    with pytest.raises(TypeError, match="LayerBuildOptions"):
        create_layer_from_options({"prefix": "x_"})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        create_layer_from_options(LayerBuildOptions(), LayerBuildOptions())  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="bogus"):
        create_layer_from_options(registry=build_registry(), bogus=1)
    with pytest.raises(TypeError):
        LayerBuildOptions(bogus=1)  # type: ignore[call-arg]
    with pytest.raises(FileNotFoundError):
        create_layer_from_options(
            LayerBuildOptions(registry=build_registry(), datasets=["/no/such"])
        )


def test_datasets_load_from_the_dataclass(sample_paths: dict[str, Any]) -> None:
    inventory_map = Path(sample_paths["inventory_dir"]) / "inventory-map.json"
    options = LayerBuildOptions(
        registry=build_registry(), policy=_permissive_policy(), datasets=(f"prod={inventory_map}",)
    )
    layer = options.create_layer()
    assert "prod" in layer.workspace.names()
