"""How ``AzureDeepInventoryCollector`` takes its options, Resource Graph switch included."""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

import pytest

from cloudg.inventory.azure_deep import AzureDeepInventoryCollector, AzureDeepOptions
from tests.azure_fakes import TypedFakeGraph

SUB = "11111111-2222-3333-4444-555555555555"


class _CountingFactory:
    """Graph client factory that remembers whether it was called."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, credential: Any) -> TypedFakeGraph:
        self.calls += 1
        return TypedFakeGraph({"resources": []})


def _run_sdk_stubbed(collector: AzureDeepInventoryCollector) -> list:
    async def no_sdk() -> list:
        return []

    collector._collect_via_sdk = no_sdk  # the SDK path needs real clients
    return asyncio.run(collector.collect())


def test_resource_graph_is_on_by_default():
    factory = _CountingFactory()
    collector = AzureDeepInventoryCollector(object(), SUB, graph_client_factory=factory)
    _run_sdk_stubbed(collector)
    assert factory.calls == 1
    assert collector.collection_mode == "resource-graph"


def test_keyword_switch_forces_the_sdk_path():
    factory = _CountingFactory()
    collector = AzureDeepInventoryCollector(
        object(), SUB, graph_client_factory=factory, use_resource_graph=False
    )
    assert _run_sdk_stubbed(collector) == []
    assert factory.calls == 0
    assert collector.collection_mode == "sdk"


def test_options_object_forces_the_sdk_path():
    factory = _CountingFactory()
    options = AzureDeepOptions(use_resource_graph=False, kubernetes=False)
    collector = AzureDeepInventoryCollector(
        object(), SUB, graph_client_factory=factory, options=options
    )
    assert collector.options is options
    _run_sdk_stubbed(collector)
    assert factory.calls == 0 and collector.collection_mode == "sdk"


def test_options_object_wins_over_keyword_options():
    options = AzureDeepOptions()
    collector = AzureDeepInventoryCollector(
        object(), SUB, options=options, use_resource_graph=False, kubernetes=False
    )
    assert collector.options is options
    assert options.use_resource_graph is True and options.kubernetes is True


def test_keyword_options_fill_the_options_object():
    collector = AzureDeepInventoryCollector(
        object(), SUB, use_resource_graph=False, rest_concurrency=2, services=["network"]
    )
    assert collector.options == AzureDeepOptions(
        use_resource_graph=False, rest_concurrency=2, services=["network"]
    )


def test_unknown_option_is_rejected():
    with pytest.raises(TypeError):
        AzureDeepInventoryCollector(object(), SUB, use_resource_grpah=False)


def test_client_factories_stay_keywords():
    params = inspect.signature(AzureDeepInventoryCollector.__init__).parameters
    assert list(params)[:4] == ["self", "credential", "subscription_id", "graph_client_factory"]
    for name in ("arm_client_factory", "dataplane_client_factory", "options"):
        assert params[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert len(params) <= 8
