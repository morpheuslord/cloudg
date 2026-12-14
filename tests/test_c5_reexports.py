"""Split modules keep their old names importable without unused imports.

Codacy's pyflakes check reports a ``from x import name as name`` that the
module never uses. ``cloudg.identity.azure`` and ``cloudg.graph.attack_paths``
re-export names from their helper modules, so each lists those names in
``_SPLIT_REEXPORTS``. These tests keep the list complete and the names live.
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

_MODULES = ("cloudg.identity.azure", "cloudg.graph.attack_paths")


def _unused_aliases(source: str) -> list[str]:
    tree = ast.parse(source)
    aliased = [
        alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.asname == alias.name
    ]
    loaded = {
        node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
    }
    exported = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    return [name for name in aliased if name not in loaded | exported]


@pytest.mark.parametrize("module_name", _MODULES)
def test_every_reexport_is_referenced(module_name: str) -> None:
    module = importlib.import_module(module_name)
    assert _unused_aliases(Path(module.__file__).read_text()) == []


@pytest.mark.parametrize("module_name", _MODULES)
def test_split_reexports_are_the_module_attributes(module_name: str) -> None:
    module = importlib.import_module(module_name)
    listed = module._SPLIT_REEXPORTS
    assert listed
    for value in listed:
        assert any(getattr(module, name) is value for name in dir(module))


def test_split_reexports_stay_out_of_all() -> None:
    for module_name in _MODULES:
        module = importlib.import_module(module_name)
        assert "_SPLIT_REEXPORTS" not in module.__all__


def test_detector_flags_an_unused_alias() -> None:
    assert _unused_aliases("from os import path as path\n") == ["path"]
    assert _unused_aliases("from os import path as path\nx = path\n") == []
    assert _unused_aliases("from os import sep as sep\n__all__ = ['sep']\n") == []
