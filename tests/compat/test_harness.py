"""Tests for the comparison rules in :mod:`tests.compat._harness`.

The goldens are only as useful as the checker that reads them, so every
rule gets a case it must accept and a case it must reject. The signature
rule matters most: other 1.0.0 items add keyword-only options to existing
functions in parallel, and that must pass while any change to an existing
parameter must fail.
"""

from __future__ import annotations

import enum
import inspect

import pytest

from tests.compat import _harness as h
from tests.compat.snapshots import _signature


def _sig(fn: object) -> list[dict[str, str]]:
    return _signature(fn)["params"]


def _base(a: object, b: int = 1, *, c: str = "x") -> object:
    return a, b, c


# ── signatures ───────────────────────────────────────────────────────


def test_signature_unchanged_is_compatible() -> None:
    assert h.signature_problems(_sig(_base), _sig(_base), "$") == []


def test_new_keyword_only_with_default_is_compatible() -> None:
    def new(a: object, b: int = 1, *, c: str = "x", d: object = None) -> object:
        return a

    assert h.signature_problems(_sig(_base), _sig(new), "$") == []


def test_new_trailing_positional_with_default_is_compatible() -> None:
    def new(a: object, b: int = 1, e: int = 2, *, c: str = "x") -> object:
        return a

    assert h.signature_problems(_sig(_base), _sig(new), "$") == []


def test_new_variadics_are_compatible() -> None:
    def new(a: object, b: int = 1, *args: object, c: str = "x", **kwargs: object) -> object:
        return a

    assert h.signature_problems(_sig(_base), _sig(new), "$") == []


@pytest.mark.parametrize(
    ("label", "src"),
    [
        ("removed", "def f(a, *, c='x'): pass"),
        ("renamed", "def f(a, bb=1, *, c='x'): pass"),
        ("default changed", "def f(a, b=2, *, c='x'): pass"),
        ("kind changed", "def f(a, *, b=1, c='x'): pass"),
        ("reordered", "def f(b=1, a=None, *, c='x'): pass"),
        ("inserted positional", "def f(a, z=0, b=1, *, c='x'): pass"),
        ("new required keyword", "def f(a, b=1, *, c='x', d): pass"),
        ("new required positional", "def f(a, b=1, e=None, *, c='x', d): pass"),
    ],
)
def test_breaking_signature_changes_are_rejected(label: str, src: str) -> None:
    scope: dict[str, object] = {}
    exec(src, scope)  # builds a function whose signature is compared
    assert h.signature_problems(_sig(_base), _sig(scope["f"]), "$"), label


def test_signature_replaced_by_non_list_is_rejected() -> None:
    assert h.signature_problems(_sig(_base), "<no signature>", "$")


def test_params_key_uses_signature_rule() -> None:
    def new(a: object, b: int = 1, *, c: str = "x", d: object = None) -> object:
        return a

    golden = {"f": {"params": _sig(_base)}}
    assert h.compatible_problems(golden, {"f": {"params": _sig(new)}}) == []
    assert h.compatible_problems(golden, {"f": {"params": _sig(new)[1:]}})


def test_required_default_is_marked() -> None:
    assert _sig(_base)[0]["default"] == h.REQUIRED
    assert _sig(_base)[1]["kind"] == inspect.Parameter.POSITIONAL_OR_KEYWORD.name


# ── compatible mode ──────────────────────────────────────────────────


def test_new_dict_keys_are_compatible() -> None:
    assert h.compatible_problems({"a": 1}, {"a": 1, "b": 2}) == []


def test_removed_or_changed_dict_key_is_rejected() -> None:
    assert h.compatible_problems({"a": 1}, {"b": 1}) == ["$.a: removed"]
    assert h.compatible_problems({"a": 1}, {"a": 2})


def test_type_change_is_rejected() -> None:
    assert h.compatible_problems({"a": 1}, {"a": "1"})
    assert h.compatible_problems({"a": 1}, {"a": True})


def test_plain_list_must_keep_its_length() -> None:
    assert h.compatible_problems({"x": [1, 2]}, {"x": [1, 2]}) == []
    assert h.compatible_problems({"x": [1, 2]}, {"x": [1, 2, 3]})
    assert h.compatible_problems({"x": [1, 2]}, {"x": [2, 1]})


@pytest.mark.parametrize("key", sorted(h.GROWABLE_KEYS))
def test_growable_lists_may_only_grow(key: str) -> None:
    assert h.compatible_problems({key: ["a", "b"]}, {key: ["c", "a", "b"]}) == []
    assert h.compatible_problems({key: ["a", "b"]}, {key: ["a"]})


def test_csv_header_may_only_grow_at_the_end() -> None:
    assert h.compatible_problems({"header": ["a", "b"]}, {"header": ["a", "b", "c"]}) == []
    assert h.compatible_problems({"header": ["a", "b"]}, {"header": ["c", "a", "b"]})
    assert h.compatible_problems({"header": ["a", "b"]}, {"header": ["a"]})


def test_key_order_keeps_golden_order() -> None:
    golden = {"key_order": ["a", "b"]}
    assert h.compatible_problems(golden, {"key_order": ["a", "x", "b"]}) == []
    assert h.compatible_problems(golden, {"key_order": ["b", "a"]})
    assert h.compatible_problems(golden, {"key_order": ["a"]})


# ── exact mode ───────────────────────────────────────────────────────


def test_exact_mode_rejects_additions() -> None:
    golden = {"EdgeType": [["CONTAINS", "CONTAINS"]]}
    assert h.problems("exact", golden, golden) == []
    grown = {"EdgeType": [["CONTAINS", "CONTAINS"], ["NEW", "NEW"]]}
    assert h.problems("exact", golden, grown)
    assert h.problems("exact", {"a": 1}, {"a": 1, "b": 2}) == ["$.b: added (exact snapshot)"]


def test_exact_mode_rejects_changes_and_removals() -> None:
    assert h.problems("exact", {"a": 1, "b": 2}, {"a": 1})
    assert h.problems("exact", {"a": [1, 2]}, {"a": [1, 3]})


# ── normalising ──────────────────────────────────────────────────────


class _Colour(enum.Enum):
    RED = "red"


def test_redact_replaces_volatile_values() -> None:
    raw = {
        "id": "123e4567-e89b-12d3-a456-426614174000",
        "at": "2026-11-01T06:00:00+00:00",
        "path": "/tmp/abc123/out.json",
    }
    out = h.redact(raw, {"/tmp/abc123": "<tmp>"})
    assert out == {"id": "<uuid>", "at": "<timestamp>", "path": "<tmp>/out.json"}


def test_redact_sorts_unordered_keys_only() -> None:
    out = h.redact({"chunk_ids": ["b", "a"], "other": ["b", "a"]})
    assert out == {"chunk_ids": ["a", "b"], "other": ["b", "a"]}


def test_jsonable_is_deterministic() -> None:
    assert h.jsonable({"s": {"b", "a"}, "e": _Colour.RED}) == {"s": ["a", "b"], "e": "red"}
    assert h.stable_repr(frozenset({"b", "a"})) == "frozenset({'a', 'b'})"
    assert h.stable_repr(_Colour.RED) == "_Colour.RED"


def test_missing_golden_explains_how_to_regenerate() -> None:
    with pytest.raises(AssertionError, match="maintainer sign-off"):
        h.load_golden("does-not-exist")


# ── end to end: the goldens catch a real change ──────────────────────


def test_cli_default_change_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    from cloudg.cli import cli
    from tests.compat.snapshots import build

    golden = h.load_golden("cli_surface")
    option = next(p for p in cli.commands["gate"].params if p.name == "fail_on")
    monkeypatch.setattr(option, "default", "critical")
    found = h.problems("compatible", golden, build("cli_surface"))
    assert found == ['$.commands.gate.options.fail_on.default: was "high", now "critical"']
