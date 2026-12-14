"""Normalising, loading and comparing golden snapshots.

Two comparison modes:

- ``exact``: the current value must equal the golden value.
- ``compatible``: the current value may add to the golden value but not
  change or remove anything in it. Dict keys may be added; every golden key
  must be present with a compatible value. Lists must keep their length and
  every element must be compatible, except for the keys in ``GROWABLE_KEYS``
  (option aliases, choices, ``__all__``), where new items may be added but
  none removed. ``params`` lists are call signatures and use
  :func:`signature_problems`; ``header`` lists (CSV columns) may only grow at
  the end; ``key_order`` lists must keep the golden keys in the golden order.
"""

from __future__ import annotations

import enum
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

GOLDEN_DIR = Path(__file__).parent / "golden"
REPO_ROOT = Path(__file__).resolve().parents[2]

GROWABLE_KEYS = frozenset({"choices", "opts", "secondary_opts", "__all__", "extras"})
# Lists that cloudg fills from sets or a seeded community detection; their
# order changes with PYTHONHASHSEED, so they are compared sorted.
UNORDERED_KEYS = frozenset({"compliance_frameworks", "chunk_ids", "chunk_types"})

_ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_POSITIONAL = ("POSITIONAL_ONLY", "POSITIONAL_OR_KEYWORD")
_VARIADIC = ("VAR_POSITIONAL", "VAR_KEYWORD")
REQUIRED = "<required>"


# ── normalising ──────────────────────────────────────────────────────


def stable_repr(value: Any) -> str:
    """A repr that is the same across runs, hash seeds and install paths."""
    if isinstance(value, (set, frozenset)):
        inner = ", ".join(sorted(stable_repr(v) for v in value))
        return f"{type(value).__name__}({{{inner}}})"
    if isinstance(value, enum.Enum):
        return f"{type(value).__name__}.{value.name}"
    if isinstance(value, Path):
        return f"Path({scrub_text(str(value))!r})"
    text = _ADDRESS.sub("", repr(value))
    return scrub_paths(text)


def scrub_paths(text: str) -> str:
    """Replace the checkout location with ``<root>``."""
    return text.replace(str(REPO_ROOT), "<root>")


def scrub_text(text: str) -> str:
    return scrub_paths(text)


def jsonable(value: Any) -> Any:
    """Turn ``value`` into plain, deterministic JSON data."""
    if value is None or isinstance(value, (bool, int, str)):
        return scrub_paths(value) if isinstance(value, str) else value
    if isinstance(value, float):
        return value
    if isinstance(value, enum.Enum):
        return jsonable(value.value)
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((jsonable(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(value, Path):
        return scrub_paths(str(value))
    if callable(value):
        return "<callable>"
    return stable_repr(value)


def redact(value: Any, replacements: dict[str, str] | None = None) -> Any:
    """Replace values that change from run to run (UUIDs, timestamps, paths).

    ``replacements`` maps literal substrings (temporary directories, the
    version string) to stable placeholders; they are applied first.
    """
    replacements = replacements or {}
    if isinstance(value, dict):
        out = {k: redact(v, replacements) for k, v in value.items()}
        for key in UNORDERED_KEYS & set(out):
            if isinstance(out[key], list) and all(isinstance(v, str) for v in out[key]):
                out[key] = sorted(out[key])
        return out
    if isinstance(value, list):
        return [redact(v, replacements) for v in value]
    if isinstance(value, str):
        return _redact_text(value, replacements)
    return value


def _redact_text(value: str, replacements: dict[str, str]) -> str:
    """Whole-value replacements first, then longest-first substrings, then
    UUIDs and timestamps. Short needles (<= 5 chars) only match whole values
    so a version like ``1.0`` cannot rewrite unrelated text."""
    for old, new in replacements.items():
        if old and value == old:
            return new
    for old, new in sorted(replacements.items(), key=lambda kv: -len(kv[0])):
        if old and len(old) > 5:
            value = value.replace(old, new)
    value = _UUID.sub("<uuid>", value)
    return _TIMESTAMP.sub("<timestamp>", value)


def dumps(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


# ── golden files ─────────────────────────────────────────────────────


def golden_path(name: str) -> Path:
    return GOLDEN_DIR / f"{name}.json"


def load_golden(name: str) -> Any:
    path = golden_path(name)
    if not path.exists():
        raise AssertionError(
            f"golden file {path.name} is missing; see tests/compat/README.md "
            "(regenerate only with maintainer sign-off)"
        )
    return json.loads(path.read_text(encoding="utf-8"))


def write_golden(name: str, data: Any) -> Path:
    path = golden_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(data), encoding="utf-8")
    return path


# ── comparing ────────────────────────────────────────────────────────


def _short(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text if len(text) <= 160 else text[:157] + "..."


def exact_problems(golden: Any, current: Any, path: str = "$") -> list[str]:
    """Every difference between ``golden`` and ``current``."""
    if isinstance(golden, dict) and isinstance(current, dict):
        out: list[str] = []
        for key in golden:
            if key not in current:
                out.append(f"{path}.{key}: removed")
            else:
                out.extend(exact_problems(golden[key], current[key], f"{path}.{key}"))
        out.extend(f"{path}.{key}: added (exact snapshot)" for key in current if key not in golden)
        return out
    if isinstance(golden, list) and isinstance(current, list):
        if len(golden) != len(current):
            return [f"{path}: was {_short(golden)}, now {_short(current)}"]
        out = []
        for i, (g, c) in enumerate(zip(golden, current, strict=True)):
            out.extend(exact_problems(g, c, f"{path}[{i}]"))
        return out
    if golden != current or type(golden) is not type(current):
        return [f"{path}: was {_short(golden)}, now {_short(current)}"]
    return []


def _param_map(params: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {p["name"]: p for p in params}


def _changed_params(golden: list[dict[str, Any]], current: list[Any], path: str) -> list[str]:
    """Golden parameters that were removed or changed kind or default."""
    out: list[str] = []
    cur = _param_map(current)
    for param in golden:
        now = cur.get(param["name"])
        if now is None:
            out.append(f"{path}: parameter {param['name']!r} removed")
            continue
        out.extend(
            f"{path}: parameter {param['name']!r} {field} was "
            f"{param.get(field)!r}, now {now.get(field)!r}"
            for field in ("kind", "default")
            if now.get(field) != param.get(field)
        )
    return out


def _new_required_params(golden: list[dict[str, Any]], current: list[Any], path: str) -> list[str]:
    """New, non-variadic parameters without a default break existing calls."""
    old_names = {p["name"] for p in golden}
    return [
        f"{path}: new parameter {p['name']!r} has no default"
        for p in current
        if p["name"] not in old_names
        and p["kind"] not in _VARIADIC
        and p.get("default") == REQUIRED
    ]


def signature_problems(golden: list[dict[str, Any]], current: Any, path: str) -> list[str]:
    """Whether a call signature still accepts every call the golden one did.

    Every golden parameter keeps its name, kind and default; the positional
    parameters keep their order, so new positional parameters can only be
    added after them; a new parameter needs a default (or is ``*args`` /
    ``**kwargs``). Keyword-only additions with a default are always fine.
    """
    if not isinstance(current, list):
        return [f"{path}: signature replaced by {_short(current)}"]
    out = _changed_params(golden, current, path)
    old_pos = [p["name"] for p in golden if p["kind"] in _POSITIONAL]
    new_pos = [p["name"] for p in current if p["kind"] in _POSITIONAL]
    if new_pos[: len(old_pos)] != old_pos:
        out.append(f"{path}: positional parameters were {old_pos}, now {new_pos}")
    out.extend(_new_required_params(golden, current, path))
    return out


def _prefix_problems(golden: list[Any], current: Any, path: str) -> list[str]:
    if not isinstance(current, list) or current[: len(golden)] != golden:
        return [f"{path}: was {_short(golden)}, now {_short(current)} (may only grow at the end)"]
    return []


def _order_problems(golden: list[Any], current: Any, path: str) -> list[str]:
    if not isinstance(current, list):
        return [f"{path}: was {_short(golden)}, now {_short(current)}"]
    missing = [k for k in golden if k not in current]
    if missing:
        return [f"{path}: keys removed: {missing}"]
    kept = [k for k in current if k in golden]
    if kept != golden:
        return [f"{path}: key order was {golden}, now {kept}"]
    return []


def _grow_problems(golden: list[Any], current: Any, path: str) -> list[str]:
    if not isinstance(current, list):
        return [f"{path}: was {_short(golden)}, now {_short(current)}"]
    missing = [g for g in golden if g not in current]
    return [f"{path}: removed {_short(missing)}"] if missing else []


_LIST_CHECKS: dict[str, Callable[[list[Any], Any, str], list[str]]] = {
    "params": signature_problems,
    "header": _prefix_problems,
    "key_order": _order_problems,
}


def _dict_compat(golden: dict[str, Any], current: Any, path: str) -> list[str]:
    if not isinstance(current, dict):
        return [f"{path}: was an object, now {_short(current)}"]
    out: list[str] = []
    for k, g in golden.items():
        if k not in current:
            out.append(f"{path}.{k}: removed")
        else:
            out.extend(compatible_problems(g, current[k], f"{path}.{k}", k))
    return out


def _list_compat(golden: list[Any], current: Any, path: str, key: str) -> list[str]:
    if not isinstance(current, list) or len(golden) != len(current):
        return [f"{path}: was {_short(golden)}, now {_short(current)}"]
    out: list[str] = []
    for i, (g, c) in enumerate(zip(golden, current, strict=True)):
        out.extend(compatible_problems(g, c, f"{path}[{i}]", key))
    return out


def compatible_problems(golden: Any, current: Any, path: str = "$", key: str = "") -> list[str]:
    """Everything in ``golden`` that ``current`` removed or changed."""
    if isinstance(golden, list) and key in _LIST_CHECKS:
        return _LIST_CHECKS[key](golden, current, path)
    if isinstance(golden, list) and key in GROWABLE_KEYS:
        return _grow_problems(golden, current, path)
    if isinstance(golden, dict):
        return _dict_compat(golden, current, path)
    if isinstance(golden, list):
        return _list_compat(golden, current, path, key)
    if golden != current or type(golden) is not type(current):
        return [f"{path}: was {_short(golden)}, now {_short(current)}"]
    return []


def problems(mode: str, golden: Any, current: Any) -> list[str]:
    if mode == "exact":
        return exact_problems(golden, current)
    return compatible_problems(golden, current)
