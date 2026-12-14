"""Primitive table of the GCP identity layer, loaded from ``data/gcp_primitives.yaml``.

The table is data, not code, because Google changes what a permission
yields (Cloud Build's default service account moved in 2024, for example)
and each row carries its own source URL and ``since`` note; see section 6.6
of the research notes and
https://docs.cloud.google.com/iam/docs/service-account-permissions .
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import yaml

from cloudg.identity.model import CONFIDENCE_DEFINITE, IdentityEdgeKind

__all__ = ["OWNER_MARK", "Catalogue", "Primitive", "load_catalogue"]

_DATA = Path(__file__).parent / "data" / "gcp_primitives.yaml"

# Marker permission of the basic Owner role; no real role can hold it
OWNER_MARK = "cloudg:owner"


@dataclass(frozen=True)
class Primitive:
    """One row of the primitive table: permission(s) -> derived edge."""

    id: str
    kind: IdentityEdgeKind
    target: str
    all_of: frozenset[str] = frozenset()
    any_of: frozenset[str] = frozenset()
    target_types: frozenset[str] = frozenset()
    confidence: str = CONFIDENCE_DEFINITE
    token_kind: str = ""
    description: str = ""
    source: str = ""

    @property
    def permissions(self) -> frozenset[str]:
        """Every permission the row looks at."""
        return self.all_of | self.any_of

    def matches(self, perms: frozenset[str]) -> bool:
        """``perms`` hold every ``all_of`` permission and one ``any_of`` permission."""
        if not self.all_of <= perms:
            return False
        return not self.any_of or bool(self.any_of & perms)


@dataclass(frozen=True)
class Catalogue:
    """The loaded primitive table."""

    primitives: tuple[Primitive, ...]
    roles: dict[str, frozenset[str]]
    shared_issuers: frozenset[str]
    shared_issuers_source: str
    interesting: frozenset[str]

    def for_target(self, target: str) -> tuple[Primitive, ...]:
        """Rows that apply to one kind of target, in table order."""
        return tuple(p for p in self.primitives if p.target == target)


def _expand(perms: Iterable[str], groups: dict[str, list[str]]) -> list[str]:
    """Replace ``@group`` references with the permissions of the group."""
    out: list[str] = []
    for p in perms:
        out += groups.get(p[1:], []) if p.startswith("@") else [p]
    return out


def _primitive(row: dict[str, Any]) -> Primitive:
    """One YAML row as a :class:`Primitive`."""
    return Primitive(
        id=str(row["id"]),
        kind=IdentityEdgeKind(row["kind"]),
        target=str(row["target"]),
        all_of=frozenset(row.get("all_of") or ()),
        any_of=frozenset(row.get("any_of") or ()),
        target_types=frozenset(row.get("target_types") or ()),
        confidence=str(row.get("confidence") or CONFIDENCE_DEFINITE),
        token_kind=str(row.get("token_kind") or ""),
        description=str(row.get("description") or ""),
        source=str(row.get("source") or ""),
    )


@lru_cache(maxsize=4)
def load_catalogue(path: str | None = None) -> Catalogue:
    """Load ``gcp_primitives.yaml`` (or another file with the same layout)."""
    with open(path or _DATA, encoding="utf-8") as f:
        data: dict[str, Any] = yaml.safe_load(f) or {}
    groups = {k: list(v) for k, v in (data.get("permission_groups") or {}).items()}
    prims = tuple(_primitive(r) for r in data.get("primitives") or [])
    interesting = frozenset(p for prim in prims for p in prim.permissions) | frozenset(
        p for v in groups.values() for p in v
    )
    interesting -= {OWNER_MARK}
    roles: dict[str, frozenset[str]] = {}
    for name, perms in (data.get("roles") or {}).items():
        expanded = set(_expand(perms, groups))
        if "*" in expanded:
            expanded = (expanded - {"*"}) | interesting
        roles[name] = frozenset(expanded)
    return Catalogue(
        primitives=prims,
        roles=roles,
        shared_issuers=frozenset(s.lower() for s in data.get("shared_issuers") or ()),
        shared_issuers_source=str(data.get("shared_issuers_source") or ""),
        interesting=interesting,
    )
