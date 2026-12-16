"""Inventory index, relation facts and small helpers for :mod:`cloudg.identity.azure`.

Private helper of :mod:`cloudg.identity.azure`. It holds the parts that only
read the inventory (assets by ARN and alias, declared relations as facts, the
raw grant records) so the deriver modules can stay about edges. Azure RBAC
scope and action matching follow
https://learn.microsoft.com/azure/role-based-access-control/scope-overview .
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable, Iterator

from cloudg.schema.models import CloudAsset, CloudProvider, NetworkEdge

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"  # Microsoft Graph
ROOT_SCOPE_NODE = "azure-scope:/"
_AZ = CloudProvider.AZURE

_GUID_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/?$", re.I)
_SUB_RE = re.compile(r"^(/subscriptions/[^/]+)")
_MG_PREFIX = "/providers/microsoft.management/managementgroups/"
_ENTRA_PRINCIPAL = "entra:principal/"
_UAMI = "microsoft.managedidentity/userassignedidentities"
_UAMI_FIC = "microsoft.managedidentity/userassignedidentities/federatedidentitycredentials"
_KEY_VAULT = "microsoft.keyvault/vaults"


def _norm(ref: str) -> str:
    """Case-folded identifier without a trailing slash (``/`` stays ``/``)."""
    low = ref.strip().lower()
    return low.rstrip("/") or low


@dataclass
class _Fact:
    """One declared relation (or edge) between two inventory nodes."""

    source: str
    target: str | None  # None: an identifier no asset carries (e.g. an RBAC scope)
    ref: str  # the target identifier as declared
    edge: str
    relationship: str
    props: dict[str, Any] = field(default_factory=dict)


class _Inventory:
    """Azure assets indexed by ARN and alias, plus their relations as facts.

    Real objects win over placeholders, so a managed identity's Entra
    placeholder (``entra:principal/<oid>``) resolves to the resource that
    owns the identity through the alias the Azure builder registers.
    """

    def __init__(self, assets: Iterable[CloudAsset], edges: Iterable[NetworkEdge]) -> None:
        self.assets = [a for a in assets if a.provider == _AZ]
        self.by_id = {a.id: a for a in self.assets}
        self._keys: dict[str, str] = {}
        self._index()
        self.facts: list[_Fact] = []
        for asset in self.assets:
            self._relation_facts(asset)
        self._edge_facts(edges)

    def _claim(self, key: Any, asset_id: str) -> None:
        if isinstance(key, str) and key.strip():
            self._keys.setdefault(_norm(key), asset_id)

    def _index(self) -> None:
        real = [a for a in self.assets if not a.metadata.get("placeholder")]
        for a in real:
            self._claim(a.arn, a.id)
        for a in real:
            for alias in a.metadata.get("aliases") or []:
                self._claim(alias, a.id)
        for a in self.assets:
            if a.metadata.get("placeholder"):
                self._claim(a.arn, a.id)

    def resolve(self, ref: Any) -> str | None:
        return self._keys.get(_norm(ref)) if isinstance(ref, str) and ref.strip() else None

    def node_of(self, asset: CloudAsset) -> str:
        return self.resolve(asset.arn) or asset.id

    def asset(self, node: str | None) -> CloudAsset | None:
        return self.by_id.get(node) if node else None

    def _relation_facts(self, asset: CloudAsset) -> None:
        owner = self.node_of(asset)
        for r in asset.metadata.get("relations") or []:
            if not isinstance(r, dict) or not isinstance(r.get("target"), str):
                continue
            fact = self._relation_fact(asset, owner, r)
            if fact is not None:
                self.facts.append(fact)

    def _relation_fact(self, asset: CloudAsset, owner: str, r: dict[str, Any]) -> _Fact | None:
        """One declared relation as a fact; ``None`` when its source is not in the inventory.

        A reverse relation points at the asset that declares it, so the other end
        is the source and the declaring asset's ARN is the target reference.
        """
        other = self.resolve(r["target"])
        source, target = (other, owner) if r.get("reverse") else (owner, other)
        if source is None:
            return None
        ref = asset.arn or owner if r.get("reverse") else r["target"]
        return _Fact(
            source,
            target,
            ref,
            str(r.get("edge") or ""),
            str(r.get("relationship") or ""),
            dict(r.get("properties") or {}),
        )

    def _edge_facts(self, edges: Iterable[NetworkEdge]) -> None:
        seen = {(f.source, f.target, f.edge) for f in self.facts}
        for e in edges:
            src, dst = self.by_id.get(e.source_id), self.by_id.get(e.target_id)
            if src is None or dst is None:
                continue
            key = (self.node_of(src), self.node_of(dst), e.edge_type.value)
            if key in seen:
                continue
            seen.add(key)
            self.facts.append(
                _Fact(
                    key[0],
                    key[1],
                    dst.arn or key[1],
                    key[2],
                    e.relationship or "",
                    dict(e.properties or {}),
                )
            )

    def facts_of(self, edge: str) -> Iterator[_Fact]:
        return (f for f in self.facts if f.edge == edge)


# ── small helpers ──


@lru_cache(maxsize=4096)
def _pattern(action: str) -> re.Pattern[str]:
    """Regex for an Azure action wildcard such as ``Microsoft.Compute/*/read``.

    A run of ``*`` is one gap: ``**`` used to become ``.*.*``, which matches
    the same text, but every extra ``.*`` multiplied the ways the regex
    engine could split an action between them, so a role definition with
    ten ``*`` in a row took minutes to compare with a single action.
    """
    parts = re.split(r"\*+", action.lower())
    return re.compile("^" + ".*".join(re.escape(p) for p in parts) + "$")


def _permits(allowed: Any, denied: Any, action: str) -> bool:
    """Whether Azure action patterns allow ``action`` (wildcards, ``notActions`` subtracted)."""
    if not any(_pattern(str(a)).match(action) for a in allowed or []):
        return False
    return not any(_pattern(str(a)).match(action) for a in denied or [])


def _subscription(key: str) -> str | None:
    m = _SUB_RE.match(key)
    return m.group(1) if m else None


def _high_scope(key: str) -> bool:
    """Root, a management group or a subscription."""
    return key == "/" or key.startswith(_MG_PREFIX) or _subscription(key) == key


def _mg_scope(key: str) -> bool:
    return key == "/" or key.startswith(_MG_PREFIX)


def _rtype(asset: CloudAsset | None) -> str:
    return str((asset.metadata.get("resource_type") if asset else "") or "").lower()


def _identity_kind(asset: CloudAsset) -> str | None:
    """``system`` / ``user`` / ``both`` when the resource runs with a managed identity."""
    ident = asset.metadata.get("identity")
    if not isinstance(ident, dict):
        return None
    system = bool(ident.get("principal_id"))
    user = bool(ident.get("user_assigned"))
    if system and user:
        return "both"
    return "system" if system else "user" if user else None


def _ev(**values: Any) -> tuple[tuple[str, Any], ...]:
    """Hashable evidence pairs, empty values dropped, lists as tuples."""
    out = []
    for key, value in sorted(values.items()):
        if value in (None, "", [], ()):
            continue
        out.append((key, tuple(value) if isinstance(value, (list, set)) else value))
    return tuple(out)


@dataclass(frozen=True)
class _Grant:
    """One Azure RBAC role assignment."""

    principal: str
    scope: str  # normalised scope key
    scope_ref: str
    role_name: str
    role_id: str
    eligible: bool
    conditional: bool
    definition: dict[str, Any] | None = field(default=None, compare=False, hash=False)


@dataclass(frozen=True)
class _DirRole:
    """One Entra directory role assignment (active or PIM eligible)."""

    principal: str
    role_node: str
    key: str | None
    name: str
    eligible: bool
    scope: str  # directoryScopeId, "/" for the tenant
    tenant: str


@dataclass
class _Deny:
    """One Azure deny assignment, as far as the edge checks need it."""

    scope: str
    children: bool
    everyone: bool
    principals: set[str]
    excluded: set[str]
    actions: list[str]
    not_actions: list[str]


def _descendant_subscriptions(mg: str, children: dict[str, set[str]]) -> set[str]:
    out: set[str] = set()
    stack, seen = [mg], {mg}
    while stack:
        for child in children.get(stack.pop(), ()):
            if child in seen:
                continue
            seen.add(child)
            if child.startswith("/subscriptions/"):
                out.add(child)
            else:
                stack.append(child)
    return out


def _vault_mode(asset: CloudAsset) -> str:
    return "rbac" if asset.metadata.get("rbac_authorization") is True else "access_policy"
