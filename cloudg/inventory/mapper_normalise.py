"""Clean-up passes the inventory mapper runs over the collected assets.

:func:`deduplicate` folds together copies of one resource seen from several
regions or collectors, and :func:`add_account_hierarchy` gives every account
a node that contains its top-level resources. Both take and return plain
asset and edge lists. They are re-exported from
:mod:`cloudg.inventory.mapper`.
"""

from __future__ import annotations

import logging
from typing import Any

from cloudg.inventory.mapper_result import _HIERARCHY_TYPES
from cloudg.schema.models import (
    AssetType,
    CloudAsset,
    CloudProvider,
    EdgeType,
    NetworkEdge,
)

__all__ = ["add_account_hierarchy", "deduplicate"]

# Same logger name as before the split, so log filters keep matching
logger = logging.getLogger("cloudg.inventory.mapper")


def _merge_copy(current: CloudAsset, duplicate: CloudAsset) -> None:
    """Fold the declared relations, aliases and exposure of ``duplicate`` into ``current``."""
    for list_key in ("relations", "aliases"):
        extra = duplicate.metadata.get(list_key) or []
        if extra:
            merged = list(current.metadata.get(list_key) or [])
            merged.extend(x for x in extra if x not in merged)
            current.metadata[list_key] = merged
    current.is_internet_exposed = current.is_internet_exposed or duplicate.is_internet_exposed


def _edge_identity(edge: NetworkEdge, source: str, target: str) -> tuple[Any, ...]:
    """What makes two edges between the same endpoints the same edge.

    Besides the endpoints and the type, the rule attributes count: two
    SECURITY_GROUP_RULE / NACL_RULE / INTERNET_EXPOSED edges from one CIDR
    to one group for different ports or protocols are parallel rules, not
    duplicates.
    """
    return (
        source,
        target,
        edge.edge_type.value,
        edge.port_range,
        tuple(sorted(edge.ports)),
        edge.protocol,
        edge.cidr,
        edge.direction,
    )


def _remap_edges(edges: list[NetworkEdge], remap: dict[str, str]) -> list[NetworkEdge]:
    """Re-point edges at the kept copies and drop the edges that became
    self-loops or exact duplicates."""
    new_edges = []
    seen: set[tuple[Any, ...]] = set()
    for e in edges:
        s = remap.get(e.source_id, e.source_id)
        t = remap.get(e.target_id, e.target_id)
        identity = _edge_identity(e, s, t)
        if s == t or identity in seen:
            continue
        seen.add(identity)
        if s != e.source_id or t != e.target_id:
            e = e.model_copy(update={"source_id": s, "target_id": t})
        new_edges.append(e)
    return new_edges


def deduplicate(
    assets: list[CloudAsset], edges: list[NetworkEdge]
) -> tuple[list[CloudAsset], list[NetworkEdge]]:
    """Collapse assets that share an identifier (the same resource seen from
    several regions or collectors). The richest copy is kept, declared
    relations and aliases are merged, and edges are re-pointed to it."""
    kept: dict[str, CloudAsset] = {}
    position: dict[str, int] = {}
    remap: dict[str, str] = {}
    out: list[CloudAsset] = []
    for asset in assets:
        key = asset.arn
        current = kept.get(key) if key else None
        if current is None:
            if key:
                kept[key] = asset
                position[key] = len(out)
            out.append(asset)
            continue
        # Prefer the detailed copy over sweep / placeholder discoveries
        if current.metadata.get("discovered_via") and not asset.metadata.get("discovered_via"):
            asset, current = current, asset
            kept[key] = current
            out[position[key]] = current
        _merge_copy(current, asset)
        remap[asset.id] = current.id

    if not remap:
        return out, edges
    logger.info("Deduplicated %d repeated assets", len(remap))
    return out, _remap_edges(edges, remap)


def _account_identifier(provider: CloudProvider, account_id: str) -> str:
    if provider == CloudProvider.AZURE:
        return f"/subscriptions/{account_id}"
    if provider == CloudProvider.GCP:
        return f"//cloudresourcemanager.googleapis.com/projects/{account_id}"
    return f"arn:aws:iam::{account_id}:root"


def _needs_account(asset: CloudAsset) -> bool:
    return bool(
        asset.account_id
        and asset.account_id != "unknown"
        and asset.asset_type not in _HIERARCHY_TYPES
    )


def _account_nodes(
    assets: list[CloudAsset],
) -> tuple[dict[tuple[CloudProvider, str], CloudAsset], list[CloudAsset]]:
    """The account node of every account (existing or new), and the new ones."""
    by_arn = {a.arn: a for a in assets if a.arn}
    accounts: dict[tuple[CloudProvider, str], CloudAsset] = {
        (a.provider, a.account_id): a
        for a in assets
        if a.asset_type == AssetType.CLOUD_ACCOUNT and a.account_id
    }
    new_assets: list[CloudAsset] = []
    for a in assets:
        key = (a.provider, a.account_id)
        if not _needs_account(a) or key in accounts:
            continue
        ident = _account_identifier(a.provider, a.account_id)
        existing = by_arn.get(ident)
        if existing is not None:
            accounts[key] = existing
            continue
        node = CloudAsset(
            arn=ident,
            name=f"account {a.account_id}",
            asset_type=AssetType.CLOUD_ACCOUNT,
            provider=a.provider,
            region="global",
            account_id=a.account_id,
            metadata={"account_id": a.account_id, "external": False},
        )
        accounts[key] = node
        new_assets.append(node)
    return accounts, new_assets


def add_account_hierarchy(
    assets: list[CloudAsset], edges: list[NetworkEdge]
) -> tuple[list[CloudAsset], list[NetworkEdge]]:
    """Ensure an account node per account and make it contain every
    top-level resource (anything not already contained by something)."""
    accounts, new_assets = _account_nodes(assets)
    contained = {e.target_id for e in edges if e.edge_type == EdgeType.CONTAINS}
    new_edges = list(edges)
    for a in assets:
        if a.id in contained or a.asset_type in _HIERARCHY_TYPES or not a.account_id:
            continue
        acct = accounts.get((a.provider, a.account_id))
        if acct is None or acct.id == a.id:
            continue
        new_edges.append(
            NetworkEdge(
                source_id=acct.id,
                target_id=a.id,
                edge_type=EdgeType.CONTAINS,
                relationship="ACCOUNT_CONTAINS_REGION",
                description=f"account {a.account_id} contains {a.name}",
                properties={"hierarchy": True},
            )
        )
    return assets + new_assets, new_edges
