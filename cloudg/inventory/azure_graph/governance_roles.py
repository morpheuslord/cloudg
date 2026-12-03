"""RBAC role definitions as policy assets, and PIM eligible assignments.

- RBAC role definitions become ``IAM_POLICY`` assets with their actions;
  each principal holding one gets ``IAM_POLICY_ATTACHMENT`` with
  ``ROLE_HAS_POLICY`` (service principals, managed identities),
  ``USER_HAS_POLICY`` or ``GROUP_HAS_POLICY``.
- PIM eligible role assignments go through the same path as active ones,
  marked eligible.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _GUID_TAIL_RE,
    _get,
    _list,
    _lower,
    _path,
    normalize_scope,
    subscription_ref,
)
from cloudg.inventory.azure_graph.registry import relation_row
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

# Principal type -> the ontology relation of its role-definition attachment
_ATTACHMENT_RELATIONSHIP = {"user": "USER_HAS_POLICY", "group": "GROUP_HAS_POLICY"}
_PRIVILEGED_ACTIONS = (
    "*",
    "microsoft.authorization/*",
    "microsoft.authorization/*/write",
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roledefinitions/write",
)


# ── RBAC role definitions ──


def _role_privileged(actions: list[str]) -> bool:
    lowered = {a.lower() for a in actions}
    return any(a in lowered for a in _PRIVILEGED_ACTIONS)


def _role_definition_asset(guid: str, row: dict[str, Any], subscription_id: str) -> CloudAsset:
    props = row.get("properties") or {}
    perms = [p for p in _list(_get(props, "permissions")) if isinstance(p, dict)]
    actions = [a for p in perms for a in _list(_get(p, "actions")) if isinstance(a, str)]
    data_actions = [a for p in perms for a in _list(_get(p, "dataActions")) if isinstance(a, str)]
    custom = _lower(_get(props, "type")) == "customrole"
    rid = str(row.get("id") or "")
    arn = rid if custom else f"/providers/Microsoft.Authorization/roleDefinitions/{guid}"
    name = _get(props, "roleName") or guid
    return CloudAsset(
        arn=arn,
        name=name,
        asset_type=AssetType.IAM_POLICY,
        provider=CloudProvider.AZURE,
        region="global",
        account_id=subscription_id if custom else None,
        metadata={
            "resource_type": "microsoft.authorization/roledefinitions",
            "role_definition_id": guid,
            "role_name": name,
            "role_type": _get(props, "type"),
            "custom": custom,
            "description": _get(props, "description"),
            "actions": actions[:200],
            "not_actions": [a for p in perms for a in _list(_get(p, "notActions"))][:200],
            "data_actions": data_actions[:200],
            "not_data_actions": [a for p in perms for a in _list(_get(p, "notDataActions"))][:200],
            "assignable_scopes": _list(_get(props, "assignableScopes"))[:50],
            "privileged": _role_privileged(actions),
            "aliases": list(
                dict.fromkeys(
                    [
                        f"azure-role:{guid}",
                        f"{subscription_ref(subscription_id)}/providers/"
                        f"Microsoft.Authorization/roleDefinitions/{guid}",
                        rid,
                    ]
                )
            ),
        },
    )


def _custom_role_in_scope(row: dict[str, Any], subscription_id: str) -> bool:
    props = row.get("properties") or {}
    if _lower(_get(props, "type")) != "customrole":
        return False
    sub = subscription_ref(subscription_id).lower()
    scopes = [str(s).lower() for s in _list(_get(props, "assignableScopes"))]
    return any(s == sub or s.startswith(sub + "/") for s in scopes)


def role_definition_assets(
    b: "AzureAssetBuilder", definitions: dict[str, dict[str, Any]], role_rows: list[dict]
) -> None:
    """IAM_POLICY assets for assigned and in-scope custom roles, plus attachments."""
    used: dict[str, list[tuple[str, Any, str | None]]] = {}
    for ra in role_rows:
        props = ra.get("properties") or {}
        pid = ra.get("principalId") or _get(props, "principalId")
        rd = ra.get("roleDefinitionId") or _get(props, "roleDefinitionId") or ""
        m = _GUID_TAIL_RE.search(str(rd))
        guid = str(ra.get("roleGuid") or (m.group(1) if m else "")).lower()
        if pid and guid in definitions:
            ptype = ra.get("principalType") or _get(props, "principalType")
            scope = normalize_scope(ra.get("scope") or _get(props, "scope"))
            used.setdefault(guid, []).append((pid, ptype, scope))
    attachments: list[tuple[str, Any, dict[str, Any] | None]] = []
    for guid, row in definitions.items():
        if guid not in used and not _custom_role_in_scope(row, b.subscription_id):
            continue
        asset = _role_definition_asset(guid, row, b.subscription_id)
        b.add_extra(asset)
        seen: set[str] = set()
        for pid, ptype, scope in used.get(guid, []):
            if pid.lower() in seen:
                continue
            seen.add(pid.lower())
            relationship = _ATTACHMENT_RELATIONSHIP.get(_lower(ptype), "ROLE_HAS_POLICY")
            attachments.append(
                (
                    pid,
                    ptype,
                    rel(
                        f"azure-role:{guid}",
                        EdgeType.IAM_POLICY_ATTACHMENT,
                        relationship,
                        description=f"has role {asset.name}",
                        scope=scope,
                    ),
                )
            )
    b.state["role_attachments"] = attachments


# ── PIM eligible role assignments ──


@relation_row("microsoft.authorization/roleeligibilityscheduleinstances")
def _eligible_assignment(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    """A PIM eligible assignment: the same grant as an active one, marked eligible."""
    p = row.get("properties") or {}
    expanded = _get(p, "expandedProperties") or {}
    b.add_role_assignments(
        [
            {
                "id": row.get("id"),
                "roleDefinitionId": _get(p, "roleDefinitionId"),
                "roleName": _path(expanded, "roleDefinition", "displayName"),
                "principalId": _get(p, "principalId"),
                "principalType": _get(p, "principalType"),
                "scope": _get(p, "scope"),
                "properties": {"condition": _get(p, "condition")},
            }
        ],
        eligible=True,
    )


__all__ = ["role_definition_assets"]
