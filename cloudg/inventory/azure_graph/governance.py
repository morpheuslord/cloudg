"""Extractors for governance: policy, deny assignments, locks, delegation, sharing.

- Policy assignments / exemptions (``policyresources``) become ``GUARDRAIL``
  assets that ``GOVERNS / COMPLIANCE_GOVERNS`` their scope, the same shape
  the tenant hierarchy builds, so both copies dedupe.
- Policy definitions and initiatives become ``ORG_POLICY`` assets. A
  definition whose effective effect is ``deny`` (or ``denyAction``) for an
  enforced assignment ``GOVERNS / SCP_RESTRICTS`` the assignment scope, the
  Azure analogue of an AWS service control policy.
- Non-compliant policy states: assignment ``GOVERNS / FINDING_AFFECTS`` the
  resource.
- Deny assignments ``GOVERNS / POLICY_DENIES_ACTION`` their scope and limit
  their principals (``PERMISSION_BOUNDARY_LIMITS``).
- Resource locks ``GOVERNS / POLICY_DENIES_ACTION`` the locked scope.
- Azure Lighthouse delegations: the managing tenant's principals
  ``GRANTS_ACCESS / CROSS_ACCOUNT_TRUST`` the delegated scope.
- Galleries shared with other subscriptions or tenants, and the
  community gallery flag (``CROSS_ACCOUNT_TRUST``).

RBAC role definitions and PIM (``governance_roles``) and IaC deployments
and managed applications (``governance_deployments``) live in their own
modules, imported at the end of this one so they register too.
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
    _props,
    normalize_scope,
    principal_ref,
    subscription_ref,
)
from cloudg.inventory.azure_graph.registry import _Draft, extractor
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

_DENY_EFFECTS = {"deny", "denyaction"}
_MAX_STATE_RELATIONS = 500


def extension_owner(extension_id: Any) -> str | None:
    """``<scope>/providers/<ns>/<type>/<name>`` -> ``<scope>`` (``/`` for root)."""
    rid = str(extension_id or "")
    cut = rid.lower().rfind("/providers/")
    if cut < 0:
        return None
    return normalize_scope(rid[:cut]) if cut > 0 else "/"


# ── Azure Policy ──


def _effect_of(definition: _Draft | None, params: dict[str, Any]) -> str | None:
    """Effective effect of a policy definition under an assignment's parameters."""
    if definition is None:
        return None
    effect = _path(definition.props, "policyRule", "then", "effect")
    if not isinstance(effect, str):
        return None
    text = effect.strip()
    if text.lower().startswith("[parameters("):
        name = text.split("'")[1] if "'" in text else ""
        value = _get(_get(params, name) or {}, "value")
        if value is None:
            value = _get(
                _get(_get(definition.props, "parameters") or {}, name) or {}, "defaultValue"
            )
        return str(value) if value is not None else None
    return text


def _assignment_effects(b: "AzureAssetBuilder", d: _Draft) -> list[str]:
    params = _get(d.props, "parameters") or {}
    definition_id = _get(d.props, "policyDefinitionId")
    definition = b.draft(definition_id)
    if definition is None:
        return []
    if definition.type == "microsoft.authorization/policysetdefinitions":
        effects = []
        for member in _list(_get(definition.props, "policyDefinitions")):
            effect = _effect_of(b.draft(_get(member, "policyDefinitionId")), params)
            if effect:
                effects.append(effect)
        return effects
    effect = _effect_of(definition, params)
    return [effect] if effect else []


def _policy_restrictions(b: "AzureAssetBuilder") -> None:
    """Deny-effect definitions restrict the scopes of their enforced assignments."""
    for d in b.drafts_of("microsoft.authorization/policyassignments"):
        effects = _assignment_effects(b, d)
        d.md["effects"] = sorted({e for e in effects if e})
        denies = any(_lower(e) in _DENY_EFFECTS for e in effects)
        d.md["denies"] = denies
        scope = d.md.get("scope")
        if not denies or not d.md.get("enforced", True) or not scope or scope == "/":
            continue
        definition = _get(d.props, "policyDefinitionId")
        b.defer(
            definition,
            rel(
                scope,
                EdgeType.GOVERNS,
                "SCP_RESTRICTS",
                description=f"deny policy assigned by {d.name}",
                assignment_id=d.id,
                not_scopes=d.md.get("not_scopes"),
            ),
        )
    counts = b.state.get("policy_noncompliant") or {}
    for key, n in counts.items():
        assignment = b.draft(key)
        if assignment is not None:
            assignment.md["non_compliant_resources"] = n


@extractor("microsoft.authorization/policyassignments")
def _x_policy_assignment(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    scope = normalize_scope(_get(p, "scope")) or extension_owner(d.id)
    definition = _get(p, "policyDefinitionId")
    enforcement = _get(p, "enforcementMode") or "Default"
    not_scopes = [normalize_scope(s) for s in _list(_get(p, "notScopes")) if s]
    d.name = _get(p, "displayName") or d.name
    d.md.update(
        {
            "guardrail_kind": "azure-policy-assignment",
            "scope": scope,
            "policy_definition_id": definition,
            "initiative": "/policysetdefinitions/" in _lower(definition),
            "enforcement_mode": enforcement,
            "enforced": _lower(enforcement) != "donotenforce",
            "not_scopes": not_scopes,
            "description": _get(p, "description"),
        }
    )
    if scope and scope != "/":
        d.add(
            rel(
                scope,
                EdgeType.GOVERNS,
                "COMPLIANCE_GOVERNS",
                description=f"policy {d.name}",
                enforcement_mode=enforcement,
                not_scopes=not_scopes,
            )
        )
    d.add(rel(definition, EdgeType.REFERENCES, "DEPENDS_ON", description="policy definition"))
    b.at_build(_policy_restrictions)


@extractor("microsoft.authorization/policyexemptions")
def _x_policy_exemption(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    scope = extension_owner(d.id)
    assignment = _get(p, "policyAssignmentId")
    category = _get(p, "exemptionCategory")
    d.name = _get(p, "displayName") or d.name
    d.md.update(
        {
            "guardrail_kind": "azure-policy-exemption",
            "exemption": True,
            "scope": scope,
            "policy_assignment_id": assignment,
            "exemption_category": category,
            "expires_on": _get(p, "expiresOn"),
        }
    )
    if scope:
        d.add(
            rel(
                scope,
                EdgeType.GOVERNS,
                "COMPLIANCE_GOVERNS",
                description=f"exemption {d.name}",
                exemption=True,
                category=category,
            )
        )
    d.add(
        rel(
            assignment.lower() if isinstance(assignment, str) else None,
            EdgeType.REFERENCES,
            "DEPENDS_ON",
            description="exempted assignment",
        )
    )


@extractor("microsoft.authorization/policydefinitions")
def _x_policy_definition(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.name = _get(p, "displayName") or d.name
    effect = _path(p, "policyRule", "then", "effect")
    d.md.update(
        {
            "policy_kind": "azure-policy-definition",
            "policy_type": _get(p, "policyType"),
            "mode": _get(p, "mode"),
            "category": _path(p, "metadata", "category"),
            "effect": effect,
            "default_effect": _effect_of(d, {}),
            "parameters": sorted((_get(p, "parameters") or {}).keys()),
        }
    )
    guid = _GUID_TAIL_RE.search(d.id)
    if guid:
        d.alias(f"azure-policy-definition:{guid.group(1).lower()}")


@extractor("microsoft.authorization/policysetdefinitions")
def _x_policy_set(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.name = _get(p, "displayName") or d.name
    members = [_get(m, "policyDefinitionId") for m in _list(_get(p, "policyDefinitions"))]
    d.md.update(
        {
            "policy_kind": "azure-policy-initiative",
            "policy_type": _get(p, "policyType"),
            "category": _path(p, "metadata", "category"),
            "member_count": len(members),
        }
    )
    for member in members[:500]:
        d.add(rel(member, EdgeType.REFERENCES, "DEPENDS_ON", description="initiative member"))


def add_policy_states(b: "AzureAssetBuilder", rows: list[dict[str, Any]]) -> int:
    """Non-compliant policy states: the assignment GOVERNS / FINDING_AFFECTS the resource."""
    counts: dict[str, int] = b.state.setdefault("policy_noncompliant", {})
    linked: dict[str, int] = {}
    for row in rows:
        assignment = row.get("policyAssignmentId") or _get(
            row.get("properties") or {}, "policyAssignmentId"
        )
        resource = row.get("resourceId") or _get(row.get("properties") or {}, "resourceId")
        if not assignment or not resource:
            continue
        key = str(assignment).lower()
        counts[key] = counts.get(key, 0) + 1
        if linked.get(key, 0) >= _MAX_STATE_RELATIONS:
            continue
        linked[key] = linked.get(key, 0) + 1
        b.defer(
            key,
            rel(
                resource,
                EdgeType.GOVERNS,
                "FINDING_AFFECTS",
                description="non-compliant resource",
                compliance_state=row.get("complianceState") or "NonCompliant",
                policy_definition_id=row.get("policyDefinitionId"),
                effect=row.get("policyDefinitionAction"),
            ),
        )
    b.at_build(_policy_restrictions)
    return len(rows)


# ── deny assignments, locks ──


@extractor("microsoft.authorization/denyassignments")
def _x_deny_assignment(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    scope = normalize_scope(_get(p, "scope")) or extension_owner(d.id)
    d.name = _get(p, "denyAssignmentName") or d.name
    perms = [x for x in _list(_get(p, "permissions")) if isinstance(x, dict)]
    principals = [x for x in _list(_get(p, "principals")) if isinstance(x, dict)]
    excluded = [x for x in _list(_get(p, "excludePrincipals")) if isinstance(x, dict)]
    everyone = any(str(_get(x, "id")) == "00000000-0000-0000-0000-000000000000" for x in principals)
    d.md.update(
        {
            "guardrail_kind": "azure-deny-assignment",
            "scope": scope,
            "denied_actions": [a for x in perms for a in _list(_get(x, "actions"))][:200],
            "not_actions": [a for x in perms for a in _list(_get(x, "notActions"))][:200],
            "applies_to_everyone": everyone,
            "excluded_principals": [_get(x, "id") for x in excluded],
            "system_protected": _get(p, "isSystemProtected"),
            "applies_to_children": _get(p, "doNotApplyToChildScopes") is not True,
        }
    )
    if scope and scope != "/":
        d.add(
            rel(
                scope,
                EdgeType.GOVERNS,
                "POLICY_DENIES_ACTION",
                description=f"deny assignment {d.name}",
            )
        )
    for x in principals:
        pid = _get(x, "id")
        if not pid or everyone:
            continue
        b.note_principal(pid, _get(x, "type"))
        d.add(
            rel(
                principal_ref(pid),
                EdgeType.REFERENCES,
                "PERMISSION_BOUNDARY_LIMITS",
                reverse=True,
                description="actions denied by deny assignment",
            )
        )


@extractor("microsoft.authorization/locks")
def _x_lock(d: _Draft, b: "AzureAssetBuilder") -> None:
    level = _get(d.props, "level")
    scope = extension_owner(d.id)
    d.md.update(
        {
            "guardrail_kind": "azure-resource-lock",
            "lock_level": level,
            "scope": scope,
            "notes": _get(d.props, "notes"),
            "owners": [_get(o, "applicationId") for o in _list(_get(d.props, "owners"))],
        }
    )
    d.add(
        rel(
            scope,
            EdgeType.GOVERNS,
            "POLICY_DENIES_ACTION",
            description="delete blocked" if _lower(level) == "cannotdelete" else "read-only lock",
            lock_level=level,
        )
    )


# ── Azure Lighthouse ──


@extractor("microsoft.managedservices/registrationassignments")
def _x_lighthouse_assignment(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    definition = _get(p, "registrationDefinition") or {}
    dp = _props(definition)
    scope = extension_owner(d.id)
    tenant = _get(dp, "managedByTenantId")
    d.name = _get(dp, "registrationDefinitionName") or d.name
    authorizations = [a for a in _list(_get(dp, "authorizations")) if isinstance(a, dict)]
    eligible = [a for a in _list(_get(dp, "eligibleAuthorizations")) if isinstance(a, dict)]
    d.md.update(
        {
            "delegation_kind": "azure-lighthouse",
            "managed_by_tenant_id": tenant,
            "managed_by_tenant_name": _get(dp, "managedByTenantName"),
            "scope": scope,
            "registration_definition_id": _get(p, "registrationDefinitionId"),
            "authorization_count": len(authorizations),
            "eligible_authorization_count": len(eligible),
        }
    )
    d.add(
        rel(
            scope,
            EdgeType.GRANTS_ACCESS,
            "CROSS_ACCOUNT_TRUST",
            description=f"delegated to tenant {tenant}",
            managed_by_tenant_id=tenant,
        )
    )
    for auth, is_eligible in [(a, False) for a in authorizations] + [(a, True) for a in eligible]:
        pid = _get(auth, "principalId")
        if not pid:
            continue
        b.note_principal(pid, None)
        d.add(
            rel(
                principal_ref(pid),
                EdgeType.ASSUMES_ROLE,
                "CROSS_ACCOUNT_TRUST",
                reverse=True,
                description=_get(auth, "principalIdDisplayName") or "Lighthouse principal",
                role_definition_id=_get(auth, "roleDefinitionId"),
                managed_by_tenant_id=tenant,
                eligible=is_eligible or None,
            )
        )


# ── galleries ──


@extractor("microsoft.compute/galleries")
def _x_gallery(d: _Draft, b: "AzureAssetBuilder") -> None:
    sharing = _get(d.props, "sharingProfile") or {}
    permission = _get(sharing, "permissions")
    d.md["sharing"] = permission
    d.md["community"] = _get(sharing, "communityGalleryInfo") is not None
    if _lower(permission) == "community":
        d.exposed = True
    for group in _list(_get(sharing, "groups")):
        kind = _lower(_get(group, "type"))
        for gid in _list(_get(group, "ids")):
            target = subscription_ref(gid) if kind == "subscriptions" else f"entra:tenant/{gid}"
            d.add(
                rel(
                    target,
                    EdgeType.GRANTS_ACCESS,
                    "CROSS_ACCOUNT_TRUST",
                    reverse=True,
                    description=f"gallery shared with {kind}",
                )
            )


@extractor("microsoft.compute/galleries/images/versions")
def _x_gallery_image_version(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    source = _path(p, "storageProfile", "source", "id") or _path(
        p, "storageProfile", "osDiskImage", "source", "id"
    )
    regions = [_get(r, "name") for r in _list(_path(p, "publishingProfile", "targetRegions"))]
    d.md["target_regions"] = [r for r in regions if r]
    d.add(rel(source, EdgeType.REFERENCES, "DEPENDS_ON", description="image source"))


@extractor("microsoft.compute/snapshots", "microsoft.compute/disks")
def _x_disk_sharing(d: _Draft, b: "AzureAssetBuilder") -> None:
    """Snapshot source (the disk BACKUP_TO its snapshot) and disk / snapshot exposure."""
    p = d.props
    policy = _get(p, "networkAccessPolicy")
    d.md["network_access_policy"] = policy
    d.md["public_network_access"] = _get(p, "publicNetworkAccess")
    d.md["max_shares"] = _get(p, "maxShares")
    d.add(
        rel(_get(p, "diskAccessId"), EdgeType.REFERENCES, "DEPENDS_ON", description="disk access")
    )
    # AllowAll: anyone holding a SAS export URL can download the data
    d.md["export_open"] = (
        _lower(policy) == "allowall"
        and _lower(_get(p, "publicNetworkAccess") or "enabled") != "disabled"
    )
    if d.type == "microsoft.compute/snapshots":
        d.md["incremental"] = _get(p, "incremental")
        d.add(
            rel(
                _path(p, "creationData", "sourceResourceId"),
                EdgeType.REFERENCES,
                "BACKUP_TO",
                reverse=True,
                description="snapshot of",
            )
        )


__all__ = [
    "add_policy_states",
    "extension_owner",
    "role_definition_assets",
]

# Split-out service areas register their extractors on import; role
# definitions are re-exported because the builder imports them from here.
from cloudg.inventory.azure_graph.governance_roles import (  # noqa: E402
    role_definition_assets,
)
from cloudg.inventory.azure_graph import governance_deployments  # noqa: E402,F401
