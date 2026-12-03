"""Extractors for ARM deployments, deployment stacks and managed applications.

- ARM deployments, deployment stacks and managed applications ``MANAGES /
  OWNED_BY`` the resources they created; template specs are what they
  deploy (``DEPENDS_ON``).
- Deployment stack deny settings ``GOVERNS / POLICY_DENIES_ACTION`` the
  stack's resources; managed application publishers get
  ``GRANTS_ACCESS / CROSS_ACCOUNT_TRUST``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _lower,
    _path,
    _rid,
    principal_ref,
)
from cloudg.inventory.azure_graph.registry import _Draft, extractor
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

# ── deployments, stacks, template specs, managed applications ──


def _managed_resources(d: _Draft, ids: list[Any], description: str) -> None:
    for rid in ids[:500]:
        d.add(rel(_rid(rid), EdgeType.MANAGES, "OWNED_BY", description=description))


@extractor("microsoft.resources/deployments")
def _x_deployment(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    link = _get(p, "templateLink") or {}
    d.md.update(
        {
            "iac_kind": "arm-deployment",
            "provisioning_state": _get(p, "provisioningState"),
            "timestamp": _get(p, "timestamp"),
            "mode": _get(p, "mode"),
            "template_hash": _get(p, "templateHash"),
            "template_uri": _get(link, "uri"),
            "duration": _get(p, "duration"),
        }
    )
    _managed_resources(d, _list(_get(p, "outputResources")), "deployed resource")
    d.add(rel(_get(link, "id"), EdgeType.REFERENCES, "DEPENDS_ON", description="template spec"))


@extractor("microsoft.resources/deploymentstacks")
def _x_deployment_stack(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    deny = _get(p, "denySettings") or {}
    mode = _get(deny, "mode")
    managed = [_get(r, "id") for r in _list(_get(p, "resources"))]
    d.md.update(
        {
            "iac_kind": "deployment-stack",
            "provisioning_state": _get(p, "provisioningState"),
            "deny_mode": mode,
            "action_on_unmanage": _get(p, "actionOnUnmanage"),
            "managed_resource_count": len(managed),
            "deployment_scope": _get(p, "deploymentScope"),
        }
    )
    _managed_resources(d, managed, "stack-managed resource")
    if _lower(mode) not in ("", "none"):
        for rid in managed[:500]:
            if isinstance(rid, str):
                d.add(
                    rel(
                        rid,
                        EdgeType.GOVERNS,
                        "POLICY_DENIES_ACTION",
                        description=f"deny settings {mode}",
                    )
                )
    d.add(rel(_get(p, "deploymentId"), EdgeType.REFERENCES, "DEPENDS_ON"))
    d.add(rel(_path(p, "templateLink", "id"), EdgeType.REFERENCES, "DEPENDS_ON"))


@extractor("microsoft.resources/templatespecs", "microsoft.resources/templatespecs/versions")
def _x_template_spec(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.md["iac_kind"] = "template-spec"
    d.md["description"] = _get(d.props, "description")


@extractor("microsoft.solutions/applications")
def _x_managed_application(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    publisher = _get(p, "publisherTenantId")
    d.md.update(
        {
            "managed_resource_group": _get(p, "managedResourceGroupId"),
            "publisher_tenant_id": publisher,
            "application_definition_id": _get(p, "applicationDefinitionId"),
        }
    )
    d.add(
        rel(
            _get(p, "managedResourceGroupId"),
            EdgeType.MANAGES,
            "OWNED_BY",
            description="managed resource group",
        )
    )
    d.add(rel(_get(p, "applicationDefinitionId"), EdgeType.REFERENCES, "DEPENDS_ON"))
    for auth in _list(_get(p, "authorizations")) + _list(
        _path(p, "jitAccessPolicy", "jitApprovers")
    ):
        pid = _get(auth, "principalId") or _get(auth, "id")
        if not pid:
            continue
        b.note_principal(pid, None)
        d.add(
            rel(
                principal_ref(pid),
                EdgeType.GRANTS_ACCESS,
                "CROSS_ACCOUNT_TRUST",
                reverse=True,
                description="managed application publisher access",
                role_definition_id=_get(auth, "roleDefinitionId"),
                publisher_tenant_id=publisher,
            )
        )


@extractor("microsoft.solutions/applicationdefinitions")
def _x_managed_app_definition(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md["lock_level"] = _get(p, "lockLevel")
    for auth in _list(_get(p, "authorizations")):
        pid = _get(auth, "principalId")
        if pid:
            b.note_principal(pid, None)
            d.add(
                rel(
                    principal_ref(pid),
                    EdgeType.GRANTS_ACCESS,
                    "CROSS_ACCOUNT_TRUST",
                    reverse=True,
                    description="publisher authorization on managed resource groups",
                    role_definition_id=_get(auth, "roleDefinitionId"),
                )
            )


__all__: list[str] = []
