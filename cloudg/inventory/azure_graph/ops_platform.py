"""Extractors for identity depth, compute and Azure Deployment Environments.

- Identity: user-assigned identity client IDs and federated credentials
  (``IAM_TRUST`` from the AKS issuer or an external issuer), Key Vault keys
  and secrets (metadata only: no values) with rotation policies.
- Compute: Batch accounts and pools, Spring Apps, availability sets,
  proximity placement and host groups.
- Deployment Environments: dev centers, projects, catalogs (``READS_FROM``
  Git) and environment types.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _lower,
    _path,
    _rid,
    _rids,
    host_of,
    issuer_kind,
    parent_resource_id,
    principal_ref,
)
from cloudg.inventory.azure_graph.registry import _Draft, extractor
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

# ── identity depth ──


@extractor("microsoft.managedidentity/userassignedidentities")
def _x_uami_client(d: _Draft, b: "AzureAssetBuilder") -> None:
    client = _get(d.props, "clientId")
    if isinstance(client, str) and client:
        d.alias(f"azure-client-id:{client.lower()}")


@extractor("microsoft.managedidentity/userassignedidentities/federatedidentitycredentials")
def _x_federated_credential(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    identity = parent_resource_id(d.id)
    issuer = str(_get(p, "issuer") or "").rstrip("/")
    subject = _get(p, "subject")
    kind = issuer_kind(issuer)
    aks = kind == "aks"
    d.md.update(
        {
            "issuer": issuer,
            "subject": subject,
            "audiences": _list(_get(p, "audiences")),
            "issuer_kind": kind,
        }
    )
    d.add(
        rel(
            identity,
            EdgeType.IAM_TRUST,
            "ROLE_ASSUMES_ROLE" if aks else "CROSS_ACCOUNT_TRUST",
            description=f"tokens from {issuer} for {subject}",
            subject=subject,
        )
    )
    if identity and issuer:
        b.defer(
            identity,
            rel(
                issuer,
                EdgeType.IAM_TRUST,
                "ROLE_ASSUMES_ROLE",
                reverse=True,
                description="workload identity federation",
                subject=subject,
            ),
        )


@extractor("microsoft.keyvault/vaults/keys")
def _x_kv_key(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    policy = _get(p, "rotationPolicy") or {}
    actions = [_lower(_path(a, "action", "type")) for a in _list(_get(policy, "lifetimeActions"))]
    d.md.update(
        {
            "key_type": _get(p, "kty"),
            "key_size": _get(p, "keySize"),
            "enabled": _path(p, "attributes", "enabled"),
            "expires": _path(p, "attributes", "exp"),
            "auto_rotation": "rotate" in actions,
            "rotation_expiry": _path(policy, "attributes", "expiryTime"),
            "exportable": _path(p, "attributes", "exportable"),
        }
    )
    uri = _get(p, "keyUri")
    d.alias(uri, _get(p, "keyUriWithVersion"))


@extractor("microsoft.keyvault/vaults/secrets")
def _x_kv_secret(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "content_type": _get(p, "contentType"),
            "enabled": _path(p, "attributes", "enabled"),
            "expires": _path(p, "attributes", "exp"),
            "has_expiry": _path(p, "attributes", "exp") is not None,
        }
    )
    d.alias(_get(p, "secretUri"))
    # values are never inventory, even if a response carried one
    d.props = {k: v for k, v in p.items() if _lower(k) != "value"}


# ── compute ──


@extractor("microsoft.batch/batchaccounts")
def _x_batch_account(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.add(
        rel(
            _path(p, "autoStorage", "storageAccountId"),
            EdgeType.REFERENCES,
            "DEPENDS_ON",
            description="auto storage",
        )
    )
    d.add(
        rel(
            _path(p, "keyVaultReference", "id"),
            EdgeType.REFERENCES,
            "DEPENDS_ON",
            description="Key Vault",
        )
    )
    d.alias(host_of(_get(p, "accountEndpoint")))
    d.md["pool_allocation_mode"] = _get(p, "poolAllocationMode")


@extractor("microsoft.batch/batchaccounts/pools")
def _x_batch_pool(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    net = _get(p, "networkConfiguration") or {}
    d.add(rel(_get(net, "subnetId"), EdgeType.CONTAINS, "SUBNET_CONTAINS_INSTANCE", reverse=True))
    public = _path(net, "publicIPAddressConfiguration", "provision")
    d.md.update(
        {
            "vm_size": _get(p, "vmSize"),
            "public_ip": public,
            "current_nodes": _get(p, "currentDedicatedNodes"),
        }
    )
    d.exposed = _lower(public) not in ("", "nopublicipaddresses")


@extractor("microsoft.appplatform/spring")
def _x_spring(d: _Draft, b: "AzureAssetBuilder") -> None:
    net = _get(d.props, "networkProfile") or {}
    for key in ("serviceRuntimeSubnetId", "appSubnetId"):
        d.add(rel(_get(net, key), EdgeType.CONTAINS, "SUBNET_CONTAINS_INSTANCE", reverse=True))


@extractor("microsoft.appplatform/spring/apps")
def _x_spring_app(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.alias(host_of(_get(p, "url")), str(_get(p, "fqdn") or "").lower() or None)
    d.md["public"] = _get(p, "public")
    d.exposed = bool(_get(p, "public"))


@extractor(
    "microsoft.compute/availabilitysets",
    "microsoft.compute/proximityplacementgroups",
    "microsoft.compute/hostgroups",
)
def _x_placement_group(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    members = _rids(_get(p, "virtualMachines")) + _rids(_get(p, "virtualMachineScaleSets"))
    d.md.update(
        {
            "member_count": len(members),
            "fault_domains": _get(p, "platformFaultDomainCount"),
            "update_domains": _get(p, "platformUpdateDomainCount"),
        }
    )
    for member in members:
        d.add(rel(member, EdgeType.CONTAINS, description="placement member"))
    d.add(rel(_rid(_get(p, "proximityPlacementGroup")), EdgeType.CONTAINS, reverse=True))
    for host in _rids(_get(p, "hosts")):
        d.add(rel(host, EdgeType.CONTAINS, description="dedicated host"))


# ── Azure Deployment Environments ──


@extractor("microsoft.devcenter/projects")
def _x_devcenter_project(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.add(
        rel(_get(d.props, "devCenterId"), EdgeType.CONTAINS, reverse=True, description="dev center")
    )
    d.md["max_dev_boxes_per_user"] = _get(d.props, "maxDevBoxesPerUser")


@extractor("microsoft.devcenter/devcenters/catalogs", "microsoft.devcenter/projects/catalogs")
def _x_devcenter_catalog(d: _Draft, b: "AzureAssetBuilder") -> None:
    from cloudg.inventory.azure_graph.integration import repository_ref

    p = d.props
    source = _get(p, "gitHub") or _get(p, "adoGit") or {}
    url = _get(source, "uri")
    d.md.update(
        {"repository_url": url, "branch": _get(source, "branch"), "path": _get(source, "path")}
    )
    d.add(
        rel(
            repository_ref(b, url),
            EdgeType.REFERENCES,
            "READS_FROM",
            description="environment catalog",
        )
    )
    d.add(
        rel(
            host_of(_get(source, "secretIdentifier")),
            EdgeType.REFERENCES,
            "READS_FROM",
            description="Git token",
        )
    )


@extractor("microsoft.devcenter/projects/environmenttypes")
def _x_environment_type(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    target = _get(p, "deploymentTargetId")
    d.md["status"] = _get(p, "status")
    d.add(rel(target, EdgeType.MANAGES, "OWNED_BY", description="deployment target"))
    role_map = _path(p, "creatorRoleAssignment", "roles") or {}
    d.md["creator_roles"] = sorted(role_map.keys()) if isinstance(role_map, dict) else []
    for oid in (_get(p, "userRoleAssignments") or {}).keys():
        b.note_principal(oid, None)
        d.add(
            rel(
                principal_ref(oid),
                EdgeType.GRANTS_ACCESS,
                "POLICY_ALLOWS_ACTION",
                reverse=True,
                description="environment type user role",
            )
        )


@extractor("microsoft.devcenter/devcenters")
def _x_devcenter(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.md["dev_center_uri"] = _get(d.props, "devCenterUri")
    d.alias(host_of(_get(d.props, "devCenterUri")))


__all__: list[str] = []
