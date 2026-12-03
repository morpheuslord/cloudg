"""Extractors for Azure Backup and Site Recovery.

- Recovery Services protected items and policies, Azure Backup instances
  and policies (``BACKUP_TO``), Site Recovery replicated items
  (``REPLICATES_TO``), vault immutability, soft delete and CMK.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _path,
    parent_resource_id,
)
from cloudg.inventory.azure_graph.registry import _Draft, _keyvault_key_ref, extractor, relation_row
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

# ── backup and disaster recovery ──


@extractor("microsoft.recoveryservices/vaults", "microsoft.dataprotection/backupvaults")
def _x_vault_protection(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    security = _get(p, "securitySettings") or {}
    redundancy = _get(p, "redundancySettings") or {}
    d.md.update(
        {
            "immutability": _path(security, "immutabilitySettings", "state"),
            "soft_delete": _path(security, "softDeleteSettings", "softDeleteState")
            or _path(security, "softDeleteSettings", "state"),
            "cross_region_restore": _get(redundancy, "crossRegionRestore"),
            "storage_redundancy": _get(redundancy, "standardTierStorageRedundancy"),
            "multi_user_authorization": _get(security, "multiUserAuthorization"),
        }
    )
    _keyvault_key_ref(d, _path(p, "encryption", "keyVaultProperties", "keyUri"), "vault CMK")


def _vault_of(child_id: str | None) -> str | None:
    rid = str(child_id or "")
    for marker in (
        "/backupfabrics/",
        "/replicationfabrics/",
        "/backuppolicies/",
        "/backupinstances/",
        "/replicationpolicies/",
    ):
        cut = rid.lower().find(marker)
        if cut > 0:
            return rid[:cut]
    return parent_resource_id(rid)


@relation_row(
    "microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems",
    "microsoft.dataprotection/backupvaults/backupinstances",
)
def _protected_item(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    source = (
        _get(p, "sourceResourceId")
        or _path(p, "dataSourceInfo", "resourceID")
        or _path(p, "dataSourceInfo", "resourceId")
    )
    policy = _get(p, "policyId") or _path(p, "policyInfo", "policyId")
    vault = _vault_of(row.get("id"))
    state = (
        _get(p, "protectionState")
        or _path(p, "currentProtectionState")
        or _get(p, "protectionStatus")
    )
    if not source:
        return
    details = {
        "workload": _get(p, "workloadType") or _path(p, "dataSourceInfo", "datasourceType"),
        "state": state,
        "last_backup": _get(p, "lastBackupTime"),
    }
    b.defer(
        source,
        rel(
            vault,
            EdgeType.REFERENCES,
            "BACKUP_TO",
            description="protected by Azure Backup",
            **details,
        ),
    )
    b.defer(
        policy or vault,
        rel(source, EdgeType.MANAGES, "BACKUP_TO", description="backup protection", **details),
    )
    b.state.setdefault("backup_items", {}).setdefault(str(vault).lower(), 0)
    b.state["backup_items"][str(vault).lower()] += 1


@extractor(
    "microsoft.recoveryservices/vaults/backuppolicies",
    "microsoft.dataprotection/backupvaults/backuppolicies",
)
def _x_backup_policy(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    vault = _vault_of(d.id)
    retention = _get(p, "retentionPolicy") or {}
    d.md.update(
        {
            "management_type": _get(p, "backupManagementType") or _get(p, "objectType"),
            "schedule": _path(p, "schedulePolicy", "scheduleRunFrequency"),
            "daily_retention_days": _path(retention, "dailySchedule", "retentionDuration", "count"),
            "protected_items": _get(p, "protectedItemsCount"),
            "datasource_types": _list(_get(p, "datasourceTypes")),
        }
    )
    d.add(rel(vault, EdgeType.REFERENCES, "BACKUP_TO", description="policy target vault"))


@relation_row(
    "microsoft.recoveryservices/vaults/replicationfabrics/replicationprotectioncontainers/replicationprotecteditems"
)
def _asr_item(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    details = _get(p, "providerSpecificDetails") or {}
    source = _get(details, "fabricObjectId") or _get(details, "vmId") or _get(p, "fabricObjectId")
    target = (
        _get(details, "recoveryAzureVMId")
        or _get(details, "selectedRecoveryAzureNetworkId")
        or _get(details, "recoveryAzureResourceGroupId")
    )
    vault = _vault_of(row.get("id"))
    if not isinstance(source, str) or not source.startswith("/"):
        return
    b.defer(
        source,
        rel(
            target or vault,
            EdgeType.REFERENCES,
            "REPLICATES_TO",
            description="Site Recovery replication",
            health=_get(p, "replicationHealth"),
            recovery_location=_get(details, "recoveryAzureLocation") or _get(p, "recoveryFabricId"),
        ),
    )
    b.defer(
        vault,
        rel(source, EdgeType.MANAGES, "REPLICATES_TO", description="Site Recovery protected item"),
    )


@extractor("microsoft.recoveryservices/vaults/replicationpolicies")
def _x_asr_policy(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.md["recovery_point_history_minutes"] = _path(
        d.props, "providerSpecificDetails", "recoveryPointHistory"
    )


__all__: list[str] = []
