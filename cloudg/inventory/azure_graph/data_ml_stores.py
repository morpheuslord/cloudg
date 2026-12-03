"""Extractors for databases and storage: SQL, Cosmos DB, Storage, NetApp.

- SQL managed instances, elastic pools, geo-replicas and failover groups
  (``REPLICATES_TO``), auditing (``LOGS_TO``).
- Cosmos DB regions as replica assets (``REPLICATES_TO``) and data-plane
  role assignments (``GRANTS_ACCESS``).
- Storage object replication (``REPLICATES_TO``), SFTP local users,
  blob data protection settings; Azure NetApp Files volumes (replication,
  backup, snapshot policies, export rules).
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
    host_of,
    parent_resource_id,
    principal_ref,
)
from cloudg.inventory.azure_graph.registry import (
    _Draft,
    _keyvault_key_ref,
    extractor,
    relation_row,
)
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

# ── SQL ──


@extractor("microsoft.sql/managedinstances")
def _x_sql_mi(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    fqdn = _get(p, "fullyQualifiedDomainName")
    d.alias(fqdn.lower() if isinstance(fqdn, str) else None)
    d.add(rel(_get(p, "subnetId"), EdgeType.CONTAINS, "SUBNET_CONTAINS_INSTANCE", reverse=True))
    public = bool(_get(p, "publicDataEndpointEnabled"))
    d.md.update(
        {
            "fqdn": fqdn,
            "public_data_endpoint": public,
            "proxy_override": _get(p, "proxyOverride"),
            "minimal_tls_version": _get(p, "minimalTlsVersion"),
        }
    )
    if public:
        d.exposed = True
    admins = _get(p, "administrators") or {}
    sid = _get(admins, "sid")
    if sid:
        b.note_principal(sid, _get(admins, "principalType"))
        d.add(
            rel(
                principal_ref(sid),
                EdgeType.GRANTS_ACCESS,
                "POLICY_ALLOWS_ACTION",
                reverse=True,
                description="Entra administrator",
                privileged=True,
            )
        )
    _keyvault_key_ref(d, _get(p, "keyId"))


@extractor("microsoft.sql/servers/elasticpools")
def _x_elastic_pool(d: _Draft, b: "AzureAssetBuilder") -> None:
    sku = d.row.get("sku") or {}
    d.md.update(
        {
            "role": "elastic pool",
            "edition": _get(sku, "tier"),
            "zone_redundant": _get(d.props, "zoneRedundant"),
            "max_size_bytes": _get(d.props, "maxSizeBytes"),
        }
    )


@extractor("microsoft.sql/servers/databases")
def _x_sql_geo_replica(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    source = _get(p, "sourceDatabaseId")
    secondary = _get(p, "secondaryType")
    d.md["secondary_type"] = secondary
    if source and (secondary or _lower(_get(p, "createMode")) in ("secondary", "onlinesecondary")):
        d.add(
            rel(
                source,
                EdgeType.REFERENCES,
                "REPLICATES_TO",
                reverse=True,
                description=f"{secondary or 'geo'} replica",
            )
        )


@relation_row("microsoft.sql/servers/failovergroups")
def _sql_failover_group(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    server = parent_resource_id(row.get("id"))
    for partner in _list(_get(p, "partnerServers")):
        b.defer(
            server,
            rel(
                _rid(partner),
                EdgeType.REFERENCES,
                "REPLICATES_TO",
                description=f"failover group {row.get('name')}",
                role=_get(partner, "replicationRole"),
            ),
        )
    for db in _list(_get(p, "databases")):
        for partner in _list(_get(p, "partnerServers")):
            b.defer(
                db,
                rel(
                    _rid(partner),
                    EdgeType.REFERENCES,
                    "REPLICATES_TO",
                    description="failover group database",
                ),
            )


@relation_row("microsoft.sql/locations/instancefailovergroups")
def _mi_failover_group(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    for pair in _list(_get(row.get("properties") or {}, "managedInstancePairs")):
        b.defer(
            _get(pair, "primaryManagedInstanceId"),
            rel(
                _get(pair, "partnerManagedInstanceId"),
                EdgeType.REFERENCES,
                "REPLICATES_TO",
                description="instance failover group",
            ),
        )


@relation_row("microsoft.sql/servers/auditingsettings")
def _sql_auditing(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    from cloudg.inventory.azure_graph.integration import _set_md_later

    p = row.get("properties") or {}
    server = parent_resource_id(row.get("id"))
    enabled = _lower(_get(p, "state")) == "enabled"
    _set_md_later(
        b,
        server,
        {
            "auditing_enabled": enabled,
            "audit_to_azure_monitor": _get(p, "isAzureMonitorTargetEnabled"),
        },
    )
    if enabled:
        b.defer(
            server,
            rel(
                host_of(_get(p, "storageEndpoint")),
                EdgeType.LOGS_TO,
                "LOGS_TO",
                description="SQL auditing",
            ),
        )


# ── Cosmos DB ──


@extractor("microsoft.documentdb/databaseaccounts")
def _x_cosmos_regions(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    locations = [
        x
        for x in _list(_get(p, "locations")) or _list(_get(p, "readLocations"))
        if isinstance(x, dict)
    ]
    d.md.update(
        {
            "multi_region_writes": _get(p, "enableMultipleWriteLocations"),
            "consistency": _path(p, "consistencyPolicy", "defaultConsistencyLevel"),
            "backup_policy": _path(p, "backupPolicy", "type"),
            "regions": [_get(x, "locationName") for x in locations],
        }
    )
    for loc in locations:
        if not _get(loc, "failoverPriority"):
            continue  # the write region is the account itself
        region = str(_get(loc, "locationName") or "").replace(" ", "").lower()
        if not region:
            continue
        rid = f"{d.id}/regions/{region}"
        b.add_row(
            {
                "id": rid,
                "name": f"{d.name} ({_get(loc, 'locationName')})",
                "type": "microsoft.documentdb/databaseaccounts/regions",
                "location": region,
                "subscriptionId": d.account_id,
                "properties": {
                    "failoverPriority": _get(loc, "failoverPriority"),
                    "isZoneRedundant": _get(loc, "isZoneRedundant"),
                },
            },
            synthetic=True,
        )
        d.add(
            rel(
                rid,
                EdgeType.REFERENCES,
                "REPLICATES_TO",
                description="Cosmos DB region replica",
                failover_priority=_get(loc, "failoverPriority"),
            )
        )


@relation_row(
    "microsoft.documentdb/databaseaccounts/sqlroleassignments",
    "microsoft.documentdb/databaseaccounts/mongodbroleassignments",
)
def _cosmos_role_assignment(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    pid = _get(p, "principalId")
    if not pid:
        return
    b.note_principal(pid, None)
    b.defer(
        parent_resource_id(row.get("id")),
        rel(
            principal_ref(pid),
            EdgeType.GRANTS_ACCESS,
            "POLICY_ALLOWS_ACTION",
            reverse=True,
            description="Cosmos DB data-plane role",
            role_definition_id=_get(p, "roleDefinitionId"),
            scope=_get(p, "scope"),
            data_plane=True,
        ),
    )


# ── Storage, NetApp ──


@relation_row("microsoft.storage/storageaccounts/objectreplicationpolicies")
def _object_replication(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    source = _get(p, "sourceAccount") or parent_resource_id(row.get("id"))
    dest = _get(p, "destinationAccount")
    owner = (
        source
        if isinstance(source, str) and source.startswith("/")
        else parent_resource_id(row.get("id"))
    )
    if isinstance(dest, str) and dest and owner and dest.lower() != str(owner).lower():
        b.defer(
            owner,
            rel(
                dest,
                EdgeType.REFERENCES,
                "REPLICATES_TO",
                description="object replication",
                containers=[_get(r, "sourceContainer") for r in _list(_get(p, "rules"))],
            ),
        )


@extractor("microsoft.storage/storageaccounts/localusers")
def _x_storage_local_user(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    account = parent_resource_id(d.id)
    scopes = [
        {
            "service": _get(s, "service"),
            "resource": _get(s, "resourceName"),
            "permissions": _get(s, "permissions"),
        }
        for s in _list(_get(p, "permissionScopes"))
    ]
    d.md.update(
        {
            "sftp_user": True,
            "has_ssh_key": _get(p, "hasSshKey"),
            "has_ssh_password": _get(p, "hasSshPassword"),
            "has_shared_key": _get(p, "hasSharedKey"),
            "home_directory": _get(p, "homeDirectory"),
            "permission_scopes": scopes,
        }
    )
    d.add(
        rel(
            account,
            EdgeType.GRANTS_ACCESS,
            "POLICY_ALLOWS_ACTION",
            description="SFTP local user",
            permissions=[s["permissions"] for s in scopes],
        )
    )
    d.props = {k: v for k, v in p.items() if _lower(k) not in ("sshauthorizedkeys", "sshpassword")}


@relation_row("microsoft.storage/storageaccounts/blobservices")
def _blob_service(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    from cloudg.inventory.azure_graph.integration import _set_md_later

    p = row.get("properties") or {}
    _set_md_later(
        b,
        parent_resource_id(row.get("id")),
        {
            "blob_soft_delete": _path(p, "deleteRetentionPolicy", "enabled"),
            "container_soft_delete": _path(p, "containerDeleteRetentionPolicy", "enabled"),
            "versioning": _get(p, "isVersioningEnabled"),
            "change_feed": _path(p, "changeFeed", "enabled"),
            "point_in_time_restore": _path(p, "restorePolicy", "enabled"),
        },
    )


@extractor("microsoft.storage/storageaccounts")
def _x_storage_replication(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    sku = d.row.get("sku")
    name = str(_get(sku, "name") if isinstance(sku, dict) else sku or "")
    d.md.update(
        {
            "sftp_enabled": _get(p, "isSftpEnabled"),
            "local_users_enabled": _get(p, "isLocalUserEnabled"),
            "geo_replicated": "grs" in name.lower() or "gzrs" in name.lower(),
            "secondary_location": _get(p, "secondaryLocation"),
            "immutable_storage": _path(p, "immutableStorageWithVersioning", "enabled"),
        }
    )


@extractor("microsoft.netapp/netappaccounts/capacitypools/volumes")
def _x_netapp_volume(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.add(rel(_get(p, "subnetId"), EdgeType.CONTAINS, "SUBNET_CONTAINS_INSTANCE", reverse=True))
    for target in _list(_get(p, "mountTargets")):
        d.alias(_get(target, "ipAddress"))
    dp = _get(p, "dataProtection") or {}
    _netapp_replication(d, dp)
    _netapp_backup(d, b, dp)
    _netapp_exports(d, p)


def _netapp_replication(d: _Draft, dp: Any) -> None:
    """Cross-region replication; a destination volume points the edge back at its source."""
    replication = _get(dp, "replication") or {}
    remote = _get(replication, "remoteVolumeResourceId")
    is_destination = _lower(_get(replication, "endpointType")) == "dst"
    d.add(
        rel(
            remote,
            EdgeType.REFERENCES,
            "REPLICATES_TO",
            reverse=is_destination,
            description="cross-region replication",
            schedule=_get(replication, "replicationSchedule"),
        )
    )


def _netapp_backup(d: _Draft, b: "AzureAssetBuilder", dp: Any) -> None:
    """Backup vault and policy, plus the snapshot policy that schedules the volume."""
    backup = _get(dp, "backup") or {}
    d.add(
        rel(
            _get(backup, "backupVaultId"),
            EdgeType.REFERENCES,
            "BACKUP_TO",
            description="NetApp backup",
        )
    )
    d.add(
        rel(
            _get(backup, "backupPolicyId"),
            EdgeType.REFERENCES,
            "DEPENDS_ON",
            description="backup policy",
        )
    )
    snap_policy = _path(dp, "snapshot", "snapshotPolicyId")
    if snap_policy:
        b.defer(
            snap_policy, rel(d.id, EdgeType.MANAGES, "SCHEDULED_BY", description="snapshot policy")
        )


def _netapp_exports(d: _Draft, p: dict[str, Any]) -> None:
    """Protocols and export rules; a rule open to every client marks the export open."""
    rules = _list(_path(p, "exportPolicy", "rules"))
    d.md.update(
        {
            "protocols": _list(_get(p, "protocolTypes")),
            "export_clients": [_get(r, "allowedClients") for r in rules],
            "open_export": any(
                str(_get(r, "allowedClients") or "").strip() in ("0.0.0.0/0", "*") for r in rules
            ),
        }
    )


__all__: list[str] = []
