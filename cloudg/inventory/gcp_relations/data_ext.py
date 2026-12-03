"""Data services: Dataplex and Data Catalog, Dataproc Metastore, Data
Fusion, Datastream, Storage Transfer, NetApp Volumes, Filestore backups,
Secret Manager rotation and Parameter Manager.

Spanner, Bigtable, Firestore and BigQuery live in
:mod:`cloudg.inventory.gcp_relations.databases`.
"""

from __future__ import annotations

from typing import Any

from cloudg.inventory.gcp_relations._refs import (
    gcs_ref,
    host_target,
    parent_of,
    secret_version_ref,
)
from cloudg.inventory.gcp_relations.context import Extracted, GCPContext, _extractor

# Imported before the extractors below are defined, so the database ones
# register first, as they did when they lived here. sql_table_refs is
# re-exported for callers that import it from this module.
from cloudg.inventory.gcp_relations.databases import sql_table_refs
from cloudg.inventory.gcp_relations.names import (
    _list,
    _num,
    dig,
    full_name,
    network_ref,
)
from cloudg.schema.models import EdgeType

# ---------------------------------------------------------------------------
# Dataplex, Data Catalog, Dataproc Metastore
# ---------------------------------------------------------------------------


def _dataplex_resource(spec: Any) -> str | None:
    """A Dataplex asset's bucket or dataset."""
    if not isinstance(spec, dict):
        return None
    name = spec.get("name")
    if not isinstance(name, str):
        return None
    if "/buckets/" in name:
        return f"//storage.googleapis.com/{name.rsplit('/buckets/', 1)[1]}"
    if "/datasets/" in name:
        return full_name(name, "bigquery")
    return full_name(name)


@_extractor("dataplex.googleapis.com/Lake")
def _dataplex_lake(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        full_name(dig(d, "metastore", "service"), "metastore"), EdgeType.REFERENCES, "DEPENDS_ON"
    )
    out.sa(d.get("serviceAccount"), ctx, "lake service agent")


@_extractor("dataplex.googleapis.com/Zone")
def _dataplex_zone(ctx: GCPContext, out: Extracted) -> None:
    out.add(parent_of(ctx.name, "zones"), EdgeType.CONTAINS, reverse=True)
    out.metadata["zone_type"] = ctx.data.get("type")


@_extractor("dataplex.googleapis.com/Asset")
def _dataplex_asset(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(parent_of(ctx.name, "assets"), EdgeType.CONTAINS, reverse=True)
    out.add(
        _dataplex_resource(d.get("resourceSpec")),
        EdgeType.GOVERNS,
        "COMPLIANCE_GOVERNS",
        description="Dataplex governs the resource",
    )
    out.metadata["resource_type"] = dig(d, "resourceSpec", "type")


@_extractor("dataplex.googleapis.com/Task")
def _dataplex_task(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(parent_of(ctx.name, "tasks"), EdgeType.CONTAINS, reverse=True)
    out.sa(dig(d, "executionSpec", "serviceAccount"), ctx, "task identity")
    spark = d.get("spark") or {}
    for key in ("mainJarFileUri", "pythonScriptFile", "sqlScriptFile"):
        uri = spark.get(key)
        if isinstance(uri, str) and uri.startswith("gs://"):
            out.add(gcs_ref(uri), EdgeType.REFERENCES, "READS_FROM")
    out.metadata["trigger"] = dig(d, "triggerSpec", "type")


@_extractor("dataplex.googleapis.com/DataScan")
def _dataplex_scan(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    target = full_name(dig(d, "data", "resource")) or full_name(
        dig(d, "data", "entity"), "dataplex"
    )
    out.add(
        target,
        EdgeType.MONITORS,
        "MONITORED_BY",
        description=f"{d.get('type') or 'data'} scan",
    )
    out.metadata.update(
        scan_type=d.get("type"), trigger=list((dig(d, "executionSpec", "trigger") or {}).keys())
    )


@_extractor(
    "dataplex.googleapis.com/EntryGroup",
    "datacatalog.googleapis.com/EntryGroup",
    "datacatalog.googleapis.com/TagTemplate",
    "datacatalog.googleapis.com/Taxonomy",
)
def _catalog_container(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.metadata.update(
        activated_policy_types=list(d.get("activatedPolicyTypes") or []) or None,
        field_count=len(d.get("fields") or {}) or None,
        publicly_readable=d.get("isPubliclyReadable"),
    )


@_extractor("metastore.googleapis.com/Service")
def _metastore(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(full_name(d.get("network"), "compute"), EdgeType.ATTACHED_TO)
    for consumer in _list(dig(d, "networkConfig", "consumers")):
        if isinstance(consumer, dict):
            out.in_subnet(full_name(consumer.get("subnetwork"), "compute"))
    out.add(gcs_ref(d.get("artifactGcsUri")), EdgeType.REFERENCES, "WRITES_TO")
    out.metadata.update(
        tier=d.get("tier"), database_type=d.get("databaseType"), endpoint=d.get("endpointUri")
    )


# ---------------------------------------------------------------------------
# Data Fusion, Datastream, Storage Transfer
# ---------------------------------------------------------------------------


@_extractor("datafusion.googleapis.com/Instance")
def _datafusion(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    nc = d.get("networkConfig") or {}
    out.add(network_ref(nc.get("network"), ctx.project_id), EdgeType.ATTACHED_TO)
    for key in ("dataprocServiceAccount", "p4ServiceAccount", "serviceAccount"):
        out.sa(d.get(key), ctx, f"Data Fusion {key}")
    for url in (d.get("apiEndpoint"), d.get("serviceEndpoint")):
        out.alias(host_target(url))
    private = bool(d.get("privateInstance"))
    if not private:
        out.expose("Data Fusion public instance endpoint", protocol="tcp", ports=["443"])
    out.metadata.update(
        private_instance=private,
        edition=d.get("type"),
        version=d.get("version"),
        enable_rbac=d.get("enableRbac"),
    )


@_extractor("datafusion.googleapis.com/DnsPeering")
def _datafusion_dns_peering(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(parent_of(ctx.name, "dnsPeerings"), EdgeType.CONTAINS, reverse=True)
    out.add(
        network_ref(d.get("targetNetwork"), d.get("targetProject")), EdgeType.ROUTE, "DNS_RESOLVED"
    )


@_extractor("datastream.googleapis.com/Stream")
def _datastream_stream(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        full_name(dig(d, "sourceConfig", "sourceConnectionProfile"), "datastream"),
        EdgeType.REFERENCES,
        "READS_FROM",
        description="change data capture source",
    )
    out.add(
        full_name(dig(d, "destinationConfig", "destinationConnectionProfile"), "datastream"),
        EdgeType.INVOKES,
        "STREAMS_TO",
        description="stream destination",
    )
    out.metadata.update(stream_state=d.get("state"), backfill_all=bool(d.get("backfillAll")))


@_extractor("datastream.googleapis.com/ConnectionProfile")
def _datastream_profile(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(gcs_ref(dig(d, "gcsProfile", "bucket")), EdgeType.REFERENCES, "DEPENDS_ON")
    kind = None
    for key in ("mysqlProfile", "postgresqlProfile", "oracleProfile", "sqlServerProfile"):
        prof = d.get(key)
        if isinstance(prof, dict):
            kind = key.removesuffix("Profile")
            out.add(prof.get("hostname"), EdgeType.REFERENCES, "DEPENDS_ON", port=prof.get("port"))
    out.add(
        full_name(dig(d, "privateConnectivity", "privateConnection"), "datastream"),
        EdgeType.REFERENCES,
        "DEPENDS_ON",
    )
    out.metadata.update(
        profile_type=kind
        or next(
            (k.removesuffix("Profile") for k in ("gcsProfile", "bigqueryProfile") if k in d), None
        ),
        connectivity=next(
            (
                k
                for k in (
                    "privateConnectivity",
                    "staticServiceIpConnectivity",
                    "forwardSshConnectivity",
                )
                if k in d
            ),
            None,
        ),
    )


@_extractor("datastream.googleapis.com/PrivateConnection")
def _datastream_private_connection(ctx: GCPContext, out: Extracted) -> None:
    cfg = ctx.data.get("vpcPeeringConfig") or {}
    out.add(full_name(cfg.get("vpc"), "compute"), EdgeType.PEERING, "VPC_PEERED")
    out.metadata["subnet"] = cfg.get("subnet")


@_extractor("storagetransfer.googleapis.com/TransferJob")
def _transfer_job(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    spec = d.get("transferSpec") or d.get("replicationSpec") or {}
    out.add(gcs_ref(dig(spec, "gcsDataSource", "bucketName")), EdgeType.REFERENCES, "READS_FROM")
    out.add(gcs_ref(dig(spec, "gcsDataSink", "bucketName")), EdgeType.REFERENCES, "WRITES_TO")
    s3 = spec.get("awsS3DataSource") or {}
    if s3.get("bucketName"):
        out.add(f"arn:aws:s3:::{s3['bucketName']}", EdgeType.REFERENCES, "READS_FROM")
    out.add(
        s3.get("roleArn"),
        EdgeType.ASSUMES_ROLE,
        "CROSS_ACCOUNT_TRUST",
        description="Storage Transfer assumes the AWS role",
    )
    azure = spec.get("azureBlobStorageDataSource") or {}
    if azure.get("storageAccount"):
        out.add(
            host_target(f"{azure['storageAccount']}.blob.core.windows.net"),
            EdgeType.REFERENCES,
            "READS_FROM",
            container=azure.get("container"),
        )
    for src in (s3, azure):
        out.add(secret_version_ref(src.get("credentialsSecret")), EdgeType.REFERENCES, "READS_FROM")
    out.add(
        full_name(dig(d, "notificationConfig", "pubsubTopic"), "pubsub"),
        EdgeType.INVOKES,
        "INVOKES",
    )
    stream = dig(d, "eventStream", "name")
    out.add(full_name(stream, "pubsub") or stream, EdgeType.REFERENCES, "READS_FROM")
    out.metadata.update(
        transfer_status=d.get("status"),
        source_type=next((k for k in spec if k.endswith("DataSource")), None),
        schedule_start=dig(d, "schedule", "scheduleStartDate"),
        repeat_interval=dig(d, "schedule", "repeatInterval"),
    )


# ---------------------------------------------------------------------------
# NetApp Volumes, Filestore backups
# ---------------------------------------------------------------------------


@_extractor("netapp.googleapis.com/StoragePool")
def _netapp_pool(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(network_ref(d.get("network"), ctx.project_id), EdgeType.ATTACHED_TO)
    out.add(full_name(d.get("activeDirectory"), "netapp"), EdgeType.REFERENCES, "DEPENDS_ON")
    out.add(full_name(d.get("kmsConfig"), "netapp"), EdgeType.REFERENCES, "DEPENDS_ON")
    out.metadata.update(
        service_level=d.get("serviceLevel"), capacity_gib=_num(d.get("capacityGib"))
    )


@_extractor("netapp.googleapis.com/Volume")
def _netapp_volume(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(full_name(d.get("storagePool"), "netapp"), EdgeType.CONTAINS, reverse=True)
    out.add(network_ref(d.get("network"), ctx.project_id), EdgeType.ATTACHED_TO)
    backup = d.get("backupConfig") or {}
    out.add(full_name(backup.get("backupVault"), "netapp"), EdgeType.REFERENCES, "BACKUP_TO")
    for policy in _list(backup.get("backupPolicies")):
        out.add(full_name(policy, "netapp"), EdgeType.REFERENCES, "DEPENDS_ON")
    clients = sorted(
        {
            c.strip()
            for r in _list(dig(d, "exportPolicy", "rules"))
            if isinstance(r, dict)
            for c in str(r.get("allowedClients") or "").split(",")
            if c.strip()
        }
    )
    out.metadata.update(
        protocols=list(d.get("protocols") or []),
        capacity_gib=_num(d.get("capacityGib")),
        allowed_clients=clients,
        snapshot_policy=bool(dig(d, "snapshotPolicy", "enabled")),
    )


@_extractor("netapp.googleapis.com/Replication")
def _netapp_replication(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(parent_of(ctx.name, "replications"), EdgeType.CONTAINS, reverse=True)
    out.add(
        full_name(d.get("destinationVolume"), "netapp"),
        EdgeType.REFERENCES,
        "REPLICATES_TO",
        description="volume replication",
    )
    out.metadata.update(replication_schedule=d.get("replicationSchedule"), role=d.get("role"))


@_extractor("netapp.googleapis.com/Backup", "netapp.googleapis.com/Snapshot")
def _netapp_backup(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    parent = parent_of(ctx.name, "backups") or parent_of(ctx.name, "snapshots")
    source = full_name(d.get("sourceVolume"), "netapp")
    if "/snapshots/" in ctx.name:
        source = source or parent
    else:
        out.add(parent, EdgeType.CONTAINS, reverse=True)
    out.add(source, EdgeType.REFERENCES, "BACKUP_TO", reverse=True, description="volume backup")


@_extractor(
    "netapp.googleapis.com/BackupVault",
    "netapp.googleapis.com/BackupPolicy",
    "netapp.googleapis.com/ActiveDirectory",
    "netapp.googleapis.com/KmsConfig",
)
def _netapp_misc(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.metadata.update(
        domain=d.get("domain"),
        enabled=d.get("enabled"),
        daily_backup_limit=_num(d.get("dailyBackupLimit")),
        vault_type=d.get("backupVaultType"),
    )


@_extractor("file.googleapis.com/Backup")
def _filestore_backup(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        full_name(d.get("sourceInstance"), "file"),
        EdgeType.REFERENCES,
        "BACKUP_TO",
        reverse=True,
        description="file share backup",
    )
    out.metadata.update(
        source_file_share=d.get("sourceFileShare"), storage_bytes=_num(d.get("storageBytes"))
    )


# ---------------------------------------------------------------------------
# Secret Manager rotation, Parameter Manager
# ---------------------------------------------------------------------------


@_extractor("secretmanager.googleapis.com/Secret")
def _secret_rotation(ctx: GCPContext, out: Extracted) -> None:
    """Rotation schedule and notification topics (the rotator subscribes to them)."""
    d = ctx.data
    rotation = d.get("rotation") or {}
    topics = [
        full_name(t.get("name"), "pubsub") for t in _list(d.get("topics")) if isinstance(t, dict)
    ]
    out.metadata.update(
        rotation_period=rotation.get("rotationPeriod"),
        next_rotation_time=rotation.get("nextRotationTime"),
        rotation_topics=[t for t in topics if t] if rotation else [],
        expire_time=d.get("expireTime"),
        version_destroy_ttl=d.get("versionDestroyTtl"),
    )


@_extractor("parametermanager.googleapis.com/Parameter")
def _parameter(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.metadata.update(
        format=d.get("format"),
        principal=dig(d, "policyMember", "iamPolicyUidPrincipal"),
    )


@_extractor("parametermanager.googleapis.com/ParameterVersion")
def _parameter_version(ctx: GCPContext, out: Extracted) -> None:
    out.add(parent_of(ctx.name, "versions"), EdgeType.CONTAINS, reverse=True)
    out.metadata["disabled"] = ctx.data.get("disabled")


__all__ = ["sql_table_refs"]


@_extractor("cloudkms.googleapis.com/KeyRing")
def _key_ring(ctx: GCPContext, out: Extracted) -> None:
    out.metadata["key_ring"] = ctx.name.rsplit("/", 1)[-1]
