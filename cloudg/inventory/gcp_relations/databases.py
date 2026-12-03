"""Databases and warehouses: Spanner, Bigtable, Firestore, and BigQuery
tables, routines, connections and transfers.

Split out of :mod:`cloudg.inventory.gcp_relations.data_ext`, which imports
this module first so these extractors register in the same order as before.
"""

from __future__ import annotations

import re
from typing import Any

from cloudg.inventory.gcp_relations._refs import bq_dataset_ref, gcs_ref, parent_of
from cloudg.inventory.gcp_relations.context import Extracted, GCPContext, _extractor
from cloudg.inventory.gcp_relations.names import _list, _num, dig, full_name
from cloudg.schema.models import EdgeType

# ---------------------------------------------------------------------------
# Spanner
# ---------------------------------------------------------------------------


@_extractor("spanner.googleapis.com/Instance")
def _spanner_instance(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.metadata.update(
        instance_config=str(d.get("config") or "").rsplit("/", 1)[-1] or None,
        node_count=_num(d.get("nodeCount")),
        processing_units=_num(d.get("processingUnits")),
        autoscaling=bool(d.get("autoscalingConfig")),
        edition=d.get("edition"),
    )


@_extractor("spanner.googleapis.com/Database")
def _spanner_database(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        parent_of(ctx.name, "databases"),
        EdgeType.CONTAINS,
        "CLUSTER_CONTAINS_SERVICE",
        reverse=True,
    )
    out.add(
        full_name(dig(d, "restoreInfo", "backupInfo", "backup"), "spanner"),
        EdgeType.REFERENCES,
        "DEPENDS_ON",
        description="restored from backup",
    )
    out.metadata.update(
        dialect=d.get("databaseDialect"),
        drop_protection=bool(d.get("enableDropProtection")),
        version_retention_period=d.get("versionRetentionPeriod"),
    )


@_extractor("spanner.googleapis.com/Backup")
def _spanner_backup(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        full_name(d.get("database"), "spanner"),
        EdgeType.REFERENCES,
        "BACKUP_TO",
        reverse=True,
        description="database backup",
    )
    out.metadata.update(expire_time=d.get("expireTime"), size_bytes=_num(d.get("sizeBytes")))


@_extractor("spanner.googleapis.com/InstancePartition")
def _spanner_partition(ctx: GCPContext, out: Extracted) -> None:
    out.add(parent_of(ctx.name, "instancePartitions"), EdgeType.CONTAINS, reverse=True)


# ---------------------------------------------------------------------------
# Bigtable
# ---------------------------------------------------------------------------


@_extractor("bigtableadmin.googleapis.com/Instance")
def _bigtable_instance(ctx: GCPContext, out: Extracted) -> None:
    out.metadata.update(instance_type=ctx.data.get("type"), edition=ctx.data.get("edition"))


@_extractor("bigtableadmin.googleapis.com/Cluster")
def _bigtable_cluster(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        parent_of(ctx.name, "clusters"), EdgeType.CONTAINS, "CLUSTER_CONTAINS_SERVICE", reverse=True
    )
    out.metadata.update(
        serve_nodes=_num(d.get("serveNodes")),
        storage_type=d.get("defaultStorageType"),
        autoscaling=bool(dig(d, "clusterConfig", "clusterAutoscalingConfig")),
    )


@_extractor(
    "bigtableadmin.googleapis.com/Table",
    "bigtableadmin.googleapis.com/LogicalView",
    "bigtableadmin.googleapis.com/MaterializedView",
)
def _bigtable_table(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    parent = (
        parent_of(ctx.name, "tables")
        or parent_of(ctx.name, "logicalViews")
        or parent_of(ctx.name, "materializedViews")
    )
    out.add(parent, EdgeType.CONTAINS, reverse=True)
    out.metadata.update(
        deletion_protection=d.get("deletionProtection"),
        change_stream=bool(d.get("changeStreamConfig")),
    )


@_extractor("bigtableadmin.googleapis.com/AuthorizedView")
def _bigtable_authorized_view(ctx: GCPContext, out: Extracted) -> None:
    out.add(parent_of(ctx.name, "authorizedViews"), EdgeType.CONTAINS, reverse=True)


@_extractor("bigtableadmin.googleapis.com/Backup")
def _bigtable_backup(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        full_name(d.get("sourceTable"), "bigtableadmin"),
        EdgeType.REFERENCES,
        "BACKUP_TO",
        reverse=True,
        description="table backup",
    )
    out.metadata.update(expire_time=d.get("expireTime"), backup_type=d.get("backupType"))


@_extractor("bigtableadmin.googleapis.com/AppProfile")
def _bigtable_app_profile(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    instance = parent_of(ctx.name, "appProfiles")
    out.add(instance, EdgeType.CONTAINS, reverse=True)
    clusters = []
    single = dig(d, "singleClusterRouting", "clusterId")
    if single:
        clusters.append(single)
    clusters += list(dig(d, "multiClusterRoutingUseAny", "clusterIds", default=[]) or [])
    for cluster in clusters:
        if instance:
            out.add(f"{instance}/clusters/{cluster}", EdgeType.ROUTE, "SERVES_TRAFFIC_TO")
    out.metadata["routing"] = "single" if single else "multi"


# ---------------------------------------------------------------------------
# Firestore
# ---------------------------------------------------------------------------


@_extractor("firestore.googleapis.com/Database")
def _firestore_database(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.metadata.update(
        database_type=d.get("type"),
        concurrency_mode=d.get("concurrencyMode"),
        point_in_time_recovery=d.get("pointInTimeRecoveryEnablement"),
        delete_protection=d.get("deleteProtectionState"),
        edition=d.get("databaseEdition"),
    )


@_extractor("firestore.googleapis.com/Backup")
def _firestore_backup(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        full_name(d.get("database"), "firestore"),
        EdgeType.REFERENCES,
        "BACKUP_TO",
        reverse=True,
        description="database backup",
    )
    out.metadata.update(expire_time=d.get("expireTime"), backup_state=d.get("state"))


@_extractor("firestore.googleapis.com/BackupSchedule")
def _firestore_backup_schedule(ctx: GCPContext, out: Extracted) -> None:
    """Backup schedules come from the Firestore API (not Cloud Asset Inventory)."""
    d = ctx.data
    out.add(
        parent_of(ctx.name, "backupSchedules"),
        EdgeType.MANAGES,
        "BACKUP_TO",
        description="scheduled database backups",
    )
    out.metadata.update(
        retention=d.get("retention"),
        recurrence="weekly" if d.get("weeklyRecurrence") else "daily",
    )


# ---------------------------------------------------------------------------
# BigQuery tables, connections and transfers
# ---------------------------------------------------------------------------

_SQL_REF_RE = re.compile(r"`([A-Za-z0-9_-]+(?:[.:][A-Za-z0-9_$-]+){1,2})`")
_SQL_FROM_RE = re.compile(
    r"\b(?:FROM|JOIN)\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_$]+)?)\b", re.IGNORECASE
)


def sql_table_refs(query: Any, default_project: str | None) -> list[str]:
    """BigQuery tables a SQL query reads (backticked or after FROM / JOIN)."""
    if not isinstance(query, str) or not query:
        return []
    refs: list[str] = []
    for raw in _SQL_REF_RE.findall(query) + _SQL_FROM_RE.findall(query):
        parts = re.split(r"[.:]", raw)
        if len(parts) == 2:
            parts = [default_project or "", *parts]
        if len(parts) != 3 or not parts[0]:
            continue
        ref = f"//bigquery.googleapis.com/projects/{parts[0]}/datasets/{parts[1]}/tables/{parts[2]}"
        if ref not in refs:
            refs.append(ref)
    return refs


def _bq_connection_ref(value: Any) -> str | None:
    """``projects/p/locations/l/connections/c`` or ``p.l.c`` as a full name."""
    if not isinstance(value, str) or not value:
        return None
    if "/connections/" in value:
        return full_name(value, "bigqueryconnection")
    parts = value.split(".")
    if len(parts) == 3:
        return (
            f"//bigqueryconnection.googleapis.com/projects/{parts[0]}"
            f"/locations/{parts[1]}/connections/{parts[2]}"
        )
    return None


def _table_reference(ref: Any) -> str | None:
    if not isinstance(ref, dict):
        return None
    pid, ds, tbl = ref.get("projectId"), ref.get("datasetId"), ref.get("tableId")
    if pid and ds and tbl:
        return f"//bigquery.googleapis.com/projects/{pid}/datasets/{ds}/tables/{tbl}"
    return None


@_extractor("bigquery.googleapis.com/Table")
def _bq_table(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(parent_of(ctx.name, "tables"), EdgeType.CONTAINS, reverse=True)
    project = dig(d, "tableReference", "projectId") or ctx.project_id
    query = dig(d, "view", "query") or dig(d, "materializedView", "query")
    for ref in sql_table_refs(query, project):
        if ref != ctx.name:
            out.add(ref, EdgeType.REFERENCES, "READS_FROM", description="view query source")
    ext = d.get("externalDataConfiguration") or {}
    for uri in _list(ext.get("sourceUris")):
        out.add(gcs_ref(str(uri).split("*", 1)[0]), EdgeType.REFERENCES, "READS_FROM")
    biglake = d.get("biglakeConfiguration") or {}
    out.add(gcs_ref(biglake.get("storageUri")), EdgeType.REFERENCES, "READS_FROM")
    for conn in (ext.get("connectionId"), biglake.get("connectionId")):
        out.add(_bq_connection_ref(conn), EdgeType.REFERENCES, "DEPENDS_ON")
    for key in ("snapshotDefinition", "cloneDefinition"):
        out.add(
            _table_reference(dig(d, key, "baseTableReference")),
            EdgeType.REFERENCES,
            "BACKUP_TO" if key == "snapshotDefinition" else "REPLICATES_TO",
            reverse=True,
        )
    out.metadata.update(
        table_type=d.get("type"),
        num_rows=_num(d.get("numRows")),
        num_bytes=_num(d.get("numBytes")),
        partitioned=bool(d.get("timePartitioning") or d.get("rangePartitioning")),
        require_partition_filter=d.get("requirePartitionFilter"),
        expiration_time=_num(d.get("expirationTime")),
    )


@_extractor("bigquery.googleapis.com/Routine")
def _bq_routine(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(parent_of(ctx.name, "routines"), EdgeType.CONTAINS, reverse=True)
    project = dig(d, "routineReference", "projectId") or ctx.project_id
    for ref in sql_table_refs(d.get("definitionBody"), project):
        out.add(ref, EdgeType.REFERENCES, "READS_FROM")
    out.add(
        _bq_connection_ref(dig(d, "remoteFunctionOptions", "connection")),
        EdgeType.REFERENCES,
        "DEPENDS_ON",
    )
    out.metadata.update(routine_type=d.get("routineType"), language=d.get("language"))


@_extractor("bigquery.googleapis.com/Model")
def _bq_model(ctx: GCPContext, out: Extracted) -> None:
    out.add(parent_of(ctx.name, "models"), EdgeType.CONTAINS, reverse=True)
    out.metadata["model_type"] = ctx.data.get("modelType")


@_extractor("bigquery.googleapis.com/RowAccessPolicy")
def _bq_row_access(ctx: GCPContext, out: Extracted) -> None:
    out.add(
        parent_of(ctx.name, "rowAccessPolicies"),
        EdgeType.GOVERNS,
        "COMPLIANCE_GOVERNS",
        description="row-level security",
    )
    out.metadata["filter_predicate"] = ctx.data.get("filterPredicate")


@_extractor("bigqueryconnection.googleapis.com/Connection")
def _bq_connection(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    sql = d.get("cloudSql") or {}
    parts = str(sql.get("instanceId") or "").split(":")
    if len(parts) == 3:
        out.add(
            f"//cloudsql.googleapis.com/projects/{parts[0]}/instances/{parts[2]}",
            EdgeType.REFERENCES,
            "READS_FROM",
            database=sql.get("database"),
        )
    out.add(
        full_name(dig(d, "cloudSpanner", "database"), "spanner"),
        EdgeType.REFERENCES,
        "READS_FROM",
    )
    role = dig(d, "aws", "accessRole", "iamRoleId")
    out.add(
        role,
        EdgeType.ASSUMES_ROLE,
        "CROSS_ACCOUNT_TRUST",
        description="BigQuery Omni assumes the AWS role",
    )
    for key in ("cloudSql", "cloudResource", "spark"):
        out.sa(dig(d, key, "serviceAccountId"), ctx, "connection identity")
    out.add(
        full_name(dig(d, "spark", "metastoreService"), "metastore"),
        EdgeType.REFERENCES,
        "DEPENDS_ON",
    )
    kind = next(
        (
            k
            for k in ("cloudSql", "aws", "azure", "cloudSpanner", "cloudResource", "spark")
            if d.get(k)
        ),
        None,
    )
    out.metadata.update(
        connection_type=kind,
        azure_tenant=dig(d, "azure", "customerTenantId"),
        aws_role=role,
    )


@_extractor("bigquerydatatransfer.googleapis.com/TransferConfig")
def _bq_transfer(ctx: GCPContext, out: Extracted) -> None:
    d = ctx.data
    out.add(
        bq_dataset_ref(ctx.project_id, d.get("destinationDatasetId")),
        EdgeType.REFERENCES,
        "WRITES_TO",
        description="transfer destination dataset",
    )
    params = d.get("params") or {}
    for key in ("data_path_template", "data_path"):
        value = params.get(key)
        if isinstance(value, str) and value.startswith("gs://"):
            out.add(gcs_ref(value.split("*", 1)[0]), EdgeType.REFERENCES, "READS_FROM")
        elif isinstance(value, str) and value.startswith("s3://"):
            out.add(f"arn:aws:s3:::{value[5:].split('/', 1)[0]}", EdgeType.REFERENCES, "READS_FROM")
    for ref in sql_table_refs(params.get("query"), ctx.project_id):
        out.add(ref, EdgeType.REFERENCES, "READS_FROM", description="scheduled query source")
    out.add(
        full_name(d.get("notificationPubsubTopic"), "pubsub"),
        EdgeType.INVOKES,
        "INVOKES",
        description="run notifications",
    )
    out.metadata.update(
        data_source=d.get("dataSourceId"),
        schedule=d.get("schedule"),
        disabled=d.get("disabled"),
    )
