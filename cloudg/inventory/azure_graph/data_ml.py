"""Extractors for data platforms: pipelines, warehouses and analytics clusters.

- Data Factory and Synapse: linked services (``DEPENDS_ON`` the stores
  their endpoints name, and their integration runtime), datasets,
  pipelines (``READS_FROM`` / ``WRITES_TO`` datasets, ``INVOKES`` linked
  compute, other pipelines and HTTP hosts), triggers (``SCHEDULED_BY`` /
  ``TRIGGERED_BY``), integration runtimes, Git configuration.
- Synapse SQL and Spark pools, Data Explorer (Kusto) clusters, databases,
  data connections (``READS_FROM``) and principal assignments, HDInsight.

Databases and storage (``data_ml_stores``) and AI and ML (``data_ml_ai``)
live in their own modules, imported at the end of this one so they
register too.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Iterable

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _lower,
    _path,
    host_of,
    parent_resource_id,
    principal_ref,
)
from cloudg.inventory.azure_graph.registry import (
    _Draft,
    _keyvault_key_ref,
    _set_exposure,
    extractor,
    relation_row,
)
from cloudg.schema.models import EdgeType
from cloudg.inventory.azure_graph.data_ml_refs import _ref, endpoint_refs

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder


def _factory_of(child_id: str) -> str | None:
    """Data Factory / Synapse workspace of a pipeline, dataset, ... ID."""
    return parent_resource_id(child_id)


# ── Data Factory / Synapse ──

_ADF = "microsoft.datafactory/factories"
_SYN = "microsoft.synapse/workspaces"


@extractor(f"{_ADF}/linkedservices", f"{_SYN}/linkedservices")
def _x_linked_service(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    owner = _factory_of(d.id)
    kind = _get(p, "type")
    tp = _get(p, "typeProperties") or {}
    refs = endpoint_refs(tp, str(kind or ""))
    d.md.update({"linked_service_type": kind, "endpoints": refs})
    for ref in refs:
        d.add(rel(ref, EdgeType.REFERENCES, "DEPENDS_ON", description=f"{kind} endpoint"))
    d.add(
        rel(
            _ref(owner, "integrationruntimes", _get(p, "connectVia")),
            EdgeType.REFERENCES,
            "RUNS_ON",
            description="integration runtime",
        )
    )
    for store in _key_vault_stores(tp):
        d.add(rel(_ref(owner, "linkedservices", store), EdgeType.REFERENCES, "READS_FROM"))
    d.props = {k: v for k, v in p.items() if _lower(k) != "typeproperties"}


def _key_vault_stores(value: Any, depth: int = 0) -> Iterable[Any]:
    if depth > 8:
        return
    if isinstance(value, dict):
        if _lower(_get(value, "type")) == "azurekeyvaultsecret":
            yield _get(value, "store")
        for v in value.values():
            yield from _key_vault_stores(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            yield from _key_vault_stores(v, depth + 1)


@extractor(f"{_ADF}/datasets", f"{_SYN}/datasets")
def _x_dataset(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    owner = _factory_of(d.id)
    location = _path(p, "typeProperties", "location") or {}
    d.md.update(
        {
            "dataset_type": _get(p, "type"),
            "container": _get(location, "container") or _get(location, "fileSystem"),
            "folder": _get(location, "folderPath"),
            "table": _path(p, "typeProperties", "tableName") or _path(p, "typeProperties", "table"),
        }
    )
    d.add(
        rel(
            _ref(owner, "linkedservices", _get(p, "linkedServiceName")),
            EdgeType.REFERENCES,
            "DEPENDS_ON",
        )
    )


def _activities(acts: Any) -> Iterable[dict[str, Any]]:
    stack = list(_list(acts))
    while stack:
        act = stack.pop()
        if not isinstance(act, dict):
            continue
        yield act
        tp = _get(act, "typeProperties") or {}
        for key in ("activities", "ifTrueActivities", "ifFalseActivities", "defaultActivities"):
            stack.extend(_list(_get(tp, key)))
        for case in _list(_get(tp, "cases")):
            stack.extend(_list(_get(case, "activities")))


def _activity_relations(d: _Draft, owner: str | None, act: dict[str, Any]) -> None:
    kind = _lower(_get(act, "type"))
    tp = _get(act, "typeProperties") or {}
    name = _get(act, "name")
    for ds in _list(_get(act, "inputs")):
        d.add(
            rel(
                _ref(owner, "datasets", ds),
                EdgeType.REFERENCES,
                "READS_FROM",
                description=f"{name} input",
            )
        )
    for ds in _list(_get(act, "outputs")):
        d.add(
            rel(
                _ref(owner, "datasets", ds),
                EdgeType.REFERENCES,
                "WRITES_TO",
                description=f"{name} output",
            )
        )
    d.add(rel(_ref(owner, "datasets", _get(tp, "dataset")), EdgeType.REFERENCES, "READS_FROM"))
    d.add(
        rel(
            _ref(owner, "linkedservices", _get(act, "linkedServiceName")),
            EdgeType.INVOKES,
            "INVOKES",
            description=f"{kind} activity",
        )
    )
    d.add(
        rel(
            _ref(owner, "pipelines", _get(tp, "pipeline")),
            EdgeType.INVOKES,
            "INVOKES",
            description="execute pipeline",
        )
    )
    url = _get(tp, "url")
    if kind in ("webactivity", "webhook") and isinstance(url, str) and "@" not in url:
        d.add(rel(host_of(url), EdgeType.INVOKES, "INVOKES", description=f"{name} call"))


@extractor(f"{_ADF}/pipelines", f"{_SYN}/pipelines")
def _x_pipeline(d: _Draft, b: "AzureAssetBuilder") -> None:
    owner = _factory_of(d.id)
    kinds = []
    for act in _activities(_get(d.props, "activities")):
        kinds.append(_get(act, "type"))
        _activity_relations(d, owner, act)
    d.md["activity_types"] = sorted({k for k in kinds if k})
    d.md["activity_count"] = len(kinds)
    d.props = {k: v for k, v in d.props.items() if _lower(k) != "activities"}


@extractor(f"{_ADF}/triggers", f"{_SYN}/triggers")
def _x_pipeline_trigger(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    owner = _factory_of(d.id)
    kind = _lower(_get(p, "type"))
    tp = _get(p, "typeProperties") or {}
    targets = [_get(x, "pipelineReference") for x in _list(_get(p, "pipelines"))]
    targets.append(_get(p, "pipeline") and _get(_get(p, "pipeline"), "pipelineReference"))
    scope = _get(tp, "scope")
    d.md.update(
        {
            "trigger_type": _get(p, "type"),
            "runtime_state": _get(p, "runtimeState"),
            "recurrence": _get(tp, "recurrence"),
            "event_scope": scope,
            "events": _list(_get(tp, "events")),
        }
    )
    for target in targets:
        pipeline = _ref(owner, "pipelines", target)
        if kind in ("scheduletrigger", "tumblingwindowtrigger"):
            d.add(rel(pipeline, EdgeType.MANAGES, "SCHEDULED_BY", description=_get(p, "type")))
        else:
            d.add(rel(pipeline, EdgeType.INVOKES, "INVOKES", description=_get(p, "type")))
            if pipeline and isinstance(scope, str):
                b.defer(
                    pipeline,
                    rel(
                        scope,
                        EdgeType.INVOKES,
                        "TRIGGERED_BY",
                        reverse=True,
                        description="event trigger",
                    ),
                )


@extractor(f"{_ADF}/integrationruntimes", f"{_SYN}/integrationruntimes")
def _x_integration_runtime(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    tp = _get(p, "typeProperties") or {}
    subnet = _path(tp, "computeProperties", "vNetProperties", "subnetId") or _path(
        tp, "ssisProperties", "vNetProperties", "subnetId"
    )
    d.md.update(
        {
            "runtime_type": _get(p, "type"),
            "managed_vnet": _path(p, "managedVirtualNetwork", "referenceName"),
            "self_hosted": _lower(_get(p, "type")) == "selfhosted",
            "location": _path(tp, "computeProperties", "location"),
        }
    )
    d.add(rel(subnet, EdgeType.CONTAINS, "SUBNET_CONTAINS_INSTANCE", reverse=True))


@extractor(_ADF)
def _x_factory_git(d: _Draft, b: "AzureAssetBuilder") -> None:
    from cloudg.inventory.azure_graph.integration import repository_ref

    repo = _get(d.props, "repoConfiguration") or {}
    kind = _lower(_get(repo, "type"))
    account, name = _get(repo, "accountName"), _get(repo, "repositoryName")
    url = None
    if account and name and "github" in kind:
        url = f"https://{_get(repo, 'hostName') or 'github.com'}/{account}/{name}".replace(
            "https://https://", "https://"
        )
    elif account and name:
        url = f"https://dev.azure.com/{account}/{_get(repo, 'projectName')}/_git/{name}"
    d.md["git_repository"] = url
    d.add(rel(repository_ref(b, url), EdgeType.REFERENCES, "READS_FROM", description="factory Git"))
    d.add(
        rel(
            _path(d.props, "purviewConfiguration", "purviewResourceId"),
            EdgeType.REFERENCES,
            "DEPENDS_ON",
        )
    )


@extractor(_SYN)
def _x_synapse_workspace(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    lake = _get(p, "defaultDataLakeStorage") or {}
    d.add(
        rel(
            host_of(_get(lake, "accountUrl")),
            EdgeType.REFERENCES,
            "READS_FROM",
            description="default data lake",
        )
    )
    d.add(
        rel(
            _get(lake, "resourceId"),
            EdgeType.REFERENCES,
            "READS_FROM",
            description="default data lake",
        )
    )
    for endpoint in (_get(p, "connectivityEndpoints") or {}).values():
        d.alias(host_of(endpoint))
    d.md["managed_vnet"] = _get(p, "managedVirtualNetwork")
    d.md["sql_admin"] = _get(p, "sqlAdministratorLogin")
    d.add(
        rel(
            _path(p, "virtualNetworkProfile", "computeSubnetId"),
            EdgeType.CONTAINS,
            "SUBNET_CONTAINS_INSTANCE",
            reverse=True,
        )
    )
    _keyvault_key_ref(d, _path(p, "encryption", "cmk", "key", "keyVaultUrl"))


@extractor(f"{_SYN}/sqlpools", f"{_SYN}/bigdatapools")
def _x_synapse_pool(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "status": _get(p, "status"),
            "node_size": _get(p, "nodeSize"),
            "spark_version": _get(p, "sparkVersion"),
        }
    )


# ── Data Explorer, HDInsight ──


@extractor("microsoft.kusto/clusters")
def _x_kusto(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    for key in ("uri", "dataIngestionUri"):
        d.alias(host_of(_get(p, key)))
    d.add(
        rel(
            _path(p, "virtualNetworkConfiguration", "subnetId"),
            EdgeType.CONTAINS,
            "SUBNET_CONTAINS_INSTANCE",
            reverse=True,
        )
    )
    _keyvault_key_ref(d, _path(p, "keyVaultProperties", "keyVaultUri"))
    tenants = [_get(t, "value") for t in _list(_get(p, "trustedExternalTenants"))]
    d.md.update(
        {
            "trusted_external_tenants": tenants,
            "any_tenant_trusted": "*" in tenants,
            "restrict_outbound": _get(p, "restrictOutboundNetworkAccess"),
            "allowed_fqdns": _list(_get(p, "allowedFqdnList")),
        }
    )
    _set_exposure(d)


@relation_row("microsoft.kusto/clusters/databases/dataconnections")
def _kusto_data_connection(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    db = parent_resource_id(row.get("id"))
    for key in (
        "eventHubResourceId",
        "iotHubResourceId",
        "storageAccountResourceId",
        "cosmosDbAccountResourceId",
        "eventGridResourceId",
    ):
        b.defer(
            db,
            rel(
                _get(p, key),
                EdgeType.REFERENCES,
                "READS_FROM",
                description=f"{row.get('kind')} data connection",
            ),
        )


@relation_row(
    "microsoft.kusto/clusters/principalassignments",
    "microsoft.kusto/clusters/databases/principalassignments",
)
def _kusto_principal(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    pid = _get(p, "principalId")
    if not pid:
        return
    b.note_principal(pid, _get(p, "principalType"))
    role = _get(p, "role")
    b.defer(
        parent_resource_id(row.get("id")),
        rel(
            principal_ref(pid),
            EdgeType.GRANTS_ACCESS,
            "POLICY_ALLOWS_ACTION",
            reverse=True,
            description=f"Data Explorer {role}",
            role=role,
            privileged="admin" in _lower(role) or None,
            tenant_id=_get(p, "tenantId"),
        ),
    )


@extractor("microsoft.hdinsight/clusters")
def _x_hdinsight(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    for role in _list(_path(p, "computeProfile", "roles")):
        subnet = _path(role, "virtualNetworkProfile", "subnet")
        d.add(rel(subnet, EdgeType.CONTAINS, "SUBNET_CONTAINS_INSTANCE", reverse=True))
    for acct in _list(_path(p, "storageProfile", "storageaccounts")):
        d.add(
            rel(
                _get(acct, "resourceId") or str(_get(acct, "name") or "").lower() or None,
                EdgeType.REFERENCES,
                "READS_FROM",
                description="cluster storage",
            )
        )
        d.add(rel(_get(acct, "msiResourceId"), EdgeType.ASSUMES_ROLE, "RUNS_ON"))
    _keyvault_key_ref(d, _path(p, "diskEncryptionProperties", "vaultUri"))
    endpoints = [_get(e, "location") for e in _list(_get(p, "connectivityEndpoints"))]
    for host in endpoints:
        d.alias(str(host).lower() if host else None)
    d.md.update(
        {
            "cluster_kind": _path(p, "clusterDefinition", "kind"),
            "cluster_version": _get(p, "clusterVersion"),
            "esp_domain": _path(p, "securityProfile", "domain"),
            "public_network": _path(p, "networkProperties", "publicNetworkAccess"),
        }
    )
    if _lower(_path(p, "networkProperties", "resourceProviderConnection")) != "outbound":
        d.exposed = any(str(h or "").endswith(".azurehdinsight.net") for h in endpoints)
    d.add(rel(_path(p, "securityProfile", "aaddsResourceId"), EdgeType.REFERENCES, "DEPENDS_ON"))


__all__ = ["endpoint_refs"]

# Split-out service areas register their extractors on import.
from cloudg.inventory.azure_graph import data_ml_stores, data_ml_ai  # noqa: E402,F401
