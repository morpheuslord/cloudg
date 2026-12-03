"""Extractors for AI and ML services, AI Search and Purview.

- Azure OpenAI / AI Services accounts and deployments (``ML_MODEL``,
  protected by their content filter ``AI_GUARDRAIL``), Foundry projects,
  Azure ML online endpoints, deployments, compute and datastores,
  connections.
- AI Search shared private links and data-plane objects (data sources,
  indexers, indexes, skillsets), Purview.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _lower,
    _path,
    host_of,
    parent_resource_id,
)
from cloudg.inventory.azure_graph.registry import (
    _Draft,
    _set_exposure,
    extractor,
    relation_row,
)
from cloudg.schema.models import EdgeType
from cloudg.inventory.azure_graph.data_ml_refs import _ref, endpoint_refs

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder
# ── AI and ML ──


@extractor("microsoft.cognitiveservices/accounts")
def _x_cognitive_account(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    for endpoint in (_get(p, "endpoints") or {}).values():
        d.alias(host_of(endpoint))
    sub = _get(p, "customSubDomainName")
    d.md.update(
        {
            "ai_kind": d.row.get("kind"),
            "custom_subdomain": sub,
            "local_auth_disabled": _get(p, "disableLocalAuth"),
            "restrict_outbound": _get(p, "restrictOutboundNetworkAccess"),
            "allowed_fqdns": _list(_get(p, "allowedFqdnList")),
        }
    )
    for store in _list(_get(p, "userOwnedStorage")):
        d.add(
            rel(
                _get(store, "resourceId"),
                EdgeType.REFERENCES,
                "DEPENDS_ON",
                description="user-owned storage",
            )
        )


@extractor("microsoft.cognitiveservices/accounts/deployments")
def _x_ai_deployment(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    model = _get(p, "model") or {}
    account = parent_resource_id(d.id)
    rai = _get(p, "raiPolicyName")
    sku = d.row.get("sku") or {}
    d.md.update(
        {
            "model_name": _get(model, "name"),
            "model_version": _get(model, "version"),
            "model_format": _get(model, "format"),
            "content_filter": rai,
            "capacity": _get(sku, "capacity") if isinstance(sku, dict) else None,
            "deployment_type": _get(sku, "name") if isinstance(sku, dict) else None,
        }
    )
    if rai and account:
        d.add(
            rel(
                f"{account}/raiPolicies/{rai}",
                EdgeType.PROTECTS,
                reverse=True,
                description="content filter",
            )
        )


@extractor("microsoft.cognitiveservices/accounts/raipolicies")
def _x_rai_policy(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    filters = [
        {
            "name": _get(f, "name"),
            "source": _get(f, "source"),
            "blocking": _get(f, "blocking"),
            "enabled": _get(f, "enabled"),
            "threshold": _get(f, "severityThreshold") or _get(f, "allowedContentLevel"),
        }
        for f in _list(_get(p, "contentFilters"))
    ]
    d.md.update(
        {
            "mode": _get(p, "mode"),
            "base_policy": _get(p, "basePolicyName"),
            "content_filters": filters,
            "blocklists": [_get(x, "blocklistName") for x in _list(_get(p, "customBlocklists"))],
        }
    )


@extractor(
    "microsoft.cognitiveservices/accounts/projects", "microsoft.machinelearningservices/workspaces"
)
def _x_ai_project(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md["workspace_kind"] = d.row.get("kind")
    d.md["isolation_mode"] = _path(p, "managedNetwork", "isolationMode")
    d.add(rel(_get(p, "hubResourceId"), EdgeType.CONTAINS, reverse=True, description="AI hub"))


@extractor(
    "microsoft.machinelearningservices/workspaces/onlineendpoints",
    "microsoft.machinelearningservices/workspaces/serverlessendpoints",
)
def _x_ml_endpoint(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    for key in ("scoringUri", "swaggerUri", "inferenceEndpoint"):
        value = _get(p, key)
        d.alias(host_of(_get(value, "uri") if isinstance(value, dict) else value))
    d.md.update({"auth_mode": _get(p, "authMode"), "traffic": _get(p, "traffic")})
    if _lower(_get(p, "publicNetworkAccess") or "enabled") == "enabled":
        d.exposed = True


@extractor("microsoft.machinelearningservices/workspaces/onlineendpoints/deployments")
def _x_ml_deployment(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "model": _get(p, "model"),
            "instance_type": _get(p, "instanceType"),
            "egress_public": _get(p, "egressPublicNetworkAccess"),
        }
    )


@extractor("microsoft.machinelearningservices/workspaces/computes")
def _x_ml_compute(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    inner = _get(p, "properties") or {}
    d.md.update(
        {
            "compute_type": _get(p, "computeType"),
            "vm_size": _get(inner, "vmSize"),
            "node_public_ip": _get(inner, "enableNodePublicIp"),
        }
    )
    d.add(
        rel(
            _path(inner, "subnet", "id"),
            EdgeType.CONTAINS,
            "SUBNET_CONTAINS_INSTANCE",
            reverse=True,
        )
    )
    d.add(
        rel(_get(p, "resourceId"), EdgeType.REFERENCES, "RUNS_ON", description="attached compute")
    )
    d.exposed = bool(_get(inner, "enableNodePublicIp"))


@extractor("microsoft.machinelearningservices/workspaces/datastores")
def _x_ml_datastore(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    kind = _lower(_get(p, "datastoreType"))
    account = _lower(_get(p, "accountName"))
    suffix = {"azuredatalakegen2": "dfs", "azurefile": "file"}.get(kind, "blob")
    target = f"{account}.{suffix}.{_get(p, 'endpoint') or 'core.windows.net'}" if account else None
    if kind == "azuredatalakegen1":
        target = f"{_lower(_get(p, 'storeName'))}.azuredatalakestore.net"
    d.md.update(
        {
            "datastore_type": _get(p, "datastoreType"),
            "container": _get(p, "containerName") or _get(p, "filesystem"),
            "credential_type": _path(p, "credentials", "credentialsType"),
        }
    )
    d.add(rel(target, EdgeType.REFERENCES, "READS_FROM", description="datastore"))
    ws = parent_resource_id(d.id)
    if ws and target:
        b.defer(
            ws, rel(target, EdgeType.REFERENCES, "READS_FROM", description=f"datastore {d.name}")
        )
    d.props = {k: v for k, v in p.items() if _lower(k) != "credentials"}


@extractor(
    "microsoft.machinelearningservices/workspaces/connections",
    "microsoft.cognitiveservices/accounts/connections",
    "microsoft.cognitiveservices/accounts/projects/connections",
)
def _x_ai_connection(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    target = _get(p, "target")
    d.md.update(
        {"category": _get(p, "category"), "auth_type": _get(p, "authType"), "target": target}
    )
    d.add(
        rel(
            host_of(target) if isinstance(target, str) and "://" in target else target,
            EdgeType.REFERENCES,
            "DEPENDS_ON",
            description=f"{_get(p, 'category')} connection",
        )
    )
    d.add(rel(_path(p, "metadata", "ResourceId"), EdgeType.REFERENCES, "DEPENDS_ON"))
    d.props = {k: v for k, v in p.items() if _lower(k) not in ("credentials",)}


@relation_row("microsoft.search/searchservices/sharedprivatelinkresources")
def _search_shared_link(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    b.defer(
        parent_resource_id(row.get("id")),
        rel(
            _get(p, "privateLinkResourceId"),
            EdgeType.REFERENCES,
            "DEPENDS_ON",
            description="shared private link",
            status=_get(p, "status"),
        ),
    )


@extractor("microsoft.search/searchservices")
def _x_search_service(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.alias(f"{d.name.lower()}.search.windows.net")
    d.md.update(
        {
            "local_auth_disabled": _get(p, "disableLocalAuth"),
            "auth_options": list((_get(p, "authOptions") or {}).keys()),
            "semantic_search": _get(p, "semanticSearch"),
        }
    )


@extractor("microsoft.search/searchservices/datasources")
def _x_search_datasource(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    kind = _get(p, "type")
    refs = endpoint_refs(_get(p, "credentials") or {}, str(kind or ""))
    d.md.update(
        {"datasource_type": kind, "container": _path(p, "container", "name"), "endpoints": refs}
    )
    for ref in refs:
        d.add(rel(ref, EdgeType.REFERENCES, "READS_FROM", description=f"{kind} data source"))
    d.props = {k: v for k, v in p.items() if _lower(k) != "credentials"}


@extractor("microsoft.search/searchservices/indexers")
def _x_search_indexer(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    svc = parent_resource_id(d.id)
    d.md["schedule"] = _path(p, "schedule", "interval")
    d.add(
        rel(_ref(svc, "datasources", _get(p, "dataSourceName")), EdgeType.REFERENCES, "READS_FROM")
    )
    d.add(rel(_ref(svc, "indexes", _get(p, "targetIndexName")), EdgeType.REFERENCES, "WRITES_TO"))
    d.add(rel(_ref(svc, "skillsets", _get(p, "skillsetName")), EdgeType.REFERENCES, "DEPENDS_ON"))


@extractor("microsoft.search/searchservices/indexes")
def _x_search_index(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    vectorizers = _list(_path(p, "vectorSearch", "vectorizers"))
    d.md.update(
        {
            "field_count": len(_list(_get(p, "fields"))),
            "vector_search": bool(_get(p, "vectorSearch")),
        }
    )
    for v in vectorizers:
        uri = _path(v, "azureOpenAIParameters", "resourceUri") or _path(
            v, "customWebApiParameters", "uri"
        )
        d.add(rel(host_of(uri), EdgeType.INVOKES, "INVOKES", description="vectorizer"))
    d.props = {k: v for k, v in p.items() if _lower(k) not in ("fields",)}


@extractor("microsoft.search/searchservices/skillsets")
def _x_search_skillset(d: _Draft, b: "AzureAssetBuilder") -> None:
    skills = _list(_get(d.props, "skills"))
    d.md["skills"] = [_get(s, "@odata.type") for s in skills]
    for s in skills:
        uri = _get(s, "uri") or _get(s, "resourceUri")
        d.add(
            rel(host_of(uri), EdgeType.INVOKES, "INVOKES", description=str(_get(s, "@odata.type")))
        )
    d.props = {k: v for k, v in d.props.items() if _lower(k) not in ("cognitiveservices",)}


@extractor("microsoft.purview/accounts")
def _x_purview(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    for endpoint in (_get(p, "endpoints") or {}).values():
        d.alias(host_of(endpoint))
    for key, target in (_get(p, "managedResources") or {}).items():
        d.add(rel(target, EdgeType.MANAGES, "OWNED_BY", description=f"managed {key}"))
    _set_exposure(d)


__all__: list[str] = []
