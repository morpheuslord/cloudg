"""Extractors for monitoring, diagnostics and container operations.

- Metric, log-search, activity-log and smart-detector alerts
  (``MONITORS / MONITORED_BY`` their scopes, ``INVOKES`` action groups);
  action groups (``INVOKES`` webhooks, functions, Logic Apps, runbooks,
  Event Hubs; e-mail addresses and phone numbers are dropped).
- Diagnostic settings (the resource and the setting ``LOGS_TO`` the
  workspace / storage, ``STREAMS_TO`` Event Hubs), subscription activity
  log export, data collection rules and associations, maintenance
  configurations and their assignments (``SCHEDULED_BY``).
- Containers: ACR replications (``REPLICATES_TO``), webhooks (``INVOKES``),
  tasks (``READS_FROM`` source repos, ``WRITES_TO`` the registry, timer
  ``SCHEDULED_BY``), scope maps and tokens (``GRANTS_ACCESS``); AKS Entra
  admin groups, OIDC issuer, trusted access, cluster extensions and Flux
  configurations (``READS_FROM`` Git).

The other operations areas live in their own modules, imported at the end
of this one so they register too: Automation and Arc (``ops_automation``),
backup and disaster recovery (``ops_backup``), identity depth, compute and
Deployment Environments (``ops_platform``).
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
    principal_ref,
    subscription_ref,
)
from cloudg.inventory.azure_graph.registry import _Draft, extractor, relation_row
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

_MODEL_LOG_CATEGORIES = {"requestresponse", "audit", "trace", "allmetrics"}


def _owner_of(extension_id: Any) -> str | None:
    rid = str(extension_id or "")
    cut = rid.lower().rfind("/providers/")
    return rid[:cut] if cut > 0 else None


# ── alerts and action groups ──


def _alert_common(d: _Draft, scopes: list[Any], groups: list[Any], description: str) -> None:
    for scope in scopes:
        d.add(rel(scope, EdgeType.MONITORS, "MONITORED_BY", description=description))
    for group in groups:
        d.add(rel(group, EdgeType.INVOKES, "INVOKES", description="action group"))
    d.md["enabled"] = _get(d.props, "enabled")
    d.md["severity"] = _get(d.props, "severity")
    d.md["scopes"] = scopes[:50]


@extractor("microsoft.insights/metricalerts")
def _x_metric_alert(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    groups = [_get(a, "actionGroupId") for a in _list(_get(p, "actions"))]
    d.md["criteria"] = [_get(c, "metricName") for c in _list(_path(p, "criteria", "allOf"))]
    _alert_common(d, _list(_get(p, "scopes")), groups, "metric alert")


@extractor("microsoft.insights/scheduledqueryrules")
def _x_log_alert(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    actions = _get(p, "actions") or {}
    groups = _list(_get(actions, "actionGroups")) if isinstance(actions, dict) else []
    groups += [_get(a, "actionGroupId") for a in _list(actions) if isinstance(a, dict)]
    _alert_common(d, _list(_get(p, "scopes")), groups, "log search alert")


@extractor("microsoft.insights/activitylogalerts")
def _x_activity_alert(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    groups = [_get(a, "actionGroupId") for a in _list(_path(p, "actions", "actionGroups"))]
    d.md["conditions"] = [
        f"{_get(c, 'field')}={_get(c, 'equals')}" for c in _list(_path(p, "condition", "allOf"))
    ][:20]
    _alert_common(d, _list(_get(p, "scopes")), groups, "activity log alert")


@extractor("microsoft.alertsmanagement/smartdetectoralertrules")
def _x_smart_alert(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    groups = _list(_path(p, "actionGroups", "groupIds"))
    _alert_common(d, _list(_get(p, "scope")), groups, "smart detector")


_RECEIVERS = (
    ("webhookReceivers", "serviceUri", True),
    ("azureFunctionReceivers", "functionAppResourceId", False),
    ("logicAppReceivers", "resourceId", False),
    ("automationRunbookReceivers", "automationAccountId", False),
    ("armRoleReceivers", None, False),
)


@extractor("microsoft.insights/actiongroups")
def _x_action_group(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    counts: dict[str, int] = {}
    for key, field, is_url in _RECEIVERS:
        receivers = _list(_get(p, key))
        counts[key] = len(receivers)
        if not field:
            continue
        for r in receivers:
            target = _get(r, field)
            d.add(
                rel(
                    host_of(target) if is_url else target,
                    EdgeType.INVOKES,
                    "INVOKES",
                    description=key.removesuffix("Receivers"),
                )
            )
    for r in _list(_get(p, "eventHubReceivers")):
        ns, hub = _lower(_get(r, "eventHubNameSpace")), _lower(_get(r, "eventHubName"))
        d.add(
            rel(
                f"{ns}.servicebus.windows.net/{hub}" if ns and hub else None,
                EdgeType.INVOKES,
                "STREAMS_TO",
                description="Event Hubs receiver",
            )
        )
    for key in ("emailReceivers", "smsReceivers", "voiceReceivers", "azureAppPushReceivers"):
        counts[key] = len(_list(_get(p, key)))
    d.md["receiver_counts"] = {k: v for k, v in counts.items() if v}
    d.md["enabled"] = _get(p, "enabled")
    # contact details are personal data, not inventory
    d.props = {
        k: v
        for k, v in p.items()
        if _lower(k)
        not in ("emailreceivers", "smsreceivers", "voicereceivers", "azureapppushreceivers")
    }


# ── diagnostic settings, data collection ──


@extractor("microsoft.insights/diagnosticsettings")
def _x_diagnostic_setting(d: _Draft, b: "AzureAssetBuilder") -> None:
    from cloudg.inventory.azure_graph.integration import _set_md_later

    p = d.props
    source = _owner_of(d.id)
    categories = [
        str(_get(x, "category") or _get(x, "categoryGroup") or "")
        for x in _list(_get(p, "logs"))
        if _get(x, "enabled")
    ]
    d.md.update(
        {
            "source_resource": source,
            "log_categories": categories,
            "metrics": any(_get(m, "enabled") for m in _list(_get(p, "metrics"))),
        }
    )
    targets = [
        (_get(p, "workspaceId"), "LOGS_TO", EdgeType.LOGS_TO),
        (_get(p, "storageAccountId"), "LOGS_TO", EdgeType.LOGS_TO),
        (_get(p, "marketplacePartnerId"), "LOGS_TO", EdgeType.LOGS_TO),
    ]
    rule = _get(p, "eventHubAuthorizationRuleId")
    hub_ns = None
    if isinstance(rule, str) and rule:
        cut = rule.lower().find("/authorizationrules/")
        hub_ns = rule[:cut] if cut > 0 else rule
    hub = _get(p, "eventHubName")
    hub_target = f"{hub_ns}/eventhubs/{hub}" if hub_ns and hub else hub_ns
    targets.append((hub_target, "STREAMS_TO", EdgeType.LOGS_TO))
    for target, relationship, edge in targets:
        if not target:
            continue
        d.add(rel(target, edge, relationship, description="diagnostic setting"))
        if source:
            b.defer(
                source, rel(target, edge, relationship, description=f"diagnostic setting {d.name}")
            )
    if source and "/microsoft.cognitiveservices/accounts/" in source.lower():
        logged = {c.lower() for c in categories} & _MODEL_LOG_CATEGORIES
        _set_md_later(b, source, {"model_request_logging": bool(logged) or None})
    if source:
        _set_md_later(b, source, {"diagnostic_settings": True})


@extractor("microsoft.insights/datacollectionrules")
def _x_dcr(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    dest = _get(p, "destinations") or {}
    for ws in _list(_get(dest, "logAnalytics")):
        d.add(rel(_get(ws, "workspaceResourceId"), EdgeType.LOGS_TO, "LOGS_TO"))
    for acct in _list(_get(dest, "storageBlobsDirect")) + _list(_get(dest, "storageAccounts")):
        d.add(rel(_get(acct, "storageAccountResourceId"), EdgeType.LOGS_TO, "LOGS_TO"))
    for hub in _list(_get(dest, "eventHubsDirect")) + _list(_get(dest, "eventHubs")):
        d.add(rel(_get(hub, "eventHubResourceId"), EdgeType.LOGS_TO, "STREAMS_TO"))
    for mon in _list(_get(dest, "monitoringAccounts")):
        d.add(rel(_get(mon, "accountResourceId"), EdgeType.LOGS_TO, "LOGS_TO"))
    d.add(rel(_get(p, "dataCollectionEndpointId"), EdgeType.REFERENCES, "DEPENDS_ON"))
    d.md["streams"] = sorted(
        {s for f in _list(_get(p, "dataFlows")) for s in _list(_get(f, "streams"))}
    )


@relation_row("microsoft.insights/datacollectionruleassociations")
def _dcr_association(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    resource = _owner_of(row.get("id"))
    rule = _get(p, "dataCollectionRuleId")
    if not resource:
        return
    b.defer(resource, rel(rule, EdgeType.LOGS_TO, "LOGS_TO", description="data collection rule"))
    b.defer(resource, rel(_get(p, "dataCollectionEndpointId"), EdgeType.REFERENCES, "DEPENDS_ON"))
    b.defer(rule, rel(resource, EdgeType.MONITORS, "MONITORED_BY", description="collects from"))


@extractor("microsoft.maintenance/maintenanceconfigurations")
def _x_maintenance_config(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    window = _get(p, "maintenanceWindow") or {}
    d.md.update(
        {
            "maintenance_scope": _get(p, "maintenanceScope"),
            "recur_every": _get(window, "recurEvery"),
            "start": _get(window, "startDateTime"),
            "duration": _get(window, "duration"),
        }
    )


@relation_row("microsoft.maintenance/configurationassignments")
def _maintenance_assignment(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    config = _get(p, "maintenanceConfigurationId")
    target = _get(p, "resourceId") or _owner_of(row.get("id"))
    b.defer(
        config, rel(target, EdgeType.MANAGES, "SCHEDULED_BY", description="maintenance assignment")
    )


# ── containers ──


@extractor("microsoft.containerregistry/registries/replications")
def _x_acr_replication(d: _Draft, b: "AzureAssetBuilder") -> None:
    registry = parent_resource_id(d.id)
    d.md["zone_redundancy"] = _get(d.props, "zoneRedundancy")
    d.md["region_endpoint_enabled"] = _get(d.props, "regionEndpointEnabled")
    if registry:
        b.defer(
            registry,
            rel(
                d.id,
                EdgeType.REFERENCES,
                "REPLICATES_TO",
                description="geo-replication",
                location=d.region,
            ),
        )


@extractor("microsoft.containerregistry/registries/webhooks")
def _x_acr_webhook(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "actions": _list(_get(p, "actions")),
            "scope": _get(p, "scope"),
            "status": _get(p, "status"),
        }
    )
    uri = _get(p, "serviceUri")
    d.add(rel(host_of(uri), EdgeType.INVOKES, "INVOKES", description="registry webhook"))
    d.props = {k: v for k, v in p.items() if _lower(k) not in ("serviceuri", "customheaders")}


@extractor("microsoft.containerregistry/registries/tasks")
def _x_acr_task(d: _Draft, b: "AzureAssetBuilder") -> None:
    from cloudg.inventory.azure_graph.integration import repository_ref

    p = d.props
    registry = parent_resource_id(d.id)
    step = _get(p, "step") or {}
    trigger = _get(p, "trigger") or {}
    repos = [_get(step, "contextPath")] + [
        _path(t, "sourceRepository", "repositoryUrl")
        for t in _list(_get(trigger, "sourceTriggers"))
    ]
    for url in dict.fromkeys(r for r in repos if isinstance(r, str) and "://" in r):
        d.add(
            rel(
                repository_ref(b, url), EdgeType.REFERENCES, "READS_FROM", description="task source"
            )
        )
    d.add(rel(registry, EdgeType.REFERENCES, "WRITES_TO", description="pushes images"))
    timers = [_get(t, "schedule") for t in _list(_get(trigger, "timerTriggers"))]
    d.md.update(
        {
            "status": _get(p, "status"),
            "timer_schedules": timers,
            "base_image_trigger": bool(_get(trigger, "baseImageTrigger")),
            "agent_pool": _get(p, "agentPoolName"),
        }
    )
    if timers and registry:
        d.md["scheduled"] = True


@extractor("microsoft.containerregistry/registries/scopemaps")
def _x_acr_scope_map(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.md["actions"] = _list(_get(d.props, "actions"))[:200]


@extractor("microsoft.containerregistry/registries/tokens")
def _x_acr_token(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    registry = parent_resource_id(d.id)
    d.md["status"] = _get(p, "status")
    d.add(rel(_get(p, "scopeMapId"), EdgeType.REFERENCES, "DEPENDS_ON", description="scope map"))
    d.add(
        rel(
            registry,
            EdgeType.GRANTS_ACCESS,
            "POLICY_ALLOWS_ACTION",
            description="repository-scoped token",
        )
    )
    d.props = {k: v for k, v in p.items() if _lower(k) != "credentials"}


@extractor("microsoft.containerservice/managedclusters")
def _x_aks_access(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    issuer = _path(p, "oidcIssuerProfile", "issuerURL")
    if isinstance(issuer, str) and issuer:
        d.alias(issuer.rstrip("/"), issuer.rstrip("/") + "/")
    d.md.update(
        {
            "oidc_issuer": issuer,
            "workload_identity": _path(p, "securityProfile", "workloadIdentity", "enabled"),
            "entra_integration": bool(_get(p, "aadProfile")),
            "image_cleaner": _path(p, "securityProfile", "imageCleaner", "enabled"),
            "defender_enabled": _path(
                p, "securityProfile", "defender", "securityMonitoring", "enabled"
            ),
            "sku_tier": _get(d.row.get("sku") or {}, "tier"),
        }
    )
    for group in _list(_path(p, "aadProfile", "adminGroupObjectIDs")):
        b.note_principal(group, "Group")
        d.add(
            rel(
                principal_ref(group),
                EdgeType.GRANTS_ACCESS,
                "POLICY_ALLOWS_ACTION",
                reverse=True,
                description="AKS cluster admin group",
                role="cluster-admin",
                privileged=True,
            )
        )


@relation_row("microsoft.containerservice/managedclusters/trustedaccessrolebindings")
def _aks_trusted_access(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    b.defer(
        parent_resource_id(row.get("id")),
        rel(
            _get(p, "sourceResourceId"),
            EdgeType.GRANTS_ACCESS,
            "POLICY_ALLOWS_ACTION",
            reverse=True,
            description="trusted access",
            roles=_list(_get(p, "roles")),
        ),
    )


@extractor("microsoft.kubernetesconfiguration/extensions")
def _x_cluster_extension(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "extension_type": _get(p, "extensionType"),
            "version": _get(p, "version") or _get(p, "currentVersion"),
            "release_train": _get(p, "releaseTrain"),
            "state": _get(p, "provisioningState"),
            "cluster_id": _owner_of(d.id),
        }
    )


@extractor(
    "microsoft.kubernetesconfiguration/fluxconfigurations",
    "microsoft.kubernetesconfiguration/sourcecontrolconfigurations",
)
def _x_flux(d: _Draft, b: "AzureAssetBuilder") -> None:
    from cloudg.inventory.azure_graph.integration import repository_ref

    p = d.props
    cluster = _owner_of(d.id)
    git = _get(p, "gitRepository") or {}
    url = (
        _get(git, "url")
        or _get(p, "repositoryUrl")
        or _path(p, "bucket", "url")
        or _path(p, "ociRepository", "url")
    )
    d.md.update(
        {
            "source_kind": _get(p, "sourceKind"),
            "repository_url": url,
            "branch": _path(git, "repositoryRef", "branch"),
            "kustomizations": sorted((_get(p, "kustomizations") or {}).keys()),
            "compliance_state": _get(p, "complianceState"),
        }
    )
    d.add(
        rel(repository_ref(b, url), EdgeType.REFERENCES, "READS_FROM", description="GitOps source")
    )
    d.add(rel(cluster, EdgeType.MANAGES, "OWNED_BY", description="GitOps deploys to"))
    d.props = {k: v for k, v in p.items() if _lower(k) not in ("configurationprotectedsettings",)}


# ── subscription-level activity log export ──


@extractor("microsoft.insights/diagnosticsettings")
def _x_activity_log(d: _Draft, b: "AzureAssetBuilder") -> None:
    owner = _owner_of(d.id)
    if owner and owner.rstrip("/").count("/") == 2 and owner.lower().startswith("/subscriptions/"):
        d.md["activity_log_export"] = True
        d.add(
            rel(
                subscription_ref(owner.rsplit("/", 1)[-1]),
                EdgeType.MONITORS,
                "MONITORED_BY",
                description="activity log export",
            )
        )


__all__: list[str] = []

# Split-out service areas register their extractors on import.
from cloudg.inventory.azure_graph import (  # noqa: E402,F401
    ops_automation,
    ops_backup,
    ops_platform,
)
