"""Extractors for Azure Automation, Arc machines and App Configuration.

- Automation runbooks, schedules, job schedules (``SCHEDULED_BY``), hybrid
  worker groups and workers, update deployments, webhooks and account CMK.
- Arc machines and VM / Arc extensions (``LOGS_TO`` their workspace).
- App Configuration replicas (``REPLICATES_TO`` from the store).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    LOG_ANALYTICS_PREFIX,
    _get,
    _list,
    _path,
    host_of,
    parent_resource_id,
)
from cloudg.inventory.azure_graph.registry import _Draft, _keyvault_key_ref, extractor, relation_row
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

# ── Automation ──


def _account_of(child_id: str | None) -> str | None:
    return parent_resource_id(child_id)


@extractor("microsoft.automation/automationaccounts/runbooks")
def _x_runbook(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "runbook_type": _get(p, "runbookType"),
            "state": _get(p, "state"),
            "log_verbose": _get(p, "logVerbose"),
        }
    )


@extractor("microsoft.automation/automationaccounts/schedules")
def _x_automation_schedule(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "frequency": _get(p, "frequency"),
            "interval": _get(p, "interval"),
            "enabled": _get(p, "isEnabled"),
            "next_run": _get(p, "nextRun"),
        }
    )


@relation_row("microsoft.automation/automationaccounts/jobschedules")
def _job_schedule(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    account = _account_of(row.get("id"))
    runbook = _get(_get(p, "runbook") or {}, "name")
    schedule = _get(_get(p, "schedule") or {}, "name")
    if not account or not runbook:
        return
    runbook_id = f"{account}/runbooks/{runbook}"
    if schedule:
        b.defer(
            f"{account}/schedules/{schedule}",
            rel(runbook_id, EdgeType.MANAGES, "SCHEDULED_BY", description="job schedule"),
        )
    worker = _get(p, "runOn")
    if worker:
        b.defer(
            runbook_id,
            rel(
                f"{account}/hybridRunbookWorkerGroups/{worker}",
                EdgeType.REFERENCES,
                "RUNS_ON",
                description="hybrid worker group",
            ),
        )


@extractor("microsoft.automation/automationaccounts/hybridrunbookworkergroups")
def _x_worker_group(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.md["group_type"] = _get(d.props, "groupType")
    d.md["credential"] = _path(d.props, "credential", "name")


@relation_row(
    "microsoft.automation/automationaccounts/hybridrunbookworkergroups/hybridrunbookworkers"
)
def _hybrid_worker(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    b.defer(
        parent_resource_id(row.get("id")),
        rel(
            _get(p, "vmResourceId"),
            EdgeType.CONTAINS,
            "CLUSTER_CONTAINS_SERVICE",
            description="hybrid worker",
        ),
    )


@extractor("microsoft.automation/automationaccounts/softwareupdateconfigurations")
def _x_update_configuration(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    cfg = _get(p, "updateConfiguration") or {}
    d.md["schedule"] = _path(p, "scheduleInfo", "frequency")
    for vm in _list(_get(cfg, "azureVirtualMachines")) + _list(_get(cfg, "nonAzureComputerNames")):
        d.add(rel(vm, EdgeType.MANAGES, "SCHEDULED_BY", description="update deployment"))
    for query in _list(_path(cfg, "targets", "azureQueries")):
        for scope in _list(_get(query, "scope")):
            d.add(
                rel(scope, EdgeType.MANAGES, "SCHEDULED_BY", description="update deployment scope")
            )


@relation_row("microsoft.automation/automationaccounts/webhooks")
def _automation_webhook(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    account = _account_of(row.get("id"))
    runbook = _path(p, "runbook", "name")
    if account and runbook:
        from cloudg.inventory.azure_graph.integration import _set_md_later

        _set_md_later(
            b,
            f"{account}/runbooks/{runbook}",
            {"webhook_trigger": True, "webhook_expiry": _get(p, "expiryTime")},
        )


@extractor("microsoft.automation/automationaccounts")
def _x_automation_account(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md["local_auth_disabled"] = _get(p, "disableLocalAuth")
    _keyvault_key_ref(d, _path(p, "encryption", "keyVaultProperties", "keyvaultUri"))


# ── Arc, App Configuration ──


@extractor("microsoft.hybridcompute/machines")
def _x_arc_machine(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "arc": True,
            "os_name": _get(p, "osName"),
            "agent_version": _get(p, "agentVersion"),
            "status": _get(p, "status"),
            "machine_fqdn": _get(p, "machineFqdn"),
        }
    )
    d.add(
        rel(
            _get(p, "privateLinkScopeResourceId"),
            EdgeType.REFERENCES,
            "DEPENDS_ON",
            description="Arc private link scope",
        )
    )


@extractor(
    "microsoft.hybridcompute/machines/extensions", "microsoft.compute/virtualmachines/extensions"
)
def _x_machine_extension(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "publisher": _get(p, "publisher"),
            "extension_type": _get(p, "type"),
            "version": _get(p, "typeHandlerVersion"),
        }
    )
    ws = _path(p, "settings", "workspaceId")
    if ws:
        d.add(rel(f"{LOG_ANALYTICS_PREFIX}{str(ws).lower()}", EdgeType.LOGS_TO, "LOGS_TO"))


@extractor("microsoft.appconfiguration/configurationstores/replicas")
def _x_appconfig_replica(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.alias(host_of(_get(d.props, "endpoint")))
    store = parent_resource_id(d.id)
    if store:
        b.defer(
            store,
            rel(
                d.id, EdgeType.REFERENCES, "REPLICATES_TO", description="App Configuration replica"
            ),
        )


__all__: list[str] = []
