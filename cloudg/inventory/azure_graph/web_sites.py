"""Extractors for web app depth, Static Web Apps and Monitor private link scopes.

Web app site config (access restrictions, images, FTP / basic auth),
source control (``READS_FROM`` the repository), Static Web Apps and their
linked backends, Azure Monitor private link scopes.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _docker_image,
    _get,
    _list,
    _lower,
    parent_resource_id,
    registry_host,
)
from cloudg.inventory.azure_graph.integration import _set_md_later, repository_ref
from cloudg.inventory.azure_graph.registry import (
    _Draft,
    _network_rule_grant,
    extractor,
    relation_row,
)
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder


# ── Web apps, Static Web Apps, Monitor private link scopes ──


@relation_row("microsoft.web/sites/config", "microsoft.web/sites/slots/config")
def _site_config(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    site = parent_resource_id(row.get("id"))
    p = row.get("properties") or {}
    if not site or not str(row.get("name", "")).lower().endswith("web"):
        return
    images = [
        i for i in (_docker_image(_get(p, k)) for k in ("linuxFxVersion", "windowsFxVersion")) if i
    ]
    for image in images:
        b.defer(site, rel(registry_host(image), EdgeType.USES_IMAGE, "RUNS_ON", image=image))
    rules = []
    for key in ("ipSecurityRestrictions", "scmIpSecurityRestrictions"):
        for r in _list(_get(p, key)):
            subnet = _get(r, "vnetSubnetResourceId")
            rules.append(
                {
                    "scm": key.startswith("scm"),
                    "action": _get(r, "action"),
                    "ip": _get(r, "ipAddress"),
                    "subnet": subnet,
                    "service_tag": _get(r, "tag"),
                }
            )
            if subnet and _lower(_get(r, "action")) == "allow":
                b.defer(site, _network_rule_grant(subnet, "access restriction"))
    _set_md_later(
        b,
        site,
        {
            "access_restrictions": rules,
            "ftps_state": _get(p, "ftpsState"),
            "min_tls_version": _get(p, "minTlsVersion"),
            "remote_debugging": _get(p, "remoteDebuggingEnabled"),
            "vnet_route_all": _get(p, "vnetRouteAllEnabled"),
            "acr_managed_identity": _get(p, "acrUseManagedIdentityCreds"),
            "http20": _get(p, "http20Enabled"),
        },
    )


@relation_row("microsoft.web/sites/sourcecontrols", "microsoft.web/sites/slots/sourcecontrols")
def _site_source_control(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    site = parent_resource_id(row.get("id"))
    p = row.get("properties") or {}
    repo = repository_ref(b, _get(p, "repoUrl"))
    b.defer(
        site,
        rel(
            repo,
            EdgeType.REFERENCES,
            "READS_FROM",
            description="deployment source",
            branch=_get(p, "branch"),
            github_action=_get(p, "isGitHubAction"),
        ),
    )


@relation_row("microsoft.web/sites/basicpublishingcredentialspolicies")
def _site_basic_auth(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    site = parent_resource_id(row.get("id"))
    kind = str(row.get("name") or "").lower()
    _set_md_later(b, site, {f"basic_auth_{kind}": _get(row.get("properties") or {}, "allow")})


@extractor("microsoft.web/staticsites")
def _x_static_site(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.exposed = True
    host = _get(p, "defaultHostname")
    d.alias(host.lower() if isinstance(host, str) else None)
    for domain in _list(_get(p, "customDomains")):
        d.alias(str(domain).lower())
    d.md.update(
        {
            "default_host_name": host,
            "repository_url": _get(p, "repositoryUrl"),
            "branch": _get(p, "branch"),
            "staging_policy": _get(p, "stagingEnvironmentPolicy"),
        }
    )
    d.add(rel(repository_ref(b, _get(p, "repositoryUrl")), EdgeType.REFERENCES, "READS_FROM"))
    for backend in _list(_get(p, "linkedBackends")):
        d.add(
            rel(
                _get(backend, "backendResourceId"),
                EdgeType.LOAD_BALANCER_TARGET,
                "SERVES_TRAFFIC_TO",
            )
        )


@relation_row(
    "microsoft.web/staticsites/linkedbackends",
    "microsoft.web/staticsites/userprovidedfunctionapps",
)
def _static_site_backend(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    p = row.get("properties") or {}
    target = _get(p, "backendResourceId") or _get(p, "functionAppResourceId")
    b.defer(
        parent_resource_id(row.get("id")),
        rel(
            target, EdgeType.LOAD_BALANCER_TARGET, "SERVES_TRAFFIC_TO", description="linked backend"
        ),
    )


@extractor("microsoft.insights/privatelinkscopes")
def _x_monitor_pls(d: _Draft, b: "AzureAssetBuilder") -> None:
    settings = _get(d.props, "accessModeSettings") or {}
    d.md["ingestion_access_mode"] = _get(settings, "ingestionAccessMode")
    d.md["query_access_mode"] = _get(settings, "queryAccessMode")


@relation_row("microsoft.insights/privatelinkscopes/scopedresources")
def _monitor_scoped_resource(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    linked = _get(row.get("properties") or {}, "linkedResourceId")
    b.defer(
        parent_resource_id(row.get("id")),
        rel(linked, EdgeType.REFERENCES, "DEPENDS_ON", description="scoped resource"),
    )
