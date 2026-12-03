"""Extractors for WAF policies, Front Door, Application Gateway and Private Link.

- WAF policies (mode, managed rule sets, the gateways / listeners / Front
  Door endpoints they protect), Front Door (Standard / Premium) routes,
  origin groups, rule sets and rules, secrets and custom domain TLS.
- Application Gateway listeners as ``LB_LISTENER`` assets serving traffic
  to the backends their routing rules reach.
- Private Link service visibility and auto-approval (``GRANTS_ACCESS``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _lower,
    _path,
    _props,
    _rid,
    _rids,
    host_of,
    owner_resource_id,
    parent_resource_id,
    subscription_ref,
)
from cloudg.inventory.azure_graph.registry import _Draft, extractor
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

# ── WAF policies ──


def _waf_settings(d: _Draft) -> None:
    p = d.props
    settings = _get(p, "policySettings") or {}
    managed = _list(_path(p, "managedRules", "managedRuleSets"))
    custom = _path(p, "customRules", "rules") or _get(p, "customRules")
    mode = _get(settings, "mode")
    d.md.update(
        {
            "waf_mode": mode,
            "waf_enabled": _lower(_get(settings, "enabledState") or _get(settings, "state"))
            != "disabled",
            "detection_only": _lower(mode) == "detection",
            "managed_rule_sets": [
                f"{_get(m, 'ruleSetType')} {_get(m, 'ruleSetVersion')}".strip() for m in managed
            ],
            "custom_rule_count": len(_list(custom)) if isinstance(custom, list) else None,
        }
    )


@extractor(
    "microsoft.network/frontdoorwebapplicationfirewallpolicies",
    "microsoft.network/applicationgatewaywebapplicationfirewallpolicies",
    "microsoft.cdn/cdnwebapplicationfirewallpolicies",
)
def _x_waf_policy(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    _waf_settings(d)
    protected = _rids(_get(p, "applicationGateways")) + _rids(_get(p, "httpListeners"))
    protected += [owner_resource_id(x) for x in _rids(_get(p, "pathBasedRules"))]
    protected += [owner_resource_id(x) for x in _rids(_get(p, "frontendEndpointLinks"))]
    protected += [owner_resource_id(x) for x in _rids(_get(p, "endpointLinks"))]
    for target in dict.fromkeys(t for t in protected if t):
        d.add(rel(target, EdgeType.PROTECTS, "PROTECTED_BY_WAF", description="WAF policy"))
    for link in _rids(_get(p, "securityPolicyLinks")):
        d.add(rel(link, EdgeType.REFERENCES, "DEPENDS_ON", reverse=True))


# ── Front Door Standard / Premium children ──


@extractor("microsoft.cdn/profiles")
def _x_cdn_profile(d: _Draft, b: "AzureAssetBuilder") -> None:
    sku = d.row.get("sku")
    d.md["sku"] = _get(sku, "name") if isinstance(sku, dict) else sku
    d.alias(_get(d.props, "frontDoorId"))


@extractor("microsoft.cdn/profiles/afdendpoints/routes")
def _x_afd_route(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    group = _rid(_get(p, "originGroup"))
    d.md.update(
        {
            "patterns": _list(_get(p, "patternsToMatch")),
            "forwarding_protocol": _get(p, "forwardingProtocol"),
            "https_redirect": _get(p, "httpsRedirect"),
            "supported_protocols": _list(_get(p, "supportedProtocols")),
            "link_to_default_domain": _get(p, "linkToDefaultDomain"),
            "caching": bool(_get(p, "cacheConfiguration")),
        }
    )
    d.add(
        rel(group, EdgeType.LOAD_BALANCER_TARGET, "SERVES_TRAFFIC_TO", description="origin group")
    )
    for domain in _rids(_get(p, "customDomains")):
        d.add(rel(domain, EdgeType.REFERENCES, "DEPENDS_ON", description="custom domain"))
    for rs in _rids(_get(p, "ruleSets")):
        d.add(rel(rs, EdgeType.REFERENCES, "DEPENDS_ON", description="rule set"))
    endpoint = parent_resource_id(d.id)
    if endpoint and group:
        b.defer(
            endpoint,
            rel(group, EdgeType.LOAD_BALANCER_TARGET, "SERVES_TRAFFIC_TO", description="route"),
        )


@extractor("microsoft.cdn/profiles/origingroups")
def _x_afd_origin_group(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md["health_probe"] = _get(p, "healthProbeSettings")
    d.md["session_affinity"] = _get(p, "sessionAffinityState")


@extractor("microsoft.cdn/profiles/rulesets/rules")
def _x_afd_rule(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    actions = []
    for action in _list(_get(p, "actions")):
        name = _get(action, "name")
        actions.append(name)
        params = _get(action, "parameters") or {}
        group = _rid(_path(params, "originGroupOverride", "originGroup"))
        d.add(rel(group, EdgeType.LOAD_BALANCER_TARGET, "SERVES_TRAFFIC_TO", description=name))
    d.md["actions"] = actions
    d.md["conditions"] = [_get(c, "name") for c in _list(_get(p, "conditions"))]
    d.md["order"] = _get(p, "order")


@extractor("microsoft.cdn/profiles/secrets")
def _x_afd_secret(d: _Draft, b: "AzureAssetBuilder") -> None:
    source = _path(d.props, "parameters", "secretSource", "id")
    d.md["secret_type"] = _path(d.props, "parameters", "type")
    vault = None
    if isinstance(source, str) and "/providers/microsoft.keyvault/vaults/" in source.lower():
        vault = owner_resource_id(source)
    d.add(
        rel(
            vault,
            EdgeType.REFERENCES,
            "CERTIFICATE_SECURES",
            description="certificate from Key Vault",
            key_vault_secret=source,
        )
    )


@extractor("microsoft.cdn/profiles/customdomains")
def _x_afd_custom_domain_tls(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    tls = _get(p, "tlsSettings") or {}
    d.md["certificate_type"] = _get(tls, "certificateType")
    d.md["minimum_tls_version"] = _get(tls, "minimumTlsVersion")
    d.md["validation_state"] = _get(p, "domainValidationState")
    d.add(rel(_rid(_get(tls, "secret")), EdgeType.REFERENCES, "CERTIFICATE_SECURES", reverse=True))
    d.add(rel(_rid(_get(p, "azureDnsZone")), EdgeType.REFERENCES, "DNS_RESOLVED"))


# ── Application Gateway listeners ──


def _appgw_pool_targets(p: dict[str, Any]) -> dict[str, list[tuple[str, str]]]:
    """Backend pool id (lowercase) -> [(target, relationship)]."""
    pools: dict[str, list[tuple[str, str]]] = {}
    for pool in _list(_get(p, "backendAddressPools")):
        pid = _rid(pool)
        if not pid:
            continue
        pp = _props(pool)
        targets: list[tuple[str, str]] = []
        for ipc in _rids(_get(pp, "backendIPConfigurations")):
            owner = owner_resource_id(ipc)
            if owner:
                targets.append((owner, "LB_TARGETS_INSTANCE"))
        for addr in _list(_get(pp, "backendAddresses")):
            target = _get(addr, "fqdn") or _get(addr, "ipAddress")
            if target:
                targets.append((str(target).lower(), "SERVES_TRAFFIC_TO"))
        pools[pid.lower()] = targets
    return pools


def _listener_pools(p: dict[str, Any]) -> dict[str, list[str]]:
    """Listener id (lowercase) -> backend pool ids reached by its routing rules."""
    path_maps: dict[str, list[str]] = {}
    for upm in _list(_get(p, "urlPathMaps")):
        up = _props(upm)
        pools = [_rid(_get(up, "defaultBackendAddressPool"))]
        pools += [_rid(_get(_props(r), "backendAddressPool")) for r in _list(_get(up, "pathRules"))]
        path_maps[str(_rid(upm)).lower()] = [x for x in pools if x]
    out: dict[str, list[str]] = {}
    for rule in _list(_get(p, "requestRoutingRules")):
        rp = _props(rule)
        listener = _rid(_get(rp, "httpListener"))
        if not listener:
            continue
        pools = [_rid(_get(rp, "backendAddressPool"))]
        pools += path_maps.get(str(_rid(_get(rp, "urlPathMap"))).lower(), [])
        out.setdefault(listener.lower(), []).extend(x for x in pools if x)
    return out


def _public_frontends(p: dict[str, Any]) -> set[str]:
    return {
        str(_rid(fe)).lower()
        for fe in _list(_get(p, "frontendIPConfigurations"))
        if _rid(_get(_props(fe), "publicIPAddress"))
    }


@extractor("microsoft.network/applicationgateways")
def _x_appgw_listeners(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    pools = _appgw_pool_targets(p)
    reached = _listener_pools(p)
    public = _public_frontends(p)
    ports = {
        str(_rid(fp)).lower(): _get(_props(fp), "port") for fp in _list(_get(p, "frontendPorts"))
    }
    certs = {
        str(_rid(c)).lower(): _get(_props(c), "keyVaultSecretId")
        for c in _list(_get(p, "sslCertificates"))
    }
    listeners = []
    for listener in _list(_get(p, "httpListeners")):
        lid = _rid(listener)
        if not lid:
            continue
        lp = _props(listener)
        listeners.append(_get(listener, "name"))
        targets: list[tuple[str, str]] = []
        for pool in reached.get(lid.lower(), []):
            targets.extend(pools.get(pool.lower(), []))
        b.add_row(
            {
                "id": lid,
                "name": _get(listener, "name") or lid.rsplit("/", 1)[-1],
                "type": "microsoft.network/applicationgateways/httplisteners",
                "location": d.region,
                "subscriptionId": d.account_id,
                "properties": {
                    **lp,
                    "_frontendPort": ports.get(str(_rid(_get(lp, "frontendPort"))).lower()),
                    "_public": str(_rid(_get(lp, "frontendIPConfiguration"))).lower() in public,
                    "_targets": [list(t) for t in dict.fromkeys(targets)],
                    "_certificate": certs.get(str(_rid(_get(lp, "sslCertificate"))).lower()),
                },
            },
            synthetic=True,
        )
    d.md["listeners"] = listeners


@extractor("microsoft.network/applicationgateways/httplisteners")
def _x_appgw_listener(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    hosts = [h for h in [_get(p, "hostName")] + _list(_get(p, "hostNames")) if h]
    d.md.update(
        {
            "protocol": _get(p, "protocol"),
            "port": _get(p, "_frontendPort"),
            "host_names": hosts,
            "public": bool(_get(p, "_public")),
            "require_sni": _get(p, "requireServerNameIndication"),
        }
    )
    d.exposed = bool(_get(p, "_public"))
    for target, relationship in _get(p, "_targets") or []:
        d.add(rel(target, EdgeType.LOAD_BALANCER_TARGET, relationship, description="routing rule"))
    d.add(
        rel(
            _rid(_get(p, "firewallPolicy")),
            EdgeType.PROTECTS,
            "PROTECTED_BY_WAF",
            reverse=True,
            description="listener WAF policy",
        )
    )
    cert = _get(p, "_certificate")
    d.add(rel(host_of(cert), EdgeType.REFERENCES, "CERTIFICATE_SECURES", key_vault_secret=cert))
    d.props = {k: v for k, v in p.items() if not k.startswith("_")}


# ── Private Link service visibility ──


@extractor("microsoft.network/privatelinkservices")
def _x_pls_visibility(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    visible = [str(s) for s in _list(_path(p, "visibility", "subscriptions"))]
    auto = {str(s).lower() for s in _list(_path(p, "autoApproval", "subscriptions"))}
    d.md["visibility"] = visible
    d.md["auto_approval"] = sorted(auto)
    d.md["fqdns"] = _list(_get(p, "fqdns"))
    d.alias(*[str(f).lower() for f in _list(_get(p, "fqdns"))])
    if "*" in visible:
        d.md["public_visibility"] = True
    for sub in visible:
        if sub == "*":
            continue
        d.add(
            rel(
                subscription_ref(sub),
                EdgeType.GRANTS_ACCESS,
                "POLICY_ALLOWS_ACTION",
                reverse=True,
                description="may connect private endpoints",
                auto_approved=sub.lower() in auto or None,
                cross_account=sub.lower() != d.account_id.lower() or None,
            )
        )


__all__: list[str] = []
