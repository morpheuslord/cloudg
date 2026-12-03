"""Shared helpers plus the extractors for Functions, Logic Apps and API connections.

- :func:`arm_id_of`, :func:`repository_ref` and :func:`_set_md_later` are
  used by the other extractor modules too (API Management, web sites,
  data and ops).
- Function bindings: triggers ``INVOKES / TRIGGERED_BY`` the function,
  output bindings ``WRITES_TO``, input bindings ``READS_FROM``, timer
  triggers as ``SCHEDULE`` assets (``MANAGES / SCHEDULED_BY``).
- Logic Apps actions and triggers (``INVOKES`` functions, workflows, HTTP
  hosts and API connections; recurrence ``SCHEDULED_BY``), API connections
  and the hosts they reach.

API Management lives in :mod:`.apim`, Service Bus, Event Hubs, Stream
Analytics and Event Grid in :mod:`.messaging`, and web app depth in
:mod:`.web_sites`.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Iterable

from cloudg.inventory._util import walk_strings
from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _lower,
    _path,
    _rid,
    host_of,
    parent_resource_id,
)
from cloudg.inventory.azure_graph.registry import (
    _Draft,
    extractor,
)
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider, EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder

_ARM_URL_PREFIX = "https://management.azure.com"


def arm_id_of(value: Any) -> str | None:
    """ARM resource ID from an ID or a ``https://management.azure.com/...`` URL."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.lower().startswith(_ARM_URL_PREFIX):
        text = text[len(_ARM_URL_PREFIX) :]
    text = text.split("?", 1)[0]
    return text if text.lower().startswith("/subscriptions/") else None


def repository_ref(b: "AzureAssetBuilder", url: Any) -> str | None:
    """Identifier of an external source repository, adding its asset once."""
    if not isinstance(url, str) or "://" not in url and not url.startswith("git@"):
        return None
    norm = url.strip().rstrip("/").removesuffix(".git").lower()
    if not norm:
        return None
    norm = re.sub(r"^https?://[^@/]+@", "https://", norm)  # never keep URL credentials
    arn = f"repo:{norm}"
    seen: set[str] = b.state.setdefault("repositories", set())
    if arn not in seen:
        seen.add(arn)
        b.add_extra(
            CloudAsset(
                arn=arn,
                name=norm.split("://", 1)[-1],
                asset_type=AssetType.SOURCE_CONNECTION,
                provider=CloudProvider.AZURE,
                region="global",
                account_id=None,
                metadata={
                    "repository_url": norm,
                    "external": True,
                    "host": host_of(norm),
                    "discovered_via": "repository-reference",
                },
            )
        )
    return arn


def _set_md_later(b: "AzureAssetBuilder", owner: str | None, values: dict[str, Any]) -> None:
    """Merge metadata into another draft at build time (it may not exist yet)."""
    if not owner:
        return
    b.state.setdefault("late_md", {}).setdefault(owner.lower(), {}).update(
        {k: v for k, v in values.items() if v not in (None, "", [], {})}
    )
    b.at_build(_apply_late_md)


def _apply_late_md(b: "AzureAssetBuilder") -> None:
    for owner, values in (b.state.get("late_md") or {}).items():
        d = b.draft(owner)
        if d is not None:
            d.md.update(values)


# ── Functions ──

_TRIGGER_TARGETS = {
    "servicebustrigger": ("servicebus", "queueName", "topicName"),
    "servicebus": ("servicebus", "queueName", "topicName"),
    "eventhubtrigger": ("eventhub", "eventHubName", None),
    "eventhub": ("eventhub", "eventHubName", None),
}


def _binding_target(binding: dict[str, Any]) -> str | None:
    kind = _lower(_get(binding, "type"))
    spec = _TRIGGER_TARGETS.get(kind)
    if spec is None:
        return None
    family, first, second = spec
    if family == "servicebus":
        queue = _get(binding, first)
        if queue:
            return f"servicebus-queue:{str(queue).lower()}"
        topic = _get(binding, second) if second else None
        return f"servicebus-topic:{str(topic).lower()}" if topic else None
    hub = _get(binding, first)
    return f"eventhub:{str(hub).lower()}" if hub and "%" not in str(hub) else None


@extractor("microsoft.web/sites/functions")
def _x_function(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    bindings = [x for x in _list(_path(p, "config", "bindings")) if isinstance(x, dict)]
    triggers = [x for x in bindings if _lower(_get(x, "type")).endswith("trigger")]
    d.md.update(
        {
            "function_name": d.name.rsplit("/", 1)[-1],
            "language": _get(p, "language"),
            "disabled": _get(p, "isDisabled"),
            "invoke_url": _get(p, "invoke_url_template"),
            "triggers": [_get(t, "type") for t in triggers],
            "bindings": [
                {
                    "type": _get(x, "type"),
                    "direction": _get(x, "direction"),
                    "name": _get(x, "name"),
                }
                for x in bindings
            ],
        }
    )
    d.alias(host_of(_get(p, "invoke_url_template")))
    for binding in bindings:
        kind = _lower(_get(binding, "type"))
        direction = _lower(_get(binding, "direction"))
        target = _binding_target(binding)
        if kind == "httptrigger":
            d.md["http_auth_level"] = _get(binding, "authLevel")
            if _lower(_get(binding, "authLevel")) == "anonymous":
                d.md["anonymous_http"] = True
        elif kind == "timertrigger":
            _timer(d, b, binding)
        elif kind.endswith("trigger"):
            d.add(
                rel(target, EdgeType.INVOKES, "TRIGGERED_BY", reverse=True, description=f"{kind}")
            )
        elif direction == "out":
            d.add(rel(target, EdgeType.REFERENCES, "WRITES_TO", description=f"{kind} output"))
        elif direction == "in":
            d.add(rel(target, EdgeType.REFERENCES, "READS_FROM", description=f"{kind} input"))


def _timer(d: _Draft, b: "AzureAssetBuilder", binding: dict[str, Any]) -> None:
    schedule = _get(binding, "schedule")
    b.add_row(
        {
            "id": f"{d.id}/timers/{_get(binding, 'name') or 'timer'}",
            "name": f"timer {schedule}",
            "type": "microsoft.web/sites/functions/timers",
            "location": d.region,
            "subscriptionId": d.account_id,
            "properties": {"schedule": schedule, "runOnStartup": _get(binding, "runOnStartup")},
        },
        synthetic=True,
    )


@extractor("microsoft.web/sites/functions/timers", "microsoft.logic/workflows/triggers")
def _x_schedule(d: _Draft, b: "AzureAssetBuilder") -> None:
    target = parent_resource_id(d.id)
    d.md["schedule"] = _get(d.props, "schedule") or _get(d.props, "recurrence")
    d.add(rel(target, EdgeType.MANAGES, "SCHEDULED_BY", description="schedule"))


# ── Logic Apps, API connections ──

_CONN_KEY_RE = re.compile(r"\$connections'[\])]*\['([^']+)'\]")


def _walk_actions(actions: Any) -> Iterable[tuple[str, dict[str, Any]]]:
    stack = [actions]
    while stack:
        current = stack.pop()
        if not isinstance(current, dict):
            continue
        for name, action in current.items():
            if not isinstance(action, dict):
                continue
            yield name, action
            stack.append(_get(action, "actions"))
            stack.append(_path(action, "else", "actions"))
            stack.append(_path(action, "default", "actions"))
            for case in (_get(action, "cases") or {}).values():
                stack.append(_get(case, "actions"))


def _connection_id(item: dict[str, Any], connections: dict[str, Any]) -> str | None:
    ref = _path(item, "inputs", "host", "connection", "name")
    m = _CONN_KEY_RE.search(str(ref or ""))
    if not m:
        return None
    return _get(_get(connections, m.group(1)) or {}, "connectionId")


def _logic_action_target(item: dict[str, Any], connections: dict[str, Any]) -> str | None:
    kind = _lower(_get(item, "type"))
    inputs = _get(item, "inputs") or {}
    if kind in ("apiconnection", "apiconnectionwebhook"):
        return _connection_id(item, connections)
    if kind == "http":
        uri = _get(inputs, "uri")
        return host_of(uri) if isinstance(uri, str) and "@" not in uri else None
    if kind == "function":
        return _path(inputs, "function", "id")
    if kind == "workflow":
        return _path(inputs, "host", "workflow", "id")
    return None


def _logic_actions(d: _Draft, definition: Any, connections: dict[str, Any]) -> int:
    """INVOKES relations of every action, nested ones included; returns the action count."""
    count = 0
    for _name, action in _walk_actions(_get(definition, "actions")):
        count += 1
        d.add(
            rel(
                _logic_action_target(action, connections),
                EdgeType.INVOKES,
                "INVOKES",
                description=f"{_get(action, 'type')} action",
            )
        )
    return count


def _logic_trigger(
    d: _Draft, b: "AzureAssetBuilder", name: str, trigger: Any, connections: dict[str, Any]
) -> str:
    """Read one trigger and return its lowercase type.

    A recurrence becomes a SCHEDULE asset, a request trigger marks the app as
    HTTP-callable, and anything else is TRIGGERED_BY its API connection.
    """
    kind = _lower(_get(trigger, "type"))
    if kind == "recurrence":
        b.add_row(
            {
                "id": f"{d.id}/triggers/{name}",
                "name": f"{name} ({_path(trigger, 'recurrence', 'frequency')})",
                "type": "microsoft.logic/workflows/triggers",
                "location": d.region,
                "subscriptionId": d.account_id,
                "properties": {"recurrence": _get(trigger, "recurrence")},
            },
            synthetic=True,
        )
    elif kind == "request":
        d.md["http_trigger"] = True
    else:
        source = _connection_id(trigger, connections)
        d.add(
            rel(
                source,
                EdgeType.INVOKES,
                "TRIGGERED_BY",
                reverse=True,
                description=f"{kind} trigger",
            )
        )
    return kind


@extractor("microsoft.logic/workflows")
def _x_logic_app(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    definition = _get(p, "definition") or {}
    connections = _path(p, "parameters", "$connections", "value") or {}
    triggers = _get(definition, "triggers") or {}
    action_count = _logic_actions(d, definition, connections)
    trigger_kinds = [
        _logic_trigger(d, b, name, trigger, connections)
        for name, trigger in (triggers.items() if isinstance(triggers, dict) else [])
    ]
    for conn in connections.values() if isinstance(connections, dict) else []:
        d.add(
            rel(
                _get(conn, "connectionId"),
                EdgeType.REFERENCES,
                "DEPENDS_ON",
                description="API connection",
            )
        )
    d.md.update(
        {
            "state": _get(p, "state"),
            "trigger_types": trigger_kinds,
            "action_count": action_count,
            "allowed_caller_ips": [
                _get(r, "addressRange")
                for r in _list(_path(p, "accessControl", "triggers", "allowedCallerIpAddresses"))
            ],
        }
    )
    d.add(rel(_rid(_get(p, "integrationAccount")), EdgeType.REFERENCES, "DEPENDS_ON"))


@extractor("microsoft.web/connections")
def _x_api_connection(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    api = _path(p, "api", "id") or ""
    d.md.update(
        {
            "api": str(api).rsplit("/", 1)[-1] or _path(p, "api", "name"),
            "status": [_get(s, "status") for s in _list(_get(p, "statuses"))],
            "display_name": _get(p, "displayName"),
        }
    )
    hosts = []
    for text in walk_strings(_get(p, "parameterValues") or {}):
        host = host_of(text) if "://" in text else None
        if host and host not in hosts:
            hosts.append(host)
    for host in hosts[:10]:
        d.add(rel(host, EdgeType.REFERENCES, "DEPENDS_ON", description="connection endpoint"))
    # parameter values and the signed-in user are not inventory
    d.props = {
        k: v
        for k, v in p.items()
        if _lower(k) not in ("parametervalues", "parametervalueset", "authenticateduser")
    }


__all__ = ["arm_id_of", "repository_ref"]
