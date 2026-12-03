"""Extractors for messaging and event streams.

- Service Bus queues, topics and subscriptions (``forwardTo`` and
  dead-letter forwarding ``WRITES_TO``), Event Hubs (Capture
  ``STREAMS_TO`` storage; Kafka endpoint flag).
- Stream Analytics inputs (``READS_FROM``) and outputs (``WRITES_TO``).
- Event Grid subscriptions that react to Key Vault near-expiry events:
  the vault ``INVOKES / ROTATES_SECRET`` the handler.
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
    extractor,
    relation_row,
)
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder


# ── Service Bus, Event Hubs ──


def _namespace_host(entity_id: str) -> tuple[str | None, str | None]:
    """(namespace name, namespace host) of a Service Bus / Event Hubs entity."""
    ns = parent_resource_id(entity_id)
    if ns and "/topics/" in ns.lower():
        ns = parent_resource_id(ns)
    name = ns.rsplit("/", 1)[-1].lower() if ns else None
    return name, f"{name}.servicebus.windows.net" if name else None


def _entity_aliases(d: _Draft, kind: str) -> None:
    ns, host = _namespace_host(d.id)
    if host:
        d.alias(f"{host}/{d.name.lower()}", f"servicebus:{ns}/{d.name.lower()}")
    d.alias(f"{kind}:{d.name.lower()}")


def _forward(d: _Draft, key: str, description: str) -> None:
    target = _get(d.props, key)
    if not isinstance(target, str) or not target:
        return
    ns, host = _namespace_host(d.id)
    ref = target.lower() if "://" not in target else host_of(target)
    if ns and "/" not in str(ref) and "." not in str(ref):
        ref = f"servicebus:{ns}/{ref}"
    d.add(rel(ref, EdgeType.REFERENCES, "WRITES_TO", description=description))


@extractor("microsoft.servicebus/namespaces/queues", "microsoft.servicebus/namespaces/topics")
def _x_servicebus_entity(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    queue = d.type.endswith("/queues")
    _entity_aliases(d, "servicebus-queue" if queue else "servicebus-topic")
    d.md.update(
        {
            "status": _get(p, "status"),
            "requires_session": _get(p, "requiresSession"),
            "max_delivery_count": _get(p, "maxDeliveryCount"),
            "dead_lettering_on_expiration": _get(p, "deadLetteringOnMessageExpiration"),
            "partitioned": _get(p, "enablePartitioning"),
            "message_count": _get(p, "messageCount"),
            "subscription_count": _get(p, "subscriptionCount"),
        }
    )
    _forward(d, "forwardTo", "auto-forward")
    _forward(d, "forwardDeadLetteredMessagesTo", "dead-letter forward")


@extractor("microsoft.servicebus/namespaces/topics/subscriptions")
def _x_servicebus_subscription(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md.update(
        {
            "status": _get(p, "status"),
            "max_delivery_count": _get(p, "maxDeliveryCount"),
            "requires_session": _get(p, "requiresSession"),
        }
    )
    _forward(d, "forwardTo", "auto-forward")
    _forward(d, "forwardDeadLetteredMessagesTo", "dead-letter forward")


@extractor("microsoft.eventhub/namespaces/eventhubs")
def _x_event_hub(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    _entity_aliases(d, "eventhub")
    capture = _get(p, "captureDescription") or {}
    dest = _path(capture, "destination", "properties") or {}
    d.md.update(
        {
            "partition_count": _get(p, "partitionCount"),
            "retention_days": _get(p, "messageRetentionInDays")
            or _path(p, "retentionDescription", "retentionTimeInHours"),
            "status": _get(p, "status"),
            "capture_enabled": _get(capture, "enabled"),
        }
    )
    if _get(capture, "enabled"):
        storage = _get(dest, "storageAccountResourceId")
        lake = _get(dest, "dataLakeAccountName")
        d.add(
            rel(
                storage or (f"{str(lake).lower()}.dfs.core.windows.net" if lake else None),
                EdgeType.LOGS_TO,
                "STREAMS_TO",
                description="Event Hubs Capture",
                container=_get(dest, "blobContainer"),
            )
        )


@extractor("microsoft.eventhub/namespaces")
def _x_event_hub_namespace_kafka(d: _Draft, b: "AzureAssetBuilder") -> None:
    kafka = _get(d.props, "kafkaEnabled")
    d.md["kafka_enabled"] = kafka
    if kafka:
        d.md["message_broker_protocol"] = "kafka"
        d.alias(f"{d.name.lower()}.servicebus.windows.net:9093")


# ── Stream Analytics ──


def _stream_target(props: dict[str, Any]) -> str | None:
    ds = _get(props, "datasource") or {}
    kind = _lower(_get(ds, "type"))
    dp = _get(ds, "properties") or {}
    ns = _lower(_get(dp, "serviceBusNamespace"))
    if kind == "microsoft.servicebus/eventhub" or kind == "microsoft.eventhub/eventhub":
        return f"{ns}.servicebus.windows.net/{_lower(_get(dp, 'eventHubName'))}" if ns else None
    if kind == "microsoft.servicebus/queue":
        return f"{ns}.servicebus.windows.net/{_lower(_get(dp, 'queueName'))}" if ns else None
    if kind == "microsoft.servicebus/topic":
        return f"{ns}.servicebus.windows.net/{_lower(_get(dp, 'topicName'))}" if ns else None
    if kind in ("microsoft.storage/blob", "microsoft.storage/table", "microsoft.storage/datalake"):
        accounts = _list(_get(dp, "storageAccounts")) or [{"accountName": _get(dp, "accountName")}]
        name = _lower(_get(accounts[0], "accountName")) if accounts else ""
        suffix = {"microsoft.storage/table": "table", "microsoft.storage/datalake": "dfs"}.get(
            kind, "blob"
        )
        return f"{name}.{suffix}.core.windows.net" if name else None
    if kind == "microsoft.devices/iothubs":
        name = _lower(_get(dp, "iotHubNamespace"))
        return f"{name}.azure-devices.net" if name else None
    if kind.startswith("microsoft.sql/server"):
        server = _lower(_get(dp, "server"))
        return server if "." in server else (f"{server}.database.windows.net" if server else None)
    if kind == "microsoft.storage/documentdb":
        acct = _lower(_get(dp, "accountId"))
        return f"{acct}.documents.azure.com" if acct else None
    if kind == "microsoft.azurefunction":
        app = _lower(_get(dp, "functionAppName"))
        return f"{app}.azurewebsites.net" if app else None
    return host_of(_get(dp, "url") or _get(dp, "endpoint"))


@relation_row(
    "microsoft.streamanalytics/streamingjobs/inputs",
    "microsoft.streamanalytics/streamingjobs/outputs",
)
def _stream_io(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    job = parent_resource_id(row.get("id"))
    props = row.get("properties") or {}
    target = _stream_target(props)
    output = str(row.get("type", "")).lower().endswith("/outputs")
    b.defer(
        job,
        rel(
            target,
            EdgeType.REFERENCES,
            "WRITES_TO" if output else "READS_FROM",
            description=f"{'output' if output else 'input'} {row.get('name')}",
            datasource=_path(props, "datasource", "type"),
        ),
    )


@extractor("microsoft.streamanalytics/streamingjobs")
def _x_stream_job(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.md["job_type"] = _get(p, "jobType")
    d.md["state"] = _get(p, "jobState")
    d.add(rel(_path(p, "cluster", "id"), EdgeType.CONTAINS, reverse=True, description="cluster"))
    for io in _list(_get(p, "inputs")) + _list(_get(p, "outputs")):
        if isinstance(io, dict) and io.get("id"):
            _stream_io(io, b)


# ── Event Grid: Key Vault rotation handlers ──

_ROTATION_EVENTS = (
    "microsoft.keyvault.secretnearexpiry",
    "microsoft.keyvault.secretexpired",
    "microsoft.keyvault.certificatenearexpiry",
    "microsoft.keyvault.keynearexpiry",
)


def _subscription_target(p: dict[str, Any]) -> str | None:
    dest = _get(p, "destination") or {}
    return _path(dest, "properties", "resourceId") or host_of(
        _path(dest, "properties", "endpointUrl")
    )


def _rotation_handlers(b: "AzureAssetBuilder") -> None:
    for sub_id, target in b.state.get("rotation_subscriptions", []):
        topic = parent_resource_id(sub_id)
        topic_draft = b.draft(topic)
        source = _get(topic_draft.props, "source") if topic_draft is not None else topic
        if isinstance(source, str) and "/microsoft.keyvault/vaults/" in source.lower():
            b.defer(
                source,
                rel(
                    target,
                    EdgeType.INVOKES,
                    "ROTATES_SECRET",
                    description="near-expiry event handler",
                    event_subscription=sub_id,
                ),
            )


@extractor(
    "microsoft.eventgrid/systemtopics/eventsubscriptions",
    "microsoft.eventgrid/eventsubscriptions",
)
def _x_rotation_subscription(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    events = [str(e).lower() for e in _list(_path(p, "filter", "includedEventTypes"))]
    target = _subscription_target(p)
    if d.type == "microsoft.eventgrid/eventsubscriptions":  # extension subscription on a resource
        d.md["included_event_types"] = events
        d.add(rel(target, EdgeType.INVOKES, "INVOKES", description="event delivery"))
        source = parent_resource_id(d.id)
        if source and target:
            b.defer(
                source, rel(target, EdgeType.INVOKES, "INVOKES", description=f"events {d.name}")
            )
    if target and any(e in _ROTATION_EVENTS for e in events):
        b.state.setdefault("rotation_subscriptions", []).append((d.id, target))
        b.at_build(_rotation_handlers)
