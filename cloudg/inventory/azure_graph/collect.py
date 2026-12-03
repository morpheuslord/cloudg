"""Resource Graph collection of one subscription into an AzureAssetBuilder."""

from __future__ import annotations

import time
from typing import Any, Callable, Iterable

from cloudg.inventory.azure_graph.builder import AzureAssetBuilder
from cloudg.inventory.azure_graph.query import (
    containers_query,
    defender_query,
    resources_query,
    role_assignments_query,
    run_query,
)


class SubscriptionGraphCollector:
    """Runs the Resource Graph queries of one subscription.

    Args:
        client: Resource Graph client exposing ``resources(request)``.
        subscription_id: Subscription to query.
        errors: Receives ``resource_graph_*`` messages of failed best-effort queries.
        recorder: :class:`~.families.TaskRecorder` for per-task coverage.
        tasks: Task names to run (:mod:`.families`); None runs every task.
    """

    def __init__(
        self,
        client: Any,
        subscription_id: str,
        *,
        errors: dict[str, str],
        recorder: Any,
        tasks: Iterable[str] | None,
    ) -> None:
        self.client = client
        self.subscription_id = subscription_id
        self.errors = errors
        self.recorder = recorder
        self.selected = set(tasks) if tasks is not None else None
        self.builder = AzureAssetBuilder(subscription_id, "resource-graph")

    def on(self, task: str) -> bool:
        """Whether ``task`` is selected; an unselected one is recorded as skipped."""
        if self.selected is None or task in self.selected:
            return True
        self.recorder.skip(task, "not selected (inventory.services)")
        return False

    def _query(self, query: str) -> list[dict[str, Any]]:
        return run_query(self.client, query, subscriptions=[self.subscription_id])

    def _best_effort(
        self,
        task: str,
        error_key: str,
        query: str,
        add: Callable[[list[dict[str, Any]]], None],
    ) -> list[dict[str, Any]]:
        """Run one query into the builder; a failure lands in ``errors``, not upward."""
        started = time.time()
        rows: list[dict[str, Any]] = []
        try:
            rows = self._query(query)
            add(rows)
            self.recorder.record(task, "SUCCESS", len(rows), started=started)
        except Exception as exc:
            self.errors[error_key] = str(exc)
        return rows

    def resources(self, keep_row: Callable[[dict[str, Any]], bool] | None) -> None:
        """The ``resources`` table; its failure propagates to the caller."""
        started = time.time()
        rows = self._query(resources_query(self.subscription_id))
        if keep_row is not None:
            rows = [r for r in rows if keep_row(r)]
        self.builder.add_rows(rows)
        self.recorder.record("resources", "SUCCESS", len(rows), started=started)
        self.builder.include_subscription()

    def collect(
        self,
        *,
        role_assignments: bool,
        defender: bool,
        keep_row: Callable[[dict[str, Any]], bool] | None,
    ) -> AzureAssetBuilder:
        """Resources first, then containers, roles, Defender and the other tables."""
        from cloudg.inventory.azure_graph.tables import collect_tables

        b = self.builder
        sub = self.subscription_id
        self.resources(keep_row)
        container_rows = self._best_effort(
            "resource_containers",
            "resource_graph_containers",
            containers_query(sub),
            b.add_containers,
        )
        if role_assignments and self.on("role_assignments"):
            self._best_effort(
                "role_assignments",
                "resource_graph_role_assignments",
                role_assignments_query(sub),
                b.add_role_assignments,
            )
        if defender and self.on("defender_pricings"):
            self._best_effort(
                "defender_pricings",
                "resource_graph_defender",
                defender_query(sub),
                b.add_defender_pricings,
            )
        collect_tables(
            self.client,
            b,
            sub,
            on=self.on,
            recorder=self.recorder,
            container_rows=container_rows,
            role_assignments=role_assignments,
        )
        return b


def collect_subscription_graph(
    client: Any,
    subscription_id: str,
    *,
    role_assignments: bool = True,
    defender: bool = True,
    errors: dict[str, str] | None = None,
    tasks: Iterable[str] | None = None,
    recorder: Any = None,
    keep_row: Callable[[dict[str, Any]], bool] | None = None,
) -> AzureAssetBuilder:
    """Query ARG for one subscription and return a populated builder.

    The ``resources`` query must succeed (its exception propagates so the
    caller can fall back to the SDK path); the container, role-assignment
    and Defender queries are best-effort and record failures in ``errors``.
    The other Resource Graph tables (policy, security, backup, Kubernetes
    configuration, network manager, guest configuration, maintenance,
    insights) and the management-group role assignments and role
    definitions are best-effort too: their failures become FAILED coverage
    records on ``recorder``.

    Args:
        tasks: Task names to run (:mod:`.families`); None runs every task.
        recorder: :class:`~.families.TaskRecorder` for per-task coverage.
        keep_row: Predicate filtering the ``resources`` rows (``--services``).
    """
    from cloudg.inventory.azure_graph.families import TaskRecorder

    collector = SubscriptionGraphCollector(
        client,
        subscription_id,
        errors=errors if errors is not None else {},
        recorder=recorder if recorder is not None else TaskRecorder(),
        tasks=tasks,
    )
    return collector.collect(
        role_assignments=role_assignments, defender=defender, keep_row=keep_row
    )


__all__ = ["SubscriptionGraphCollector", "collect_subscription_graph"]
