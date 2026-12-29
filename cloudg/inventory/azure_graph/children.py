"""Child resources and subscription-level listings read through ARM REST.

Resource Graph returns tracked resources; most proxy resources (APIM APIs,
Service Bus queues, DNS record sets, function bindings, Data Factory
pipelines, diagnostic settings, ...) and several subscription-level
collections (deny assignments, locks, deployments, Lighthouse, activity
log export, PIM eligibility) only exist in ARM. ARM answers them with the
same ARM-shaped JSON Resource Graph uses, so returned rows go straight
into :class:`~.builder.AzureAssetBuilder` and through the extractors
registered for their types.

:data:`CHILD_SPECS` (in :mod:`.child_specs`, re-exported here) is the plan:
each :class:`ChildSpec` names its task (:mod:`.families`), the parent
types it hangs off, the relative path and API version, and optional
nested specs applied to every returned child. :func:`fetch_children` runs the selected specs with bounded concurrency
(the HTTP calls run in a thread pool; rows are applied to the builder on
the calling thread), and records one coverage record per task:
SUCCESS, PARTIAL when some calls were refused or throttled, FAILED when
every call failed, SKIPPED when the credential cannot issue ARM tokens.
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from cloudg.exceptions import CredentialError
from cloudg.inventory.azure_graph.child_specs import (
    CHILD_SPECS,
    DIAGNOSTIC_TYPES,
    RESOURCE_GROUPS,
    SENTINEL_ONBOARDING,
    SENTINEL_SPECS,
    SUBSCRIPTION,
    ChildSpec,
)
from cloudg.inventory.azure_graph.helpers import subscription_ref
from cloudg.inventory.azure_graph.rest import AzureRestError

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder
    from cloudg.inventory.azure_graph.registry import _Draft

logger = logging.getLogger("cloudg.inventory.azure_graph")


@dataclass
class _TaskStats:
    calls: int = 0
    rows: int = 0
    failures: list[str] = field(default_factory=list)
    started: float = field(default_factory=time.time)


class ChildFetcher:
    """Runs child specs against one builder.

    Args:
        client: ARM REST client (``list(path, api_version, **params)`` and
            ``get(path, api_version)``), e.g. :class:`~.rest.AzureRestClient`.
        builder: The subscription's builder.
        max_parents: Most parents queried per spec.
        concurrency: Concurrent HTTP calls.
    """

    def __init__(
        self,
        client: Any,
        builder: "AzureAssetBuilder",
        *,
        max_parents: int = 500,
        concurrency: int = 8,
    ) -> None:
        self.client = client
        self.b = builder
        self.max_parents = max_parents
        self.concurrency = max(1, concurrency)
        self.stats: dict[str, _TaskStats] = {}
        self.credential_error: str | None = None

    # ── one call ──

    def _call(self, parent_id: str, spec: ChildSpec) -> tuple[list[dict[str, Any]], str | None]:
        if self.credential_error:
            return [], self.credential_error
        path = f"{parent_id.rstrip('/')}/{spec.path}"
        params = dict(spec.params)
        try:
            if spec.single:
                row = self.client.get(path, spec.api_version, **params)
                return ([row] if isinstance(row, dict) and row.get("id") else []), None
            return self.client.list(path, spec.api_version, **params), None
        except CredentialError as exc:
            self.credential_error = str(exc)
            return [], self.credential_error
        except AzureRestError as exc:
            if exc.not_applicable:
                return [], None
            return [], f"{spec.path}: {exc}"
        except Exception as exc:  # network errors, malformed JSON
            return [], f"{spec.path}: {type(exc).__name__}: {str(exc)[:200]}"

    def _parents(self, spec: ChildSpec) -> list[tuple[str, "_Draft | None"]]:
        out: list[tuple[str, "_Draft | None"]] = []
        for kind in spec.parents:
            if kind == SUBSCRIPTION:
                out.append((subscription_ref(self.b.subscription_id), None))
                continue
            for d in self.b.drafts_of(kind):
                if spec.when is None or spec.when(d):
                    out.append((d.id, d))
        return out[: self.max_parents]

    def _apply(self, rows: list[dict[str, Any]], parent: "_Draft | None", spec: ChildSpec) -> list:
        """Feed rows to the builder; returns the drafts created (for nested specs)."""
        created = []
        for row in rows:
            if not isinstance(row, dict) or not row.get("id"):
                continue
            row = dict(row)
            if spec.child_type and (spec.force_type or spec.single or not row.get("type")):
                row["type"] = spec.child_type
            if parent is not None:
                row.setdefault("location", parent.region)
            row.setdefault("subscriptionId", self.b.subscription_id)
            draft = self.b.add_row(row, discovered_via="arm-rest")
            created.append((row["id"], draft))
        return created

    def run_spec(self, spec: ChildSpec, parents: list[tuple[str, "_Draft | None"]]) -> None:
        stats = self.stats.setdefault(spec.task, _TaskStats())
        if not parents:
            return
        with ThreadPoolExecutor(max_workers=min(self.concurrency, len(parents))) as pool:
            results = list(pool.map(lambda p: self._call(p[0], spec), parents))
        children: list[tuple[str, Any]] = []
        for (pid, parent), (rows, error) in zip(parents, results):
            stats.calls += 1
            if error:
                stats.failures.append(error)
                continue
            stats.rows += len(rows)
            if spec.on_read is not None:
                if parent is not None:
                    spec.on_read(parent, rows)
                continue
            created = self._apply(rows, parent, spec)
            children.extend(created)
        for nested in spec.nested:
            nested_parents = [
                (cid, draft)
                for cid, draft in children
                if nested.when is None or (draft and nested.when(draft))
            ][: self.max_parents]
            self.run_spec(nested, nested_parents)

    def run(self, specs: list[ChildSpec]) -> None:
        for spec in specs:
            self.run_spec(spec, self._parents(spec))

    def record(self, recorder: Any) -> None:
        for task, stats in self.stats.items():
            if self.credential_error and not stats.rows:
                recorder.record(
                    task, "SKIPPED", error=self.credential_error[:300], started=stats.started
                )
                continue
            recorder.outcome(task, stats.rows, stats.failures, stats.calls, stats.started)


def fetch_children(
    client: Any,
    builder: "AzureAssetBuilder",
    tasks: set[str],
    recorder: Any,
    *,
    max_parents: int = 500,
    concurrency: int = 8,
    diagnostic_settings: bool = True,
    max_diagnostic_settings: int = 1000,
) -> ChildFetcher:
    """Run every selected child spec, diagnostic settings and Sentinel."""
    fetcher = ChildFetcher(client, builder, max_parents=max_parents, concurrency=concurrency)
    fetcher.run([s for s in CHILD_SPECS if s.task in tasks])
    if "sentinel" in tasks:
        _sentinel(fetcher)
    if diagnostic_settings and "diagnostic_settings" in tasks:
        spec = ChildSpec(
            "diagnostic_settings",
            DIAGNOSTIC_TYPES,
            "providers/Microsoft.Insights/diagnosticSettings",
            "2021-05-01-preview",
        )
        parents = []
        for kind in DIAGNOSTIC_TYPES:
            parents.extend((d.id, d) for d in builder.drafts_of(kind))
        fetcher.run_spec(spec, parents[:max_diagnostic_settings])
    fetcher.record(recorder)
    return fetcher


def _sentinel(fetcher: ChildFetcher) -> None:
    """Sentinel onboarding per workspace, then its connectors and rules."""
    from cloudg.inventory.azure_graph.security import sentinel_placeholder

    b = fetcher.b
    workspaces = [(d.id, d) for d in b.drafts_of("microsoft.operationalinsights/workspaces")]
    fetcher.run_spec(SENTINEL_ONBOARDING, workspaces[: fetcher.max_parents])
    onboarded = {
        str(d.md.get("workspace_id") or "").lower()
        for d in b.drafts_of("microsoft.securityinsights/onboardingstates")
    }
    enabled = [(wid, d) for wid, d in workspaces if wid.lower() in onboarded]
    for spec in SENTINEL_SPECS:
        fetcher.run_spec(spec, enabled)
    fetcher.stats.setdefault("sentinel", _TaskStats())
    b.at_build(sentinel_placeholder)


__all__ = [
    "CHILD_SPECS",
    "DIAGNOSTIC_TYPES",
    "RESOURCE_GROUPS",
    "SENTINEL_SPECS",
    "ChildFetcher",
    "ChildSpec",
    "SUBSCRIPTION",
    "fetch_children",
]
