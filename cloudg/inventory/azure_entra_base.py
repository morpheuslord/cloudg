"""Shared groundwork for the Entra ID collector.

Holds the privilege tables, the asset builder and the base class that runs
Microsoft Graph listings and records their coverage. The listings
themselves live in :mod:`cloudg.inventory.azure_entra`.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Iterable

from cloudg.exceptions import CredentialError
from cloudg.inventory.azure_graph.families import TaskRecorder
from cloudg.inventory.azure_graph.rest import AzureRestError
from cloudg.schema.models import AssetType, CloudAsset, CloudProvider

_V1 = "/v1.0"
MICROSOFT_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
MICROSOFT_TENANT_ID = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"

# Directory role template IDs that hand over the tenant (or most of it)
PRIVILEGED_DIRECTORY_ROLES = {
    "62e90394-69f5-4237-9190-012177145e10",  # Global Administrator
    "e8611ab8-c189-46e8-94e1-60213ab1f814",  # Privileged Role Administrator
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",  # Privileged Authentication Administrator
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",  # Application Administrator
    "158c047a-c907-4556-b7ef-446551a6b5f7",  # Cloud Application Administrator
    "fe930be7-5e62-47db-91af-98c3a49a38b1",  # User Administrator
    "29232cdf-9323-42fd-ade2-1d097af3e4de",  # Exchange Administrator
    "194ae4cb-b126-40b2-bd5b-6091b380977d",  # Security Administrator
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",  # Conditional Access Administrator
    "c4e39bd9-1100-46d3-8c65-fb160da0071f",  # Authentication Administrator
    "729827e3-9c14-49f7-bb1b-9608f156bbb8",  # Helpdesk Administrator
    "966707d0-3269-4727-9be2-8c3a10f19b9d",  # Password Administrator
    "7698a772-787b-4ac8-901f-60d6b08affd2",  # Cloud Device Administrator
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2",  # Hybrid Identity Administrator
}

# Microsoft Graph application permissions that amount to tenant takeover
PRIVILEGED_GRAPH_ROLES = {
    "roledefinition.readwrite.directory",
    "rolemanagement.readwrite.directory",
    "approleassignment.readwrite.all",
    "application.readwrite.all",
    "directory.readwrite.all",
    "user.readwrite.all",
    "group.readwrite.all",
    "groupmember.readwrite.all",
    "serviceprincipalendpoint.readwrite.all",
    "policy.readwrite.conditionalaccess",
    "privilegedaccess.readwrite.azuread",
    "user.manageidentities.all",
}

# Delegated scopes that are dangerous once consented for every user
PRIVILEGED_SCOPES = {
    "directory.readwrite.all",
    "rolemanagement.readwrite.directory",
    "application.readwrite.all",
    "approleassignment.readwrite.all",
    "user.readwrite.all",
    "mail.readwrite",
    "files.readwrite.all",
    "sites.fullcontrol.all",
    "full_access_as_app",
}


def entra_asset(
    arn: str,
    name: str,
    asset_type: AssetType,
    tenant: str | None,
    metadata: dict[str, Any],
    relations: Iterable[dict[str, Any] | None] = (),
    aliases: Iterable[str | None] = (),
) -> CloudAsset:
    """Build one Entra asset, dropping empty metadata, relations and aliases."""
    md = {k: v for k, v in metadata.items() if v not in (None, "", [], {})}
    md["collected_via"] = "microsoft-graph"
    md["tenant_id"] = tenant
    rels = [r for r in relations if r]
    if rels:
        md["relations"] = rels
    alias_list = list(dict.fromkeys(a for a in aliases if a and a != arn))
    if alias_list:
        md["aliases"] = alias_list
    return CloudAsset(
        arn=arn,
        name=name or arn,
        asset_type=asset_type,
        provider=CloudProvider.AZURE,
        region="global",
        account_id=None,
        metadata=md,
    )


class EntraCollectorBase:
    """Runs Microsoft Graph listings for one tenant and keeps what they found.

    Each listing runs as a coverage task. The first credential failure stops
    every later task, while a missing Graph permission only fails its own.

    Args:
        client: Microsoft Graph REST client (``list(path, **params)``).
        recorder: Task coverage recorder.
        max_objects: Most objects read per listing.
        max_expansions: Most objects whose members / owners / credentials /
            assignments are read one by one.
    """

    def __init__(
        self,
        client: Any,
        recorder: TaskRecorder,
        *,
        max_objects: int = 10000,
        max_expansions: int = 1000,
    ) -> None:
        self.client = client
        self.rec = recorder
        self.max_objects = max_objects
        self.max_expansions = max_expansions
        self.tenant: str | None = None
        self.assets: dict[str, CloudAsset] = {}
        self.credential_error: str | None = None
        self._sp_by_app: dict[str, str] = {}
        self._app_roles: dict[str, dict[str, str]] = {}
        self._sp_names: dict[str, str] = {}

    def _list(self, path: str, **params: Any) -> list[dict[str, Any]]:
        return self.client.list(f"{_V1}{path}", max_items=self.max_objects, **params)

    def _task(self, name: str, fn: Callable[[], int]) -> None:
        if self.credential_error:
            self.rec.skip(name, self.credential_error[:300])
            return
        started = time.time()
        try:
            count = fn()
        except CredentialError as exc:
            self.credential_error = str(exc)
            self.rec.skip(name, self.credential_error[:300])
            return
        except AzureRestError as exc:
            reason = "Graph permission missing: " if exc.forbidden else ""
            self.rec.record(name, "FAILED", error=f"{reason}{exc}"[:300], started=started)
            return
        except Exception as exc:
            self.rec.record(
                name, "FAILED", error=f"{type(exc).__name__}: {exc}"[:300], started=started
            )
            return
        self.rec.record(name, "SUCCESS", count, started=started)

    def _expand(self, name: str, ids: list[str], fn: Callable[[str], None]) -> None:
        """Per-object follow-up calls; some may fail (PARTIAL)."""
        if self.credential_error:
            self.rec.skip(name, self.credential_error[:300])
            return
        started = time.time()
        failures: list[str] = []
        done = 0
        for oid in ids[: self.max_expansions]:
            try:
                fn(oid)
                done += 1
            except CredentialError as exc:
                self.credential_error = str(exc)
                failures.append(str(exc))
                break
            except Exception as exc:
                failures.append(str(exc)[:200])
        self.rec.outcome(name, done, failures, min(len(ids), self.max_expansions), started)

    def _add(self, asset: CloudAsset) -> CloudAsset:
        existing = self.assets.get(asset.arn)
        if existing is None:
            self.assets[asset.arn] = asset
            return asset
        existing.metadata.setdefault("relations", []).extend(asset.metadata.get("relations", []))
        return existing

    def _relate(self, arn: str, *relations: dict[str, Any] | None) -> None:
        asset = self.assets.get(arn)
        if asset is not None:
            asset.metadata.setdefault("relations", []).extend(r for r in relations if r)

    def _tenant_ref(self) -> str | None:
        return f"entra:tenant/{self.tenant}" if self.tenant else None
