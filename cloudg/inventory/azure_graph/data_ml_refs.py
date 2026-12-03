"""Reference parsing shared by the data platform and AI extractors.

Linked services, search data sources and pipeline activities name other
resources inside free-form configuration (connection strings, URLs,
``referenceName`` objects). These helpers pull those names out without
ever keeping a secret.
"""

from __future__ import annotations

import re
from typing import Any

from cloudg.inventory._util import walk_strings
from cloudg.inventory.azure_graph.helpers import _get, _lower, host_of

_SERVER_RE = re.compile(
    r"(?:server|data source|host)\s*=\s*(?:tcp:)?([a-z0-9.-]+\.[a-z]{2,})", re.I
)
_ACCOUNT_RE = re.compile(r"accountname\s*=\s*([a-z0-9]+)", re.I)
_ENDPOINT_RE = re.compile(r"(?:endpoint|accountendpoint)\s*=\s*([a-z]+://[^;\s]+)", re.I)
_RESOURCE_ID_RE = re.compile(r"resourceid\s*=\s*(/subscriptions/[^;\s]+)", re.I)
_STORAGE_SUFFIX = {
    "azureblobstorage": "blob",
    "azureblobfs": "dfs",
    "azuredatalakestore": "dfs",
    "azuretablestorage": "table",
    "azurefilestorage": "file",
    "azureblob": "blob",
    "adlsgen2": "dfs",
    "azuretable": "table",
}


def endpoint_refs(value: Any, kind: str = "", limit: int = 10) -> list[str]:
    """Hosts / resource IDs named by a configuration value, never its secrets."""
    refs: list[str] = []
    suffix = _STORAGE_SUFFIX.get(_lower(kind), "blob")

    def add(ref: str | None) -> None:
        if ref and ref not in refs and len(refs) < limit:
            refs.append(ref)

    for text in walk_strings(value):
        if len(text) > 4000:
            continue
        for rid in _RESOURCE_ID_RE.findall(text):
            add(rid.rstrip("/"))
        for host in _SERVER_RE.findall(text):
            add(host.lower())
        for acct in _ACCOUNT_RE.findall(text):
            add(f"{acct.lower()}.{suffix}.core.windows.net")
        for url in _ENDPOINT_RE.findall(text):
            add(host_of(url))
        stripped = text.strip()
        if stripped.lower().startswith(("https://", "http://")) and "@" not in stripped:
            add(host_of(stripped))
        elif stripped.lower().startswith("/subscriptions/") and "/providers/" in stripped.lower():
            add(stripped.split("?", 1)[0])
    return refs


def _ref(owner: str | None, kind: str, item: Any) -> str | None:
    name = _get(item, "referenceName") if isinstance(item, dict) else item
    if not owner or not isinstance(name, str) or not name or "@" in name:
        return None
    return f"{owner}/{kind}/{name}"


__all__ = ["endpoint_refs"]
