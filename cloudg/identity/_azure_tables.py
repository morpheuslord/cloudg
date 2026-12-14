"""The Azure / Entra primitive table behind :mod:`cloudg.identity.azure`.

Private helper of :mod:`cloudg.identity.azure`, split out so each file stays
small enough to read in one sitting; import the public names from
``cloudg.identity.azure``. The rows themselves live in
``data/azure_primitives.yaml`` with their sources, so a change by Microsoft
(as with the July 2024 first-party credential block,
https://dirkjanm.io/azure-ad-privilege-escalation-application-admin/) is a
data edit, not a code edit.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from cloudg.identity.model import IdentityEdgeKind

_DATA_FILE = Path(__file__).parent / "data" / "azure_primitives.yaml"


@lru_cache(maxsize=1)
def load_primitives() -> dict[str, Any]:
    """The Azure / Entra primitive table (``data/azure_primitives.yaml``). Read-only."""
    with open(_DATA_FILE, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


@dataclass(frozen=True)
class _ArmRule:
    """One Azure RBAC rule of the primitive table."""

    id: str
    kind: IdentityEdgeKind
    target: str
    roles: frozenset[str]
    role_ids: frozenset[str]
    actions: tuple[str, ...]
    data_actions: tuple[str, ...]
    literal: bool
    expand_admin: bool
    needs_identity: bool
    resource_types: frozenset[str]
    vault_mode: str
    source: str

    @classmethod
    def parse(cls, row: dict[str, Any]) -> "_ArmRule":
        def low(key: str) -> list[str]:
            return [str(v).lower() for v in row.get(key) or []]

        return cls(
            id=str(row["id"]),
            kind=IdentityEdgeKind(row["kind"]),
            target=str(row.get("target") or "scope"),
            roles=frozenset(low("roles")),
            role_ids=frozenset(low("role_ids")),
            actions=tuple(low("actions")),
            data_actions=tuple(low("data_actions")),
            literal=bool(row.get("literal")),
            expand_admin=bool(row.get("expand_admin")),
            needs_identity=bool(row.get("needs_identity")),
            resource_types=frozenset(low("resource_types")),
            vault_mode=str(row.get("vault_mode") or ""),
            source=str(row.get("source") or ""),
        )


def _section(data: dict[str, Any], key: str) -> Any:
    """A mapping section of the table; a missing or empty one reads as ``{}``."""
    return data.get(key) or {}


def _lowered(data: dict[str, Any], key: str) -> list[str]:
    """A list section of the table, case-folded, since Azure ids and hosts are case-insensitive."""
    return [str(v).lower() for v in data.get(key) or []]


class _Tables:
    """Lookups over the primitive table."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.sources: dict[str, str] = _section(data, "sources")
        self.dir_roles: dict[str, dict[str, Any]] = _section(data, "directory_roles")
        self.by_template = {str(v["template_id"]).lower(): k for k, v in self.dir_roles.items()}
        self.by_name = {str(v["name"]).lower(): k for k, v in self.dir_roles.items()}
        self.graph_roles: dict[str, dict[str, Any]] = _section(data, "graph_app_roles")
        self.reset: dict[str, Any] = _section(data, "password_reset")
        self.arm_rules = [_ArmRule.parse(r) for r in data.get("arm_rules") or []]
        self.identity_types = set(_lowered(data, "identity_bearing_types"))
        self.shared_issuers = set(_lowered(data, "shared_issuers"))
        self.broad_markers = _lowered(data, "broad_subject_markers")

    def role_key(self, template: Any, name: Any, built_in: Any) -> str | None:
        """Table key of a directory role: by template id, else by built-in display name."""
        key = self.by_template.get(str(template or "").lower())
        if key is None and built_in is not False:
            key = self.by_name.get(str(name or "").lower())
        return key

    def url(self, ref: str) -> str:
        return self.sources.get(ref, ref)
