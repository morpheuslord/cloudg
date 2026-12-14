"""The Azure identity module after its split into private helper modules.

``cloudg.identity.azure`` was one 1,400-line file; it is now a thin module
over ``_azure_*`` helpers. These tests pin what must not change: every name
the module had is still importable from it, the public objects are the very
ones the helpers define, the primitive table's source keys carry no word a
hardcoded-credential scanner reads as a secret, and every source key the code
asks for still resolves to its URL. Output equality is covered by
``tests/test_w5-azure-identity_azure.py`` and ``tests/compat``.
"""

from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest

from cloudg.identity import azure as az

_IDENTITY_DIR = Path(az.__file__).parent
_HELPERS = (
    "_azure_tables",
    "_azure_inventory",
    "_azure_base",
    "_azure_entra",
    "_azure_arm",
    "_azure_findings",
)

# Every name cloudg.identity.azure defined or imported from cloudg before the
# split (standard-library and third-party names left out).
_OLD_NAMES = (
    "AssetType",
    "CONFIDENCE_CONDITIONAL",
    "CONFIDENCE_DEFINITE",
    "CloudAsset",
    "CloudProvider",
    "Finding",
    "GRAPH_APP_ID",
    "IdentityEdge",
    "IdentityEdgeKind",
    "IdentityGraph",
    "NetworkEdge",
    "ROOT_SCOPE_NODE",
    "RULES",
    "Severity",
    "_AZ",
    "_ArmRule",
    "_AzureDeriver",
    "_DATA_FILE",
    "_Deny",
    "_DirRole",
    "_ENTRA_PRINCIPAL",
    "_FINDING_RULES",
    "_Fact",
    "_GUID_RE",
    "_Grant",
    "_Inventory",
    "_K",
    "_KEY_VAULT",
    "_MG_PREFIX",
    "_SUB_RE",
    "_Tables",
    "_UAMI",
    "_UAMI_FIC",
    "_admin",
    "_app_sps",
    "_attr",
    "_azure_edges",
    "_behind",
    "_broad_federation",
    "_controllable_identities",
    "_credential_adders",
    "_descendant_subscriptions",
    "_eligible_tier_zero",
    "_ev",
    "_external_apps",
    "_finding",
    "_high_scope",
    "_identity_kind",
    "_key",
    "_key_vault_writers",
    "_label",
    "_mg_scope",
    "_norm",
    "_owned_privileged_sps",
    "_pattern",
    "_permits",
    "_rtype",
    "_severity",
    "_subscription",
    "_vault_mode",
    "analysis_finding",
    "derive",
    "findings",
    "load_primitives",
)

# The scanner word list behind bandit B105 and Codacy's hardcoded-token rule.
_SECRET_WORDS = re.compile(r"pass|pwd|token|secret", re.I)


@pytest.mark.parametrize("name", _OLD_NAMES)
def test_every_old_name_still_importable(name: str) -> None:
    assert hasattr(az, name)


def test_public_api_unchanged() -> None:
    assert az.__all__ == [
        "GRAPH_APP_ID",
        "ROOT_SCOPE_NODE",
        "RULES",
        "derive",
        "findings",
        "load_primitives",
    ]
    assert az.GRAPH_APP_ID == "00000003-0000-0000-c000-000000000000"
    assert az.ROOT_SCOPE_NODE == "azure-scope:/"
    assert sorted(az.RULES) == [f"CLOUDG-IAM-30{i}" for i in range(1, 8)]


def test_reexports_are_the_helper_objects() -> None:
    findings_mod = importlib.import_module("cloudg.identity._azure_findings")
    tables_mod = importlib.import_module("cloudg.identity._azure_tables")
    inventory_mod = importlib.import_module("cloudg.identity._azure_inventory")
    assert az.RULES is findings_mod.RULES
    assert az._FINDING_RULES is findings_mod._FINDING_RULES
    assert az.load_primitives is tables_mod.load_primitives
    assert az._ArmRule is tables_mod._ArmRule
    assert az._Inventory is inventory_mod._Inventory
    assert az._DATA_FILE == _IDENTITY_DIR / "data" / "azure_primitives.yaml"


def test_deriver_combines_both_edge_families() -> None:
    entra = importlib.import_module("cloudg.identity._azure_entra")._EntraEdges
    arm = importlib.import_module("cloudg.identity._azure_arm")._ArmEdges
    assert issubclass(az._AzureDeriver, entra)
    assert issubclass(az._AzureDeriver, arm)


@pytest.mark.parametrize("module", ("azure",) + _HELPERS)
def test_every_azure_module_stays_small(module: str) -> None:
    lines = (_IDENTITY_DIR / f"{module}.py").read_text(encoding="utf-8").splitlines()
    assert len(lines) < 500


def test_source_keys_carry_no_secret_words() -> None:
    sources = az.load_primitives()["sources"]
    flagged = sorted(k for k in sources if _SECRET_WORDS.search(k))
    assert flagged == []


def test_renamed_source_keys_keep_their_urls() -> None:
    sources = az.load_primitives()["sources"]
    assert sources["managed_identity_theft"] == (
        "https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT601/AZT601"
    )
    assert sources["reset_matrix"] == (
        "https://learn.microsoft.com/en-us/azure/active-directory/roles/"
        "privileged-roles-permissions"
    )
    assert sources["graph_app_takeover"] == (
        "https://bloodhound.specterops.io/resources/edges/az-mg-add-secret.md"
    )


def test_old_source_keys_are_gone() -> None:
    sources = az.load_primitives()["sources"]
    for old in ("managed_identity_tokens", "graph_add_secret", "password_reset"):
        assert old not in sources
    # An unknown key falls back to itself, so a stale reference would leak the
    # key name into edge source URLs instead of the URL.
    assert az._Tables(az.load_primitives()).url("managed_identity_tokens") == (
        "managed_identity_tokens"
    )


def test_every_source_key_the_code_uses_resolves() -> None:
    sources = az.load_primitives()["sources"]
    used: set[str] = set()
    for module in ("azure",) + _HELPERS:
        text = (_IDENTITY_DIR / f"{module}.py").read_text(encoding="utf-8")
        used |= set(re.findall(r'\.url\("([a-z_]+)"\)', text))
    assert used, "expected the deriver to look up source keys"
    assert sorted(k for k in used if k not in sources) == []


def test_graph_role_sources_resolve_to_urls() -> None:
    data = az.load_primitives()
    tables = az._Tables(data)
    for value, row in data["graph_app_roles"].items():
        ref = row.get("source")
        if ref:
            assert tables.url(ref).startswith("https://"), value
