"""Pinned outputs of the Azure graph pieces that were split into smaller units.

Each test feeds one representative input through the public entry point
and checks the whole result, so a refactor that changes behaviour (order
of relations included) shows up here first.
"""

from __future__ import annotations

import pytest

from cloudg.inventory.azure_graph import AzureAssetBuilder, collect_subscription_graph
from cloudg.inventory.azure_graph.families import TaskRecorder
from cloudg.inventory.azure_graph.apim import _policy_relations
from cloudg.schema.models import AssetType
from tests.azure_fakes import TypedFakeGraph

SUB = "00000000-0000-0000-0000-0000000000aa"
SUB_ID = f"/subscriptions/{SUB}"
P = f"{SUB_ID}/resourceGroups/rg/providers"
PRICINGS = f"{SUB_ID}/providers/Microsoft.Security/pricings"
SKIPPED = ("SKIPPED", 0, "not selected (inventory.services)")


def _rels(relations):
    """Relations as comparable tuples, in their original order."""
    return [
        (
            r.get("target"),
            r.get("edge"),
            r.get("relationship"),
            r.get("description"),
            r.get("reverse", False),
        )
        for r in relations
    ]


# ── Defender for Cloud pricings ──


def _pricing_rows():
    vm = f"{P}/Microsoft.Compute/virtualMachines"
    return [
        {
            "id": f"{PRICINGS}/VirtualMachines",
            "name": "VirtualMachines",
            "type": "Microsoft.Security/pricings",
            "properties": {
                "pricingTier": "Standard",
                "subPlan": "P2",
                "extensions": [{"name": "AgentlessVmScanning", "isEnabled": "True"}, "junk"],
            },
        },
        # no name: the plan comes from the ID tail
        {"id": f"{PRICINGS}/KeyVaults", "properties": {"pricingTier": "Free"}},
        # no ID: one is made up from the subscription and the plan
        {"name": "Containers", "properties": {"pricingTier": "standard"}},
        # resource-level overrides of a subscription plan
        {
            "id": f"{vm}/vm1/providers/Microsoft.Security/pricings/VirtualMachines",
            "name": "VirtualMachines",
            "properties": {"pricingTier": "Free"},
        },
        {
            "id": f"{vm}/vm2/providers/Microsoft.Security/pricings/VirtualMachines",
            "name": "VirtualMachines",
            "properties": {"pricingTier": "Standard"},
        },
        {"id": "", "properties": {"pricingTier": "Standard"}},  # no plan at all
        {"id": "x/pricings/Other", "type": "microsoft.security/assessments", "properties": {}},
        "not a row",
        None,
    ]


def test_defender_pricings_become_detectors_and_overrides():
    b = AzureAssetBuilder(SUB)
    b.add_defender_pricings(_pricing_rows())

    assert b._pricings_seen is True
    vm = f"{P}/Microsoft.Compute/virtualMachines".lower()
    assert b._pricing_overrides == {
        f"{vm}/vm1|virtualmachines": False,
        f"{vm}/vm2|virtualmachines": True,
    }
    by_arn = {a.arn: a for a in b.extras}
    assert list(by_arn) == [
        f"{PRICINGS}/VirtualMachines",
        f"{PRICINGS}/KeyVaults",
        f"{PRICINGS}/Containers",
    ]
    for asset in by_arn.values():
        assert asset.asset_type == AssetType.THREAT_DETECTOR
        assert (asset.region, asset.account_id) == ("global", SUB)


def test_defender_pricing_metadata():
    b = AzureAssetBuilder(SUB)
    b.add_defender_pricings(_pricing_rows())
    by_arn = {a.arn: a for a in b.extras}
    vms = by_arn[f"{PRICINGS}/VirtualMachines"]
    assert vms.name == "Defender for Cloud: VirtualMachines"
    assert vms.metadata == {
        "security_service": "defender-virtualmachines",
        "enabled": True,
        "pricing_tier": "Standard",
        "sub_plan": "P2",
        "resource_type": "microsoft.security/pricings",
        "aliases": [f"azure-security:defender-virtualmachines:{SUB}"],
        "relations": vms.metadata["relations"],
        "extensions": [{"name": "AgentlessVmScanning", "enabled": "True"}],
    }
    assert _rels(vms.metadata["relations"]) == [
        (SUB_ID, "MONITORS", "MONITORED_BY", "Defender for Cloud plan VirtualMachines", False)
    ]

    vaults = by_arn[f"{PRICINGS}/KeyVaults"]
    assert vaults.name == "Defender for Cloud: KeyVaults (not enabled)"
    assert vaults.metadata == {
        "security_service": "defender-keyvaults",
        "enabled": False,
        "pricing_tier": "Free",
        "sub_plan": None,
        "resource_type": "microsoft.security/pricings",
        "aliases": [f"azure-security:defender-keyvaults:{SUB}"],
        "status": "not enabled",
    }

    containers = by_arn[f"{PRICINGS}/Containers"]
    assert containers.name == "Defender for Cloud: Containers"
    assert containers.metadata["enabled"] is True
    assert "extensions" not in containers.metadata  # no extensions listed, no key


def test_defender_pricings_with_nothing_usable():
    b = AzureAssetBuilder(SUB)
    b.add_defender_pricings([])
    assert b._pricings_seen is True and b.extras == [] and b._pricing_overrides == {}
    b.add_defender_pricings([{"name": "Plan", "properties": None}])
    (only,) = b.extras
    assert only.metadata["enabled"] is False and only.metadata["pricing_tier"] is None


# ── collect_subscription_graph ──


def _storage_row(name):
    return {
        "id": f"{P}/Microsoft.Storage/storageAccounts/{name}",
        "name": name,
        "type": "Microsoft.Storage/storageAccounts",
        "subscriptionId": SUB,
        "properties": {},
    }


def _tables():
    return {
        "resources": [_storage_row("keep"), _storage_row("drop")],
        "resourcecontainers": [
            {
                "id": SUB_ID,
                "name": "prod",
                "type": "microsoft.resources/subscriptions",
                "subscriptionId": SUB,
                "properties": {"state": "Enabled"},
            },
            {
                "id": f"{SUB_ID}/resourceGroups/rg",
                "name": "rg",
                "type": "microsoft.resources/subscriptions/resourcegroups",
                "subscriptionId": SUB,
            },
        ],
        "authorizationresources": [
            {
                "id": f"{SUB_ID}/providers/Microsoft.Authorization/roleAssignments/ra1",
                "type": "microsoft.authorization/roleassignments",
                "subscriptionId": SUB,
                "roleGuid": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
                "principalId": "11111111-1111-1111-1111-111111111111",
                "principalType": "User",
                "scope": SUB_ID,
                "properties": {},
            }
        ],
        "securityresources": [
            {
                "id": f"{PRICINGS}/VirtualMachines",
                "name": "VirtualMachines",
                "type": "microsoft.security/pricings",
                "subscriptionId": SUB,
                "properties": {"pricingTier": "Standard"},
            }
        ],
    }


def _collect(fail=None, **kw):
    client = TypedFakeGraph(_tables(), fail=fail)
    errors: dict[str, str] = {}
    rec = TaskRecorder()
    b = collect_subscription_graph(client, SUB, errors=errors, recorder=rec, **kw)
    tables = [r.query.split("|", 1)[0].strip() for r in client.requests]
    return b, errors, rec.records, tables


_CORE = ("resources", "resource_containers", "role_assignments", "defender_pricings")


def test_collect_runs_core_queries_in_order():
    b, errors, records, tables = _collect(keep_row=lambda r: r["name"] != "drop")
    assert tables[:4] == [
        "resources",
        "resourcecontainers",
        "authorizationresources",
        "securityresources",
    ]
    assert errors == {}
    assert {k: records[k] for k in _CORE} == {
        "resources": ("SUCCESS", 1, None),
        "resource_containers": ("SUCCESS", 2, None),
        "role_assignments": ("SUCCESS", 1, None),
        "defender_pricings": ("SUCCESS", 1, None),
    }
    assert sorted(d.name for d in b.drafts) == ["keep", "rg"]  # "drop" filtered out
    assert [a.name for a in b.extras] == ["Defender for Cloud: VirtualMachines"]
    assert len(b._role_rows) == 1
    assert b._with_subscription and b._subscription_row["name"] == "prod"


def test_collect_records_best_effort_failures():
    failing = {"resourcecontainers", "authorizationresources", "securityresources"}
    b, errors, records, _ = _collect(fail=failing)
    assert errors == {
        "resource_graph_containers": "resourcecontainers is not available",
        "resource_graph_role_assignments": "authorizationresources is not available",
        "resource_graph_defender": "securityresources is not available",
    }
    assert {k: v for k, v in records.items() if k in _CORE} == {"resources": ("SUCCESS", 2, None)}
    assert sorted(d.name for d in b.drafts) == ["drop", "keep"]
    assert b._with_subscription is True  # still included, from the subscription ID alone


def test_collect_skips_unselected_tasks():
    _b, errors, records, tables = _collect(tasks=["resources"])
    assert errors == {}
    assert tables == ["resources", "resourcecontainers"]
    assert records["resources"] == ("SUCCESS", 2, None)
    assert records["resource_containers"] == ("SUCCESS", 2, None)  # never task-gated
    assert records["role_assignments"] == SKIPPED
    assert records["defender_pricings"] == SKIPPED
    assert records["role_definitions"] == SKIPPED


def test_collect_turned_off_queries_are_not_recorded():
    _b, _errors, records, tables = _collect(
        tasks=["role_assignments", "defender_pricings"], role_assignments=False, defender=False
    )
    assert tables == ["resources", "resourcecontainers"]
    # switched off by flag: neither run nor reported as skipped
    assert "role_assignments" not in records and "defender_pricings" not in records
    assert "role_definitions" not in records


def test_collect_without_errors_or_recorder():
    b = collect_subscription_graph(TypedFakeGraph(_tables()), SUB, tasks=[])
    assert sorted(d.name for d in b.drafts) == ["drop", "keep", "rg"]


def test_collect_resources_failure_propagates():
    with pytest.raises(RuntimeError, match="resources is not available"):
        _collect(fail={"resources"})


# ── Logic Apps ──

LA = f"{P}/Microsoft.Logic/workflows/la"
CONN = f"{P}/Microsoft.Web/connections/sb"
FN = f"{P}/Microsoft.Web/sites/fa/functions/go"
CHILD = f"{P}/Microsoft.Logic/workflows/child"
_CONN_REF = {
    "host": {"connection": {"name": "@parameters('$connections')['servicebus']['connectionId']"}}
}


def _logic_actions():
    return {
        "call_fn": {"type": "Function", "inputs": {"function": {"id": FN}}},
        "branch": {
            "type": "If",
            "actions": {
                "call_api": {"type": "Http", "inputs": {"uri": "https://api.example.com/v1/items"}}
            },
            "else": {
                "actions": {"dynamic": {"type": "Http", "inputs": {"uri": "@{variables('u')}"}}}
            },
        },
        "pick": {
            "type": "Switch",
            "cases": {
                "a": {
                    "actions": {
                        "child_flow": {
                            "type": "Workflow",
                            "inputs": {"host": {"workflow": {"id": CHILD}}},
                        }
                    }
                }
            },
            "default": {"actions": {"send": {"type": "ApiConnection", "inputs": _CONN_REF}}},
        },
        "compose": {"type": "Compose"},
        "bad": "not an action",
    }


def _logic_row():
    triggers = {
        "every_hour": {"type": "Recurrence", "recurrence": {"frequency": "Hour", "interval": 1}},
        "manual": {"type": "Request"},
        "on_message": {"type": "ApiConnection", "inputs": _CONN_REF},
        "poll": {"type": "Http"},
    }
    allowed = [{"addressRange": "10.0.0.0/24"}, {"addressRange": "1.2.3.4"}]
    return {
        "id": LA,
        "name": "la",
        "type": "Microsoft.Logic/workflows",
        "location": "westeurope",
        "subscriptionId": SUB,
        "properties": {
            "state": "Enabled",
            "integrationAccount": {"id": f"{P}/Microsoft.Logic/integrationAccounts/ia"},
            "accessControl": {"triggers": {"allowedCallerIpAddresses": allowed}},
            "parameters": {
                "$connections": {"value": {"servicebus": {"connectionId": CONN}, "broken": "x"}}
            },
            "definition": {"triggers": triggers, "actions": _logic_actions()},
        },
    }


def test_logic_app_actions_triggers_and_connections():
    b = AzureAssetBuilder(SUB)
    d = b.add_row(_logic_row())
    assert {k: d.md.get(k) for k in ("state", "trigger_types", "action_count")} == {
        "state": "Enabled",
        "trigger_types": ["recurrence", "request", "apiconnection", "http"],
        "action_count": 8,
    }
    assert d.md["allowed_caller_ips"] == ["10.0.0.0/24", "1.2.3.4"]
    assert d.md["http_trigger"] is True
    assert _rels(d.relations) == [
        (f"{SUB_ID}/resourceGroups/rg", "CONTAINS", None, "resource group", True),
        (FN, "INVOKES", "INVOKES", "Function action", False),
        (CHILD, "INVOKES", "INVOKES", "Workflow action", False),
        (CONN, "INVOKES", "INVOKES", "ApiConnection action", False),
        ("api.example.com", "INVOKES", "INVOKES", "Http action", False),
        (CONN, "INVOKES", "TRIGGERED_BY", "apiconnection trigger", True),
        (CONN, "REFERENCES", "DEPENDS_ON", "API connection", False),
        (f"{P}/Microsoft.Logic/integrationAccounts/ia", "REFERENCES", "DEPENDS_ON", None, False),
    ]
    trigger = b.draft(f"{LA}/triggers/every_hour")
    assert trigger is not None and trigger.synthetic
    assert (trigger.name, trigger.type, trigger.region) == (
        "every_hour (Hour)",
        "microsoft.logic/workflows/triggers",
        "westeurope",
    )
    assert trigger.props == {"recurrence": {"frequency": "Hour", "interval": 1}}
    assert (LA, "MANAGES", "SCHEDULED_BY", "schedule", False) in _rels(trigger.relations)
    assert b.draft(f"{LA}/triggers/manual") is None  # only recurrences become schedules


def test_logic_app_with_odd_shapes():
    b = AzureAssetBuilder(SUB)
    d = b.add_row(
        {
            "id": f"{P}/Microsoft.Logic/workflows/empty",
            "type": "Microsoft.Logic/workflows",
            "properties": {
                "definition": {"triggers": "not a dict", "actions": ["nope"]},
                "parameters": {"$connections": {"value": []}},
            },
        }
    )
    assert {k: d.md.get(k) for k in ("state", "trigger_types", "action_count")} == {
        "state": None,
        "trigger_types": [],
        "action_count": 0,
    }
    assert d.md["allowed_caller_ips"] == [] and "http_trigger" not in d.md
    assert [r[1] for r in _rels(d.relations)] == ["CONTAINS"]


# ── API Management policies ──

SVC = f"{P}/Microsoft.ApiManagement/service/apim"
API = f"{SVC}/apis/orders"
_POLICY = """<policies><inbound>
<validate-jwt header-name="Authorization" failed-validation-httpcode="401">
  <openid-config url="https://login.microsoftonline.com/t1/v2.0/.well-known/openid-configuration" />
  <openid-config url="https://login.microsoftonline.com/t1/other" />
</validate-jwt>
<validate-azure-ad-token tenant-id="t2" />
<ip-filter action="allow"><address>1.2.3.4</address></ip-filter>
<rate-limit calls="5" renewal-period="60" />
<authentication-managed-identity resource="https://vault.azure.net" />
<set-backend-service backend-id="orders-fn" />
<set-backend-service backend-id="@(context.Variables['b'])" />
<set-backend-service base-url="https://legacy.example.com/api" />
<set-backend-service base-url="https://{{host}}/api" />
<send-request mode="new"><set-url>https://hooks.example.com/notify</set-url></send-request>
<send-request mode="new"><set-url>@(context.Variables["u"])</set-url></send-request>
</inbound></policies>"""


def test_policy_relations_full_document():
    b = AzureAssetBuilder(SUB)
    md = _policy_relations(b, API, SVC, _POLICY)
    assert md == {
        "jwt_validation": [
            {
                "kind": "validate-jwt",
                "header": "Authorization",
                "tenant_id": None,
                "openid_hosts": ["login.microsoftonline.com"],
            },
            {
                "kind": "validate-azure-ad-token",
                "header": None,
                "tenant_id": "t2",
                "openid_hosts": [],
            },
        ],
        "ip_filter": True,
        "rate_limited": True,
        "managed_identity_auth": True,
    }
    assert {owner for owner, _ in b._deferred} == {API.lower()}
    assert _rels(r for _, r in b._deferred) == [
        (f"{API}/authorizers/jwt", "REFERENCES", "DEPENDS_ON", "authorizer", False),
        (
            f"{SVC}/backends/orders-fn",
            "LOAD_BALANCER_TARGET",
            "SERVES_TRAFFIC_TO",
            "set-backend-service",
            False,
        ),
        ("legacy.example.com", "LOAD_BALANCER_TARGET", "SERVES_TRAFFIC_TO", None, False),
        ("hooks.example.com", "INVOKES", "INVOKES", "send-request", False),
    ]
    authorizer = b.draft(f"{API}/authorizers/jwt")
    assert authorizer is not None and authorizer.synthetic
    assert authorizer.name == "JWT validation"
    assert authorizer.md["validations"] == md["jwt_validation"]
    assert (
        "login.microsoftonline.com",
        "REFERENCES",
        "DEPENDS_ON",
        "OpenID configuration",
        False,
    ) in _rels(authorizer.relations)


def test_policy_relations_without_service_and_past_the_size_cap():
    b = AzureAssetBuilder(SUB)
    xml = '<set-backend-service backend-id="x" /><quota calls="1" />' + " " * 200_000
    md = _policy_relations(b, API, None, xml + "<ip-filter />")
    # no service: backend IDs can't be resolved; text past the cap is ignored
    assert md == {"ip_filter": None, "rate_limited": True, "managed_identity_auth": None}
    assert b._deferred == [] and b.drafts == []


def test_policy_relations_empty_document():
    b = AzureAssetBuilder(SUB)
    assert _policy_relations(b, API, SVC, "") == {
        "ip_filter": None,
        "rate_limited": None,
        "managed_identity_auth": None,
    }
    assert b._deferred == []
