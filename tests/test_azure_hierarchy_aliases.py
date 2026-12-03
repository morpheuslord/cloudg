"""Characterization tests for subscription vending aliases in the Azure hierarchy.

Aliases are read through ARM REST next to the Resource Graph hierarchy
query. Every failure is best-effort: denied or missing listings are quiet,
anything else is reported through ``errors``, and the hierarchy still maps.
"""

from __future__ import annotations

from typing import Any

import pytest

from cloudg.exceptions import CredentialError
from cloudg.inventory.azure_graph.rest import AzureRestError
from cloudg.inventory.azure_hierarchy import discover_azure_hierarchy
from cloudg.schema.models import AssetType, EdgeType
from tests.azure_fakes import FakeArm, TypedFakeGraph

SUB = "11111111-2222-3333-4444-555555555555"
ALIASES = "/providers/Microsoft.Subscription/aliases"
ALIAS = f"{ALIASES}/team-a-prod"


def _graph() -> TypedFakeGraph:
    return TypedFakeGraph(
        {
            "resourcecontainers": [
                {
                    "id": f"/subscriptions/{SUB}",
                    "name": "team-a-prod",
                    "type": "microsoft.resources/subscriptions",
                    "subscriptionId": SUB,
                    "properties": {},
                }
            ]
        }
    )


def _discover(arm_factory: Any, errors: list[str] | None = None, **kwargs: Any) -> list:
    return discover_azure_hierarchy(
        object(),
        lambda c: _graph(),
        include_policies=False,
        errors=errors,
        arm_client_factory=arm_factory,
        **kwargs,
    )


def _aliases(assets: list) -> dict:
    return {a.arn: a for a in assets if a.asset_type == AssetType.PROVISIONED_PRODUCT}


class _Raising:
    """ARM client whose ``list`` raises the given exception."""

    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def list(self, *args: Any, **kwargs: Any) -> list:
        raise self.exc


def test_alias_asset_shape():
    arm = FakeArm(
        {
            ALIASES: [
                {
                    "id": ALIAS,
                    "name": "team-a-prod",
                    "properties": {
                        "subscriptionId": SUB,
                        "provisioningState": "Succeeded",
                        "workload": "Production",
                        "billingScope": "/billingAccounts/1/enrollmentAccounts/2",
                        "managementGroupId": "/providers/Microsoft.Management/managementGroups/corp",
                    },
                }
            ]
        }
    )
    errors: list[str] = []
    asset = _aliases(_discover(lambda c: arm, errors))[ALIAS]
    assert errors == []
    assert asset.name == "team-a-prod"
    assert asset.region == "global" and asset.account_id is None
    md = asset.metadata
    assert md["resource_type"] == "microsoft.subscription/aliases"
    assert md["subscription_id"] == SUB
    assert md["provisioning_state"] == "Succeeded"
    assert md["workload"] == "Production"
    assert md["billing_scope"] == "/billingAccounts/1/enrollmentAccounts/2"
    assert md["aliases"] == [ALIAS.lower()]
    manages, contained = md["relations"]
    assert manages == {
        "target": f"/subscriptions/{SUB}",
        "edge": EdgeType.MANAGES.value,
        "relationship": "OWNED_BY",
        "description": "subscription vending alias",
    }
    assert contained["edge"] == EdgeType.CONTAINS.value
    assert contained["relationship"] == "ORG_CONTAINS_ACCOUNT"
    assert contained["reverse"] is True
    assert contained["target"].lower().endswith("/managementgroups/corp")
    assert arm.calls == [("list", ALIASES, {})]


def test_odd_alias_rows():
    arm = FakeArm(
        {
            ALIASES: [
                {"name": "no id"},
                {"id": "", "name": "empty id"},
                {"id": f"{ALIASES}/bare", "properties": None},
                {"id": f"{ALIASES}/pending", "name": "", "properties": {"workload": None}},
            ]
        }
    )
    found = _aliases(_discover(lambda c: arm))
    assert sorted(found) == [f"{ALIASES}/bare", f"{ALIASES}/pending"]
    bare = found[f"{ALIASES}/bare"]
    assert bare.name == "bare"  # falls back to the last id segment
    assert "relations" not in bare.metadata  # no subscription, no management group
    assert "subscription_id" not in bare.metadata
    assert found[f"{ALIASES}/pending"].name == "pending"


def test_no_alias_rows():
    assert _aliases(_discover(lambda c: FakeArm({ALIASES: []}))) == {}


@pytest.mark.parametrize("status", [401, 403, 400, 404, 405, 409])
def test_denied_or_missing_listing_is_quiet(status):
    errors: list[str] = []
    assets = _discover(lambda c: _Raising(AzureRestError(status, ALIASES, "nope")), errors)
    assert _aliases(assets) == {} and errors == []
    assert any(a.asset_type == AssetType.CLOUD_ACCOUNT for a in assets)


@pytest.mark.parametrize("status", [429, 500, 503])
def test_other_rest_errors_are_reported(status):
    errors: list[str] = []
    assets = _discover(lambda c: _Raising(AzureRestError(status, ALIASES, "boom")), errors)
    assert _aliases(assets) == {}
    assert len(errors) == 1 and errors[0].startswith(f"subscription aliases: HTTP {status}")


def test_credential_error_is_quiet():
    def no_token(credential: Any) -> Any:
        raise CredentialError("azure", "no token")

    errors: list[str] = []
    assets = _discover(no_token, errors)
    assert _aliases(assets) == {} and errors == []
    assert any(a.asset_type == AssetType.CLOUD_ACCOUNT for a in assets)


def test_unexpected_error_is_reported():
    errors: list[str] = []
    assets = _discover(lambda c: _Raising(RuntimeError("socket closed")), errors)
    assert _aliases(assets) == {}
    assert errors == ["subscription aliases: socket closed"]


@pytest.mark.parametrize(
    "exc", [AzureRestError(500, ALIASES), RuntimeError("x"), CredentialError("azure", "x")]
)
def test_failures_without_an_error_list(exc):
    assets = _discover(lambda c: _Raising(exc), None)
    assert _aliases(assets) == {}


def test_aliases_can_be_turned_off():
    def never(credential: Any) -> Any:
        raise AssertionError("the ARM client must not be built")

    assets = _discover(never, subscription_aliases=False)
    assert _aliases(assets) == {}
