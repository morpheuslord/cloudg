"""What decides who gets in: policies, access lists, blocks and firewalls as metadata."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import boto3
import pytest
from moto import mock_aws

from cloudg.collectors.aws_services import InternetBlocks
from cloudg.inventory.aws_deep import AWSDeepInventoryCollector
from cloudg.inventory.aws_services._base import public_statements
from cloudg.inventory.aws_services.platform.load_balancing import _classic_listeners
from cloudg.inventory.aws_services.platform.storage import _s3_acl_public
from cloudg.inventory.aws_services.serverless.apigateway import _api_policy
from cloudg.inventory.gcp_deep import GCPDeepInventoryCollector
from cloudg.inventory.gcp_relations.names import scrub
from cloudg.schema.models import EdgeType
from tests.azure_fakes import arm_row, collect_linked
from tests.test_azure_inventory import SUB, _row
from tests.test_gcp_inventory import (
    PROJECT,
    PROJECT_ASSET,
    C,
    FakeAssetClient,
    _collect,
    by_arn,
    has_edge,
    res,
)

REGION = "eu-west-1"
PROVIDERS = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers"
CRM = "//cloudresourcemanager.googleapis.com/"


def _policy(*statements: dict[str, Any]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


OFFICE = {
    "Effect": "Allow",
    "Principal": "*",
    "Action": "sqs:SendMessage",
    "Resource": "*",
    "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
}


# -- a policy ------------------------------------------------------------------------------------


def test_only_the_statements_about_everybody_are_kept():
    policy = _policy(
        OFFICE,
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"}, "Action": "sqs:*"},
        {"Effect": "Deny", "Principal": {"AWS": "*"}, "NotAction": ["sqs:GetQueueUrl"]},
        {"Effect": "Deny", "NotPrincipal": {"AWS": "arn:aws:iam::1:root"}, "Action": "sqs:*"},
    )
    assert public_statements(policy) == [
        {
            "effect": "Allow",
            "actions": ["sqs:SendMessage"],
            "conditions": {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}},
        },
        {
            "effect": "Deny",
            "actions": [],
            "conditions": {},
            "not_actions": ["sqs:GetQueueUrl"],
        },
        {"effect": "Deny", "actions": ["sqs:*"], "conditions": {}, "not_principal": True},
    ]


@pytest.mark.parametrize("policy", [None, "", "{", "[]", {"Statement": "x"}])
def test_no_policy_or_a_broken_one_has_no_statements(policy):
    assert public_statements(policy) == []


def test_the_policy_of_a_rest_api_is_read_with_its_escaped_quotes():
    escaped = _policy(OFFICE).replace('"', '\\"')
    assert public_statements(_api_policy(escaped))[0]["effect"] == "Allow"
    assert _api_policy(None) is None


# -- AWS -----------------------------------------------------------------------------------------


@mock_aws
def test_a_queue_and_a_bucket_say_whom_they_let_in(monkeypatch):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    session = boto3.Session(region_name=REGION)
    sqs = session.client("sqs")
    sqs.create_queue(QueueName="plain")
    sqs.create_queue(QueueName="office", Attributes={"Policy": _policy(OFFICE)})
    session.client("s3").create_bucket(
        Bucket="files", CreateBucketConfiguration={"LocationConstraint": REGION}
    )
    collector = AWSDeepInventoryCollector(
        session=session,
        region=REGION,
        account_id="123456789012",
        kubernetes=False,
        tagging_sweep=False,
        services=["sqs", "s3"],
    )
    found = {a.name: a.metadata for a in asyncio.run(collector.collect())}
    assert found["plain"]["public_statements"] == []
    assert found["office"]["public_statements"][0]["actions"] == ["sqs:SendMessage"]
    assert found["files"]["public_statements"] == []
    assert found["files"]["acl_allows_public"] == []


def test_an_access_list_for_everybody_is_told_from_one_for_accounts():
    def grant(group: str, permission: str) -> dict[str, Any]:
        uri = f"http://acs.amazonaws.com/groups/global/{group}"
        return {"Grantee": {"Type": "Group", "URI": uri}, "Permission": permission}

    acl = {"Grants": [grant("AllUsers", "READ"), grant("AuthenticatedUsers", "WRITE")]}
    assert _s3_acl_public(acl) == ["READ"]
    assert _s3_acl_public({}) is None


def test_the_listeners_of_a_classic_load_balancer():
    listener = {"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstancePort": 8443}
    assert _classic_listeners({"ListenerDescriptions": [{"Listener": listener}]}) == [
        {"port": 443, "protocol": "HTTPS", "target_port": 8443}
    ]
    assert _classic_listeners({}) == []


class _Ec2:
    def __init__(self, mode: str, *exclusions: tuple[str, str, str]) -> None:
        self.mode, self.exclusions = mode, exclusions

    async def describe_vpc_block_public_access_options(self) -> dict[str, Any]:
        return {"VpcBlockPublicAccessOptions": {"InternetGatewayBlockMode": self.mode}}

    async def describe_vpc_block_public_access_exclusions(self, **said: Any) -> dict[str, Any]:
        n = int(said.get("NextToken", 0))
        arn, mode, state = self.exclusions[n]
        row = {"ResourceArn": arn, "InternetGatewayExclusionMode": mode, "State": state}
        more = {"NextToken": str(n + 1)} if n + 1 < len(self.exclusions) else {}
        return {"VpcBlockPublicAccessExclusions": [row], **more}


def test_the_block_of_a_network_and_its_exclusions():
    arn = "arn:aws:ec2:eu-west-1:1:{}".format
    ec2 = _Ec2(
        "block-bidirectional",
        (arn("vpc/vpc-1"), "allow-egress", "create-complete"),
        (arn("subnet/subnet-1"), "allow-bidirectional", "create-complete"),
        (arn("subnet/subnet-2"), "allow-bidirectional", "delete-complete"),
    )
    blocks = asyncio.run(InternetBlocks.read(ec2))
    modes = {
        s: blocks.of(s, "vpc-1")["internet_gateway_exclusion"] for s in ("subnet-1", "subnet-2")
    }
    assert modes == {"subnet-1": "allow-bidirectional", "subnet-2": "allow-egress"}
    assert blocks.of("vpc-2") == {
        "internet_gateway_block_mode": "block-bidirectional",
        "internet_gateway_exclusion": None,
    }


def test_a_block_that_could_not_be_read_is_none():
    assert asyncio.run(InternetBlocks.read(object())).of("vpc-1") == {
        "internet_gateway_block_mode": None,
        "internet_gateway_exclusion": None,
    }


# -- Azure ---------------------------------------------------------------------------------------


def test_the_firewalls_of_databases_and_queues():
    pg = f"{PROVIDERS}/Microsoft.DBforPostgreSQL/flexibleServers/pg"
    redis = f"{PROVIDERS}/Microsoft.Cache/redis/cache"
    bus = f"{PROVIDERS}/Microsoft.ServiceBus/namespaces/bus"
    rows = [
        _row(pg, "microsoft.dbforpostgresql/flexibleservers", {}),
        _row(redis, "microsoft.cache/redis", {}),
        _row(bus, "microsoft.servicebus/namespaces", {}),
    ]
    kind = "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules"

    def rule(name: str, start: str, end: str) -> dict[str, Any]:
        where = {"startIpAddress": start, "endIpAddress": end}
        return arm_row(f"{pg}/firewallRules/{name}", kind, where)

    routes = {
        f"{pg}/firewallRules": [
            rule("office", "203.0.113.0", "203.0.113.9"),
            rule("azure", "0.0.0.0", "0.0.0.0"),
        ],
        f"{redis}/firewallRules": [],
        f"{bus}/networkRuleSets/default": arm_row(
            f"{bus}/networkRuleSets/default",
            "Microsoft.ServiceBus/Namespaces/NetworkRuleSets",
            {"defaultAction": "Deny", "ipRules": [{"ipMask": "203.0.113.4", "action": "Allow"}]},
        ),
    }
    out = collect_linked({"resources": rows}, routes, child_resources=True)
    found = {a.name: a.metadata for a in out.assets}
    office = {"name": "office", "start": "203.0.113.0", "end": "203.0.113.9"}
    assert found["pg"]["firewall_rules"] == [office]
    assert found["pg"]["allow_azure_services"] is True
    assert found["cache"]["firewall_rules"] == []
    assert found["bus"]["network_default_action"] == "Deny"
    assert found["bus"]["ip_rules"] == ["203.0.113.4"]
    assert not any("firewallrules" in str(a.arn).lower() for a in out.assets)


# -- Google Cloud --------------------------------------------------------------------------------


def _google() -> tuple[list, list]:
    policy = "//compute.googleapis.com/locations/global/firewallPolicies/12"
    rule = {
        "direction": "INGRESS",
        "action": "deny",
        "priority": 10,
        "match": {"srcRegionCodes": ["AQ"], "layer4Configs": [{"ipProtocol": "all"}]},
        "targetServiceAccounts": ["app@proj-a.iam.gserviceaccount.com"],
    }
    associations = [{"attachmentTarget": "folders/77"}]
    folder = f"{CRM}folders/77"
    maker = "projects/1/zones/us-central1-a/instanceGroupManagers/web"
    items = [{"key": "created-by", "value": maker}, {"key": "token", "value": "hidden"}]
    network = {"networkFirewallPolicyEnforcementOrder": "BEFORE_CLASSIC_FIREWALL"}
    cluster = "//container.googleapis.com/projects/proj-a/locations/us-central1/clusters/gke1"
    dns = {"dnsEndpointConfig": {"allowExternalTraffic": True}}
    records = [
        res(folder, "cloudresourcemanager.googleapis.com/Folder", {"displayName": "f"}),
        res(
            policy,
            "compute.googleapis.com/FirewallPolicy",
            {"rules": [rule], "associations": associations},
        ),
        res(C + "global/networks/net1", "compute.googleapis.com/Network", network),
        res(
            C + "zones/us-central1-a/instances/web-1",
            "compute.googleapis.com/Instance",
            {"metadata": {"items": items}},
        ),
        res(
            C + "zones/us-central1-a/instances/db-1",
            "compute.googleapis.com/Instance",
            {"metadata": {"items": items[1:]}},
        ),
        res(cluster, "container.googleapis.com/Cluster", {"controlPlaneEndpointsConfig": dns}),
        res(f"{cluster}2", "container.googleapis.com/Cluster", {"name": "gke12"}),
    ]
    client = FakeAssetClient([PROJECT_ASSET, *records])
    collector = GCPDeepInventoryCollector(PROJECT, credentials=None, client=client)
    assets, edges, _ = _collect(collector)
    assert has_edge(edges, by_arn(assets, policy), by_arn(assets, folder), EdgeType.GOVERNS)
    return assets, [policy, cluster]


def test_what_decides_who_gets_in_on_google_cloud():
    assets, (policy, cluster) = _google()
    [rule] = by_arn(assets, policy).metadata["ingress_rules"]
    assert rule["narrowed_by"] == ["srcRegionCodes"]
    assert rule["target_service_accounts"] == ["app@proj-a.iam.gserviceaccount.com"]
    assert rule["targets"] == rule["target_secure_tags"] == []
    net = by_arn(assets, C + "global/networks/net1").metadata
    assert net["firewall_policy_order"] == "BEFORE_CLASSIC_FIREWALL"
    machine = by_arn(assets, C + "zones/us-central1-a/instances/web-1").metadata
    assert machine["created_by"].endswith("instanceGroupManagers/web")
    assert "hidden" not in json.dumps(machine)
    by_hand = by_arn(assets, C + "zones/us-central1-a/instances/db-1").metadata
    assert by_hand["created_by"] == ""
    assert by_arn(assets, cluster).metadata["dns_endpoint_external"] is True
    assert "dns_endpoint_external" not in by_arn(assets, f"{cluster}2").metadata


def test_only_the_name_of_a_group_manager_survives_the_scrub():
    value = "projects/1/zones/z/instanceGroupManagers/web; password=x"
    data = {"metadata": {"items": [{"key": "created-by", "value": value}]}}
    assert "password" not in json.dumps(scrub(data))
