"""``AWSServiceMixin._asset``: the one place every deep AWS collector turns
what it read into a :class:`CloudAsset`."""

from __future__ import annotations

import pytest

from cloudg.inventory.aws_services._base import AWSServiceMixin, rel
from cloudg.schema.models import AssetType, CloudProvider, EdgeType

ARN = "arn:aws:sqs:us-east-1:111111111111:jobs"


class _Collector(AWSServiceMixin):
    def __init__(self, region: str = "us-east-1") -> None:
        self._region = region
        self._account_id = "111111111111"


def test_minimal_asset_uses_collector_defaults():
    a = _Collector()._asset(arn=ARN, name="jobs", asset_type=AssetType.MESSAGE_QUEUE)
    assert a.arn == ARN
    assert a.name == "jobs"
    assert a.asset_type == AssetType.MESSAGE_QUEUE
    assert a.provider == CloudProvider.AWS
    assert a.region == "us-east-1"
    assert a.account_id == "111111111111"
    assert a.tags == {}
    assert a.metadata == {}
    assert a.raw_data == {}
    assert a.is_internet_exposed is False


def test_every_optional_part_is_applied():
    relation = rel("arn:aws:kms:us-east-1:111111111111:key/k", EdgeType.REFERENCES, "ENCRYPTED_BY")
    raw = {"QueueUrl": "https://sqs/jobs"}
    a = _Collector()._asset(
        arn=ARN,
        name="jobs",
        asset_type=AssetType.MESSAGE_QUEUE,
        region="eu-west-1",
        tags=[{"Key": "env", "Value": "prod"}],
        metadata={"fifo": True},
        relations=[relation, None],
        raw=raw,
        exposed=True,
        aliases=["https://sqs/jobs", None, ""],
    )
    assert a.region == "eu-west-1"
    assert a.tags == {"env": "prod"}
    assert a.metadata == {"fifo": True, "relations": [relation], "aliases": ["https://sqs/jobs"]}
    assert a.raw_data == raw
    assert a.is_internet_exposed is True


def test_empty_name_falls_back_to_the_arn():
    assert _Collector()._asset(arn=ARN, name="", asset_type=AssetType.MESSAGE_QUEUE).name == ARN


def test_empty_region_is_kept_for_global_resources():
    a = _Collector()._asset(arn=ARN, name="jobs", asset_type=AssetType.MESSAGE_QUEUE, region="")
    assert a.region == ""


def test_caller_metadata_is_copied_not_mutated():
    md = {"fifo": False}
    a = _Collector()._asset(
        arn=ARN,
        name="jobs",
        asset_type=AssetType.MESSAGE_QUEUE,
        metadata=md,
        relations=[rel("x", EdgeType.REFERENCES)],
        aliases=["alias"],
    )
    assert md == {"fifo": False}
    assert a.metadata is not md
    assert "relations" in a.metadata and "aliases" in a.metadata


def test_only_empty_relations_and_aliases_add_nothing():
    a = _Collector()._asset(
        arn=ARN,
        name="jobs",
        asset_type=AssetType.MESSAGE_QUEUE,
        metadata={"relations": ["kept"], "aliases": ["kept"]},
        relations=[None, {}],
        aliases=[None, ""],
    )
    assert a.metadata == {"relations": ["kept"], "aliases": ["kept"]}


def test_relations_and_aliases_may_be_generators():
    a = _Collector()._asset(
        arn=ARN,
        name="jobs",
        asset_type=AssetType.MESSAGE_QUEUE,
        relations=(rel(t, EdgeType.REFERENCES) for t in ("a", "")),
        aliases=(x for x in ("one", None)),
    )
    assert [r["target"] for r in a.metadata["relations"]] == ["a"]
    assert a.metadata["aliases"] == ["one"]


def test_none_tags_and_raw_become_empty():
    a = _Collector()._asset(
        arn=ARN, name="jobs", asset_type=AssetType.MESSAGE_QUEUE, tags=None, raw=None
    )
    assert a.tags == {}
    assert a.raw_data == {}


def test_unknown_keyword_is_rejected():
    with pytest.raises(TypeError):
        _Collector()._asset(arn=ARN, name="jobs", asset_type=AssetType.MESSAGE_QUEUE, regoin="x")


def test_positional_arguments_are_rejected():
    with pytest.raises(TypeError):
        _Collector()._asset(ARN, "jobs", AssetType.MESSAGE_QUEUE)  # type: ignore[misc]


def test_required_keywords_are_required():
    with pytest.raises(TypeError):
        _Collector()._asset(arn=ARN, name="jobs")  # type: ignore[call-arg]


def test_disabled_asset_placeholder():
    a = _Collector("ap-south-1")._disabled_asset(
        "guardduty", AssetType.THREAT_DETECTOR, "GuardDuty"
    )
    assert a.arn == "cloudg:aws:guardduty:ap-south-1:111111111111:not-enabled"
    assert a.name == "GuardDuty (not enabled)"
    assert a.region == "ap-south-1"
    assert a.metadata == {
        "security_service": "guardduty",
        "enabled": False,
        "status": "not enabled",
        "aliases": ["aws-security:guardduty:ap-south-1:111111111111"],
    }
