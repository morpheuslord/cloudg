"""Characterization tests for the Azure NetApp Files volume extractor.

These pin down exactly what ``_x_netapp_volume`` adds to a draft (relations,
aliases, metadata) and what it defers onto other assets, so the extractor
can be split into smaller helpers without changing its output.
"""

from __future__ import annotations

from typing import Any

import pytest

from cloudg.inventory.azure_graph import AzureAssetBuilder, asset_type_from_arm
from cloudg.inventory.azure_graph.registry import _EXTRACTORS, _Draft
from cloudg.schema.models import EdgeType
from tests.test_azure_inventory import SUB

VOLUME_TYPE = "microsoft.netapp/netappaccounts/capacitypools/volumes"
P = f"/subscriptions/{SUB}/resourceGroups/rg-x/providers"
SNET = f"{P}/Microsoft.Network/virtualNetworks/vnet/subnets/anf"
ACCOUNT = f"{P}/Microsoft.NetApp/netAppAccounts/anf"
VOL = f"{ACCOUNT}/capacityPools/p1/volumes/data"
REMOTE = f"{P}/Microsoft.NetApp/netAppAccounts/anf-dr/capacityPools/p1/volumes/data"
BVAULT = f"{ACCOUNT}/backupVaults/bv"
BPOLICY = f"{ACCOUNT}/backupPolicies/daily"
SNAP = f"{ACCOUNT}/snapshotPolicies/hourly"

CONTAINS = EdgeType.CONTAINS.value
REFERENCES = EdgeType.REFERENCES.value
MANAGES = EdgeType.MANAGES.value

SUBNET_REL = {
    "target": SNET,
    "edge": CONTAINS,
    "relationship": "SUBNET_CONTAINS_INSTANCE",
    "reverse": True,
}
VAULT_REL = {
    "target": BVAULT,
    "edge": REFERENCES,
    "relationship": "BACKUP_TO",
    "description": "NetApp backup",
}
POLICY_REL = {
    "target": BPOLICY,
    "edge": REFERENCES,
    "relationship": "DEPENDS_ON",
    "description": "backup policy",
}
SNAPSHOT_DEFER = (
    SNAP.lower(),
    {
        "target": VOL,
        "edge": MANAGES,
        "relationship": "SCHEDULED_BY",
        "description": "snapshot policy",
    },
)


def _replication_rel(reverse: bool, schedule: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"target": REMOTE, "edge": REFERENCES, "relationship": "REPLICATES_TO"}
    if reverse:
        out["reverse"] = True
    out["description"] = "cross-region replication"
    out["properties"] = {"schedule": schedule} if schedule else {}
    return out


class _VolumeRun:
    """Runs the registered NetApp volume extractor on one draft and keeps the results."""

    def __init__(self, props: Any, md: dict[str, Any] | None = None) -> None:
        self.builder = AzureAssetBuilder(SUB)
        self.draft = _Draft(
            row={"id": VOL, "type": VOLUME_TYPE, "properties": props},
            id=VOL,
            type=VOLUME_TYPE,
            name="data",
            props=props,
            asset_type=asset_type_from_arm(VOLUME_TYPE),
            region="eastus",
            account_id=SUB,
            tags={},
            md=dict(md or {}),
        )
        for fn in _EXTRACTORS[VOLUME_TYPE]:
            fn(self.draft, self.builder)

    @property
    def relations(self) -> list[dict[str, Any]]:
        return self.draft.relations

    @property
    def deferred(self) -> list[tuple[str, dict[str, Any]]]:
        return self.builder._deferred


def _full_props(endpoint: str = "src") -> dict[str, Any]:
    return {
        "subnetId": SNET,
        "mountTargets": [{"ipAddress": "10.0.0.20"}, {"ipAddress": "10.0.0.21"}],
        "protocolTypes": ["NFSv4.1", "CIFS"],
        "exportPolicy": {
            "rules": [{"allowedClients": "10.0.0.0/8"}, {"allowedClients": "0.0.0.0/0"}]
        },
        "dataProtection": {
            "replication": {
                "endpointType": endpoint,
                "remoteVolumeResourceId": REMOTE,
                "replicationSchedule": "hourly",
            },
            "backup": {"backupVaultId": BVAULT, "backupPolicyId": BPOLICY},
            "snapshot": {"snapshotPolicyId": SNAP},
        },
    }


class TestRegistration:
    def test_only_the_volume_extractor_is_registered(self):
        assert [f.__name__ for f in _EXTRACTORS[VOLUME_TYPE]] == ["_x_netapp_volume"]


class TestFullyProtectedVolume:
    def test_relations_in_order(self):
        run = _VolumeRun(_full_props())
        assert run.relations == [
            SUBNET_REL,
            _replication_rel(reverse=False, schedule="hourly"),
            VAULT_REL,
            POLICY_REL,
        ]

    def test_snapshot_policy_is_deferred_onto_the_policy(self):
        assert _VolumeRun(_full_props()).deferred == [SNAPSHOT_DEFER]

    def test_mount_target_ips_become_aliases(self):
        assert _VolumeRun(_full_props()).draft.aliases == ["10.0.0.20", "10.0.0.21"]

    def test_export_metadata(self):
        md = _VolumeRun(_full_props()).draft.md
        assert md == {
            "protocols": ["NFSv4.1", "CIFS"],
            "export_clients": ["10.0.0.0/8", "0.0.0.0/0"],
            "open_export": True,
        }

    def test_existing_metadata_is_kept(self):
        md = _VolumeRun(_full_props(), md={"kept": 1}).draft.md
        assert md["kept"] == 1 and md["open_export"] is True


class TestReplicationDirection:
    @pytest.mark.parametrize("endpoint", ["dst", "DST", "Dst"])
    def test_destination_points_the_edge_back(self, endpoint):
        run = _VolumeRun(_full_props(endpoint))
        assert run.relations[1] == _replication_rel(reverse=True, schedule="hourly")

    @pytest.mark.parametrize("endpoint", ["src", "SRC", None, "", "destination", 7])
    def test_anything_else_is_the_source(self, endpoint):
        run = _VolumeRun(_full_props(endpoint))
        assert run.relations[1] == _replication_rel(reverse=False, schedule="hourly")

    def test_missing_schedule_leaves_empty_properties(self):
        props = _full_props()
        del props["dataProtection"]["replication"]["replicationSchedule"]
        assert _VolumeRun(props).relations[1] == _replication_rel(reverse=False, schedule=None)


class TestPartialProtection:
    def test_snapshot_only(self):
        run = _VolumeRun({"dataProtection": {"snapshot": {"snapshotPolicyId": SNAP}}})
        assert run.relations == []
        assert run.deferred == [SNAPSHOT_DEFER]

    def test_backup_vault_without_policy(self):
        run = _VolumeRun({"dataProtection": {"backup": {"backupVaultId": BVAULT}}})
        assert run.relations == [VAULT_REL]
        assert run.deferred == []

    def test_empty_snapshot_policy_is_not_deferred(self):
        run = _VolumeRun({"dataProtection": {"snapshot": {"snapshotPolicyId": ""}}})
        assert run.deferred == []

    def test_keys_are_matched_case_insensitively(self):
        run = _VolumeRun(
            {
                "SubnetId": SNET,
                "DataProtection": {"Backup": {"BackupVaultId": BVAULT}},
                "ProtocolTypes": ["NFSv3"],
            }
        )
        assert run.relations == [SUBNET_REL, VAULT_REL]
        assert run.draft.md["protocols"] == ["NFSv3"]


class TestExportPolicy:
    @pytest.mark.parametrize("clients", ["*", "0.0.0.0/0", "  0.0.0.0/0  ", " * "])
    def test_world_open_rules(self, clients):
        md = _VolumeRun({"exportPolicy": {"rules": [{"allowedClients": clients}]}}).draft.md
        assert md["open_export"] is True
        assert md["export_clients"] == [clients]

    @pytest.mark.parametrize("clients", ["10.0.0.0/8", "0.0.0.0/1", "", None, "*,10.0.0.1"])
    def test_restricted_rules(self, clients):
        md = _VolumeRun({"exportPolicy": {"rules": [{"allowedClients": clients}]}}).draft.md
        assert md["open_export"] is False
        assert md["export_clients"] == [clients]

    def test_single_rule_object_is_treated_as_a_list(self):
        md = _VolumeRun({"exportPolicy": {"rules": {"allowedClients": "*"}}}).draft.md
        assert md["export_clients"] == ["*"] and md["open_export"] is True

    def test_single_protocol_string_is_wrapped(self):
        assert _VolumeRun({"protocolTypes": "NFSv3"}).draft.md["protocols"] == ["NFSv3"]


class TestEmptyAndJunkInput:
    def test_empty_properties(self):
        run = _VolumeRun({})
        assert run.relations == []
        assert run.deferred == []
        assert run.draft.aliases == []
        assert run.draft.md == {"protocols": [], "export_clients": [], "open_export": False}

    @pytest.mark.parametrize("junk", ["garbage", 42, [], ["x"], None, True])
    def test_junk_data_protection_is_ignored(self, junk):
        run = _VolumeRun({"subnetId": SNET, "dataProtection": junk})
        assert run.relations == [SUBNET_REL]
        assert run.deferred == []

    def test_junk_mount_targets_and_rules(self):
        run = _VolumeRun(
            {
                "mountTargets": "not-a-list",
                "exportPolicy": {"rules": ["x", 3, None, {"allowedClients": "*"}]},
            }
        )
        assert run.draft.aliases == []
        assert run.draft.md["export_clients"] == [None, None, None, "*"]
        assert run.draft.md["open_export"] is True

    def test_non_string_ids_add_no_relations(self):
        run = _VolumeRun(
            {
                "subnetId": 12,
                "dataProtection": {
                    "replication": {"remoteVolumeResourceId": {"id": REMOTE}},
                    "backup": {"backupVaultId": ["x"], "backupPolicyId": None},
                },
            }
        )
        assert run.relations == []

    def test_self_reference_is_dropped(self):
        run = _VolumeRun({"dataProtection": {"replication": {"remoteVolumeResourceId": VOL}}})
        assert run.relations == []

    def test_non_string_mount_ip_is_not_an_alias(self):
        run = _VolumeRun({"mountTargets": [{"ipAddress": 10}, {"ipAddress": ""}, {}]})
        assert run.draft.aliases == []
