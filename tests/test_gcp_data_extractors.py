"""Data service extractors: registration and the records no other test feeds.

``data_ext`` is split across modules (the database and warehouse ones now
live in ``databases``); these tests pin that every data type
still has exactly the extractors it had, in the same order, and that the
names other code imports from ``data_ext`` still resolve there.
"""

from __future__ import annotations

import pytest

from cloudg.inventory.gcp_relations import EXTRACTORS, GCPContext, extract
from cloudg.schema.models import EdgeType

SP = "//spanner.googleapis.com/projects/proj-a/instances/sp"
FS = "//firestore.googleapis.com/projects/proj-a/databases/(default)"

# Asset type -> extractor names, in run order, for the database and
# warehouse types, listed in the order they first register.
REGISTRY = {
    "spanner.googleapis.com/Instance": ["_spanner_instance"],
    "spanner.googleapis.com/Database": ["_spanner_database"],
    "spanner.googleapis.com/Backup": ["_spanner_backup"],
    "spanner.googleapis.com/InstancePartition": ["_spanner_partition"],
    "bigtableadmin.googleapis.com/Instance": ["_bigtable_instance"],
    "bigtableadmin.googleapis.com/Cluster": ["_bigtable_cluster"],
    "bigtableadmin.googleapis.com/Table": ["_bigtable_table"],
    "bigtableadmin.googleapis.com/LogicalView": ["_bigtable_table"],
    "bigtableadmin.googleapis.com/MaterializedView": ["_bigtable_table"],
    "bigtableadmin.googleapis.com/AuthorizedView": ["_bigtable_authorized_view"],
    "bigtableadmin.googleapis.com/Backup": ["_bigtable_backup"],
    "bigtableadmin.googleapis.com/AppProfile": ["_bigtable_app_profile"],
    "firestore.googleapis.com/Database": ["_firestore_database"],
    "firestore.googleapis.com/Backup": ["_firestore_backup"],
    "firestore.googleapis.com/BackupSchedule": ["_firestore_backup_schedule"],
    "bigquery.googleapis.com/Table": ["_bq_table"],
    "bigquery.googleapis.com/Routine": ["_bq_routine"],
    "bigquery.googleapis.com/Model": ["_bq_model"],
    "bigquery.googleapis.com/RowAccessPolicy": ["_bq_row_access"],
    "bigqueryconnection.googleapis.com/Connection": ["_bq_connection"],
    "bigquerydatatransfer.googleapis.com/TransferConfig": ["_bq_transfer"],
}


@pytest.mark.parametrize("asset_type,names", sorted(REGISTRY.items()))
def test_database_extractors_are_registered_once(asset_type, names):
    assert [fn.__name__ for fn in EXTRACTORS[asset_type]] == names


def test_database_types_register_before_the_rest_of_data_ext():
    order = list(EXTRACTORS)
    first_dataplex = order.index("dataplex.googleapis.com/Lake")
    assert all(order.index(t) < first_dataplex for t in REGISTRY)
    assert [t for t in order if t in REGISTRY] == list(REGISTRY)


def test_data_ext_still_exports_sql_table_refs():
    from cloudg.inventory.gcp_relations import data_ext

    assert data_ext.__all__ == ["sql_table_refs"]
    assert data_ext.sql_table_refs("SELECT * FROM `p.ds.t`", None) == [
        "//bigquery.googleapis.com/projects/p/datasets/ds/tables/t"
    ]


def _run(name, asset_type, data=None):
    return extract(GCPContext(name=name, asset_type=asset_type, data=data or {}))


def test_spanner_partition_sits_in_its_instance():
    out = _run(SP + "/instancePartitions/ip", "spanner.googleapis.com/InstancePartition")
    assert out.relations == [{"target": SP, "edge": EdgeType.CONTAINS.value, "reverse": True}]


@pytest.mark.parametrize(
    "data,recurrence",
    [
        ({"weeklyRecurrence": {"day": "MONDAY"}}, "weekly"),
        ({"dailyRecurrence": {}}, "daily"),
        ({}, "daily"),
    ],
)
def test_firestore_backup_schedule(data, recurrence):
    out = _run(
        FS + "/backupSchedules/s",
        "firestore.googleapis.com/BackupSchedule",
        {**data, "retention": "604800s"},
    )
    assert out.relations == [
        {
            "target": FS,
            "edge": EdgeType.MANAGES.value,
            "relationship": "BACKUP_TO",
            "description": "scheduled database backups",
        }
    ]
    assert out.metadata == {"retention": "604800s", "recurrence": recurrence}
