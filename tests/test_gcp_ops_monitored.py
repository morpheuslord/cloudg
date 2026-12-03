"""How a Cloud Monitoring resource type and its labels name one GCP resource.

``_monitored`` backs both alert-policy filters and uptime checks, so each
monitored-resource type gets a row here for the label set that resolves,
plus the rows where a label, the project or the location is missing.
"""

from __future__ import annotations

import pytest

from cloudg.inventory.gcp_relations import GCPContext, extract
from cloudg.inventory.gcp_relations.ops import _monitored, filter_targets

P = "proj-a"
L = "us-central1"
GCE = "//compute.googleapis.com/projects/proj-a/zones/us-central1-a/instances/42"
RUN = f"//run.googleapis.com/projects/{P}/locations/{L}"
FN = f"//cloudfunctions.googleapis.com/projects/{P}/locations/{L}/functions/fn"
GKE = f"//container.googleapis.com/projects/{P}/locations/{L}/clusters/gke1"

RESOLVES = [
    ("gce_instance", {"instance_id": "42", "zone": "us-central1-a"}, GCE),
    ("gce_instance", {"instance_id": "42"}, "gcp-instance-id:proj-a/42"),
    # a location label alone is not a zone, so the instance stays unplaced
    ("gce_instance", {"instance_id": "42", "location": L}, "gcp-instance-id:proj-a/42"),
    ("gcs_bucket", {"bucket_name": "media"}, "//storage.googleapis.com/media"),
    ("pubsub_topic", {"topic_id": "t"}, f"//pubsub.googleapis.com/projects/{P}/topics/t"),
    (
        "pubsub_subscription",
        {"subscription_id": "s"},
        f"//pubsub.googleapis.com/projects/{P}/subscriptions/s",
    ),
    (
        "bigquery_dataset",
        {"dataset_id": "ds"},
        f"//bigquery.googleapis.com/projects/{P}/datasets/ds",
    ),
    (
        "spanner_instance",
        {"instance_id": "sp"},
        f"//spanner.googleapis.com/projects/{P}/instances/sp",
    ),
    (
        "https_lb_rule",
        {"forwarding_rule_name": "fr"},
        f"//compute.googleapis.com/projects/{P}/global/forwardingRules/fr",
    ),
    (
        "cloudsql_database",
        {"database_id": "other:db1"},
        "//cloudsql.googleapis.com/projects/other/instances/db1",
    ),
    # only the first colon splits project from instance
    (
        "cloudsql_database",
        {"database_id": "other:db:1"},
        "//cloudsql.googleapis.com/projects/other/instances/db:1",
    ),
    # empty halves are passed through as they are
    (
        "cloudsql_database",
        {"database_id": ":db1"},
        "//cloudsql.googleapis.com/projects//instances/db1",
    ),
    ("cloud_run_revision", {"location": L, "service_name": "svc"}, f"{RUN}/services/svc"),
    ("cloud_run_revision", {"location": L, "job_name": "j"}, f"{RUN}/jobs/j"),
    # a service name wins over a job name
    (
        "cloud_run_job",
        {"location": L, "service_name": "svc", "job_name": "j"},
        f"{RUN}/services/svc",
    ),
    ("cloud_run_job", {"region": L, "job_name": "j"}, f"{RUN}/jobs/j"),
    ("cloud_function", {"region": L, "function_name": "fn"}, FN),
    ("cloud_run_function", {"location": L, "function_name": "fn"}, FN),
    ("k8s_cluster", {"location": L, "cluster_name": "gke1"}, GKE),
    ("k8s_container", {"location": L, "cluster_name": "gke1", "pod_name": "x"}, GKE),
    ("k8s_node", {"zone": L, "cluster_name": "gke1"}, GKE),
    (
        "redis_instance",
        {"instance_id": f"projects/{P}/locations/{L}/instances/r"},
        f"//redis.googleapis.com/projects/{P}/locations/{L}/instances/r",
    ),
    # location beats region beats zone
    ("cloud_function", {"location": L, "region": "x", "zone": "y", "function_name": "fn"}, FN),
    (
        "cloud_function",
        {"region": L, "zone": "y", "function_name": "fn"},
        FN,
    ),
]

UNRESOLVED = [
    ("gce_instance", {"zone": "us-central1-a"}),
    ("gce_instance", {"instance_id": "", "zone": "us-central1-a"}),
    ("gcs_bucket", {}),
    ("gcs_bucket", {"bucket_name": ""}),
    ("pubsub_topic", {"subscription_id": "s"}),
    ("pubsub_subscription", {"topic_id": "t"}),
    ("bigquery_dataset", {}),
    ("spanner_instance", {"database_id": "x"}),
    ("https_lb_rule", {"url_map_name": "um"}),
    ("cloudsql_database", {"database_id": "db1"}),
    ("cloudsql_database", {}),
    ("cloud_run_revision", {"service_name": "svc"}),
    ("cloud_run_revision", {"location": L}),
    ("cloud_run_job", {"location": L, "revision_name": "r"}),
    ("cloud_function", {"function_name": "fn"}),
    ("cloud_function", {"location": L}),
    ("cloud_run_function", {"location": L, "service_name": "svc"}),
    ("k8s_cluster", {"cluster_name": "gke1"}),
    ("k8s_cluster", {"location": L}),
    ("k8s", {"location": L, "cluster_name": "gke1"}),
    ("redis_instance", {}),
    ("redis_instance", {"instance_id": "not-a-resource-name"}),
    ("aws_ec2_instance", {"instance_id": "i-1"}),
    ("", {"instance_id": "42"}),
]

# Types that need a project, with labels that would otherwise resolve.
NEEDS_PROJECT = [
    ("gce_instance", {"instance_id": "42", "zone": "us-central1-a"}),
    ("gce_instance", {"instance_id": "42"}),
    ("gcs_bucket", {"bucket_name": "media"}),
    ("pubsub_topic", {"topic_id": "t"}),
    ("pubsub_subscription", {"subscription_id": "s"}),
    ("bigquery_dataset", {"dataset_id": "ds"}),
    ("spanner_instance", {"instance_id": "sp"}),
    ("https_lb_rule", {"forwarding_rule_name": "fr"}),
    ("cloud_run_revision", {"location": L, "service_name": "svc"}),
    ("cloud_run_job", {"location": L, "job_name": "j"}),
    ("cloud_function", {"location": L, "function_name": "fn"}),
    ("k8s_cluster", {"location": L, "cluster_name": "gke1"}),
]


@pytest.mark.parametrize("rtype,labels,expected", RESOLVES)
def test_monitored_resolves(rtype, labels, expected):
    assert _monitored(rtype, labels, P) == expected


@pytest.mark.parametrize("rtype,labels", UNRESOLVED)
def test_monitored_unresolved(rtype, labels):
    assert _monitored(rtype, labels, P) is None


@pytest.mark.parametrize("rtype,labels", NEEDS_PROJECT)
def test_monitored_needs_a_project(rtype, labels):
    assert _monitored(rtype, labels, None) is None
    assert _monitored(rtype, {**labels, "project_id": ""}, None) is None
    # the project_id label stands in for the caller's project
    assert _monitored(rtype, {**labels, "project_id": P}, None) == _monitored(rtype, labels, P)


@pytest.mark.parametrize(
    "rtype,labels",
    [
        ("cloudsql_database", {"database_id": "other:db1"}),
        ("redis_instance", {"instance_id": f"projects/{P}/locations/{L}/instances/r"}),
    ],
)
def test_monitored_types_that_carry_their_own_project(rtype, labels):
    assert _monitored(rtype, labels, None) == _monitored(rtype, labels, P)
    assert _monitored(rtype, labels, None) is not None


def test_project_label_overrides_the_caller_project():
    got = _monitored("pubsub_topic", {"topic_id": "t", "project_id": "proj-b"}, P)
    assert got == "//pubsub.googleapis.com/projects/proj-b/topics/t"


def test_labels_named_like_template_fields_do_not_leak_in():
    # stray "p"/"loc" labels must not replace the project or the location
    got = _monitored(
        "cloud_function", {"p": "evil", "loc": "evil", "region": L, "function_name": "fn"}, P
    )
    assert got == FN


def test_template_braces_in_label_values_are_kept_verbatim():
    got = _monitored("gcs_bucket", {"bucket_name": "{p}"}, P)
    assert got == "//storage.googleapis.com/{p}"


def test_non_string_type_still_fails_loudly():
    with pytest.raises(AttributeError):
        _monitored(7, {}, P)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "text,expected",
    [
        (
            'resource.type = "gcs_bucket" AND resource.labels.bucket_name = "media"',
            ["//storage.googleapis.com/media"],
        ),
        (
            'resource.type="gce_instance" AND resource.label."instance_id"="42"'
            ' AND resource.labels.zone="us-central1-a"',
            [GCE],
        ),
        ('resource.labels.bucket_name = "media"', []),
        ('resource.type = "gcs_bucket"', []),
        ('resource.type = "unknown_kind" AND resource.labels.x = "y"', []),
        ("", []),
        (None, []),
        (42, []),
    ],
)
def test_filter_targets(text, expected):
    assert filter_targets(text, P) == expected


def _uptime(resource):
    ctx = GCPContext(
        name=f"//monitoring.googleapis.com/projects/{P}/uptimeCheckConfigs/u",
        asset_type="monitoring.googleapis.com/UptimeCheckConfig",
        data={"monitoredResource": resource},
        project_id=P,
    )
    return extract(ctx)


def test_uptime_check_monitors_the_resolved_resource():
    out = _uptime(
        {"type": "gce_instance", "labels": {"instance_id": "42", "zone": "us-central1-a"}}
    )
    assert [r["target"] for r in out.relations] == [GCE]


def test_uptime_check_with_unresolvable_labels_has_no_target():
    out = _uptime({"type": "pubsub_topic", "labels": {}})
    assert out.relations == []
    assert "extraction_error" not in out.metadata


def test_uptime_check_with_malformed_labels_records_the_same_error():
    out = _uptime({"type": "gcs_bucket", "labels": ["not", "a", "dict"]})
    assert out.metadata["extraction_error"].startswith("AttributeError:")
