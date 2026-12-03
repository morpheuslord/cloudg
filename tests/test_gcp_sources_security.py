"""Security Command Center and Artifact Analysis sources, branch by branch.

The broad happy paths live in ``tests/test_gcp_sources.py``; this file pins
the less travelled ones: denied lookups, project-level activation, unknown
services, malformed list items, disabled scanning and truncated occurrence
lists. Every REST call goes to :class:`tests.gcp_fakes.FakeSession`.
"""

from __future__ import annotations

from cloudg.coverage import CollectionCoverage, ServiceStatus
from cloudg.inventory.gcp_deep import GCPDeepInventoryCollector
from cloudg.inventory.gcp_sources import GCPSourceOptions
from cloudg.schema.models import AssetType
from tests.gcp_fakes import denied, disabled, rest_client
from tests.test_gcp_inventory import CRM, PROJECT, PROJECT_ASSET, FakeAssetClient, res, run

SCC = "https://securitycenter.googleapis.com"
SCCM = "https://securitycentermanagement.googleapis.com/v1"
ORG = f"{CRM}organizations/999"
ORG_ASSET = res(
    ORG, "cloudresourcemanager.googleapis.com/Organization", {}, ancestors=["organizations/999"]
)
PROJ_SVCS = f"{SCCM}/projects/proj-a/locations/global/securityCenterServices"
ORG_SVCS = f"{SCCM}/organizations/999/locations/global/securityCenterServices"
SVC_ARN = "//securitycentermanagement.googleapis.com/projects/proj-a/locations/global/securityCenterServices/"
HUB = "//securitycenter.googleapis.com/projects/proj-a/securityCenter"
REPO = "//artifactregistry.googleapis.com/projects/proj-a/locations/us/repositories/repo"
SCANNING = "https://serviceusage.googleapis.com/v1/projects/proj-a/services/containerscanning.googleapis.com"
OCCURRENCES = "https://containeranalysis.googleapis.com/v1/projects/proj-a/occurrences"
SUMMARY = "//containeranalysis.googleapis.com/projects/proj-a/vulnerabilitySummary"
_SCC_IDS = {
    "scc",
    "event-threat-detection",
    "container-threat-detection",
    "vm-threat-detection",
    "security-health-analytics",
    "web-security-scanner",
}
PLACEHOLDER_NAMES = {
    "Security Command Center (not enabled)",
    "Event Threat Detection (not enabled)",
    "Container Threat Detection (not enabled)",
    "Virtual Machine Threat Detection (not enabled)",
    "Security Health Analytics (not enabled)",
    "Web Security Scanner (not enabled)",
}


def _collect(routes, resources=(PROJECT_ASSET,), **kw):
    """Run the whole collector against ``routes``; unrouted URLs answer 404."""
    rest, session = rest_client(routes)
    cov = CollectionCoverage(provider="gcp")
    collector = GCPDeepInventoryCollector(
        PROJECT,
        client=FakeAssetClient(resources=list(resources)),
        rest_client=rest,
        coverage=cov,
        **kw,
    )
    assets = run(collector.collect())
    return assets, {s.service: s for s in cov.services}, session


def _by(assets, arn):
    found = [a for a in assets if a.arn == arn]
    assert len(found) == 1, arn
    return found[0]


def _scc_assets(assets, parent="projects/proj-a"):
    """SCC assets the source built (or stood in) for one parent."""
    return [
        a
        for a in assets
        if f"{parent}/" in a.arn or f":{parent}:" in a.arn
        if "securitycenter" in a.arn or a.metadata.get("security_service") in _SCC_IDS
    ]


# ---------------------------------------------------------------------------
# Security Command Center
# ---------------------------------------------------------------------------


def test_scc_denied_is_unknown_not_disabled():
    assets, status, _ = _collect({PROJ_SVCS: denied()})
    assert _scc_assets(assets) == []
    # the organization (404, so "not enabled") still produced placeholders
    assert status["gcp_scc"].status == ServiceStatus.PARTIAL
    assert "PERMISSION_DENIED" in status["gcp_scc"].error


def test_scc_api_disabled_gives_placeholders():
    assets, status, _ = _collect({PROJ_SVCS: disabled("securitycentermanagement.googleapis.com")})
    names = {a.name for a in _scc_assets(assets)}
    assert names == PLACEHOLDER_NAMES
    assert status["gcp_scc"].status == ServiceStatus.SUCCESS


def test_scc_no_active_service_gives_placeholders():
    routes = {
        PROJ_SVCS: {
            "securityCenterServices": [
                {"name": SVC_ARN[2:] + "x", "effectiveEnablementState": "DISABLED"}
            ]
        }
    }
    assets, _, session = _collect(routes)
    assert {a.name for a in _scc_assets(assets)} == PLACEHOLDER_NAMES
    # no source, export or subscription lookups once SCC is known to be off
    assert not any("/v1/projects/proj-a/" in u for u in session.urls() if u.startswith(SCC))


def test_scc_org_placeholders_are_contained_by_the_org():
    routes = {
        ORG_SVCS: {"securityCenterServices": []},
        PROJ_SVCS: disabled("securitycentermanagement.googleapis.com"),
    }
    assets, _, _ = _collect(routes, resources=(PROJECT_ASSET, ORG_ASSET), organization_id="999")
    hub = _by(assets, "cloudg:gcp:scc:organizations/999:not-enabled")
    assert hub.account_id is None
    assert hub.metadata["relations"][0]["target"] == ORG


def _project_routes():
    svc = "projects/proj-a/locations/global/securityCenterServices/"
    return {
        PROJ_SVCS: {
            "securityCenterServices": [
                {"name": svc + "event-threat-detection", "effectiveEnablementState": "ENABLED"},
                {"name": svc + "web-security-scanner", "effectiveEnablementState": "DISABLED"},
                {"name": svc + "brand-new-detector", "effectiveEnablementState": "ENABLED"},
                {"name": 42, "effectiveEnablementState": "ENABLED"},
                {"effectiveEnablementState": "ENABLED"},
            ]
        },
        f"{SCC}/v1/projects/proj-a/sources": {
            "sources": [{"name": "projects/proj-a/sources/7"}, {"name": None}, {}]
        },
        f"{SCC}/v1/projects/proj-a/notificationConfigs": denied(),
        f"{SCC}/v1/projects/proj-a/bigQueryExports": {
            "bigQueryExports": [{"name": "projects/proj-a/bigQueryExports/e"}]
        },
    }


def test_scc_project_activation():
    assets, status, session = _collect(_project_routes())
    hub = _by(assets, HUB)
    assert hub.asset_type == AssetType.SECURITY_HUB
    assert hub.account_id == PROJECT
    assert hub.metadata.get("tier") is None
    # the subscription (tier) is only read at the organization
    assert not any("subscription" in u for u in session.urls())
    etd = _by(assets, SVC_ARN + "event-threat-detection")
    assert etd.asset_type == AssetType.THREAT_DETECTOR
    assert etd.name == "Event Threat Detection"
    wss = _by(assets, SVC_ARN + "web-security-scanner")
    assert wss.asset_type == AssetType.VULNERABILITY_SCANNER
    assert wss.name == "Web Security Scanner (not enabled)"
    new = _by(assets, SVC_ARN + "brand-new-detector")
    assert new.asset_type == AssetType.SECURITY_HUB
    assert new.name == "brand-new-detector"
    _by(assets, "//securitycenter.googleapis.com/projects/proj-a/sources/7")
    _by(assets, "//securitycenter.googleapis.com/projects/proj-a/bigQueryExports/e")
    assert not any(a.arn.startswith("cloudg:") for a in _scc_assets(assets))
    # a denied notification list is tolerated
    assert status["gcp_scc"].status == ServiceStatus.SUCCESS


def test_scc_denied_sources_list_is_an_error():
    routes = _project_routes()
    routes[f"{SCC}/v1/projects/proj-a/sources"] = denied()
    assets, status, _ = _collect(routes)
    _by(assets, HUB)
    assert status["gcp_scc"].status == ServiceStatus.PARTIAL


def test_scc_org_tier_comes_from_the_subscription():
    routes = {
        ORG_SVCS: {
            "securityCenterServices": [
                {
                    "name": "organizations/999/locations/global/securityCenterServices/x",
                    "effectiveEnablementState": "ENABLED",
                }
            ]
        },
        f"{SCC}/v1beta2/organizations/999/subscription": {"tier": "ENTERPRISE"},
        PROJ_SVCS: disabled("securitycentermanagement.googleapis.com"),
    }
    assets, _, _ = _collect(routes, resources=(PROJECT_ASSET, ORG_ASSET), organization_id="999")
    hub = _by(assets, "//securitycenter.googleapis.com/organizations/999/securityCenter")
    assert hub.metadata["tier"] == "ENTERPRISE"
    assert hub.account_id is None


def test_scc_org_without_subscription_has_no_tier():
    routes = {
        ORG_SVCS: {
            "securityCenterServices": [
                {
                    "name": "organizations/999/locations/global/securityCenterServices/x",
                    "effectiveEnablementState": "ENABLED",
                }
            ]
        },
        PROJ_SVCS: disabled("securitycentermanagement.googleapis.com"),
    }
    assets, _, _ = _collect(routes, resources=(PROJECT_ASSET, ORG_ASSET), organization_id="999")
    hub = _by(assets, "//securitycenter.googleapis.com/organizations/999/securityCenter")
    assert hub.metadata.get("tier") is None


# ---------------------------------------------------------------------------
# Artifact Analysis
# ---------------------------------------------------------------------------

REPO_ASSET = res(REPO, "artifactregistry.googleapis.com/Repository", {"format": "DOCKER"}, "us")
OCC = {
    "resourceUri": "https://us-docker.pkg.dev/proj-a/repo/img@sha256:abc",
    "noteName": "projects/goog-vulnz/notes/CVE-2026-1",
    "vulnerability": {"effectiveSeverity": "HIGH"},
}


def _aa(routes, resources=(PROJECT_ASSET, REPO_ASSET), **kw):
    return _collect(routes, resources=resources, **kw)


def test_artifact_analysis_skips_projects_without_registries():
    assets, _, session = _aa({}, resources=(PROJECT_ASSET,))
    assert not any(a.arn == SUMMARY for a in assets)
    assert not any("containeranalysis" in u or "containerscanning" in u for u in session.urls())


def test_artifact_analysis_disabled_scanning_gives_a_placeholder():
    assets, _, session = _aa({SCANNING: {"state": "DISABLED"}})
    ph = _by(assets, "cloudg:gcp:artifact-analysis:projects/proj-a:not-enabled")
    assert ph.asset_type == AssetType.VULNERABILITY_SCANNER
    assert ph.metadata["gcp_asset_type"] == "containeranalysis.googleapis.com/VulnerabilitySummary"
    assert OCCURRENCES not in session.urls()


def test_artifact_analysis_unknown_scanning_state_still_lists():
    assets, _, _ = _aa({OCCURRENCES: {"occurrences": [OCC]}})
    assert _by(assets, SUMMARY).metadata["occurrence_count"] == 1


def test_artifact_analysis_denied_occurrences_build_nothing():
    assets, status, _ = _aa({SCANNING: {"state": "ENABLED"}, OCCURRENCES: denied()})
    assert not any(a.arn == SUMMARY for a in assets)
    # the scanning lookup answered, so the failure is partial
    assert status["gcp_artifact_analysis"].status == ServiceStatus.PARTIAL


def test_artifact_analysis_summary_and_truncation():
    routes = {SCANNING: {"state": "ENABLED"}, OCCURRENCES: {"occurrences": [OCC, OCC]}}
    opts = GCPSourceOptions(max_vulnerability_occurrences=1)
    assets, status, _ = _aa(routes, source_options=opts)
    summary = _by(assets, SUMMARY)
    assert summary.asset_type == AssetType.VULNERABILITY_SCANNER
    assert summary.metadata["discovered_via"] == "gcp-api:artifact_analysis"
    data = summary.raw_data["data"]
    assert data["occurrence_count"] == 1
    assert data["truncated"] is True
    assert data["enabled"] is True
    assert data["parent"] == "projects/proj-a"
    assert list(data["images"]) == [OCC["resourceUri"]]
    assert status["gcp_artifact_analysis"].status == ServiceStatus.SUCCESS
