"""Frozen inputs for the behaviour snapshots.

These are copies, not imports: editing another test module's fixtures must
not move a golden file. Asset ids, edge ids and timestamps are fixed so the
outputs are deterministic.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from cloudg.schema.models import (
    AssetType,
    CloudAsset,
    CloudProvider,
    EdgeType,
    Finding,
    NetworkEdge,
    Severity,
)

INTERNET = "0.0.0.0/0"
COLLECTED_AT = datetime(2026, 11, 1, 6, 0, 0, tzinfo=UTC)
CI_FINDINGS = Path(__file__).resolve().parents[1] / "fixtures" / "ci" / "findings.json"

T = AssetType
E = EdgeType


def _asset(
    aid: str, asset_type: AssetType, provider: CloudProvider = CloudProvider.AWS
) -> CloudAsset:
    return CloudAsset(
        id=aid,
        name=aid,
        asset_type=asset_type,
        provider=provider,
        arn=f"arn:aws:test:us-east-1:111111111111:{aid}",
        region="us-east-1",
        account_id="111111111111",
        collected_at=COLLECTED_AT,
    )


class _Edges:
    """Builds edges with sequential ids (``<prefix>-1``, ``<prefix>-2``...)."""

    def __init__(self, prefix: str) -> None:
        self.prefix = prefix
        self.items: list[NetworkEdge] = []

    def add(self, source: str, target: str, edge_type: EdgeType, **kw: object) -> None:
        eid = f"{self.prefix}-{len(self.items) + 1}"
        self.items.append(
            NetworkEdge(id=eid, source_id=source, target_id=target, edge_type=edge_type, **kw)
        )


# The estate of tests/test_reachability.py: a web tier behind an ALB, a
# bastion with SSH open, a database reachable only from the app security
# group, and an IAM graph that grants the app role access to the database,
# a bucket and (through a trust) a shared role.
def estate_assets() -> list[CloudAsset]:
    return [
        _asset("acct-prod", T.CLOUD_ACCOUNT),
        _asset("vpc-prod", T.VPC),
        _asset("subnet-private", T.SUBNET),
        _asset("sg-web", T.SECURITY_GROUP),
        _asset("sg-admin", T.SECURITY_GROUP),
        _asset("sg-app", T.SECURITY_GROUP),
        _asset("sg-db", T.SECURITY_GROUP),
        _asset("alb-web", T.LOAD_BALANCER),
        _asset("tg-web", T.TARGET_GROUP),
        _asset("web-1", T.EC2),
        _asset("bastion", T.EC2),
        _asset("orders-db", T.RDS_INSTANCE),
        _asset("data-bucket", T.S3_BUCKET),
        _asset("app-role", T.IAM_ROLE),
        _asset("admin-policy", T.IAM_POLICY),
        _asset("deploy-role", T.IAM_ROLE),
        _asset("artifacts-bucket", T.S3_BUCKET),
        _asset("api-handler", T.LAMBDA_FUNCTION),
    ]


def estate_edges() -> list[NetworkEdge]:
    e = _Edges("estate")
    e.add("acct-prod", "vpc-prod", E.CONTAINS)
    e.add("vpc-prod", "subnet-private", E.CONTAINS)
    e.add("subnet-private", "web-1", E.CONTAINS)
    e.add("subnet-private", "orders-db", E.CONTAINS)
    e.add(INTERNET, "sg-web", E.SECURITY_GROUP_RULE, cidr=INTERNET, port_range="443")
    e.add(INTERNET, "sg-admin", E.SECURITY_GROUP_RULE, cidr=INTERNET, port_range="22")
    e.add(INTERNET, "alb-web", E.INTERNET_EXPOSED, cidr=INTERNET)
    e.add("alb-web", "sg-web", E.ATTACHED_TO)
    e.add("bastion", "sg-admin", E.ATTACHED_TO)
    e.add("web-1", "sg-app", E.ATTACHED_TO)
    e.add("orders-db", "sg-db", E.ATTACHED_TO)
    e.add("sg-app", "sg-db", E.SECURITY_GROUP_RULE, port_range="5432", direction="ingress")
    e.add("sg-db", INTERNET, E.SECURITY_GROUP_RULE, cidr=INTERNET, direction="egress")
    e.add("alb-web", "tg-web", E.LOAD_BALANCER_TARGET)
    e.add("tg-web", "web-1", E.LOAD_BALANCER_TARGET)
    e.add("web-1", "app-role", E.ASSUMES_ROLE)
    e.add("app-role", "orders-db", E.GRANTS_ACCESS)
    e.add("app-role", "data-bucket", E.GRANTS_ACCESS)
    e.add("app-role", "deploy-role", E.IAM_TRUST)
    e.add("admin-policy", "app-role", E.IAM_POLICY_ATTACHMENT)
    e.add("deploy-role", "artifacts-bucket", E.GRANTS_ACCESS)
    e.add("data-bucket", "api-handler", E.INVOKES)
    return e.items


def scenarios() -> dict[str, tuple[list[CloudAsset], list[NetworkEdge]]]:
    """Small graphs that each pin one documented rule of the exposure walk."""
    out: dict[str, tuple[list[CloudAsset], list[NetworkEdge]]] = {
        "estate": (estate_assets(), estate_edges())
    }

    e = _Edges("tg")
    e.add(INTERNET, "alb", E.INTERNET_EXPOSED, cidr=INTERNET)
    e.add("alb", "tg", E.LOAD_BALANCER_TARGET)
    e.add("tg", "vm", E.LOAD_BALANCER_TARGET)
    out["target_group"] = (
        [_asset("alb", T.LOAD_BALANCER), _asset("tg", T.TARGET_GROUP), _asset("vm", T.EC2)],
        e.items,
    )

    e = _Edges("nacl")
    e.add(INTERNET, "acl", E.NACL_RULE, cidr=INTERNET, port_range="443", protocol="TCP")
    e.add("subnet", "acl", E.ATTACHED_TO)
    e.add("subnet", "vm", E.CONTAINS)
    out["nacl"] = (
        [_asset("acl", T.NACL), _asset("subnet", T.SUBNET), _asset("vm", T.EC2)],
        e.items,
    )

    e = _Edges("api")
    e.add(INTERNET, "api", E.INTERNET_EXPOSED, cidr=INTERNET)
    e.add("api", "fn", E.INVOKES)
    out["api_invokes"] = (
        [_asset("api", T.API_GATEWAY), _asset("fn", T.LAMBDA_FUNCTION)],
        e.items,
    )

    for tag in ("Internet", "*", "Any", "::/0", "VirtualNetwork"):
        e = _Edges("azure")
        e.add(tag, "nsg", E.SECURITY_GROUP_RULE, cidr=tag, port_range="22", protocol="Tcp")
        e.add("vm", "nsg", E.ATTACHED_TO)
        azure = CloudProvider.AZURE
        out[f"azure_source_{tag}"] = (
            [_asset("nsg", T.NSG, azure), _asset("vm", T.VIRTUAL_MACHINE, azure)],
            e.items,
        )

    e = _Edges("ports")
    for port in ("22", "3389", "3306", "0-65535", "8000-8100"):
        e.add(INTERNET, "sg-wide", E.SECURITY_GROUP_RULE, cidr=INTERNET, port_range=port)
    e.add(INTERNET, "sg-wide", E.SECURITY_GROUP_RULE, cidr=INTERNET, protocol="UDP", ports=[53])
    e.add("db", "sg-wide", E.ATTACHED_TO)
    out["open_ports"] = (
        [_asset("sg-wide", T.SECURITY_GROUP), _asset("db", T.AURORA_CLUSTER)],
        e.items,
    )
    return out


def findings() -> list[Finding]:
    """Scanner-style findings on the estate, for the analysis outputs."""
    detected = COLLECTED_AT
    return [
        Finding(
            id="finding-1",
            resource_id="data-bucket",
            resource_arn="arn:aws:test:us-east-1:111111111111:data-bucket",
            severity=Severity.HIGH,
            title="S3 bucket is public",
            description="The bucket allows public read.",
            remediation="Block public access.",
            source_tool="prowler",
            source_finding_id="s3_bucket_public_access",
            compliance_frameworks=["CIS-AWS-3.0"],
            detected_at=detected,
        ),
        Finding(
            id="finding-2",
            resource_id="orders-db",
            resource_arn="arn:aws:test:us-east-1:111111111111:orders-db",
            severity=Severity.MEDIUM,
            title="RDS instance is not encrypted",
            description="Storage encryption is off.",
            source_tool="checkov",
            source_finding_id="CKV_AWS_16",
            detected_at=detected,
        ),
    ]


# ── native scanner outputs (copied from tests/test_ingest.py) ─────────

PROWLER_ASFF = [
    {
        "Id": "prowler-aws-s3_bucket_default_encryption-123456789012-eu-west-1-abc",
        "Title": "S3 bucket default encryption",
        "Description": "Bucket has no default encryption",
        "Severity": {"Label": "HIGH"},
        "Resources": [{"Id": "arn:aws:s3:::my-bucket"}],
        "Compliance": {"Status": "FAILED", "RelatedRequirements": ["CIS 2.1.1"]},
        "Remediation": {"Recommendation": {"Text": "Enable default encryption"}},
    },
    {
        "Id": "prowler-aws-s3_bucket_versioning-123456789012-eu-west-1-def",
        "Title": "S3 bucket versioning",
        "Description": "Passing check",
        "Severity": {"Label": "LOW"},
        "Resources": [{"Id": "arn:aws:s3:::my-bucket"}],
        "Compliance": {"Status": "PASSED"},
    },
]

CHECKOV_JSON = {
    "check_type": "terraform",
    "results": {
        "failed_checks": [
            {
                "check_id": "CKV_AWS_19",
                "check_name": "Ensure S3 bucket has server-side encryption enabled",
                "severity": "HIGH",
                "resource": "aws_s3_bucket.data",
                "file_path": "/main.tf",
                "file_line_range": [1, 10],
                "guideline": "https://docs.example/ckv-aws-19",
            }
        ]
    },
}

TRIVY_IMAGE_JSON = {
    "ArtifactName": "myrepo/app:latest",
    "ArtifactType": "container_image",
    "Results": [
        {
            "Target": "myrepo/app:latest (alpine 3.19)",
            "Type": "alpine",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-0001",
                    "PkgName": "openssl",
                    "InstalledVersion": "3.1.0",
                    "FixedVersion": "3.1.1",
                    "Severity": "CRITICAL",
                    "Description": "A very bad bug",
                }
            ],
        }
    ],
}

SCOUTSUITE_RESULTS = {
    "services": {
        "s3": {
            "findings": {
                "s3-bucket-no-encryption": {
                    "description": "Bucket without encryption",
                    "rationale": "Data at rest should be encrypted",
                    "remediation": "Enable encryption",
                    "level": "danger",
                    "flagged_items": 1,
                    "items": ["arn:aws:s3:::my-bucket"],
                    "references": [],
                }
            }
        }
    }
}


def write_scanner_reports(root: Path) -> dict[str, Path]:
    """Write one native report per scanner under ``root``."""
    root.mkdir(parents=True, exist_ok=True)
    paths = {
        "prowler": root / "prowler.json",
        "checkov": root / "results_json.json",
        "trivy": root / "trivy.json",
        "scoutsuite": root / "scoutsuite_results_aws.js",
    }
    paths["prowler"].write_text(json.dumps(PROWLER_ASFF), encoding="utf-8")
    paths["checkov"].write_text(json.dumps(CHECKOV_JSON), encoding="utf-8")
    paths["trivy"].write_text(json.dumps(TRIVY_IMAGE_JSON), encoding="utf-8")
    paths["scoutsuite"].write_text(
        "scoutsuite_results =\n" + json.dumps(SCOUTSUITE_RESULTS) + ";", encoding="utf-8"
    )
    return paths
