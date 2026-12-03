"""What each asset and edge looks like on the report's isometric map.

The scene builder in :mod:`cloudg.renderers.iso_scene` asks two questions of
this module: which drawing category an asset type falls into (and so which
solid the page draws for it), and which trace family an edge belongs to (and
so which colour key and lane height its trace gets). Both answers come from
the plain tables below, so adding a new asset or edge type is a one-line
change here.
"""

from __future__ import annotations

__all__ = ["FAMILY_LIFT", "SHAPES", "category_of", "edge_family"]

# Asset category: (shape the page draws, footprint w, d, height, plane)
# plane is "ground" (on the region platforms) or "deck" (the control deck)
SHAPES: dict[str, tuple[str, float, float, float, str]] = {
    "compute": ("server", 11, 11, 10, "ground"),
    "cluster": ("cluster", 13, 13, 8, "ground"),
    "function": ("function", 7, 7, 13, "ground"),
    "database": ("database", 11, 11, 11, "ground"),
    "storage": ("bucket", 11, 11, 8, "ground"),
    "messaging": ("queue", 13, 7, 5, "ground"),
    "network": ("gateway", 13, 9, 4, "ground"),
    "security": ("shield", 11, 11, 6, "ground"),
    "secret": ("key", 8, 8, 6, "ground"),
    "observability": ("log", 11, 9, 7, "ground"),
    "ml": ("core", 11, 11, 9, "ground"),
    "identity": ("principal", 7, 7, 10, "deck"),
    "governance": ("plate", 12, 12, 3, "deck"),
    "other": ("box", 9, 9, 6, "ground"),
}

# First keyword that appears in the AssetType value decides the category
_CATEGORY_RULES: list[tuple[str, tuple[str, ...]]] = [
    (
        "governance",
        (
            "ORGANIZATION",
            "ORG_UNIT",
            "CLOUD_ACCOUNT",
            "ORG_POLICY",
            "LANDING_ZONE",
            "GUARDRAIL",
            "RESOURCE_GROUP",
            "RESOURCE_SHARE",
            "STACK_SET",
            "IAC_STACK",
            "PROVISIONED_PRODUCT",
            "PRODUCT_PORTFOLIO",
            "CONFIG_RECORDER",
            "TAG",
        ),
    ),
    (
        "identity",
        (
            "IAM_",
            "SERVICE_PRINCIPAL",
            "APP_REGISTRATION",
            "IDENTITY_",
            "PERMISSION_SET",
            "ACCESS_KEY",
            "USER_POOL",
            "INSTANCE_PROFILE",
            "K8S_SERVICE_ACCOUNT",
            "AUTHORIZER",
        ),
    ),
    ("secret", ("KMS_KEY", "SECRET", "CERTIFICATE", "KEY_VAULT", "PARAMETER")),
    (
        "security",
        (
            "WAF",
            "FIREWALL",
            "DDOS",
            "THREAT",
            "SECURITY_HUB",
            "SCANNER",
            "ACCESS_ANALYZER",
            "SECURITY_GROUP",
            "NSG",
            "NACL",
            "AI_GUARDRAIL",
        ),
    ),
    ("ml", ("ML_", "AI_AGENT", "KNOWLEDGE_BASE")),
    ("function", ("LAMBDA", "FUNCTION", "EDGE_FUNCTION", "STATE_MACHINE", "RUNBOOK")),
    (
        "cluster",
        (
            "CLUSTER",
            "CONTAINER_SERVICE",
            "NODE_GROUP",
            "FARGATE",
            "K8S_",
            "AUTOSCALING",
            "BATCH",
            "JOB_",
            "APP_SERVICE",
            "TASK_DEFINITION",
            "CAPACITY_PROVIDER",
            "FLEET",
        ),
    ),
    (
        "compute",
        (
            "EC2",
            "VIRTUAL_MACHINE",
            "GCE_INSTANCE",
            "LAUNCH_TEMPLATE",
            "MACHINE_IMAGE",
            "PLACEMENT_GROUP",
        ),
    ),
    (
        "database",
        (
            "RDS",
            "AURORA",
            "SQL",
            "DYNAMODB",
            "CACHE",
            "SEARCH_DOMAIN",
            "DATA_WAREHOUSE",
            "DATABASE",
            "DATA_CATALOG",
            "DATA_TABLE",
            "QUERY_WORKGROUP",
            "ETL_JOB",
            "BIG_DATA",
        ),
    ),
    (
        "storage",
        (
            "BUCKET",
            "BLOB",
            "EBS",
            "VOLUME",
            "FILE_SYSTEM",
            "SNAPSHOT",
            "BACKUP",
            "CONTAINER_REGISTRY",
            "CONTAINER_IMAGE",
            "ACCESS_POINT",
            "DATA_TRANSFER",
        ),
    ),
    (
        "messaging",
        (
            "QUEUE",
            "TOPIC",
            "EVENT_",
            "DATA_STREAM",
            "DELIVERY_STREAM",
            "MESSAGE_BROKER",
            "SCHEDULE",
            "API_DESTINATION",
        ),
    ),
    (
        "observability",
        ("LOG", "TRAIL", "FLOW_LOG", "ALARM", "MONITOR", "CI_PIPELINE", "BUILD_", "DEPLOYMENT"),
    ),
    (
        "network",
        (
            "VPC",
            "VNET",
            "SUBNET",
            "ROUTE",
            "GATEWAY",
            "LOAD_BALANCER",
            "TARGET_GROUP",
            "LB_",
            "CLOUDFRONT",
            "CDN",
            "PEERING",
            "ELASTIC_IP",
            "NETWORK_INTERFACE",
            "ENDPOINT",
            "DNS",
            "VPN",
            "DIRECT_CONNECT",
            "ROUTER",
            "PREFIX_LIST",
            "VPC_LINK",
            "CUSTOM_DOMAIN",
            "ACCELERATOR",
            "SERVICE_NETWORK",
            "SERVICE_REGISTRY",
            "API_GATEWAY",
        ),
    ),
]

# Edge families: what kind of path a trace is, which decides its colour key
_EDGE_FAMILIES: dict[str, str] = {
    "INTERNET_EXPOSED": "exposure",
    "SECURITY_GROUP_RULE": "network",
    "NACL_RULE": "network",
    "ROUTE": "network",
    "PEERING": "network",
    "LOAD_BALANCER_TARGET": "network",
    "ATTACHED_TO": "network",
    "IAM_TRUST": "identity",
    "IAM_POLICY_ATTACHMENT": "identity",
    "ASSUMES_ROLE": "identity",
    "GRANTS_ACCESS": "identity",
    "INVOKES": "data",
    "USES_IMAGE": "data",
    "LOGS_TO": "data",
    "REFERENCES": "data",
    "GOVERNS": "governance",
    "MANAGES": "governance",
    "PROTECTS": "governance",
    "MONITORS": "governance",
}

# Lanes start higher for families drawn over others, so they read as layers
FAMILY_LIFT = {"network": 0.0, "data": 3.0, "identity": 6.0, "governance": 9.0, "exposure": 1.5}


def category_of(asset_type: str) -> str:
    """The drawing category of an AssetType value (``"compute"``, ``"identity"``, ...)."""
    value = asset_type.upper()
    for category, needles in _CATEGORY_RULES:
        if any(needle in value for needle in needles):
            return category
    return "other"


def edge_family(edge_type: str, relationship: str | None = None) -> str:
    """The trace family of an edge: network, identity, data, governance or exposure."""
    if relationship == "INTERNET_REACHABLE":
        return "exposure"
    return _EDGE_FAMILIES.get(edge_type.upper(), "data")
