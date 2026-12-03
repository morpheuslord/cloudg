"""The OWL class and property vocabulary of the cloudg ontology.

These tables say which OWL class each asset type becomes, which classes and
data properties the schema (TBox) declares, and how the classes nest.
:class:`cloudg.graph.ontology.CloudOntology` reads them when it builds the
graph; the MCP catalog reads them to describe the schema.
"""

from __future__ import annotations

from cloudg.schema.models import AssetType

__all__ = [
    "ASSET_TYPE_CLASSES",
    "CLASS_HIERARCHY",
    "DATA_PROPERTIES",
    "ONTOLOGY_CLASSES",
    "class_name",
]


# AssetType → OWL class URI mapping
ASSET_TYPE_CLASSES: dict[AssetType, str] = {
    AssetType.EC2: "ComputeInstance",
    AssetType.VIRTUAL_MACHINE: "ComputeInstance",
    AssetType.GCE_INSTANCE: "ComputeInstance",
    AssetType.LAMBDA_FUNCTION: "ServerlessFunction",
    AssetType.CLOUD_FUNCTION: "ServerlessFunction",
    AssetType.ECS_CLUSTER: "ContainerCluster",
    AssetType.EKS_CLUSTER: "ContainerCluster",
    AssetType.AKS_CLUSTER: "ContainerCluster",
    AssetType.GKE_CLUSTER: "ContainerCluster",
    AssetType.APP_SERVICE: "ManagedAppService",
    AssetType.VPC: "VirtualNetwork",
    AssetType.VNET: "VirtualNetwork",
    AssetType.SUBNET: "Subnet",
    AssetType.SECURITY_GROUP: "SecurityGroup",
    AssetType.NSG: "SecurityGroup",
    AssetType.NACL: "NetworkACL",
    AssetType.ROUTE_TABLE: "RouteTable",
    AssetType.INTERNET_GATEWAY: "InternetGateway",
    AssetType.NAT_GATEWAY: "NATGateway",
    AssetType.LOAD_BALANCER: "LoadBalancer",
    AssetType.CLOUDFRONT: "CDNDistribution",
    AssetType.CDN: "CDNDistribution",
    AssetType.TRANSIT_GATEWAY: "TransitGateway",
    AssetType.PEERING_CONNECTION: "PeeringConnection",
    AssetType.ELASTIC_IP: "ElasticIP",
    AssetType.S3_BUCKET: "ObjectStorage",
    AssetType.BLOB_STORAGE: "ObjectStorage",
    AssetType.GCS_BUCKET: "ObjectStorage",
    AssetType.EBS_VOLUME: "BlockStorage",
    AssetType.RDS_INSTANCE: "RelationalDatabase",
    AssetType.AURORA_CLUSTER: "RelationalDatabase",
    AssetType.AZURE_SQL: "RelationalDatabase",
    AssetType.CLOUD_SQL: "RelationalDatabase",
    AssetType.DYNAMODB_TABLE: "NoSQLDatabase",
    AssetType.IAM_USER: "IAMUser",
    AssetType.IAM_ROLE: "IAMRole",
    AssetType.IAM_POLICY: "IAMPolicy",
    AssetType.IAM_GROUP: "IAMGroup",
    AssetType.SERVICE_PRINCIPAL: "ServicePrincipal",
    AssetType.KMS_KEY: "EncryptionKey",
    AssetType.SECRET: "Secret",
    AssetType.CERTIFICATE: "Certificate",
    AssetType.KEY_VAULT: "KeyVault",
    AssetType.CLOUDTRAIL: "AuditLog",
    AssetType.FLOW_LOG: "FlowLog",
    AssetType.OTHER: "CloudResource",
    AssetType.NETWORK_INTERFACE: "NetworkInterface",
    AssetType.LOG_GROUP: "LogGroup",
    AssetType.CONTAINER_REGISTRY: "ContainerRegistry",
    AssetType.CONTAINER_SERVICE: "ContainerService",
    AssetType.TASK_DEFINITION: "TaskDefinition",
    AssetType.NODE_GROUP: "NodeGroup",
    AssetType.FARGATE_PROFILE: "FargateProfile",
    AssetType.CLUSTER_ADDON: "ClusterAddon",
    AssetType.K8S_NAMESPACE: "KubernetesNamespace",
    AssetType.K8S_WORKLOAD: "KubernetesWorkload",
    AssetType.K8S_SERVICE: "KubernetesService",
    AssetType.K8S_INGRESS: "KubernetesIngress",
    AssetType.K8S_SERVICE_ACCOUNT: "KubernetesServiceAccount",
    AssetType.AUTOSCALING_GROUP: "AutoScalingGroup",
    AssetType.LAUNCH_TEMPLATE: "LaunchTemplate",
    AssetType.TARGET_GROUP: "TargetGroup",
    AssetType.API_GATEWAY: "APIGateway",
    AssetType.VPC_ENDPOINT: "VPCEndpoint",
    AssetType.INSTANCE_PROFILE: "InstanceProfile",
    AssetType.IDENTITY_PROVIDER: "IdentityProvider",
    AssetType.MESSAGE_QUEUE: "MessageQueue",
    AssetType.NOTIFICATION_TOPIC: "NotificationTopic",
    AssetType.EVENT_BUS: "EventBus",
    AssetType.EVENT_RULE: "EventRule",
    AssetType.STATE_MACHINE: "StateMachine",
    AssetType.DATA_STREAM: "DataStream",
    AssetType.CACHE_CLUSTER: "CacheCluster",
    AssetType.SEARCH_DOMAIN: "SearchDomain",
    AssetType.DATA_WAREHOUSE: "DataWarehouse",
    AssetType.FILE_SYSTEM: "FileSystem",
    AssetType.DNS_ZONE: "DNSZone",
    AssetType.DNS_RECORD: "DNSRecord",
    AssetType.IAC_STACK: "IaCStack",
    AssetType.WAF_WEB_ACL: "WebApplicationFirewall",
    AssetType.NETWORK_FIREWALL: "NetworkFirewall",
    AssetType.DDOS_PROTECTION: "DDoSProtection",
    AssetType.THREAT_DETECTOR: "ThreatDetector",
    AssetType.SECURITY_HUB: "SecurityPostureHub",
    AssetType.VULNERABILITY_SCANNER: "VulnerabilityScanner",
    AssetType.DATA_SECURITY_SCANNER: "DataSecurityScanner",
    AssetType.CONFIG_RECORDER: "ConfigurationRecorder",
    AssetType.ACCESS_ANALYZER: "AccessAnalyzer",
    AssetType.ORGANIZATION: "Organization",
    AssetType.ORG_UNIT: "OrganizationalUnit",
    AssetType.CLOUD_ACCOUNT: "Account",
    AssetType.ORG_POLICY: "OrganizationPolicy",
    AssetType.LANDING_ZONE: "LandingZone",
    AssetType.GUARDRAIL: "Guardrail",
}


def class_name(asset_type: AssetType) -> str:
    """CamelCase OWL class name for an asset type, e.g. ``K8S_WORKLOAD`` to
    ``K8sWorkload``."""
    return "".join(part.capitalize() for part in asset_type.name.split("_"))


# Every AssetType gets an OWL class: explicit names above, CamelCase of the
# enum name otherwise, so new taxonomy values never fall back to CloudResource.
for _t in AssetType:
    ASSET_TYPE_CLASSES.setdefault(_t, class_name(_t))


# Top-level OWL classes declared in the schema (TBox)
ONTOLOGY_CLASSES = [
    "CloudResource",
    "ComputeInstance",
    "ServerlessFunction",
    "ContainerCluster",
    "ManagedAppService",
    "VirtualNetwork",
    "Subnet",
    "SecurityGroup",
    "NetworkACL",
    "RouteTable",
    "InternetGateway",
    "NATGateway",
    "LoadBalancer",
    "CDNDistribution",
    "TransitGateway",
    "PeeringConnection",
    "ElasticIP",
    "ObjectStorage",
    "BlockStorage",
    "RelationalDatabase",
    "NoSQLDatabase",
    "IAMUser",
    "IAMRole",
    "IAMPolicy",
    "IAMGroup",
    "ServicePrincipal",
    "EncryptionKey",
    "Secret",
    "Certificate",
    "KeyVault",
    "AuditLog",
    "FlowLog",
    "SecurityFinding",
    "ComplianceControl",
    "Region",
    "Account",
    "Organization",
    "TagValue",
]

# Class hierarchy: child → parent
CLASS_HIERARCHY = {
    "ComputeInstance": "CloudResource",
    "ServerlessFunction": "CloudResource",
    "ContainerCluster": "CloudResource",
    "ManagedAppService": "CloudResource",
    "VirtualNetwork": "CloudResource",
    "Subnet": "CloudResource",
    "SecurityGroup": "CloudResource",
    "NetworkACL": "CloudResource",
    "LoadBalancer": "CloudResource",
    "CDNDistribution": "CloudResource",
    "ObjectStorage": "CloudResource",
    "BlockStorage": "CloudResource",
    "RelationalDatabase": "CloudResource",
    "NoSQLDatabase": "CloudResource",
    "IAMUser": "CloudResource",
    "IAMRole": "CloudResource",
    "IAMPolicy": "CloudResource",
    "EncryptionKey": "CloudResource",
    "Secret": "CloudResource",  # nosec B105 - class hierarchy label, not a credential
}

# Data properties declared in the schema
DATA_PROPERTIES = [
    "hasARN",
    "hasName",
    "hasRegion",
    "hasProvider",
    "hasAccountId",
    "hasCIDR",
    "hasPort",
    "hasProtocol",
    "hasSeverity",
    "hasRiskScore",
    "isInternetExposed",
]
