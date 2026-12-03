# cloudg inventory internals

A developer guide to the inventory mapper (`cloudg map`, `cloudg deps`, `cloudg.inventory`):
how a mapping run flows, what every module does, how collectors declare relationships, how the
linker resolves them, how dependencies are analysed, and how to extend each part. It is written
for people changing cloudg or building on its internals.

Companion documents:

- [INVENTORY_REFERENCE.md](INVENTORY_REFERENCE.md): the exact structure of every return value
  and exported file.
- [INVENTORY_CATALOG.md](INVENTORY_CATALOG.md): per-asset-type metadata keys, declared relations,
  and the relationship matrix.
- [DOCUMENTATION.md](DOCUMENTATION.md): user-facing CLI, configuration and Python API.

## Contents

1. [Design principles](#1-design-principles)
2. [Architecture and data flow](#2-architecture-and-data-flow)
3. [Code map](#3-code-map)
4. [A mapping run, step by step](#4-a-mapping-run-step-by-step)
5. [The AWS deep collector](#5-the-aws-deep-collector)
6. [AWS Organizations and Control Tower](#6-aws-organizations-and-control-tower)
7. [The relationship linker](#7-the-relationship-linker)
8. [Azure](#8-azure)
9. [GCP](#9-gcp)
10. [Hierarchies beyond AWS](#10-hierarchies-beyond-aws)
11. [Post-processing](#11-post-processing)
12. [Dependency analysis](#12-dependency-analysis)
13. [Reference catalogs](#13-reference-catalogs)
14. [Graph, ontology and viewer integration](#14-graph-ontology-and-viewer-integration)
15. [Recipes](#15-recipes)
16. [Security rules for collectors](#16-security-rules-for-collectors)
17. [Code quality constraints](#17-code-quality-constraints)
18. [Testing](#18-testing)
19. [Public API and compatibility](#19-public-api-and-compatibility)

---

## 1. Design principles

1. **Declare, don't resolve.** A collector knows only the *identifier* of what an asset talks to
   (a role ARN, a queue URL, an image URI, a subnet ID). It records that identifier as a relation
   on the asset. Resolution into an edge happens once, in the linker, over the whole inventory,
   so a function in account A that reads a queue in account B in another region links correctly
   no matter which collector ran first.
2. **No scanner, no writes.** Mapping runs only read-only `Describe*` / `List*` / `Get*` calls
   (plus the Kubernetes API `GET`s and the Resource Graph / Cloud Asset Inventory queries). It
   never runs a security scanner; findings can be overlaid later.
3. **Breadth with precedence.** Deep collectors produce detailed assets; breadth sweeps (AWS
   Cloud Control and Tagging API, Azure ARM sweep, GCP Cloud Asset Inventory) make sure nothing
   is missing; deduplication keeps the richest copy.
4. **Absence is data.** A security service that is not enabled becomes a placeholder asset with
   `enabled: false`; a reference to an unmapped account becomes an external account node; a
   reference to nothing is listed as unresolved. Gaps show on the map instead of disappearing.
5. **No secret ever enters the inventory.** Values that could be secret are dropped at
   collection time, not filtered at export time.
6. **One model for three clouds.** AWS, Azure and GCP produce the same `CloudAsset` /
   `NetworkEdge` model, the same relation objects, and go through the same linker.

## 2. Architecture and data flow

```
              ┌───────────────────────────── InventoryMapper.map_inventory() ─────────────────────────────┐
              │                                                                                           │
 config ──►   │ 1 _discover_aws_organization ──► OrganizationTopology ──► target accounts, member role,    │
              │                                                          governed regions                 │
              │ 2 _discover_hierarchies ───────► Azure management groups / policy, GCP org / folders      │
              │                                                                                           │
              │ 3 MultiAccountCollector.collect_all()                                                     │
              │      AWS   accounts × regions ─► AWSDeepInventoryCollector (133 tasks, mixins)            │
              │                                    ├─ dedicated collectors      (relations declared)      │
              │                                    ├─ Kubernetes API (EKS)                                │
              │                                    ├─ Cloud Control sweep        discovered_via           │
              │                                    └─ Tagging API sweep          discovered_via           │
              │      Azure subscriptions ──────► AzureDeepInventoryCollector (Resource Graph | SDK)       │
              │      GCP   org or projects ────► GCPDeepInventoryCollector (Cloud Asset Inventory + IAM)  │
              │                                                                                           │
              │ 4 topology.to_assets() + hierarchy assets + collected assets                              │
              │                                                                                           │
              │ 5 _link: deduplicate ─► merge_gcp_principals ─► RelationshipLinker.link()                 │
              │          ─► + external account placeholders ─► add_account_hierarchy                      │
              │                                                                                           │
              └──► InventoryResult(assets, edges, coverage, providers, regions, organization, unresolved) │
                        │                                                                                 
                        ├─ summary, analysis() ─► DependencyGraph, cross_account_edges, security_coverage
                        └─ export() ─► inventory-map.json, .graphml, inventory-graph.json,
                                       inventory-dependencies.json, inventory-organization.json
```

## 3. Code map

### 3.1 Inventory package (`cloudg/inventory/`)

| Module | Responsibility |
|---|---|
| `__init__.py` | Public exports: `InventoryMapper`, `InventoryResult`, `RelationshipLinker`, `DependencyGraph`, the three deep collectors, `OrganizationTopology`, `discover_organization`. |
| `mapper.py` | `InventoryMapper` (orchestration, discovery, linking, findings overlay), `deduplicate`, `add_account_hierarchy`. |
| `mapper_result.py` | `InventoryResult` (summary, analysis, export, load) and `_service_of`. |
| `linker_index.py` | `IdentifierIndex`: identifier registration, scoped resolution, identifier variants, foreign-account detection. |
| `linker.py` | `RelationshipLinker(RuleLinksMixin, IdentifierIndex)`: the three linking passes, external placeholders, unresolved bookkeeping. |
| `linker_rules.py` | `RuleLinksMixin`: the provider-aware rules of pass 2 (`_link_rules`). |
| `dependencies.py` | `AssetIndex` (the asset matcher shared with the ontology and RAG export), `DEPENDENCY_DIRECTION`, `DependencyGraph`, `DependencyLink`, `cross_account_edges`, `security_coverage`. |
| `aws_deep.py` | `AWSDeepInventoryCollector`, `DeepInventoryOptions`, network fabric collectors, Tagging API sweep, three-tier dedupe in `collect()`. |
| `aws_deep_tasks.py` | `SERVICE_FAMILIES`, `GLOBAL_TASKS`, `DEEP_TASK_METHODS`, `select_tasks`, `asset_type_from_arn`. |
| `aws_services/` | The AWS service collector mixins ([5.6](#56-aws-service-modules)). |
| `kubernetes.py` | EKS token, read-only Kubernetes client, cluster object mapper. |
| `organization.py` | `OrganizationTopology` and its dataclasses, Organizations / Control Tower discovery, account selection. |
| `organization_assets.py` | Topology → map assets (`topology_assets`, `account_ref`). |
| `azure_deep.py` | `AzureDeepInventoryCollector`: Resource Graph path with SDK fallback. |
| `azure_graph/` | Resource Graph queries, `AzureAssetBuilder`, `_Draft`, extractor registry and per-area extractors ([8](#8-azure)). |
| `azure_hierarchy.py` | Management groups, subscriptions, Azure Policy assignments / exemptions. |
| `gcp_deep.py` | `GCPDeepInventoryCollector`: deep type map, IAM policy search. |
| `gcp_relations/` | GCP extraction framework, name normalisation, per-area extractors, IAM principals ([9](#9-gcp)). |
| `gcp_hierarchy.py` | Organization, folders, projects, org policies, VPC Service Controls. |
| `catalogs/` | YAML reference data and its loader ([13](#13-reference-catalogs)). |
| `_util.py` | `image_repository(image)`, `walk_strings(value, max_depth=12)`. |

GCP parity modules:

| Module | Responsibility |
|---|---|
| `gcp_sources/` | API-backed GCP sources (Cloud DNS, SCC, Cloud Identity, deny / boundary policies, PAM, Monitoring, OS Config, Backup and DR ...), `GCPRestClient`, cross-asset passes ([9.6](#96-api-backed-sources-gcp_sources)). |
| `gcp_tasks.py` | GCP service families and `--services` selection (`gcp_family`, `is_selected`, `type_selected`). |

### 3.2 Outside the package

| Module | Responsibility for the inventory |
|---|---|
| `cloudg/collectors/aws.py` | `AsyncAWSCollector`: lazy task registry, per-task coverage, security group and VPC containment edges. |
| `cloudg/collectors/aws_services.py`, `aws_services_extended.py` | Base AWS service collectors the deep collector inherits (EC2, VPC, subnets, security groups, ...). |
| `cloudg/collectors/azure.py` | `AzureCollector` (SDK path), NSG rule edges, subscription listing. |
| `cloudg/collectors/gcp.py`, `gcp_assets.py` | `GCPCollector` (Cloud Asset Inventory), record → asset building, firewall evaluation, internet edges. |
| `cloudg/collectors/multi.py` | `MultiAccountCollector`: providers × accounts × regions, role assumption, primary region, coverage. |
| `cloudg/cli_inventory.py` | `cloudg map` and `cloudg deps`, registered in `cloudg/cli.py`. |
| `cloudg/api.py` | `CloudGEngine.map_inventory()` / `map_inventory_sync()`. The engine's scanner runs live in `cloudg/api_scanners.py`. |
| `cloudg/config.py` | `InventoryConfig`, `AWSOrganizationConfig`, Azure / GCP inventory options. |
| `cloudg/schema/models.py` | `AssetType`, `EdgeType`, `CloudAsset`, `NetworkEdge`. |
| `cloudg/coverage.py` | `CollectionCoverage`, `ServiceCoverage`, `ServiceStatus`. |
| `cloudg/graph/builder.py` | NetworkX graph, D3 / GraphML export. |
| `cloudg/graph/ontology.py`, `ontology_rules.py` | `RelationType` vocabulary; declared relationships feed the ontology. |
| `docs/viewer.html` | Offline viewer for `inventory-graph.json`. |

## 4. A mapping run, step by step

`InventoryMapper(config, tagging_sweep=None).map_inventory()`:

1. **Copy the configuration.** `config.model_copy(deep=True)`; discovery may rewrite the AWS
   account list, role and regions, and the caller's config object is never mutated.
2. **AWS Organization discovery** (`aws.organization.enabled`). Runs in a worker thread:
   - builds a session in `home_region` or the primary region with the base credentials;
   - `discover_organization()` ([6](#6-aws-organizations-and-control-tower));
   - `target_accounts()` with the OU / exclusion / management / suspended filters, intersected
     with `aws.accounts` when that is also set;
   - sets `cfg.aws.accounts` to the selection and `cfg.aws.role_name` to
     `organization.role_name`, else `aws.role_name`, else `AWSControlTowerExecution`;
   - with `use_governed_regions` and `regions: [all]`, replaces the regions with the Control
     Tower governed regions.
   Failure is recorded as coverage (`organizations: FAILED`) and the run continues with the
   caller's account only.
3. **Other hierarchies.** Azure management groups and policy (`azure.map_management_groups`),
   GCP organization / folders / policies (`gcp.organization_id` and `gcp.map_hierarchy`).
4. **Collection.** `MultiAccountCollector(cfg, collector_overrides=…)` with the deep collectors:
   - AWS: one task per account × region, limited by `concurrency_limit`. The account-wide
     services run only in the primary region (`us-east-1` when collected, else the first
     region), passed as `is_primary_region` to collectors that declare
     `supports_region_scoping`. The caller's own account is collected with the base
     credentials, because member roles such as `AWSControlTowerExecution` do not exist in the
     management account. A failed role assumption records `sts_assume_role` and skips that
     account and region.
   - Azure: every configured subscription, or every Enabled subscription
     (`azure.all_subscriptions`), one credential for the run. Resource Graph returns all
     locations, so there is no per-region loop.
   - GCP: one Cloud Asset Inventory listing at `organizations/<id>` (with `project_ids` as a
     filter) when `collection_scope` allows it, else one per project.
   - Each unit runs `collect()` then `collect_edges()` and records coverage.
   The deep collector options from `InventoryConfig` are bound through a small subclass
   (`_ConfiguredAWS`) that keeps the `(session, region, account_id)` constructor the orchestrator
   expects.
5. **Merge discovery assets.** `topology.to_assets()` (with `map_structure`) and the Azure / GCP
   hierarchy assets are prepended to the collected assets.
6. **Link** (`_link`):
   1. `deduplicate()`: one asset per `arn`, relations and aliases merged, edges re-pointed.
   2. `merge_gcp_principals()` (GCP only): folds per-project service-account placeholders into
      the real service accounts.
   3. `RelationshipLinker(assets)`, `seed_existing(edges)`, `link(include_generic=link_references)`.
   4. External account placeholders appended to the assets.
   5. `add_account_hierarchy()` (with `inventory.account_hierarchy`).
7. **Result.** `InventoryResult` with the discovery coverage first, the resolved regions,
   `topology.to_dict()` and the linker's unresolved references.

`CloudGEngine.map_inventory()` wraps this and additionally exports the files (and the findings
overlay) when `output_dir` is given. `cloudg map` adds the console output and `--findings`.

## 5. The AWS deep collector

### 5.1 Composition

`AWSDeepInventoryCollector` is a stack of mixins on top of `AsyncAWSCollector`:

```python
class AWSDeepInventoryCollector(
    GovernanceCollectorsMixin,
    NetworkExtCollectorsMixin,
    ApplicationCollectorsMixin,
    DataMLCollectorsMixin,
    IdentityCollectorsMixin,
    ContainerCollectorsMixin,
    ServerlessCollectorsMixin,
    SecurityCollectorsMixin,
    PlatformCollectorsMixin,
    CloudControlCollectorsMixin,
    AsyncAWSCollector,
): ...
```

Rules that follow from the MRO:

- **Mixins come before `AsyncAWSCollector`.** A mixin's `_collect_s3` overrides the base
  collector's. `AWSServiceMixin` declares `_region`, `_account_id` and `_aio_config` as
  annotations only; it must never define stubs for `AsyncAWSCollector` methods, or it would
  shadow them.
- **Method names are global across all mixins.** Two mixins defining the same helper silently
  shadow each other (the one earlier in the MRO wins). Prefix package-private helpers (the
  data/ML package uses `_dm_role_ref` for that reason) and check with
  `grep -rn "def <name>" cloudg/inventory/aws_services` before adding one.
- Package mixins are themselves compositions (`ApplicationCollectorsMixin` combines twelve
  per-area mixins), so each package keeps one place in the MRO.

Constructor: `AWSDeepInventoryCollector(session, region="us-east-1", account_id=None,
tagging_sweep=True, **options)`. `tagging_sweep` stays the fourth positional parameter for
0.5.0 compatibility; every other option is keyword-only and validated by the
`DeepInventoryOptions` dataclass, so an unknown option name raises `TypeError`.

| Option | Default | Effect |
|---|---|---|
| `tagging_sweep` | `True` | Run the Tagging API sweep. |
| `is_primary_region` | `True` | Collect account-wide tasks here. |
| `services` | all | Families / task names to include. |
| `exclude_services` | none | Families / task names to skip (wins over `services`). |
| `kubernetes` | `True` | Map in-cluster objects of EKS clusters. Also requires that `kubernetes` is not excluded and that `all`, `kubernetes`, `containers` or `eks` is selected. |
| `kubernetes_timeout` | `10` | Kubernetes API timeout, seconds. |
| `iam_resource_edges` | `True` | Link principals to resources their identity policies name. |
| `max_images_per_repository` | `20` | ECR images sampled per repository (for tags, scan findings). |
| `stack_resources` | `True` | Link CloudFormation stacks to their resources. |
| `cloud_control` | `True` | Run the Cloud Control sweep. |
| `cloud_control_types` | all | Only these CloudFormation types or prefixes. |
| `cloud_control_exclude` | none | Skip these types or prefixes. |
| `cloud_control_concurrency` | `6` | Types listed in parallel per region. |

### 5.2 The task registry

`collect()` runs every task returned by `_service_tasks()` concurrently, each wrapped by
`_run_service_collector(name, coroutine)` which records a `ServiceCoverage` entry (`SUCCESS`
with the asset count, or `FAILED` with the error) and turns a failure into an empty list. One
failing service never stops the others.

`_service_tasks()` is built lazily, so excluded tasks never create coroutines:

1. `AsyncAWSCollector._service_tasks()`: the base tasks (`ec2`, `s3`, `rds`, `vpc`, `subnets`,
   `security_groups`, `iam_users`, `iam_roles`, `lambda`, `elbv2`, `ecs`, `dynamodb`,
   `cloudfront`, `secretsmanager`, `kms`), each a bound `_collect_*` method. Mixins override
   most of them with deeper implementations of the same name.
2. `iam_users` and `iam_roles` are dropped: `_collect_iam` maps the whole IAM graph in one task.
3. `DEEP_TASK_METHODS` adds the network fabric and the original deep tasks
   (`route_tables`, `internet_gateways`, …, `cloudtrail`) by method name.
4. `_merge_registries()` adds the registries of the newer mixin packages. Each registry is a
   method returning `{task_name: (callable, family, is_global)}`:
   `_governance_tasks()`, `_network_ext_tasks()`, `_application_tasks()`, `_data_ml_tasks()`,
   `_cloudcontrol_tasks()`. The family is registered in `SERVICE_FAMILIES` (without overwriting
   an existing entry) and global tasks are added to the global set.
5. `tagging_sweep` is added when enabled.
6. Outside the primary region every global task is removed (`GLOBAL_TASKS` plus registry tasks
   with `is_global=True`).
7. `select_tasks(names, services, exclude_services)` filters by task name or family.
   `kubernetes` is a pseudo-family: including it keeps the `eks` task.

### 5.3 Service families and tasks

The 133 tasks, their family (the value `--services` / `--exclude-services` accept besides task
names), the module that implements them, and whether they run once per account (in the primary
region) rather than in every region.

| Family | Task | Implemented in | Once per account |
|---|---|---|---|
| `analytics` | `athena` | `cloudg.inventory.aws_services.data_ml.analytics` |  |
| `analytics` | `emr` | `cloudg.inventory.aws_services.data_ml.analytics` |  |
| `analytics` | `emr_serverless` | `cloudg.inventory.aws_services.data_ml.analytics` |  |
| `analytics` | `glue` | `cloudg.inventory.aws_services.data_ml.glue` |  |
| `analytics` | `lakeformation` | `cloudg.inventory.aws_services.data_ml.lakeformation` |  |
| `backup` | `backup_plans` | `cloudg.inventory.aws_services.application.backup` |  |
| `backup` | `backup_vaults` | `cloudg.inventory.aws_services.application.backup` |  |
| `cicd` | `codebuild` | `cloudg.inventory.aws_services.application.build_deploy` |  |
| `cicd` | `codeconnections` | `cloudg.inventory.aws_services.application.cicd` |  |
| `cicd` | `codedeploy` | `cloudg.inventory.aws_services.application.build_deploy` |  |
| `cicd` | `codepipeline` | `cloudg.inventory.aws_services.application.cicd` |  |
| `compute` | `apprunner` | `cloudg.inventory.aws_services.application.compute` |  |
| `compute` | `autoscaling` | `cloudg.inventory.aws_services.platform.compute_fabric` |  |
| `compute` | `batch` | `cloudg.inventory.aws_services.application.batch` |  |
| `compute` | `ec2` | `cloudg.collectors.aws_services` |  |
| `compute` | `elasticbeanstalk` | `cloudg.inventory.aws_services.application.compute` |  |
| `compute` | `launch_templates` | `cloudg.inventory.aws_services.platform.compute_fabric` |  |
| `compute` | `machine_images` | `cloudg.inventory.aws_services.governance.sharing` |  |
| `containers` | `cloudmap` | `cloudg.inventory.aws_services.application.containers_ext` |  |
| `containers` | `ecr` | `cloudg.inventory.aws_services.containers.ecr` |  |
| `containers` | `ecr_public` | `cloudg.inventory.aws_services.data_ml.registry` | yes |
| `containers` | `ecs` | `cloudg.inventory.aws_services.containers.ecs` |  |
| `containers` | `ecs_capacity_providers` | `cloudg.inventory.aws_services.application.containers_ext` |  |
| `containers` | `ecs_container_instances` | `cloudg.inventory.aws_services.application.containers_ext` |  |
| `containers` | `eks` | `cloudg.inventory.aws_services.containers.eks` |  |
| `data` | `dax` | `cloudg.inventory.aws_services.data_ml.databases` |  |
| `data` | `dynamodb` | `cloudg.inventory.aws_services.governance.data_protection` |  |
| `data` | `elasticache` | `cloudg.inventory.aws_services.platform.data` |  |
| `data` | `memorydb` | `cloudg.inventory.aws_services.data_ml.databases` |  |
| `data` | `opensearch` | `cloudg.inventory.aws_services.platform.data` |  |
| `data` | `opensearch_serverless` | `cloudg.inventory.aws_services.data_ml.serverless_data` |  |
| `data` | `rds` | `cloudg.inventory.aws_services.platform.data` |  |
| `data` | `rds_global_clusters` | `cloudg.inventory.aws_services.data_ml.databases` | yes |
| `data` | `rds_proxies` | `cloudg.inventory.aws_services.data_ml.databases` |  |
| `data` | `rds_snapshots` | `cloudg.inventory.aws_services.governance.sharing` |  |
| `data` | `redshift` | `cloudg.inventory.aws_services.platform.data` |  |
| `data` | `redshift_serverless` | `cloudg.inventory.aws_services.data_ml.serverless_data` |  |
| `dns` | `route53` | `cloudg.inventory.aws_services.platform.dns_iac_ops` | yes |
| `dns` | `route53_resolver` | `cloudg.inventory.aws_services.network_ext.resolver` |  |
| `governance` | `ram_shares` | `cloudg.inventory.aws_services.governance.ram` |  |
| `governance` | `service_catalog` | `cloudg.inventory.aws_services.governance.service_catalog` |  |
| `governance` | `stack_sets` | `cloudg.inventory.aws_services.governance.stack_sets` |  |
| `hybrid` | `direct_connect` | `cloudg.inventory.aws_services.network_ext.direct_connect` |  |
| `hybrid` | `direct_connect_gateways` | `cloudg.inventory.aws_services.network_ext.direct_connect` | yes |
| `hybrid` | `network_manager` | `cloudg.inventory.aws_services.network_ext.network_manager` | yes |
| `hybrid` | `vpn` | `cloudg.inventory.aws_services.network_ext.vpn` |  |
| `iac` | `cloudformation` | `cloudg.inventory.aws_services.platform.dns_iac_ops` |  |
| `identity` | `acm` | `cloudg.inventory.aws_services.platform.dns_iac_ops` |  |
| `identity` | `cognito_identity_pools` | `cloudg.inventory.aws_services.governance.cognito` |  |
| `identity` | `cognito_user_pools` | `cloudg.inventory.aws_services.governance.cognito` |  |
| `identity` | `iam` | `cloudg.inventory.aws_services.identity` | yes |
| `identity` | `iam_access_keys` | `cloudg.inventory.aws_services.governance.iam_extras` | yes |
| `identity` | `iam_saml_providers` | `cloudg.inventory.aws_services.governance.iam_extras` | yes |
| `identity` | `identity_center` | `cloudg.inventory.aws_services.governance.identity_center` | yes |
| `identity` | `kms` | `cloudg.inventory.aws_services.governance.data_protection` |  |
| `identity` | `rolesanywhere` | `cloudg.inventory.aws_services.governance.iam_extras` |  |
| `identity` | `secretsmanager` | `cloudg.inventory.aws_services.governance.data_protection` |  |
| `integration` | `amazon_mq` | `cloudg.inventory.aws_services.data_ml.messaging` |  |
| `integration` | `eventbridge` | `cloudg.inventory.aws_services.serverless.messaging` |  |
| `integration` | `eventbridge_api_destinations` | `cloudg.inventory.aws_services.application.integration` |  |
| `integration` | `eventbridge_archives` | `cloudg.inventory.aws_services.application.integration` |  |
| `integration` | `firehose` | `cloudg.inventory.aws_services.application.firehose` |  |
| `integration` | `kinesis` | `cloudg.inventory.aws_services.serverless.messaging` |  |
| `integration` | `msk` | `cloudg.inventory.aws_services.data_ml.messaging` |  |
| `integration` | `pipes` | `cloudg.inventory.aws_services.application.integration` |  |
| `integration` | `scheduler` | `cloudg.inventory.aws_services.application.integration` |  |
| `integration` | `sns` | `cloudg.inventory.aws_services.serverless.messaging` |  |
| `integration` | `sqs` | `cloudg.inventory.aws_services.serverless.messaging` |  |
| `logging` | `cloudtrail` | `cloudg.inventory.aws_services.security.posture` |  |
| `logging` | `flow_logs` | `cloudg.inventory.aws_services.platform.compute_fabric` |  |
| `logging` | `log_destinations` | `cloudg.inventory.aws_services.application.logs` |  |
| `logging` | `log_groups` | `cloudg.inventory.aws_services.platform.dns_iac_ops` |  |
| `logging` | `log_subscriptions` | `cloudg.inventory.aws_services.application.logs` |  |
| `logging` | `oam` | `cloudg.inventory.aws_services.application.logs` |  |
| `ml` | `bedrock` | `cloudg.inventory.aws_services.data_ml.bedrock` |  |
| `ml` | `sagemaker` | `cloudg.inventory.aws_services.data_ml.sagemaker` |  |
| `network` | `cloudfront` | `cloudg.inventory.aws_services.network_ext` | yes |
| `network` | `egress_only_igw` | `cloudg.inventory.aws_services.network_ext.privatelink` |  |
| `network` | `elastic_ips` | `cloudg.inventory.aws_deep` |  |
| `network` | `elb_classic` | `cloudg.inventory.aws_services.platform.load_balancing` |  |
| `network` | `elb_rules` | `cloudg.inventory.aws_services.network_ext.elb_rules` |  |
| `network` | `elbv2` | `cloudg.inventory.aws_services.platform.load_balancing` |  |
| `network` | `endpoint_services` | `cloudg.inventory.aws_services.network_ext.privatelink` |  |
| `network` | `global_accelerator` | `cloudg.inventory.aws_services.network_ext.global_accelerator` | yes |
| `network` | `internet_gateways` | `cloudg.inventory.aws_deep` |  |
| `network` | `nacls` | `cloudg.inventory.aws_deep` |  |
| `network` | `nat_gateways` | `cloudg.inventory.aws_deep` |  |
| `network` | `network_interfaces` | `cloudg.inventory.aws_deep` |  |
| `network` | `prefix_lists` | `cloudg.inventory.aws_services.network_ext.privatelink` |  |
| `network` | `route_tables` | `cloudg.inventory.aws_deep` |  |
| `network` | `security_groups` | `cloudg.collectors.aws_services` |  |
| `network` | `subnets` | `cloudg.collectors.aws_services` |  |
| `network` | `tgw_routing` | `cloudg.inventory.aws_services.network_ext.tgw` |  |
| `network` | `transit_gateways` | `cloudg.inventory.aws_deep` |  |
| `network` | `vpc` | `cloudg.collectors.aws_services` |  |
| `network` | `vpc_endpoints` | `cloudg.inventory.aws_services.platform.compute_fabric` |  |
| `network` | `vpc_lattice` | `cloudg.inventory.aws_services.network_ext.lattice` |  |
| `network` | `vpc_peering` | `cloudg.inventory.aws_deep` |  |
| `operations` | `cloudwatch_alarms` | `cloudg.inventory.aws_services.application.alarms` |  |
| `operations` | `ssm_associations` | `cloudg.inventory.aws_services.application.operations` |  |
| `operations` | `ssm_documents` | `cloudg.inventory.aws_services.application.operations` |  |
| `operations` | `ssm_maintenance_windows` | `cloudg.inventory.aws_services.application.operations` |  |
| `operations` | `ssm_managed_instances` | `cloudg.inventory.aws_services.application.operations` |  |
| `operations` | `ssm_parameters` | `cloudg.inventory.aws_services.application.operations` |  |
| `security` | `access_analyzer` | `cloudg.inventory.aws_services.security.posture` |  |
| `security` | `config` | `cloudg.inventory.aws_services.security.posture` |  |
| `security` | `detective` | `cloudg.inventory.aws_services.security.detection` |  |
| `security` | `guardduty` | `cloudg.inventory.aws_services.security.detection` |  |
| `security` | `inspector2` | `cloudg.inventory.aws_services.security.detection` |  |
| `security` | `macie` | `cloudg.inventory.aws_services.security.detection` |  |
| `security` | `network_firewall` | `cloudg.inventory.aws_services.security.network_protection` |  |
| `security` | `securityhub` | `cloudg.inventory.aws_services.security.detection` |  |
| `security` | `shield` | `cloudg.inventory.aws_services.security.network_protection` | yes |
| `security` | `wafv2` | `cloudg.inventory.aws_services.security.network_protection` |  |
| `serverless` | `apigateway` | `cloudg.inventory.aws_services.serverless.apigateway` |  |
| `serverless` | `apigateway_authorizers` | `cloudg.inventory.aws_services.network_ext.apigateway` |  |
| `serverless` | `apigateway_domains` | `cloudg.inventory.aws_services.network_ext.apigateway` |  |
| `serverless` | `apigateway_vpc_links` | `cloudg.inventory.aws_services.network_ext.apigateway` |  |
| `serverless` | `apigatewayv2` | `cloudg.inventory.aws_services.serverless.apigateway` |  |
| `serverless` | `lambda` | `cloudg.inventory.aws_services.serverless.functions` |  |
| `serverless` | `lambda_aliases` | `cloudg.inventory.aws_services.application.serverless_ext` |  |
| `serverless` | `stepfunctions` | `cloudg.inventory.aws_services.serverless.messaging` |  |
| `storage` | `datasync` | `cloudg.inventory.aws_services.data_ml.transfer` |  |
| `storage` | `ebs_snapshots` | `cloudg.inventory.aws_services.governance.sharing` |  |
| `storage` | `ebs_volumes` | `cloudg.inventory.aws_deep` |  |
| `storage` | `efs` | `cloudg.inventory.aws_services.platform.storage` |  |
| `storage` | `fsx` | `cloudg.inventory.aws_services.data_ml.transfer` |  |
| `storage` | `s3` | `cloudg.inventory.aws_services.platform.storage` | yes |
| `storage` | `s3_access_points` | `cloudg.inventory.aws_services.governance.s3_access_points` |  |
| `storage` | `s3_multi_region_access_points` | `cloudg.inventory.aws_services.governance.s3_access_points` | yes |
| `storage` | `transfer_family` | `cloudg.inventory.aws_services.data_ml.transfer` |  |
| `sweep` | `cloud_control` | `cloudg.inventory.aws_services.cloudcontrol` |  |
| `sweep` | `tagging_sweep` | `cloudg.inventory.aws_deep` |  |

133 tasks.

### 5.4 collect() and sweep precedence

`AWSDeepInventoryCollector.collect()` calls the base `collect()` and then deduplicates the
breadth sweeps against the dedicated collectors in three tiers:

| Tier | Source | `metadata.discovered_via` |
|---|---|---|
| 0 | dedicated collectors | absent |
| 1 | Cloud Control sweep | `cloud-control` |
| 2 | Tagging API sweep | `tagging-api` |

Tiers are processed in order. A tier 1 or 2 asset is dropped when its `arn` or any of its
`aliases` was already seen in a higher tier; every kept asset adds its `arn` and aliases to the
seen set. The cross-region / cross-collector deduplication in `deduplicate()` happens later, in
the mapper.

### 5.5 Shared helpers (`aws_services/_base.py`)

Module functions:

| Function | Purpose |
|---|---|
| `rel(target, edge, relationship=None, *, reverse=False, description=None, **properties)` | Build a relation object ([reference](INVENTORY_REFERENCE.md#7-the-relation-object-metadatarelations)); `None` for an empty target. |
| `tag_dict(tags)` | Normalise `[{"Key","Value"}]`, `[{"key","value"}]` and `{k: v}` tag shapes. |
| `policy_document(doc)` | Decode a policy given as a dict, JSON or URL-encoded JSON (IAM returns the latter). |
| `as_list(value)` | `None` → `[]`, scalar → `[scalar]`. |
| `policy_statements(doc)` | Statement list of a policy, tolerant of a single statement object. |
| `policy_principals(statement)` | `{"AWS": [...], "Service": [...], "Federated": [...]}`; `"*"` becomes `{"AWS": ["*"]}`. |
| `condition_values(statement, *keys)` | Values of condition keys across all operators, case-insensitive. |
| `account_principal(p)` / `principal_ref(p)` | Account IDs and `:root` ARNs → canonical `arn:aws:iam::<id>:root`. |
| `arns_in(value, limit=200)` | Every ARN inside a nested value (state machine definitions, pipeline configurations). |
| `identifier_refs(env)` | Identifier-shaped values (ARNs, SQS queue URLs verified on the parsed host) of an environment map. Everything else is dropped, so secrets kept in environment variables never reach the map. |
| `resource_policy_relations(policy, account_id)` | Relations from a resource policy: service principals with an `aws:SourceArn` condition become `INVOKES / TRIGGERED_BY` from the source (reverse); AWS principals become `GRANTS_ACCESS / POLICY_ALLOWS_ACTION` (reverse, `cross_account` flagged). Returns `(relations, public)`; `public` is true for an unconditional `*`. |
| `gather_limited(factories, limit=8)` | Run coroutine factories with bounded concurrency; a failing item becomes `None`. Use it for per-item describe calls. |
| `error_code(exc)` | The AWS error code of an exception, or its class name. |

`AWSServiceMixin` methods:

| Method | Purpose |
|---|---|
| `_client(service, region=None)` | Async client context manager with the collector's retry config. |
| `_paginate(client, operation, result_key, **kwargs)` | Async iterator over a botocore paginator. |
| `_pages(call, result_key, cursor_param="NextToken", cursor_key=None, max_pages=1000, **kwargs)` | Manual cursor pagination for operations without a paginator (`_paginate` would raise `OperationNotPageableError`). `cursor_param` is the request parameter, `cursor_key` the response key when it differs. |
| `_arn(service, resource, region=None)` | `arn:aws:<service>:<region>:<account>:<resource>`; pass `region=""` for regionless ARNs. |
| `_account_ref()` | `arn:aws:iam::<account>:root`. |
| `_asset(*, arn, name, asset_type, region=None, tags=None, metadata=None, relations=(), raw=None, exposed=False, aliases=())` | Build an AWS `CloudAsset`: drops empty relations and aliases, normalises tags, fills provider / region / account. Use it for every new asset. |
| `_disabled_asset(service, asset_type, label, reason="not enabled")` | The not-enabled placeholder for a security service ([5.10](#510-security-services-and-coverage-gaps)). |
| `_security_alias(service)` | `aws-security:<service>:<region>:<account>`. |

Each package also has a `_common.py` with shared helpers for its modules (for example
`application/_common.py`: `_host`, `_clean_url` which strips credentials and query strings from
repository URLs, `_bucket_arn`, `_ecr_repo`, `_env_names`, `_vpc_config`, `_role_rel`,
`ApplicationBase._secret_or_param_ref` which reduces a Secrets Manager reference to the secret ARN
without its JSON key / version suffix).

### 5.6 AWS service modules

What each module collects, the asset types it creates, and the `(edge, relationship)` pairs it
declares (`none` = no asset type or no relationship). Generated from the source; see the
[catalog](INVENTORY_CATALOG.md) for the metadata keys of each type.

**`aws_services (top level)`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services._base` | helpers | none | `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION`, `INVOKES`/`TRIGGERED_BY` |
| `aws_services._policy_grants` | helpers | none | `GRANTS_ACCESS`/`READS_FROM` |
| `aws_services.identity` | `iam` | `IAM_GROUP`, `IAM_POLICY`, `IAM_ROLE`, `IAM_USER`, `IDENTITY_PROVIDER`, `INSTANCE_PROFILE` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`, `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION`, `IAM_POLICY_ATTACHMENT`, `IAM_TRUST`/`CROSS_ACCOUNT_TRUST`, `IAM_TRUST`/`ROLE_ASSUMES_ROLE`, `REFERENCES`/`PERMISSION_BOUNDARY_LIMITS` |
| `aws_services.cloudcontrol` | `cloud_control` | `OTHER` | none |

**`application`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services.application._common` | helpers | none | `ASSUMES_ROLE`/`RUNS_ON`, `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`READS_FROM` |
| `aws_services.application.alarms` | `cloudwatch_alarms` | `ALARM` | `INVOKES`/`INVOKES`, `INVOKES`/`SCALES_WITH`, `MONITORS`/`MONITORED_BY`, `REFERENCES`/`DEPENDS_ON` |
| `aws_services.application.backup` | `backup_plans`, `backup_vaults` | `BACKUP_PLAN`, `BACKUP_VAULT` | `MANAGES`/`BACKUP_TO`, `REFERENCES`/`BACKUP_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS` |
| `aws_services.application.batch` | `batch` | `BATCH_ENVIRONMENT`, `JOB_DEFINITION`, `JOB_QUEUE` | `LOGS_TO`/`LOGS_TO`, `MANAGES`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`RUNS_ON`, `USES_IMAGE`/`RUNS_ON` |
| `aws_services.application.build_deploy` | `codebuild`, `codedeploy` | `BUILD_PROJECT`, `DEPLOYMENT_GROUP` | `INVOKES`/`INVOKES`, `LOGS_TO`/`LOGS_TO`, `MANAGES`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`MONITORED_BY`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`SERVES_TRAFFIC_TO`, `REFERENCES`/`WRITES_TO`, `USES_IMAGE`/`RUNS_ON` |
| `aws_services.application.cicd` | `codepipeline`, `codeconnections` | `CI_PIPELINE`, `SOURCE_CONNECTION` | `ASSUMES_ROLE`/`RUNS_ON`, `INVOKES`/`INVOKES`, `MANAGES`, `REFERENCES`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`WRITES_TO` |
| `aws_services.application.compute` | `apprunner`, `elasticbeanstalk` | `APP_SERVICE`, `VPC_LINK` | `CONTAINS`, `LOGS_TO`/`LOGS_TO`, `MANAGES`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`RUNS_ON`, `USES_IMAGE`/`RUNS_ON` |
| `aws_services.application.containers_ext` | `ecs_capacity_providers`, `ecs_container_instances`, `cloudmap` | `CAPACITY_PROVIDER`, `DNS_RECORD`, `DNS_ZONE`, `ECS_CLUSTER`, `SERVICE_REGISTRY` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`, `MANAGES`/`SCALES_WITH`, `REFERENCES`/`DNS_RESOLVED`, `REFERENCES`/`RUNS_ON`, `REFERENCES`/`SCALES_WITH` |
| `aws_services.application.firehose` | `firehose` | `DELIVERY_STREAM` | `INVOKES`/`INVOKES`, `INVOKES`/`STREAMS_TO`, `INVOKES`/`TRIGGERED_BY`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`BACKUP_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM` |
| `aws_services.application.integration` | `scheduler`, `pipes`, `eventbridge_api_destinations`, `eventbridge_archives` | `API_DESTINATION`, `EVENT_ARCHIVE`, `EVENT_PIPE`, `SCHEDULE` | `INVOKES`/`INVOKES`, `INVOKES`/`TRIGGERED_BY`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`WRITES_TO` |
| `aws_services.application.logs` | `log_subscriptions`, `log_destinations`, `oam` | `IAM_POLICY`, `LOG_SINK` | `INVOKES`/`STREAMS_TO`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`WRITES_TO` |
| `aws_services.application.operations` | `ssm_parameters`, `ssm_managed_instances`, `ssm_documents`, `ssm_associations`, `ssm_maintenance_windows` | `OTHER`, `PARAMETER`, `RUNBOOK`, `SCHEDULE`, `VIRTUAL_MACHINE` | `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION`, `INVOKES`/`INVOKES`, `LOGS_TO`/`LOGS_TO`, `MANAGES`, `MANAGES`/`SCHEDULED_BY`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS` |
| `aws_services.application.serverless_ext` | `lambda_aliases` | `LAMBDA_FUNCTION` | `REFERENCES`/`DEPENDS_ON` |

**`containers`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services.containers.ecr` | `ecr` | `CONTAINER_REGISTRY` | `REFERENCES`/`ENCRYPTED_BY_KMS` |
| `aws_services.containers.ecs` | `ecs` | `CONTAINER_SERVICE`, `ECS_CLUSTER`, `TASK_DEFINITION` | `ASSUMES_ROLE`/`DEPENDS_ON`, `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`/`CLUSTER_CONTAINS_SERVICE`, `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `LOAD_BALANCER_TARGET`/`LOAD_BALANCED_BY`, `LOGS_TO`/`LOGS_TO`, `MANAGES`/`SCHEDULED_BY`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`DNS_RESOLVED`, `REFERENCES`/`READS_FROM`, `USES_IMAGE`/`RUNS_ON` |
| `aws_services.containers.eks` | `eks`, `eks_cluster` | `CLUSTER_ADDON`, `EKS_CLUSTER`, `FARGATE_PROFILE`, `K8S_SERVICE_ACCOUNT`, `NODE_GROUP` | `ASSUMES_ROLE`/`ROLE_ASSUMES_ROLE`, `ASSUMES_ROLE`/`RUNS_ON`, `ATTACHED_TO`/`PROTECTED_BY_SG`, `CONTAINS`, `CONTAINS`/`CLUSTER_CONTAINS_SERVICE`, `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION`, `MANAGES`/`SCALES_WITH`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS` |

**`data_ml`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services.data_ml._common` | helpers | none | `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION` |
| `aws_services.data_ml.analytics` | `emr`, `emr_serverless`, `athena` | `BIG_DATA_CLUSTER`, `QUERY_WORKGROUP` | `ASSUMES_ROLE`/`RUNS_ON`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`RUNS_ON`, `REFERENCES`/`WRITES_TO`, `USES_IMAGE`/`RUNS_ON` |
| `aws_services.data_ml.bedrock` | `bedrock` | `AI_AGENT`, `AI_GUARDRAIL`, `KNOWLEDGE_BASE`, `LOG_SINK` | `ASSUMES_ROLE`/`RUNS_ON`, `INVOKES`/`INVOKES`, `LOGS_TO`/`LOGS_TO`, `PROTECTS`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`WRITES_TO` |
| `aws_services.data_ml.databases` | `rds_proxies`, `rds_global_clusters`, `memorydb`, `dax` | `AURORA_CLUSTER`, `CACHE_CLUSTER`, `DATABASE_PROXY` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`, `LOAD_BALANCER_TARGET`/`SERVES_TRAFFIC_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`REPLICATES_TO`, `REFERENCES`/`WRITES_TO` |
| `aws_services.data_ml.glue` | `glue` | `DATA_CATALOG` | `CONTAINS`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS` |
| `aws_services.data_ml.glue_etl` | helpers | `DATA_CATALOG`, `ETL_JOB`, `EVENT_RULE` | `ASSUMES_ROLE`/`RUNS_ON`, `INVOKES`/`INVOKES`, `INVOKES`/`TRIGGERED_BY`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`WRITES_TO` |
| `aws_services.data_ml.lakeformation` | `lakeformation` | `DATA_CATALOG` | `ASSUMES_ROLE`/`RUNS_ON`, `GOVERNS`/`COMPLIANCE_GOVERNS`, `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION` |
| `aws_services.data_ml.messaging` | `msk`, `amazon_mq` | `MESSAGE_BROKER` | `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`REPLICATES_TO` |
| `aws_services.data_ml.registry` | `ecr_public` | `CONTAINER_REGISTRY` | none |
| `aws_services.data_ml.sagemaker` | `sagemaker` | `ML_ENDPOINT`, `ML_MODEL`, `ML_WORKSPACE` | `ASSUMES_ROLE`/`RUNS_ON`, `ATTACHED_TO`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`WRITES_TO`, `USES_IMAGE`/`RUNS_ON` |
| `aws_services.data_ml.serverless_data` | `opensearch_serverless`, `redshift_serverless` | `DATA_WAREHOUSE`, `SEARCH_DOMAIN` | `ASSUMES_ROLE`/`RUNS_ON`, `REFERENCES`/`CERTIFICATE_SECURES`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM` |
| `aws_services.data_ml.transfer` | `transfer_family`, `datasync`, `fsx` | `DATA_TRANSFER`, `FILE_SYSTEM`, `IDENTITY_USER` | `ASSUMES_ROLE`/`RUNS_ON`, `ATTACHED_TO`, `CONTAINS`, `INVOKES`/`INVOKES`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`CERTIFICATE_SECURES`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`WRITES_TO` |

**`governance`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services.governance._common` | helpers | none | `GRANTS_ACCESS` |
| `aws_services.governance.cognito` | `cognito_user_pools`, `cognito_identity_pools` | `IDENTITY_POOL`, `USER_POOL` | `ASSUMES_ROLE`/`ROLE_ASSUMES_ROLE`, `ASSUMES_ROLE`/`RUNS_ON`, `INVOKES`/`INVOKES`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS` |
| `aws_services.governance.data_protection` | `kms`, `secrets_manager`, `dynamodb` | `DYNAMODB_TABLE`, `KMS_KEY`, `SECRET` | `GRANTS_ACCESS`, `INVOKES`/`ROTATES_SECRET`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`REPLICATES_TO`, `REFERENCES`/`STREAMS_TO` |
| `aws_services.governance.iam_extras` | `iam_saml_providers`, `iam_access_keys`, `rolesanywhere` | `ACCESS_KEY`, `IDENTITY_PROVIDER`, `PERMISSION_SET` | `ASSUMES_ROLE`/`ROLE_ASSUMES_ROLE`, `CONTAINS`, `IAM_POLICY_ATTACHMENT`/`ROLE_HAS_POLICY`, `IAM_TRUST`/`ROLE_ASSUMES_ROLE`, `REFERENCES`/`DEPENDS_ON` |
| `aws_services.governance.identity_center` | `identity_center` | `IDENTITY_GROUP`, `IDENTITY_PROVIDER`, `IDENTITY_USER`, `PERMISSION_SET` | `ASSUMES_ROLE`/`ROLE_ASSUMES_ROLE`, `CONTAINS`, `GRANTS_ACCESS`, `IAM_POLICY_ATTACHMENT`/`ROLE_HAS_POLICY`, `MANAGES`/`OWNED_BY`, `REFERENCES`/`PERMISSION_BOUNDARY_LIMITS` |
| `aws_services.governance.ram` | `ram_shares` | `RESOURCE_SHARE` | `GRANTS_ACCESS`, `GRANTS_ACCESS`/`DEPENDS_ON`, `MANAGES`/`OWNED_BY` |
| `aws_services.governance.s3_access_points` | `s3_access_points`, `s3_multi_region_access_points` | `ACCESS_POINT` | `ATTACHED_TO`, `REFERENCES`/`CROSS_ACCOUNT_TRUST`, `REFERENCES`/`READS_FROM` |
| `aws_services.governance.service_catalog` | `service_catalog` | `PRODUCT_PORTFOLIO`, `PROVISIONED_PRODUCT` | `ASSUMES_ROLE`/`RUNS_ON`, `GRANTS_ACCESS`/`CROSS_ACCOUNT_TRUST`, `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION`, `MANAGES`/`OWNED_BY`, `REFERENCES`/`DEPENDS_ON` |
| `aws_services.governance.sharing` | `ebs_snapshots`, `machine_images`, `rds_snapshots` | `MACHINE_IMAGE`, `SNAPSHOT` | `GRANTS_ACCESS`, `REFERENCES`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS` |
| `aws_services.governance.stack_sets` | `stack_sets` | `STACK_SET` | `ASSUMES_ROLE`/`RUNS_ON`, `MANAGES`/`OWNED_BY`, `REFERENCES`/`DEPENDS_ON` |

**`network_ext`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services.network_ext.__init__` | `cloudfront` | none | none |
| `aws_services.network_ext.apigateway` | `apigateway_authorizers`, `apigateway_vpc_links`, `apigateway_domains` | `AUTHORIZER`, `CUSTOM_DOMAIN`, `VPC_LINK` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `INVOKES`/`INVOKES`, `LOAD_BALANCER_TARGET`/`SERVES_TRAFFIC_TO`, `REFERENCES`/`CERTIFICATE_SECURES`, `REFERENCES`/`DEPENDS_ON`, `ROUTE`/`SERVES_TRAFFIC_TO` |
| `aws_services.network_ext.cloudfront` | `cloudfront_deep` | `CLOUDFRONT`, `EDGE_FUNCTION` | `INVOKES`/`INVOKES`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`CERTIFICATE_SECURES`, `ROUTE`/`SERVES_TRAFFIC_TO` |
| `aws_services.network_ext.direct_connect` | `direct_connect`, `direct_connect_gateways` | `DIRECT_CONNECT` | `ATTACHED_TO`, `CONTAINS`, `ROUTE`/`TRANSIT_ROUTED` |
| `aws_services.network_ext.elb_rules` | `elb_rules` | `CERTIFICATE`, `LB_LISTENER` | `CONTAINS`, `REFERENCES`/`CERTIFICATE_SECURES`, `REFERENCES`/`DEPENDS_ON`, `ROUTE`/`SERVES_TRAFFIC_TO` |
| `aws_services.network_ext.global_accelerator` | `global_accelerator` | `GLOBAL_ACCELERATOR` | `LOAD_BALANCER_TARGET`/`SERVES_TRAFFIC_TO` |
| `aws_services.network_ext.lattice` | `vpc_lattice` | `ENDPOINT_SERVICE`, `SERVICE_NETWORK`, `TARGET_GROUP` | `ATTACHED_TO`, `CONTAINS`, `LOAD_BALANCER_TARGET`/`LB_TARGETS_INSTANCE`, `LOAD_BALANCER_TARGET`/`LOAD_BALANCED_BY`, `REFERENCES`/`CERTIFICATE_SECURES` |
| `aws_services.network_ext.network_manager` | `network_manager` | `SERVICE_NETWORK` | `CONTAINS`, `MONITORS`/`MONITORED_BY`, `ROUTE`/`TRANSIT_ROUTED` |
| `aws_services.network_ext.privatelink` | `egress_only_igw`, `prefix_lists`, `endpoint_services` | `ENDPOINT_SERVICE`, `INTERNET_GATEWAY`, `PREFIX_LIST` | `ATTACHED_TO`, `GRANTS_ACCESS`/`POLICY_ALLOWS_ACTION`, `LOAD_BALANCER_TARGET`/`SERVES_TRAFFIC_TO`, `ROUTE`/`SERVES_TRAFFIC_TO` |
| `aws_services.network_ext.resolver` | `route53_resolver` | `DNS_RESOLVER`, `LOG_SINK`, `NETWORK_FIREWALL` | `ATTACHED_TO`/`DNS_RESOLVED`, `CONTAINS`, `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `LOGS_TO`/`LOGS_TO`, `PROTECTS`/`PROTECTED_BY_NACL`, `ROUTE`/`DNS_RESOLVED` |
| `aws_services.network_ext.tgw` | `tgw_routing` | `PEERING_CONNECTION`, `ROUTE_TABLE` | `CONTAINS`, `PEERING`/`TRANSIT_ROUTED`, `ROUTE`/`TRANSIT_ROUTED` |
| `aws_services.network_ext.vpn` | `vpn` | `CUSTOMER_GATEWAY`, `VPN_CONNECTION`, `VPN_GATEWAY` | `ATTACHED_TO`, `ATTACHED_TO`/`TRANSIT_ROUTED`, `REFERENCES`/`CERTIFICATE_SECURES`, `REFERENCES`/`DEPENDS_ON`, `ROUTE`/`TRANSIT_ROUTED` |

**`platform`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services.platform.compute_fabric` | `autoscaling`, `launch_templates`, `vpc_endpoints`, `flow_logs` | `AUTOSCALING_GROUP`, `FLOW_LOG`, `LAUNCH_TEMPLATE`, `VPC_ENDPOINT` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`, `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `LOAD_BALANCER_TARGET`/`LOAD_BALANCED_BY`, `LOGS_TO`/`LOGS_TO`, `MANAGES`/`SCALES_WITH`, `MONITORS`/`MONITORED_BY`, `REFERENCES`/`DEPENDS_ON`, `ROUTE`/`SERVES_TRAFFIC_TO`, `ROUTE`/`TRANSIT_ROUTED` |
| `aws_services.platform.data` | `rds`, `elasticache`, `opensearch`, `redshift` | `AURORA_CLUSTER`, `CACHE_CLUSTER`, `DATA_WAREHOUSE`, `RDS_INSTANCE`, `SEARCH_DOMAIN` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`, `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`REPLICATES_TO` |
| `aws_services.platform.dns_iac_ops` | `route53`, `cloudformation`, `log_groups`, `acm` | `CERTIFICATE`, `DNS_RECORD`, `DNS_ZONE`, `IAC_STACK`, `LOG_GROUP` | `ASSUMES_ROLE`/`RUNS_ON`, `ATTACHED_TO`/`DNS_RESOLVED`, `CONTAINS`, `MANAGES`/`OWNED_BY`, `REFERENCES`/`CERTIFICATE_SECURES`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `ROUTE`/`DNS_RESOLVED` |
| `aws_services.platform.load_balancing` | `elbv2`, `elb_classic` | `LOAD_BALANCER`, `TARGET_GROUP` | `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `LOAD_BALANCER_TARGET`/`LB_TARGETS_INSTANCE`, `LOAD_BALANCER_TARGET`/`LOAD_BALANCED_BY`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`CERTIFICATE_SECURES` |
| `aws_services.platform.storage` | `s3`, `efs` | `FILE_SYSTEM`, `S3_BUCKET` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `INVOKES`/`INVOKES`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`REPLICATES_TO` |

**`security`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services.security._common` | helpers | none | `MONITORS`/`MONITORED_BY` |
| `aws_services.security.detection` | `guardduty`, `securityhub`, `inspector2`, `macie`, `detective` | `DATA_SECURITY_SCANNER`, `SECURITY_HUB`, `THREAT_DETECTOR`, `VULNERABILITY_SCANNER` | `ASSUMES_ROLE`/`RUNS_ON`, `MONITORS`/`MONITORED_BY`, `MONITORS`/`READS_FROM` |
| `aws_services.security.network_protection` | `wafv2`, `network_firewall`, `shield` | `DDOS_PROTECTION`, `NETWORK_FIREWALL`, `WAF_WEB_ACL` | `CONTAINS`/`SUBNET_CONTAINS_INSTANCE`, `PROTECTS`/`PROTECTED_BY_NACL`, `PROTECTS`/`PROTECTED_BY_WAF`, `REFERENCES`/`DEPENDS_ON` |
| `aws_services.security.posture` | `config`, `access_analyzer`, `cloudtrail` | `ACCESS_ANALYZER`, `CLOUDTRAIL`, `CONFIG_RECORDER` | `ASSUMES_ROLE`/`RUNS_ON`, `LOGS_TO`/`LOGS_TO`, `LOGS_TO`/`STREAMS_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS` |

**`serverless`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_services.serverless.apigateway` | `apigateway`, `apigatewayv2` | `API_GATEWAY` | `ASSUMES_ROLE`/`RUNS_ON`, `INVOKES`/`INVOKES`, `LOGS_TO`/`LOGS_TO`, `PROTECTS`/`PROTECTED_BY_WAF`, `ROUTE`/`SERVES_TRAFFIC_TO` |
| `aws_services.serverless.functions` | `lambda` | `LAMBDA_FUNCTION` | `ASSUMES_ROLE`/`RUNS_ON`, `INVOKES`/`TRIGGERED_BY`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`DEPENDS_ON`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`READS_FROM`, `REFERENCES`/`WRITES_TO`, `USES_IMAGE`/`RUNS_ON` |
| `aws_services.serverless.messaging` | `sqs`, `sns`, `eventbridge`, `stepfunctions`, `kinesis` | `DATA_STREAM`, `EVENT_BUS`, `EVENT_RULE`, `MESSAGE_QUEUE`, `NOTIFICATION_TOPIC`, `STATE_MACHINE` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`, `INVOKES`/`INVOKES`, `INVOKES`/`STREAMS_TO`, `LOGS_TO`/`LOGS_TO`, `REFERENCES`/`ENCRYPTED_BY_KMS`, `REFERENCES`/`WRITES_TO` |

**`mapper-level modules`**

| Module | `_collect_*` methods | Asset types | Declared edge / relationship |
|---|---|---|---|
| `aws_deep` | `route_tables`, `internet_gateways`, `nat_gateways`, `network_interfaces`, `ebs_volumes`, `elastic_ips`, `nacls`, `vpc_peering`, `transit_gateways`, `tagging_sweep` | `EBS_VOLUME`, `ELASTIC_IP`, `INTERNET_GATEWAY`, `NACL`, `NAT_GATEWAY`, `NETWORK_INTERFACE`, `PEERING_CONNECTION`, `ROUTE_TABLE`, `TRANSIT_GATEWAY` | `ROUTE`/`TRANSIT_ROUTED` |
| `kubernetes` | helpers | `K8S_INGRESS`, `K8S_NAMESPACE`, `K8S_SERVICE`, `K8S_SERVICE_ACCOUNT`, `K8S_WORKLOAD` | `ASSUMES_ROLE`/`RUNS_ON`, `CONTAINS`/`CLUSTER_CONTAINS_SERVICE`, `LOAD_BALANCER_TARGET`/`SERVES_TRAFFIC_TO`, `REFERENCES`/`RUNS_ON`, `ROUTE`/`LOAD_BALANCED_BY`, `ROUTE`/`SERVES_TRAFFIC_TO`, `USES_IMAGE`/`RUNS_ON` |
| `organization_assets` | helpers | `CLOUD_ACCOUNT`, `GUARDRAIL`, `LANDING_ZONE`, `ORGANIZATION`, `ORG_POLICY`, `ORG_UNIT` | `CONTAINS`, `CONTAINS`/`ORG_CONTAINS_ACCOUNT`, `GOVERNS`/`COMPLIANCE_GOVERNS`, `GOVERNS`/`SCP_RESTRICTS`, `MANAGES`/`COMPLIANCE_GOVERNS`, `MANAGES`/`OWNED_BY` |

### 5.7 The Cloud Control sweep (`aws_services/cloudcontrol.py`)

1. **Discover listable types.** `_cc_listable_types()` lists every CloudFormation resource type
   (`cloudformation:ListTypes`, public and AWS-provided) and describes its schema to keep only
   types with a `list` handler, noting types whose list handler requires a parent identifier.
   The result is cached in memory and on disk for 7 days in `$CLOUDG_CACHE_DIR`
   (default `~/.cache/cloudg`), so a multi-region run discovers once.
2. **Select.** Skip types that need a parent identifier, types in the catalog's `covered_types`
   (a deep collector maps them better), global types outside the primary region
   (`global_prefixes`), and types filtered by `cloud_control_types` / `cloud_control_exclude`
   (exact names or prefixes like `AWS::Glue::`).
3. **List.** `ListResources` per type with `cloud_control_concurrency` types in parallel, up to
   5000 resources per type.
4. **Build assets.** `_cc_asset()`: the ARN comes from the model's `Arn` or `<Type>Arn`, or the
   identifier when it is an ARN, else a `cloudcontrol:` synthetic identifier. The asset type
   comes from the catalog's `asset_types`, then `asset_type_from_arn`, then `OTHER`. Metadata:
   `discovered_via: "cloud-control"`, `resource_type`, `identifier`, `service`, and the
   **redacted** model as `properties`. The identifier becomes an alias.
5. **Redaction.** `redact()` drops, at any depth, keys matching the secret pattern (password,
   secret, token, private key, credential, API key, authorization, connection string,
   certificate body, key material, environment variables, user data) and the per-type
   `sensitive_fields` of the catalog (for example SSM parameter `Value`).
6. **Coverage.** Types that failed to list are counted per error code in the
   `cloud_control_skipped_types` coverage entry.

### 5.8 The Tagging API sweep

`_collect_tagging_sweep()` pages through `resourcegroupstaggingapi:GetResources`, which returns
every *tagged* resource of the region (AWS never returns resources that were never tagged). Each
becomes an asset classified by `asset_type_from_arn()` with `discovered_via: "tagging-api"` and
`service`. Its value is enrichment and a safety net; the Cloud Control sweep is what finds
untagged resources.

`asset_type_from_arn(arn)` reads `service` and the resource type from the ARN
(`_arn_resource_type`: the first path / colon segment, except WAFv2 which uses the segment after
the scope, API Gateway which uses the path shape `restapis` / `restapis/stages`, and S3 where the
bare `s3` entry only matches bucket ARNs) and looks up `service:type`, then `service`, in
`catalogs/aws_arn_types.yaml`.

### 5.9 Kubernetes (`kubernetes.py`)

For each `ACTIVE` EKS cluster with an endpoint (when Kubernetes mapping is enabled), the EKS
collector calls `collect_eks_workloads()` in a worker thread and records a
`kubernetes:<cluster>` coverage entry (`SUCCESS` with the object count, or `FAILED` with the
error, typically an unreachable private endpoint or a missing access entry):

- **Authentication** without a Kubernetes client: `eks_token()` presigns an STS
  `GetCallerIdentity` URL with the `x-k8s-aws-id` header, exactly like `aws eks get-token`, and
  sends it as a bearer token. TLS is verified against the cluster CA from `DescribeCluster`.
- **Reads only**: `KubernetesReader` issues `GET`s, pages with `limit` / `continue` (500 per
  page) and stops at 5000 objects per list. Secrets are never read.
- **Mapping** (`_ClusterMapper`): namespaces, service accounts (IRSA annotation → role),
  Deployments / StatefulSets / DaemonSets / CronJobs (images → repositories, service account,
  privileged containers, host network), Services (selector → workloads, load balancer
  hostnames → the ELB by DNS name), Ingresses (backends → services, hostnames → the ALB).
  Identifiers: `k8s://<cluster ARN>/<namespace>/<Kind>/<name>`.
- **Permissions**: the identity cloudg runs as needs network reach to the endpoint and read
  access in the cluster; an access entry with `AmazonEKSViewPolicy` is enough. A failure does
  not affect the rest of the EKS collection.

### 5.10 Security services and coverage gaps

Security collectors (GuardDuty, Security Hub, Inspector, Macie, Config, Access Analyzer,
Detective, CloudTrail, WAF, Network Firewall, Shield) produce, per account and region:

- when enabled, an asset with `metadata.security_service`, `enabled: true`, the alias
  `aws-security:<service>:<region>:<account>`, and `MONITORS` / `PROTECTS` relations to what it
  covers (Inspector: every scanned instance, repository and function from its coverage list;
  GuardDuty / Config / CloudTrail / Macie: the account; Security Hub: the services it ingests
  from; WAF: the associated resources);
- when not enabled (or access is denied), `_disabled_asset()`: a placeholder with
  `enabled: false` and the same alias, so other relations that target "the GuardDuty of this
  account" still resolve and the gap is visible.

`security_coverage()` and `summary.security_service_gaps` are computed from these assets.

## 6. AWS Organizations and Control Tower

`discover_organization(session, control_tower=True, home_region=None)` (blocking, read-only):

1. `sts:GetCallerIdentity` (caller account), `organizations:DescribeOrganization` (ID, ARN,
   management account, feature set). Failure raises `RuntimeError`: the caller is not in an
   organization or lacks access.
2. `ListRoots`; for each root, a recursive walk with `ListAccountsForParent` and
   `ListOrganizationalUnitsForParent`, recording every account's parent and OU path.
3. Policies of each policy type enabled on the root (`ListPolicies`, `ListTargetsForPolicy`).
4. Trusted service access (`ListAWSServiceAccessForOrganization`) and delegated administrators
   for the security services (`ListDelegatedAdministrators`); an access denial stops that loop.
5. With `control_tower`, `discover_control_tower()` probes regions in order (the hint, the
   session region, then the usual home regions) with `controltower:ListLandingZones`. On the
   first landing zone: `GetLandingZone` (the manifest is parsed for governed regions and shared
   accounts, both the 3.x and 4.x layouts, and then dropped), `ListEnabledControls` (falling back
   to per-OU queries on older API revisions) and `ListEnabledBaselines`.

Account selection happens in `OrganizationTopology.target_accounts()`; the mapper wires it to
`aws.organization` ([step 2](#4-a-mapping-run-step-by-step)). The map nodes come from
`organization_assets.topology_assets()`
([reference](INVENTORY_REFERENCE.md#18-organization-assets-on-the-map)).

Permissions: run from the management account or a delegated administrator for Organizations
(`organizations:Describe*`, `List*`; `controltower:List*`, `Get*`). Member accounts need a role
cloudg can assume; the default `AWSControlTowerExecution` has administrator access, so the
recommended setup is a dedicated read-only role (`SecurityAudit` + `ViewOnlyAccess`) deployed
to every account with a service-managed StackSet and passed with `--org-role`.

## 7. The relationship linker

`RelationshipLinker(assets, materialize_external=True)` subclasses `IdentifierIndex`.

### 7.1 The identifier index

Every asset is registered under:

- its `arn` and its `name`;
- the native short ID: the last `/` or `:` segment of `arn` (not for `k8s://`, `k8s-gke://`,
  `gcp-principal:`, `entra:`, `loganalytics:` identifiers, whose tails are not IDs);
- known self-ID metadata keys: `group_id`, `route_table_id`, `internet_gateway_id`,
  `nat_gateway_id`, `network_interface_id`, `volume_id`, `allocation_id`, `network_acl_id`,
  `peering_connection_id`, `transit_gateway_id`, `vpc_endpoint_id`, `launch_template_id`,
  `file_system_id`, `queue_url`, `repository_uri`, `zone_id`;
- every entry of `metadata.aliases`;
- type-specific keys: `vpc_id` (VPC / VNet), `subnet_id` (subnet), `public_ip` (Elastic IP,
  EC2), `account_id` (account nodes);
- names other services use by domain: `<bucket>.s3.amazonaws.com`, a load balancer's
  `dns_name` (as-is and lower-cased without the trailing dot), a distribution's `domain_name`.

An identifier that starts with `/subscriptions/` or `/providers/`, or contains a dot and no
slash (host names), is also registered lower-cased, so Azure IDs and DNS names match
case-insensitively.

### 7.2 Resolution

`resolve(identifier, context=None)` returns an asset `id` or `None`:

1. Exact lookup.
2. Each **variant** of the identifier (`_variants`), in order: trimmed of whitespace, trailing
   `.` and `/`; lower-cased; without a `dualstack.` prefix; without a trailing `:*`; a Lambda ARN
   without its version / alias qualifier; an S3 object ARN reduced to the bucket ARN; an image
   reference reduced to its repository (for ECR hosts, matched by a full-match regular
   expression on the parsed registry host, and for any `host/repo:tag`); an API Gateway stage
   ARN reduced to the API; an Azure Container Registry image reduced to the registry login
   server.
3. A role ARN that missed (built from a bare role name, while the real role has a path):
   the role with that name in that account.
4. An STS assumed-role ARN: the role with that name in that account.

When several assets share an identifier, `_pick` chooses:

1. drop placeholders when a real asset is among the candidates;
2. a single candidate wins;
3. globally unique identifier schemes (`arn:`, `/subscriptions/`, `/providers/`, `//`,
   `k8s://`, `cloudg:`, `aws-security:`, `azure-security:`, `entra:`, `loganalytics:`,
   `gcp-principal:`, `k8s-gke://`) take the first candidate;
4. without context, the first candidate;
5. a candidate in the referencing asset's account **and** region;
6. a candidate in the same account;
7. exactly one candidate in region `global`;
8. otherwise **no match**: an ambiguous name such as `default` that exists in several accounts
   is left unresolved rather than guessed.

### 7.3 External accounts and unresolved references

When a declared target does not resolve, `_external_account()` checks whether it belongs to an
account that was not mapped: an AWS ARN with an account field, a bare 12-digit account ID, an
Azure ID under `/subscriptions/<guid>`, a GCP name under `//….googleapis.com/projects/<id>`. If
the account differs from the referencing asset's, a `CLOUD_ACCOUNT` placeholder with
`external: true` is created once per account (and indexed, so later references reuse it), and
the edge points there with `properties.external_reference` set to the original identifier.
AWS-owned references (account `aws`, as in AWS managed policies) are not externalised.

Anything else is recorded in `unresolved` (up to 2000 entries).

### 7.4 The three passes

`link(include_generic=True)` runs, each pass wrapped so that one malformed asset cannot stop the
run (failures are logged at debug level):

1. **Declared relations** (`_link_declared`). For each relation: parse `edge` (unknown →
   `REFERENCES`), resolve `target` with the asset as context, fall back to an external account,
   else record as unresolved. `reverse` swaps source and target. Properties are copied.
2. **Provider rules** (`_link_rules`, in `linker_rules.py`), for metadata conventions that predate declared relations
   or are shared by many collectors:
   - `security_groups[]`, `nsg_id`, `vpc_config.SecurityGroupIds` → `ATTACHED_TO / PROTECTED_BY_SG`;
   - `subnet_id`, `vpc_config.SubnetIds` → subnet `CONTAINS / SUBNET_CONTAINS_INSTANCE`;
   - `raw_data.Role` or `role_arn` → `ASSUMES_ROLE / RUNS_ON` for functions and state machines,
     `REFERENCES` otherwise; `raw_data.IamInstanceProfile.Arn` → `ASSUMES_ROLE / RUNS_ON`;
   - `kms_key_id` → `REFERENCES / ENCRYPTED_BY_KMS`;
   - CloudFront `origins` → `REFERENCES / SERVES_TRAFFIC_TO` (bucket origins resolved through
     their `.s3` host; skipped when a typed relation already links the pair); `web_acl_id` →
     WAF `PROTECTS / PROTECTED_BY_WAF`;
   - route tables: each route's gateway / NAT / transit gateway / peering / ENI target →
     `ROUTE` (`NAT_TRANSLATED` or `TRANSIT_ROUTED`); associations → subnet `ATTACHED_TO`;
   - `attachments[].VpcId` → `ATTACHED_TO`; `attached_instance_id(s)`, `network_interface_id` →
     `ATTACHED_TO`;
   - peering connections → requester and accepter VPCs `PEERING / VPC_PEERED`;
   - Azure `network_interfaces` → NIC `ATTACHED_TO` VM;
   - GCP `parent_full_resource_name` → parent `CONTAINS`.
   Then the **SSO role rule** (`_link_sso_roles`): an Identity Center permission set with
   `provisioned_role_prefix` `MANAGES / OWNED_BY` every IAM role under
   `/aws-reserved/sso.amazonaws.com/` named `<prefix><16 hex characters>`.
3. **Generic references** (`_link_generic`, with `include_generic`, from
   `inventory.link_references`). Walks every string in the asset's metadata (depth 6), except
   `relations`, `aliases`, `assume_role_policy` and the self-ID keys. A string that looks like an
   identifier (`arn:…`, `/subscriptions/…`, a GCP full resource name, or an AWS short ID such as
   `vpc-…`, `sg-…`, `snap-…`) and resolves to another asset becomes `REFERENCES`, unless the pair
   is already linked in either direction. This catches relationships no rule knows about.

Deduplication: one edge per `(source, target, edge_type)` across all passes and seeded edges;
self-loops are dropped.

## 8. Azure

### 8.1 Collection paths

`AzureDeepInventoryCollector(credential, subscription_id, graph_client_factory=None, *,
use_resource_graph=True, ...)`, where `use_resource_graph` is one of the `AzureDeepOptions`
keyword options:

- **Resource Graph** (default, needs `azure-mgmt-resourcegraph`):
  `collect_subscription_graph(client, subscription_id, *, role_assignments=True,
  defender=True, errors=None)` runs four queries through `run_query()` (paging with skip tokens,
  throttling back-off): `resources` (every resource with full `properties`; must succeed),
  `resourcecontainers` (resource groups and the subscription), `authorizationresources` (role
  assignments, joined with role definitions for names), and `securityresources` (Defender for
  Cloud pricings). The last three are best-effort; failures land in `errors` and coverage.
  `collection_mode` becomes `"resource-graph"`.
- **SDK fallback** (Resource Graph unavailable or the `resources` query failed): the base
  `AzureCollector` per-service collectors, the network fabric fetchers (NICs, public IPs, load
  balancers, route tables, NAT gateways, private endpoints, application gateways, firewalls,
  disks, scale sets, disk encryption sets), an ARM `resources.list()` sweep
  (`discovered_via: "arm-sweep"`, no properties), resource groups and the subscription, all fed
  through the same `AzureAssetBuilder`. `collection_mode` becomes `"sdk"`.

### 8.2 AzureAssetBuilder and drafts

`AzureAssetBuilder(subscription_id, discovered_via="resource-graph")` turns ARM-shaped rows into
assets:

1. `add_row(row)` creates a `_Draft`: `id`, lower-cased ARM `type`, `name`, `props`
   (`properties`), `asset_type` (`asset_type_from_arm`: the catalog plus kind overrides such as
   function apps → `CLOUD_FUNCTION`), `region`, `account_id`, `tags`, and the base metadata
   (`resource_type`, `kind`, `sku`, `resource_group`, `collected_via`, `zones`, `plan`).
2. `_extract(draft)` runs the **common extractors** for every row, then the extractors
   registered for the draft's type.
3. `build()` resolves role assignments into `GRANTS_ACCESS / POLICY_ALLOWS_ACTION` relations on
   the principal (or an Entra placeholder), applies deferred relations, and emits assets
   (`properties` sanitised, relations de-duplicated, aliases unique).

`_Draft` API used by extractors:

| Member | Purpose |
|---|---|
| `d.row`, `d.props`, `d.type`, `d.id`, `d.name`, `d.region`, `d.account_id`, `d.tags` | The row and its parsed fields. |
| `d.md` | Metadata dictionary to fill. |
| `d.add(*relations)` | Add relations (`rel(...)` results); `None` and self-references are ignored. |
| `d.alias(*values)` | Add identifiers (host names, principal refs, workspace IDs). |
| `d.exposed` | Set `True` for internet exposure. |

Builder hooks: `b.register_principal(principal_id, draft)` (the draft owns this managed
identity), `b.note_principal(id, type)`, `b.register_kubelet(object_id, draft)` (AKS kubelet
identity, used to derive `AcrPull` image pulls), `b.defer(owner_id, relation)` (add a relation
to another draft after all rows are processed).

Common extractors (`registry._COMMON`): managed identity (system-assigned principal as alias,
user-assigned identities as `ASSUMES_ROLE / RUNS_ON`), `managedBy` (`MANAGES / OWNED_BY`, or the
attached VM for disks), parent containment (nested type → parent with `VPC_CONTAINS_SUBNET` /
`CLUSTER_CONTAINS_SERVICE`, else resource group, else subscription), private endpoint
connections, diagnostic workspace references (`LOGS_TO`). Helpers for extractors: `_set_exposure`
(public network access without a deny default action), `_network_rule_grants` (VNet and resource
instance rules → `GRANTS_ACCESS` with `network_rule`), `_keyvault_key_ref` (customer-managed keys
→ `ENCRYPTED_BY_KMS` to the vault host).

### 8.3 Registered ARM types

Extractors are registered with `@extractor("microsoft.<ns>/<type>", ...)` (lower case) in five
modules:

| Module | Area | ARM types |
|---|---|---|
| `azure_graph/compute.py` | virtual machines, scale sets, disks, disk encryption sets, AKS clusters and agent pools | `microsoft.compute/diskencryptionsets`, `microsoft.compute/disks`, `microsoft.compute/virtualmachines`, `microsoft.compute/virtualmachinescalesets`, `microsoft.containerservice/managedclusters`, `microsoft.containerservice/managedclusters/agentpools` |
| `azure_graph/network.py` | VNets, subnets, NSGs, NICs, public IPs, route tables, NAT gateways, private endpoints and link services, connections, firewall policies, private DNS links, flow logs | `microsoft.network/connections`, `microsoft.network/firewallpolicies`, `microsoft.network/natgateways`, `microsoft.network/networkinterfaces`, `microsoft.network/networksecuritygroups`, `microsoft.network/networkwatchers/flowlogs`, `microsoft.network/privatednszones/virtualnetworklinks`, `microsoft.network/privateendpoints`, `microsoft.network/privatelinkservices`, `microsoft.network/publicipaddresses`, `microsoft.network/routetables`, `microsoft.network/virtualnetworks`, `microsoft.network/virtualnetworks/subnets` |
| `azure_graph/edge.py` | load balancers, application gateways, Azure Firewall, VNet gateways, Bastion, Front Door and CDN endpoints, origins, custom domains, security policies | `microsoft.cdn/profiles/afdendpoints`, `microsoft.cdn/profiles/customdomains`, `microsoft.cdn/profiles/endpoints`, `microsoft.cdn/profiles/origingroups/origins`, `microsoft.cdn/profiles/securitypolicies`, `microsoft.network/applicationgateways`, `microsoft.network/azurefirewalls`, `microsoft.network/bastionhosts`, `microsoft.network/frontdoors`, `microsoft.network/loadbalancers`, `microsoft.network/virtualnetworkgateways` |
| `azure_graph/data_security.py` | Key Vault, storage, SQL and open-source databases, Cosmos DB, messaging, Event Grid, cognitive services, Redis, search, App Configuration, ML, Synapse, Data Factory, Databricks, Log Analytics, Application Insights, managed identities, backup vaults | `microsoft.appconfiguration/configurationstores`, `microsoft.cache/redis`, `microsoft.cognitiveservices/accounts`, `microsoft.databricks/workspaces`, `microsoft.datafactory/factories`, `microsoft.dataprotection/backupvaults`, `microsoft.dbformariadb/servers`, `microsoft.dbformysql/flexibleservers`, `microsoft.dbformysql/servers`, `microsoft.dbforpostgresql/flexibleservers`, `microsoft.dbforpostgresql/servers`, `microsoft.documentdb/databaseaccounts`, `microsoft.eventgrid/domains`, `microsoft.eventgrid/systemtopics`, `microsoft.eventgrid/systemtopics/eventsubscriptions`, `microsoft.eventgrid/topics`, `microsoft.eventgrid/topics/eventsubscriptions`, `microsoft.eventhub/namespaces`, `microsoft.insights/components`, `microsoft.keyvault/vaults`, `microsoft.machinelearningservices/workspaces`, `microsoft.managedidentity/userassignedidentities`, `microsoft.operationalinsights/workspaces`, `microsoft.recoveryservices/vaults`, `microsoft.search/searchservices`, `microsoft.servicebus/namespaces`, `microsoft.signalrservice/signalr`, `microsoft.sql/servers`, `microsoft.sql/servers/databases`, `microsoft.storage/storageaccounts`, `microsoft.synapse/workspaces` |
| `azure_graph/web_containers.py` | ACR, App Service sites / slots / plans / environments, Container Apps and jobs, managed environments, container instances, API Management | `microsoft.apimanagement/service`, `microsoft.app/containerapps`, `microsoft.app/jobs`, `microsoft.app/managedenvironments`, `microsoft.containerinstance/containergroups`, `microsoft.containerregistry/registries`, `microsoft.web/hostingenvironments`, `microsoft.web/serverfarms`, `microsoft.web/sites`, `microsoft.web/sites/slots` |

71 ARM types have dedicated extractors; every other type still gets the common extractors and a catalog classification.

Role assignments: one `GRANTS_ACCESS / POLICY_ALLOWS_ACTION` relation per assignment, from the
principal to the scope, with `role`, `role_definition_id`, `privileged` (Owner, Contributor,
User Access Administrator, `*Administrator`, `*Data Owner`), `principal_type`, `assignment_id`
and `condition`. Principals that are managed identities of collected resources resolve to those
resources; others become `entra:principal/<id>` placeholders. An AKS kubelet identity holding
`AcrPull` on a registry adds `USES_IMAGE / RUNS_ON` from the cluster to the registry.

Defender for Cloud: one `THREAT_DETECTOR` per plan, `security_service: "defender-<plan>"`,
`enabled` when the tier is Standard, `MONITORS` the subscription when enabled.

<!-- Azure parity -->
### 8.4 Depth beyond the breadth query

The `resources` query gives breadth. Depth comes from four more sources, each split into named
tasks the way the AWS deep collector splits its work. Every task writes one `ServiceCoverage`
record to `AzureDeepInventoryCollector.coverage`, and a failing task never stops the others.

```mermaid
flowchart LR
    ARG[Resource Graph: resources] --> B[AzureAssetBuilder]
    T[Resource Graph tables: policy, security, backup, ...] --> B
    R[ARM REST: child resources and subscription listings] --> B
    D[Data planes: AI Search, Synapse] --> B
    K[Kubernetes API of AKS clusters] --> B
    B --> A[CloudAssets with declared relations]
    G[Microsoft Graph: Entra ID, once per tenant] --> M[InventoryMapper]
    A --> M
    M --> L[RelationshipLinker]
```

| Source | Module | Tasks |
|---|---|---|
| More Resource Graph tables | `azure_graph/tables.py` | `management_group_role_assignments`, `role_definitions`, `policy`, `policy_states`, `backup_items`, `kubernetes_configuration`, `network_resources`, `guest_configuration`, `maintenance`, `insights`, `security_assessments`, `secure_score`, `security_alerts` |
| ARM REST | `azure_graph/children.py` | `deny_assignments`, `pim_eligibility`, `lighthouse`, `locks`, `deployments`, `deployment_stacks`, `activity_log`, `managed_identity_credentials`, `key_vault_items`, `apim`, `functions`, `web_apps`, `static_sites`, `service_bus`, `event_hubs`, `stream_analytics`, `data_factory`, `synapse`, `kusto`, `sql`, `cosmos`, `storage`, `dns_records`, `dns_resolver`, `virtual_wan`, `network_manager`, `front_door`, `acr`, `aks`, `cognitive_services`, `machine_learning`, `search`, `automation`, `app_configuration`, `monitor_private_link`, `batch`, `spring_apps`, `data_protection`, `dev_center`, `diagnostic_settings`, `sentinel` |
| Data planes | `azure_graph/dataplane.py` | `search_data_plane`, `synapse_data_plane` |
| Kubernetes API | `inventory/azure_kubernetes.py` | `aks_kubernetes`, recorded per cluster as `kubernetes:<cluster name>` |
| Microsoft Graph | `inventory/azure_entra.py` | `entra`, recorded per listing as `entra_users`, `entra_groups`, ... (see 8.8) |

The Resource Graph tasks run only on the Resource Graph path. On the SDK fallback they are
recorded `SKIPPED` with "Resource Graph unavailable", and the REST, data-plane and Kubernetes
tasks still run.

Coverage status of a task:

- `SUCCESS`: every call answered. A 404, 400, 405 or 409 counts as "this parent has none of
  these" (for example gateways on a Consumption APIM), not as a failure.
- `PARTIAL`: some calls were refused (403) or failed, the others returned data.
- `FAILED`: every call failed, or the Resource Graph query raised.
- `SKIPPED`: not selected by `inventory.services`, turned off in configuration, or the credential
  could not issue a token for the audience the task needs.

`azure_full` becomes `PARTIAL` when any task record is `FAILED` or `PARTIAL`, the same rule
`aws_full` follows.

#### Service filtering

`inventory.services` and `inventory.exclude_services` (and `--services` / `--exclude-services`)
apply to Azure as well. `families.select_azure_tasks()` mirrors `aws_deep_tasks.select_tasks()`:
a name matches a task or its family, `exclude` wins, and `kubernetes` is a pseudo-family that only
toggles in-cluster AKS mapping (selected with `containers` too). The families are the AWS names:
`compute`, `network`, `storage`, `data`, `analytics`, `ml`, `identity`, `containers`, `serverless`,
`integration`, `security`, `logging`, `operations`, `dns`, `hybrid`, `iac`, `governance`, `backup`,
`cicd`, `kubernetes`, `sweep`.

`resources` and `resource_containers` always run. With a filter set, the breadth rows are kept
only for the selected families (`family_of_type()` maps ARM namespaces and a few full types),
while resource groups and the subscription always stay. `--services network` therefore maps the
VNets, gateways and load balancers of a subscription and nothing else.

#### Options and configuration keys

```python
import asyncio

from cloudg.credentials import build_azure_credential
from cloudg.config import AzureConfig
from cloudg.inventory.azure_deep import AzureDeepInventoryCollector

credential = build_azure_credential(AzureConfig())
collector = AzureDeepInventoryCollector(
    credential,
    "00000000-0000-0000-0000-000000000000",
    services=["network", "dns"],
    exclude_services=["front_door"],
    max_child_parents=200,
)
assets = asyncio.run(collector.collect())
for record in collector.coverage.services:
    print(record.service, record.status.value, record.asset_count, record.error or "")
```

The keyword options are the fields of `AzureDeepOptions`; an unknown one raises `TypeError`.
`InventoryMapper` builds them from these keys:

| Key | Default | Effect |
|---|---|---|
| `inventory.services` / `inventory.exclude_services` | `["all"]` / `[]` | Task and family filter (above). |
| `inventory.kubernetes`, `inventory.kubernetes_timeout` | `true`, `10` | In-cluster AKS mapping and its API timeout. |
| `azure.child_resources` | `true` | ARM REST child resources and subscription listings. |
| `azure.max_child_parents` | `500` | Most parents queried per child kind (APIs per APIM service, ...). |
| `azure.diagnostic_settings` | `true` | Read diagnostic settings of the logged resource types (`children.DIAGNOSTIC_TYPES`). |
| `azure.max_diagnostic_settings` | `1000` | Most resources whose diagnostic settings are read. |
| `azure.data_plane` | `true` | AI Search and Synapse data-plane reads. |
| `azure.rest_concurrency` | `8` | Concurrent ARM REST calls per subscription. |
| `azure.map_entra` | `true` | Map Entra ID through Microsoft Graph (the opt-out). |
| `azure.entra_max_objects` | `10000` | Most objects per Graph listing. |
| `azure.entra_max_expansions` | `1000` | Most groups / apps / service principals expanded one by one. |

### 8.5 More Resource Graph tables

`tables.collect_tables()` runs after the four original queries. ARM-shaped rows go through
`add_rows()`, so they meet the extractors registered for their type; the aggregate tables have
handlers instead, because one asset per row would flood the map.

| Task | Table and types | What it adds |
|---|---|---|
| `management_group_role_assignments` | `authorizationresources`, scope a management group or `/`, run tenant-wide | Assignments on the subscription's ancestor groups (from `managementGroupAncestorsChain`) as `GRANTS_ACCESS` grants with `inherited_from: "management group"`. Assignments on other groups are dropped, and so are all group assignments when the chain is unknown. |
| `role_definitions` | `authorizationresources` role definitions, tenant-wide | `IAM_POLICY` per assigned role and per custom role assignable here, with `actions`, `data_actions`, `privileged`; each principal holding it gets `IAM_POLICY_ATTACHMENT` with `USER_HAS_POLICY`, `GROUP_HAS_POLICY` or `ROLE_HAS_POLICY`. |
| `policy` | `policyresources` assignments and exemptions, then the definitions they use | `GUARDRAIL` assignments and exemptions (same shape and ID as the tenant hierarchy builds), `ORG_POLICY` definitions and initiatives. A definition whose effective effect is `deny` or `denyAction`, assigned with enforcement on, `GOVERNS / SCP_RESTRICTS` the assignment scope. The effect is resolved through the assignment parameters, then the definition defaults; an initiative restricts when any member does. |
| `policy_states` | `policyresources` non-compliant `policystates` | Assignment `GOVERNS / FINDING_AFFECTS` each non-compliant resource (500 per assignment), and `non_compliant_resources` on the assignment. |
| `security_assessments` | `securityresources` assessments and sub-assessments | One `SECURITY_HUB` asset, `cloudg:azure:defender-cspm:<sub>`, `MONITORS` each assessed resource: `FINDING_AFFECTS` with `unhealthy`, `high`, `titles`, `vulnerabilities` and image names when something is unhealthy, `MONITORED_BY` otherwise. |
| `secure_score` | `securityresources` secure score and controls | `secure_score` and the 30 worst `secure_score_controls` on the same asset. |
| `security_alerts` | `securityresources` active alerts | `THREAT_DETECTOR` `cloudg:azure:defender-alerts:<sub>` `MONITORS / FINDING_AFFECTS` each resource an alert names. |
| `backup_items` | `recoveryservicesresources` | Protected items and backup instances: resource `BACKUP_TO` vault, policy (or vault) `MANAGES / BACKUP_TO` resource. Site Recovery items: source `REPLICATES_TO` recovery VM, network or resource group. Backup policies as `BACKUP_PLAN`. |
| `kubernetes_configuration` | `kubernetesconfigurationresources` | Cluster extensions (`CLUSTER_ADDON`) and Flux configurations (`DEPLOYMENT_GROUP`) contained by their cluster; Flux `READS_FROM` its Git repository and `MANAGES` the cluster. |
| `network_resources` | `networkresources` | Virtual Network Manager rows (see the REST task `network_manager`). |
| `guest_configuration` | `guestconfigurationresources` | `GUARDRAIL` per assignment, `GOVERNS` the machine (`FINDING_AFFECTS` when non-compliant). |
| `maintenance` | `maintenanceresources` assignments | Maintenance configuration `MANAGES / SCHEDULED_BY` the resource. |
| `insights` | `insightsresources` data collection rule associations | Resource `LOGS_TO` the rule, rule `MONITORS` the resource. |

Defender plans gained two things in the builder. An enabled plan now also `MONITORS / MONITORED_BY`
every resource of the types it covers (`security.PLAN_RESOURCE_TYPES`), except resources whose own
resource-level pricing is Free. When the pricing query answered, every plan in
`security.STANDARD_PLANS` that the subscription does not list gets a "not enabled" placeholder,
`cloudg:azure:defender-<plan>:<sub>:not-enabled`, built like the AWS `_disabled_asset`.

### 8.6 ARM REST child resources

ARM answers child listings with the same ARM-shaped JSON Resource Graph returns, so the rows feed
`add_row()` unchanged. `children.CHILD_SPECS` is the plan, one `ChildSpec` per kind:

```python
ChildSpec(
    "service_bus",                       # task
    ("microsoft.servicebus/namespaces",),  # parent types, or SUBSCRIPTION
    "topics",                            # path under the parent ID
    "2021-11-01",                        # api-version
    nested=(ChildSpec("service_bus", (), "subscriptions", "2021-11-01"),),
)
```

`fetch_children()` picks the parent drafts (filtered by the spec's `when`, capped at
`max_child_parents`), issues the GETs in a thread pool and applies the rows on the calling thread,
then runs nested specs against the children it just created. Rows that only link other assets
(static members of a network group, Service Bus product APIs, VNet links of a forwarding
ruleset, job schedules, Stream Analytics inputs and outputs, function site config, ...) are
registered with `@relation_row(type)`: `add_row()` hands them to the handler and creates no asset.

The REST client (`rest.AzureRestClient`) uses the azure-identity credential cloudg already holds,
issues only GET (and POST for the read-only `listClusterUserCredential`), follows `nextLink` and
`@odata.nextLink` only on its own host, retries 429 and 503 after `Retry-After`, and paces every
call through the shared rate limiter under the `arm`, `msgraph` and `dataplane` buckets. It is
injected through `arm_client_factory`, so tests never touch the network.

Secrets stay out of the map. Key Vault secret values, APIM backend credentials and named-value
values, API connection parameters, Data Factory `typeProperties`, AML datastore credentials, AI
Search data source credentials, storage local-user keys and action group e-mail addresses and
phone numbers are scanned for endpoints where useful and then dropped from `properties`.

### 8.7 Data planes

`dataplane.fetch_data_planes()` reads AI Search data sources, indexers, indexes and skillsets
(`https://<service>.search.windows.net`, token audience `https://search.azure.com/.default`) and
Synapse linked services, datasets, pipelines and triggers (the workspace `dev` endpoint, audience
`https://dev.azuresynapse.net/.default`). Rows get synthetic ARM-style IDs under their service and
go through the same extractors as Data Factory. The calls need a data-plane reader role; without
one the task is `PARTIAL` or `FAILED` and the ARM view of the service is unchanged.

### 8.8 Entra ID

`azure_entra.discover_entra(credential, client_factory=None, *, coverage, max_objects,
max_expansions)` runs once per mapping run from `InventoryMapper._discover_hierarchies()` when
`azure.map_entra` is on and the `entra` task is selected. Every listing is its own coverage record:

| Record | Graph call | Mapped as |
|---|---|---|
| `entra_tenant` | `/organization` | `ORGANIZATION` `entra:tenant/<id>` |
| `entra_users` | `/users` | `IDENTITY_USER` `entra:principal/<oid>` (`guest`, `user_principal_name`, ...) |
| `entra_groups` | `/groups` | `IDENTITY_GROUP`; `role_assignable`, `dynamic` |
| `entra_group_members` | `/groups/{id}/members` | group `CONTAINS` member |
| `entra_applications` | `/applications` | `APP_REGISTRATION` `entra:application/<oid>`; secret and certificate counts and latest expiry, requested permissions, `multi_tenant` |
| `entra_application_owners` | `/applications/{id}/owners` | owner `MANAGES / OWNED_BY` app |
| `entra_federated_credentials` | `/applications/{id}/federatedIdentityCredentials` | issuer `IAM_TRUST` app: `ROLE_ASSUMES_ROLE` for AKS issuers, `CROSS_ACCOUNT_TRUST` for the rest |
| `entra_service_principals` | `/servicePrincipals` | `SERVICE_PRINCIPAL` `entra:principal/<oid>`, `external_application` when another tenant owns the app; app `MANAGES / OWNED_BY` its service principal. Managed identities are skipped: the resource or user-assigned identity owning them already carries that principal. |
| `entra_service_principal_owners` | `/servicePrincipals/{id}/owners` | owner `MANAGES / OWNED_BY` service principal |
| `entra_app_role_assignments` | `/servicePrincipals/{id}/appRoleAssignedTo`, Microsoft Graph first | principal `GRANTS_ACCESS / POLICY_ALLOWS_ACTION` resource service principal with `role` (for example `RoleManagement.ReadWrite.Directory`) and `privileged` |
| `entra_oauth2_grants` | `/oauth2PermissionGrants` | client `GRANTS_ACCESS` resource with `delegated`, `scopes`, `consent_type`; `privileged` for admin consent to high scopes |
| `entra_directory_roles` | `/roleManagement/directory/roleDefinitions`, `roleAssignments` | `IAM_POLICY` `entra:directoryRole/<id>`; principal `IAM_POLICY_ATTACHMENT` role and `GRANTS_ACCESS` tenant |
| `entra_pim_eligibility` | `/roleManagement/directory/roleEligibilitySchedules` | the same relations with `eligible: true` |

Entra objects carry no `discovered_via`, so in `deduplicate()` they win over the
`entra:principal/<oid>` placeholders the subscription collectors create for role assignments,
and the placeholders' grants merge into them. A 403 is recorded as "Graph permission missing";
no token at all raises `CredentialError` and the `entra` record is `FAILED`.

Subscription vending aliases (`Microsoft.Subscription/aliases`) are read once per run by
`discover_azure_hierarchy()` through ARM REST: each alias is a `PROVISIONED_PRODUCT` that
`MANAGES / OWNED_BY` its subscription. A credential without vending rights maps none and
reports nothing.

Azure RBAC PIM eligibility is a subscription task (`pim_eligibility`): it reads
`roleEligibilityScheduleInstances` and adds the grants with `eligible: true`.

### 8.9 In-cluster AKS

`azure_kubernetes.collect_aks_workloads()` maps an AKS cluster through the same
`kubernetes.map_cluster_objects()` EKS uses, with `provider=CloudProvider.AZURE`. The API server
and CA come from the kubeconfig of `listClusterUserCredential` (only the `clusters` section is
parsed), and the bearer token is an Entra token for the AKS server application
(`6dae42f8-4368-4678-94ff-3960e28e3630/.default`), as `kubelogin` gets it. Service accounts with
the `azure.workload.identity/client-id` annotation `ASSUMES_ROLE / RUNS_ON` the user-assigned
identity with that client ID (alias `azure-client-id:<id>`), and `LoadBalancer` services resolve
their ingress IP to the public IP asset.

Clusters without Microsoft Entra integration are `SKIPPED`: their user credentials are secrets.
Private clusters are tried and come out `FAILED` when cloudg cannot reach the API server. The
AKS run-command (`az aks command invoke`) is not used, because it starts a pod in the cluster.

Everything AKS exposes through ARM is mapped as well: OIDC issuer (an alias, so federated
credentials resolve to the cluster), workload identity, Entra admin groups (`GRANTS_ACCESS` with
`role: "cluster-admin"`), trusted access role bindings, extensions and Flux.

### 8.10 Relations, AWS to Azure

The Azure extractors reuse the relationship names AWS uses for the same idea. No new
`RelationType` members were needed.

| Concept | AWS source | Azure source | Relation |
|---|---|---|---|
| Backup protection | Backup plan, selection | Recovery Services / Backup vault protected items, NetApp backup | `BACKUP_TO` |
| Replication | RDS global DB, DynamoDB replicas, S3 replication | SQL geo-replicas and failover groups, Cosmos regions, storage object replication, ACR geo-replication, App Configuration replicas, NetApp, Site Recovery | `REPLICATES_TO` |
| Streaming export | Firehose, log subscription filters | Event Hubs Capture, diagnostic settings to Event Hubs, data collection rules, Defender continuous export | `STREAMS_TO` |
| Data movement | CodePipeline, Glue | Data Factory and Synapse pipelines, Stream Analytics, function bindings, AML datastores, AI Search indexers | `READS_FROM` / `WRITES_TO` |
| Secret rotation | Secrets Manager rotation Lambda | Event Grid near-expiry subscription on a vault | `ROTATES_SECRET` |
| Schedules | SSM associations, maintenance windows | Function timers, Logic Apps recurrence, Automation schedules and update deployments, ADF triggers, maintenance assignments, NetApp snapshot policies | `MANAGES / SCHEDULED_BY` |
| Org guardrails | SCP | Deny-effect policy definition | `GOVERNS / SCP_RESTRICTS` |
| Permission limits | Permissions boundary | Deny assignment | `PERMISSION_BOUNDARY_LIMITS` |
| Policy attachments | IAM managed policies | RBAC role definitions, Entra directory roles | `ROLE_HAS_POLICY`, `USER_HAS_POLICY`, `GROUP_HAS_POLICY` |
| Cross-tenant trust | Role trust of another account, RAM | Lighthouse, managed application publishers, gallery sharing, external federated credentials, Sentinel AWS connectors | `CROSS_ACCOUNT_TRUST` |
| Monitoring | CloudWatch alarms | Metric, log and activity log alerts, Defender plans and assessments, Sentinel connectors | `MONITORS / MONITORED_BY` |
| Findings | (none) | Defender recommendations and alerts, non-compliant policy states, guest configuration | `FINDING_AFFECTS` |
| Invocation | EventBridge targets, alarm actions | Action groups, alert actions, Logic Apps actions, APIM `send-request`, skillsets | `INVOKES` |
| Fronting traffic | ALB, CloudFront, API Gateway | APIM APIs and backends, Front Door routes and rules, Application Gateway listeners, Traffic Manager, Static Web App backends | `SERVES_TRAFFIC_TO` |
| Name resolution | Route 53 records, resolver rules | DNS record sets, Private Resolver forwarding rules and VNet links | `DNS_RESOLVED` |
| Transit | Transit Gateway, VPN, Direct Connect | Virtual WAN hubs, routing intent, ExpressRoute, VPN sites, Route Server BGP peers, Virtual Network Manager | `TRANSIT_ROUTED` |
<!-- end Azure parity -->

## 9. GCP

### 9.1 Collection

`GCPCollector(project_id, credentials=None, **options)` (`GCPCollectorOptions`:
`organization_id`, `scope`, `project_filter`, `skip_asset_types`, `page_size`, `include_iam`,
`client`, `coverage`, `timeout`, `link_locally`):

1. `ListAssets` with `content_type=RESOURCE` at the scope (`projects/<id>` or
   `organizations/<id>`), full resource JSON and ancestors, `skip_asset_types` filtered, blocking
   gRPC calls in worker threads with retries. At organization scope `project_filter` keeps only
   the listed projects (org- and folder-level resources are always kept).
2. If `ListAssets` is denied: `SearchAllResources` (summary fields only, `summary_only: true`),
   recorded `PARTIAL`.
3. Each record → `MappedRecord` → `extract(GCPContext)` → `build_cloud_asset()` (base metadata,
   extractor metadata / relations / aliases, the selfLink as alias, exposure entries).
4. Firewall evaluation (`apply_firewalls`): ingress rules matched to instances by network,
   target tags and target service accounts, priority order; rules open to the internet mark the
   instance exposed.
5. `_enrich()` (deep collector): `SearchAllIamPolicies` → `apply_iam_policies()`.
6. `collect_edges()`: `internet_edges()`, one edge per exposure entry.

`GCPDeepInventoryCollector` adds the deep type map (`gcp_asset_types.yaml` `deep` over `base`)
and IAM, and does not link locally: the mapper's linker does it for every provider at once.

<!-- GCP parity -->
The deep collector also takes `GCPDeepOptions`: `services`, `exclude_services`, `rest_client`
(an injected REST client for tests), `deep_sources`, `rest_timeout`, `max_images_per_repository`
and `source_options` (`GCPSourceOptions` or a dict of its fields). The mapper binds them from
`inventory.*` and `gcp.*` with `deep_options_from_config()`. Its `_enrich()` runs the API-backed
sources and the IAM policy search (9.6), and its `_finalize()` the cross-asset passes (9.7).
<!-- end GCP parity -->

### 9.2 The extraction framework (`gcp_relations/context.py`)

```python
@_extractor("compute.googleapis.com/Instance")
def _instance(ctx: GCPContext, out: Extracted) -> None: ...
```

`GCPContext`: `name` (full resource name), `asset_type`, `data` (resource JSON), `project_id`,
`project_number`, `location`, `ancestors`; `ctx.region` (a zone reduced to its region) and
`ctx.default_sa()` (the project's default compute service account).

`Extracted` methods:

| Method | Purpose |
|---|---|
| `out.add(target, edge, relationship=None, **kwargs)` | Declare a relation (`reverse`, `description`, properties as for `rel`); empty targets and repeats are dropped. |
| `out.sa(ref, ctx, description=None, **props)` | The asset runs as a service account (`"default"` → the default compute SA); `ASSUMES_ROLE / RUNS_ON` to `serviceAccount:<email>`. Returns the email. |
| `out.in_subnet(ref)` | Subnet (or network) `CONTAINS` the asset. |
| `out.alias(*values)` | Extra identifiers. |
| `out.expose(reason, protocol=None, ports=(), kind="INTERNET_EXPOSED")` | Mark internet exposure; becomes `exposure_reasons`, `internet_ingress` and an internet edge. |
| `out.metadata` | Metadata to merge. |

`extract(ctx)` runs the registered extractor (an exception is caught and recorded as
`extraction_error`), then the generic CMEK scan: every Cloud KMS key name anywhere in the JSON
becomes `kms_keys` and an `ENCRYPTED_BY_KMS` relation.

### 9.3 Name normalisation (`gcp_relations/names.py`)

GCP references come as compute selfLinks
(`https://www.googleapis.com/compute/v1/projects/p/...`), other API URLs, relative names
(`projects/p/locations/l/...`), short names and emails. `full_name(value, service=None)`
normalises all of them to the Cloud Asset Inventory form `//<service>.googleapis.com/<relative
name>`, which is what assets are indexed under; it returns `None` for values it cannot
normalise (and `rel()` / `Extracted.add()` drop empty targets, so a bad reference simply
declares nothing). Service accounts are referenced as `serviceAccount:<email>` (`sa_ref`), an alias of
every service account asset. `url_alias()` keeps only `scheme://host` of URLs, because paths and
queries can carry tokens.

### 9.4 Registered asset types

| Module | Area | Cloud Asset Inventory types |
|---|---|---|
| `gcp_relations/compute.py` | instances, disks, snapshots, images, templates, instance groups, autoscalers | `compute.googleapis.com/Autoscaler`, `compute.googleapis.com/Disk`, `compute.googleapis.com/Image`, `compute.googleapis.com/Instance`, `compute.googleapis.com/InstanceGroup`, `compute.googleapis.com/InstanceGroupManager`, `compute.googleapis.com/InstanceTemplate`, `compute.googleapis.com/MachineImage`, `compute.googleapis.com/RegionAutoscaler`, `compute.googleapis.com/RegionDisk`, `compute.googleapis.com/RegionInstanceGroup`, `compute.googleapis.com/RegionInstanceGroupManager`, `compute.googleapis.com/RegionInstanceTemplate`, `compute.googleapis.com/Snapshot` |
| `gcp_relations/network.py` | networks, subnets, firewalls and firewall policies, routes, routers / NAT, VPN, interconnect, PSC, addresses, Shared VPC, DNS, Serverless VPC Access, NCC, Managed Kafka | `compute.googleapis.com/Address`, `compute.googleapis.com/Firewall`, `compute.googleapis.com/FirewallPolicy`, `compute.googleapis.com/GlobalAddress`, `compute.googleapis.com/InterconnectAttachment`, `compute.googleapis.com/Network`, `compute.googleapis.com/NetworkFirewallPolicy`, `compute.googleapis.com/Project`, `compute.googleapis.com/RegionNetworkFirewallPolicy`, `compute.googleapis.com/Route`, `compute.googleapis.com/Router`, `compute.googleapis.com/ServiceAttachment`, `compute.googleapis.com/Subnetwork`, `compute.googleapis.com/TargetVpnGateway`, `compute.googleapis.com/VpnGateway`, `compute.googleapis.com/VpnTunnel`, `dns.googleapis.com/ManagedZone`, `dns.googleapis.com/Policy`, `dns.googleapis.com/ResponsePolicy`, `managedkafka.googleapis.com/Cluster`, `networkconnectivity.googleapis.com/Spoke`, `vpcaccess.googleapis.com/Connector` |
| `gcp_relations/load_balancing.py` | forwarding rules, target proxies, URL maps, backend services and buckets, target pools, NEGs, Cloud Armor, SSL certificates | `compute.googleapis.com/BackendBucket`, `compute.googleapis.com/BackendService`, `compute.googleapis.com/ForwardingRule`, `compute.googleapis.com/GlobalForwardingRule`, `compute.googleapis.com/GlobalNetworkEndpointGroup`, `compute.googleapis.com/NetworkEndpointGroup`, `compute.googleapis.com/RegionBackendService`, `compute.googleapis.com/RegionNetworkEndpointGroup`, `compute.googleapis.com/RegionSecurityPolicy`, `compute.googleapis.com/RegionSslCertificate`, `compute.googleapis.com/RegionTargetHttpProxy`, `compute.googleapis.com/RegionTargetHttpsProxy`, `compute.googleapis.com/RegionTargetTcpProxy`, `compute.googleapis.com/RegionUrlMap`, `compute.googleapis.com/SecurityPolicy`, `compute.googleapis.com/SslCertificate`, `compute.googleapis.com/TargetGrpcProxy`, `compute.googleapis.com/TargetHttpProxy`, `compute.googleapis.com/TargetHttpsProxy`, `compute.googleapis.com/TargetInstance`, `compute.googleapis.com/TargetPool`, `compute.googleapis.com/TargetSslProxy`, `compute.googleapis.com/TargetTcpProxy`, `compute.googleapis.com/UrlMap` |
| `gcp_relations/gke.py` | GKE clusters and node pools, Kubernetes workloads, services, ingresses, service accounts, RBAC bindings | `apps.k8s.io/DaemonSet`, `apps.k8s.io/Deployment`, `apps.k8s.io/StatefulSet`, `batch.k8s.io/CronJob`, `batch.k8s.io/Job`, `container.googleapis.com/Cluster`, `container.googleapis.com/NodePool`, `extensions.k8s.io/Ingress`, `k8s.io/Pod`, `k8s.io/Service`, `k8s.io/ServiceAccount`, `networking.k8s.io/Ingress`, `rbac.authorization.k8s.io/ClusterRoleBinding`, `rbac.authorization.k8s.io/RoleBinding` |
| `gcp_relations/serverless.py` | Cloud Run, Cloud Functions, App Engine, Workflows, Cloud Tasks, API Gateway, Eventarc | `apigateway.googleapis.com/Api`, `apigateway.googleapis.com/ApiConfig`, `apigateway.googleapis.com/Gateway`, `appengine.googleapis.com/Application`, `appengine.googleapis.com/Service`, `cloudfunctions.googleapis.com/CloudFunction`, `cloudfunctions.googleapis.com/Function`, `cloudtasks.googleapis.com/Queue`, `eventarc.googleapis.com/Trigger`, `run.googleapis.com/Job`, `run.googleapis.com/Service`, `workflows.googleapis.com/Workflow` |
| `gcp_relations/messaging.py` | Pub/Sub topics and subscriptions | `pubsub.googleapis.com/Subscription`, `pubsub.googleapis.com/Topic` |
| `gcp_relations/data_logging.py` | log sinks and buckets, Cloud SQL, Redis, Memcache, Filestore, AlloyDB, BigQuery, Cloud Storage, Cloud KMS keys, Secret Manager, Artifact Registry | `alloydb.googleapis.com/Cluster`, `alloydb.googleapis.com/Instance`, `artifactregistry.googleapis.com/Repository`, `bigquery.googleapis.com/Dataset`, `cloudkms.googleapis.com/CryptoKey`, `file.googleapis.com/Instance`, `logging.googleapis.com/LogBucket`, `logging.googleapis.com/LogSink`, `memcache.googleapis.com/Instance`, `redis.googleapis.com/Cluster`, `redis.googleapis.com/Instance`, `secretmanager.googleapis.com/Secret`, `sqladmin.googleapis.com/Instance`, `storage.googleapis.com/Bucket` |
| `gcp_relations/iam.py` | service accounts and keys, workload / workforce identity providers, custom roles, API keys | `apikeys.googleapis.com/Key`, `iam.googleapis.com/Role`, `iam.googleapis.com/ServiceAccount`, `iam.googleapis.com/ServiceAccountKey`, `iam.googleapis.com/WorkforcePoolProvider`, `iam.googleapis.com/WorkloadIdentityPoolProvider` |
| `gcp_relations/pipelines.py` | Composer, Dataproc, Dataflow, Vertex AI endpoints and models, notebooks, Cloud Build triggers, Cloud Deploy | `aiplatform.googleapis.com/Endpoint`, `aiplatform.googleapis.com/Model`, `cloudbuild.googleapis.com/BuildTrigger`, `clouddeploy.googleapis.com/DeliveryPipeline`, `clouddeploy.googleapis.com/Target`, `composer.googleapis.com/Environment`, `dataflow.googleapis.com/Job`, `dataproc.googleapis.com/Cluster`, `notebooks.googleapis.com/Instance`, `notebooks.googleapis.com/Runtime` |
| `gcp_relations/resource_manager.py` | organization, folders, projects, organization policies, VPC Service Controls perimeters | `accesscontextmanager.googleapis.com/ServicePerimeter`, `cloudresourcemanager.googleapis.com/Folder`, `cloudresourcemanager.googleapis.com/Organization`, `cloudresourcemanager.googleapis.com/Project`, `orgpolicy.googleapis.com/Policy` |

123 asset types have dedicated extractors; every other type still gets the generic CMEK scan, parent containment and a catalog classification.

<!-- GCP parity -->
GCP parity modules (added for depth parity with AWS). Several of them register a second
extractor for a type an older module already handles, and the registry runs both (it keeps a
list per type):

| Module | Area | Cloud Asset Inventory and API types |
|---|---|---|
| `gcp_relations/apis.py` | Apigee organizations, instances, environments, proxies, target servers; API Gateway JWT providers and backends | `apigateway.googleapis.com/ApiConfig`, `apigateway.googleapis.com/Authorizer`, `apigee.googleapis.com/ApiProxy`, `apigee.googleapis.com/ApiProxyRevision`, `apigee.googleapis.com/Environment`, `apigee.googleapis.com/Instance`, `apigee.googleapis.com/Organization`, `apigee.googleapis.com/TargetServer` |
| `gcp_relations/cicd.py` | Cloud Build worker pools, 2nd gen connections and repositories, Developer Connect, trigger sources and pools | `cloudbuild.googleapis.com/BitbucketServerConfig`, `cloudbuild.googleapis.com/BuildTrigger`, `cloudbuild.googleapis.com/Connection`, `cloudbuild.googleapis.com/GithubEnterpriseConfig`, `cloudbuild.googleapis.com/Repository`, `cloudbuild.googleapis.com/WorkerPool`, `developerconnect.googleapis.com/Connection`, `developerconnect.googleapis.com/GitRepositoryLink`, `developerconnect.googleapis.com/InsightsConfig` |
| `gcp_relations/containers_ext.py` | Artifact Registry images and upstreams, Binary Authorization, GKE fleets, Backup for GKE, GKE namespaces and RBAC roles | `artifactregistry.googleapis.com/DockerImage`, `artifactregistry.googleapis.com/Repository`, `binaryauthorization.googleapis.com/Attestor`, `binaryauthorization.googleapis.com/PlatformPolicy`, `binaryauthorization.googleapis.com/Policy`, `gkebackup.googleapis.com/Backup`, `gkebackup.googleapis.com/BackupPlan`, `gkebackup.googleapis.com/RestorePlan`, `gkehub.googleapis.com/Feature`, `gkehub.googleapis.com/Fleet`, `gkehub.googleapis.com/Membership`, `gkehub.googleapis.com/MembershipBinding`, `gkehub.googleapis.com/Namespace`, `gkehub.googleapis.com/RBACRoleBinding`, `gkehub.googleapis.com/Scope`, `k8s.io/Namespace`, `rbac.authorization.k8s.io/ClusterRole`, `rbac.authorization.k8s.io/Role` |
| `gcp_relations/data_ext.py` | Spanner, Bigtable, Firestore, BigQuery tables / routines / connections / transfers, Dataplex, Data Catalog, Metastore, Data Fusion, Datastream, Storage Transfer, NetApp Volumes, Filestore backups, secret rotation, Parameter Manager, key rings | `bigquery.googleapis.com/Model`, `bigquery.googleapis.com/Routine`, `bigquery.googleapis.com/RowAccessPolicy`, `bigquery.googleapis.com/Table`, `bigqueryconnection.googleapis.com/Connection`, `bigquerydatatransfer.googleapis.com/TransferConfig`, `bigtableadmin.googleapis.com/AppProfile`, `bigtableadmin.googleapis.com/AuthorizedView`, `bigtableadmin.googleapis.com/Backup`, `bigtableadmin.googleapis.com/Cluster`, `bigtableadmin.googleapis.com/Instance`, `bigtableadmin.googleapis.com/LogicalView`, `bigtableadmin.googleapis.com/MaterializedView`, `bigtableadmin.googleapis.com/Table`, `cloudkms.googleapis.com/KeyRing`, `datacatalog.googleapis.com/EntryGroup`, `datacatalog.googleapis.com/TagTemplate`, `datacatalog.googleapis.com/Taxonomy`, `datafusion.googleapis.com/DnsPeering`, `datafusion.googleapis.com/Instance`, `dataplex.googleapis.com/Asset`, `dataplex.googleapis.com/DataScan`, `dataplex.googleapis.com/EntryGroup`, `dataplex.googleapis.com/Lake`, `dataplex.googleapis.com/Task`, `dataplex.googleapis.com/Zone`, `datastream.googleapis.com/ConnectionProfile`, `datastream.googleapis.com/PrivateConnection`, `datastream.googleapis.com/Stream`, `file.googleapis.com/Backup`, `firestore.googleapis.com/Backup`, `firestore.googleapis.com/BackupSchedule`, `firestore.googleapis.com/Database`, `metastore.googleapis.com/Service`, `netapp.googleapis.com/ActiveDirectory`, `netapp.googleapis.com/Backup`, `netapp.googleapis.com/BackupPolicy`, `netapp.googleapis.com/BackupVault`, `netapp.googleapis.com/KmsConfig`, `netapp.googleapis.com/Replication`, `netapp.googleapis.com/Snapshot`, `netapp.googleapis.com/StoragePool`, `netapp.googleapis.com/Volume`, `parametermanager.googleapis.com/Parameter`, `parametermanager.googleapis.com/ParameterVersion`, `secretmanager.googleapis.com/Secret`, `spanner.googleapis.com/Backup`, `spanner.googleapis.com/Database`, `spanner.googleapis.com/Instance`, `spanner.googleapis.com/InstancePartition`, `storagetransfer.googleapis.com/TransferJob` |
| `gcp_relations/edge.py` | Cloud DNS record sets, Certificate Manager, CA Service, Cloud Run domain mappings, Identity Platform | `certificatemanager.googleapis.com/Certificate`, `certificatemanager.googleapis.com/CertificateIssuanceConfig`, `certificatemanager.googleapis.com/CertificateMap`, `certificatemanager.googleapis.com/CertificateMapEntry`, `certificatemanager.googleapis.com/DnsAuthorization`, `certificatemanager.googleapis.com/TrustConfig`, `dns.googleapis.com/ResourceRecordSet`, `identitytoolkit.googleapis.com/Config`, `identitytoolkit.googleapis.com/DefaultSupportedIdpConfig`, `identitytoolkit.googleapis.com/InboundSamlConfig`, `identitytoolkit.googleapis.com/OauthIdpConfig`, `identitytoolkit.googleapis.com/Tenant`, `privateca.googleapis.com/CaPool`, `privateca.googleapis.com/CertificateAuthority`, `run.googleapis.com/DomainMapping` |
| `gcp_relations/governance.py` | tags and tag bindings, liens, custom constraints, Assured Workloads, authorized orgs, access levels, Infrastructure Manager, Deployment Manager | `accesscontextmanager.googleapis.com/AccessLevel`, `accesscontextmanager.googleapis.com/AuthorizedOrgsDesc`, `accesscontextmanager.googleapis.com/ServicePerimeter`, `assuredworkloads.googleapis.com/Workload`, `cloudresourcemanager.googleapis.com/Lien`, `cloudresourcemanager.googleapis.com/TagBinding`, `cloudresourcemanager.googleapis.com/TagKey`, `cloudresourcemanager.googleapis.com/TagValue`, `config.googleapis.com/Deployment`, `config.googleapis.com/Preview`, `deploymentmanager.googleapis.com/Deployment`, `orgpolicy.googleapis.com/CustomConstraint`, `orgpolicy.googleapis.com/Policy` |
| `gcp_relations/hybrid.py` | NCC hubs, route tables, groups, internal ranges, policy-based routes, regional endpoints; Interconnect; external VPN gateways; PSC accept lists; packet mirroring; sole-tenant nodes; resource policies | `compute.googleapis.com/Disk`, `compute.googleapis.com/ExternalVpnGateway`, `compute.googleapis.com/Instance`, `compute.googleapis.com/Interconnect`, `compute.googleapis.com/NodeGroup`, `compute.googleapis.com/NodeTemplate`, `compute.googleapis.com/PacketMirroring`, `compute.googleapis.com/RegionDisk`, `compute.googleapis.com/ResourcePolicy`, `compute.googleapis.com/ServiceAttachment`, `compute.googleapis.com/VpnTunnel`, `networkconnectivity.googleapis.com/Group`, `networkconnectivity.googleapis.com/Hub`, `networkconnectivity.googleapis.com/InternalRange`, `networkconnectivity.googleapis.com/PolicyBasedRoute`, `networkconnectivity.googleapis.com/RegionalEndpoint`, `networkconnectivity.googleapis.com/RouteTable` |
| `gcp_relations/identity_ext.py` | workforce / workload identity pools, OAuth clients, role permissions, deny policies, Principal Access Boundary, policy bindings, PAM entitlements, Cloud Identity groups | `cloudidentity.googleapis.com/Group`, `iam.googleapis.com/DenyPolicy`, `iam.googleapis.com/OauthClient`, `iam.googleapis.com/OauthClientCredential`, `iam.googleapis.com/PolicyBinding`, `iam.googleapis.com/PolicyV2`, `iam.googleapis.com/PrincipalAccessBoundaryPolicy`, `iam.googleapis.com/Role`, `iam.googleapis.com/WorkforcePool`, `iam.googleapis.com/WorkforcePoolProviderKey`, `iam.googleapis.com/WorkloadIdentityPool`, `iam.googleapis.com/WorkloadIdentityPoolManagedIdentity`, `iam.googleapis.com/WorkloadIdentityPoolNamespace`, `iam.googleapis.com/WorkloadIdentityPoolProviderKey`, `privilegedaccessmanager.googleapis.com/Entitlement` |
| `gcp_relations/integration.py` | Cloud Scheduler, Eventarc channels and Eventarc Advanced, Managed Kafka topics / consumer groups / Connect, Pub/Sub snapshots and schemas, Workflows definitions, Batch | `batch.googleapis.com/Job`, `cloudscheduler.googleapis.com/Job`, `eventarc.googleapis.com/Channel`, `eventarc.googleapis.com/ChannelConnection`, `eventarc.googleapis.com/Enrollment`, `eventarc.googleapis.com/GoogleApiSource`, `eventarc.googleapis.com/MessageBus`, `eventarc.googleapis.com/Pipeline`, `eventarc.googleapis.com/Trigger`, `managedkafka.googleapis.com/ConnectCluster`, `managedkafka.googleapis.com/Connector`, `managedkafka.googleapis.com/ConsumerGroup`, `managedkafka.googleapis.com/Topic`, `pubsub.googleapis.com/Schema`, `pubsub.googleapis.com/Snapshot`, `workflows.googleapis.com/Workflow` |
| `gcp_relations/ml.py` | Agent Engine, Vector Search, Discovery Engine, Dialogflow CX, Model Armor, pipelines and training jobs, Feature Store, Colab Enterprise runtimes | `aiplatform.googleapis.com/BatchPredictionJob`, `aiplatform.googleapis.com/CustomJob`, `aiplatform.googleapis.com/Dataset`, `aiplatform.googleapis.com/FeatureGroup`, `aiplatform.googleapis.com/FeatureOnlineStore`, `aiplatform.googleapis.com/Featurestore`, `aiplatform.googleapis.com/HyperparameterTuningJob`, `aiplatform.googleapis.com/Index`, `aiplatform.googleapis.com/IndexEndpoint`, `aiplatform.googleapis.com/NasJob`, `aiplatform.googleapis.com/NotebookRuntime`, `aiplatform.googleapis.com/NotebookRuntimeTemplate`, `aiplatform.googleapis.com/PipelineJob`, `aiplatform.googleapis.com/ReasoningEngine`, `aiplatform.googleapis.com/TrainingPipeline`, `aiplatform.googleapis.com/TuningJob`, `dialogflow.googleapis.com/Agent`, `dialogflow.googleapis.com/KnowledgeBase`, `discoveryengine.googleapis.com/Assistant`, `discoveryengine.googleapis.com/Collection`, `discoveryengine.googleapis.com/DataStore`, `discoveryengine.googleapis.com/Engine`, `modelarmor.googleapis.com/Template` |
| `gcp_relations/netsec.py` | Cloud NGFW, security profiles, TLS policies, authorization policies, address groups, Cloud IDS, Network Services gateways / meshes / routes, Media CDN | `compute.googleapis.com/FirewallPolicy`, `compute.googleapis.com/NetworkEdgeSecurityService`, `compute.googleapis.com/NetworkFirewallPolicy`, `compute.googleapis.com/RegionNetworkFirewallPolicy`, `ids.googleapis.com/Endpoint`, `networksecurity.googleapis.com/AddressGroup`, `networksecurity.googleapis.com/AuthorizationPolicy`, `networksecurity.googleapis.com/AuthzPolicy`, `networksecurity.googleapis.com/ClientTlsPolicy`, `networksecurity.googleapis.com/FirewallEndpoint`, `networksecurity.googleapis.com/FirewallEndpointAssociation`, `networksecurity.googleapis.com/SecurityProfile`, `networksecurity.googleapis.com/SecurityProfileGroup`, `networksecurity.googleapis.com/ServerTlsPolicy`, `networksecurity.googleapis.com/TlsInspectionPolicy`, `networkservices.googleapis.com/EdgeCacheKeyset`, `networkservices.googleapis.com/EdgeCacheOrigin`, `networkservices.googleapis.com/EdgeCacheService`, `networkservices.googleapis.com/EndpointPolicy`, `networkservices.googleapis.com/Gateway`, `networkservices.googleapis.com/GrpcRoute`, `networkservices.googleapis.com/HttpRoute`, `networkservices.googleapis.com/Mesh`, `networkservices.googleapis.com/ServiceBinding`, `networkservices.googleapis.com/ServiceLbPolicy`, `networkservices.googleapis.com/TcpRoute`, `networkservices.googleapis.com/TlsRoute` |
| `gcp_relations/ops.py` | Monitoring alert policies / channels / uptime checks, OS Config, Backup and DR | `backupdr.googleapis.com/Backup`, `backupdr.googleapis.com/BackupPlan`, `backupdr.googleapis.com/BackupPlanAssociation`, `backupdr.googleapis.com/BackupVault`, `backupdr.googleapis.com/DataSource`, `backupdr.googleapis.com/ManagementServer`, `monitoring.googleapis.com/AlertPolicy`, `monitoring.googleapis.com/NotificationChannel`, `monitoring.googleapis.com/UptimeCheckConfig`, `osconfig.googleapis.com/OSPolicyAssignment`, `osconfig.googleapis.com/PatchDeployment`, `osconfig.googleapis.com/VulnerabilityReport` |
| `gcp_relations/security_ext.py` | Security Command Center, Sensitive Data Protection, Data Access audit configs, IAM recommender, Artifact Analysis summaries | `containeranalysis.googleapis.com/VulnerabilitySummary`, `dlp.googleapis.com/DeidentifyTemplate`, `dlp.googleapis.com/DiscoveryConfig`, `dlp.googleapis.com/InspectTemplate`, `dlp.googleapis.com/JobTrigger`, `dlp.googleapis.com/StoredInfoType`, `logging.googleapis.com/AuditConfig`, `recommender.googleapis.com/IamPolicyRecommender`, `securitycenter.googleapis.com/BigQueryExport`, `securitycenter.googleapis.com/ContainerThreatDetectionSettings`, `securitycenter.googleapis.com/EventThreatDetectionSettings`, `securitycenter.googleapis.com/MuteConfig`, `securitycenter.googleapis.com/NotificationConfig`, `securitycenter.googleapis.com/ResourceValueConfig`, `securitycenter.googleapis.com/SecurityCenter`, `securitycenter.googleapis.com/SecurityHealthAnalyticsSettings`, `securitycenter.googleapis.com/Source`, `securitycenter.googleapis.com/VirtualMachineThreatDetectionSettings`, `securitycenter.googleapis.com/WebSecurityScannerSettings`, `securitycentermanagement.googleapis.com/SecurityCenterService` |

With them, 350 asset types have dedicated extractors. `test_every_new_catalog_type_has_an_extractor`
keeps every type in the catalog's `deep` section covered.
<!-- end GCP parity -->

### 9.5 IAM bindings and principals (`gcp_relations/iam.py`)

`apply_iam_policies(assets, policies)` turns each binding into relations on the principal:

- service accounts that were collected carry the relation themselves;
- other members become principal assets: `gcp-principal:<member>` (users, groups, domains,
  workforce / workload identity principals) or `k8s-gke://<pool project>/<ns>/<ksa>` for GKE
  Workload Identity, typed `IDENTITY_USER`, `IDENTITY_GROUP`, `SERVICE_PRINCIPAL` or
  `K8S_SERVICE_ACCOUNT`;
- roles that let the member act as a service account (token creator, service account user,
  workload identity user) become `ASSUMES_ROLE / ROLE_ASSUMES_ROLE`; everything else
  `GRANTS_ACCESS / POLICY_ALLOWS_ACTION` with the role;
- `allUsers` / `allAuthenticatedUsers` mark the resource internet-exposed and create no
  principal.

`merge_gcp_principals(assets, edges)` runs in the mapper after deduplication: per-project
placeholders created for a service account referenced before its project was seen are folded
into the real service-account asset, and edges are re-pointed.

<!-- GCP parity -->
### 9.6 API-backed sources (`gcp_sources/`)

Cloud Asset Inventory does not return everything the AWS collector maps. `GCPDeepInventoryCollector._enrich()`
runs the sources in `cloudg/inventory/gcp_sources/` for the rest. Each one is a function
registered with `@source(name, family, phase=2, needs_rest=True)`; it gets a `SourceContext`
(the collector, the assets so far, the REST client, `GCPSourceOptions`) and a `SourceRun`
(call bookkeeping) and returns new assets.

```python
from cloudg.inventory.gcp_sources.base import SourceContext, SourceRun, source


@source("widgets", "compute")
def widgets(ctx: SourceContext, run: SourceRun) -> list:
    """Widgets of every project in scope."""
    out = []
    for project, _number in ctx.projects():
        url = f"https://widgets.googleapis.com/v1/projects/{project}/widgets"
        for item in ctx.items(run, url, "widgets"):
            out.append(
                ctx.build(
                    f"//widgets.googleapis.com/{item['name']}",
                    "widgets.googleapis.com/Widget",
                    item,
                    project=project,
                    source_name="widgets",
                )
            )
    return [a for a in out if a is not None]
```

`ctx.build()` runs the resource through the collector's own record pipeline
(`_build_asset()`): the same scrubbing, aliases, project resolution and `@_extractor` relations
as a listed resource. It returns `None` when the name (or its project number / ID variant) is
already in the inventory, so a source never duplicates what the listing found. Asset types that
only an API returns (`dns.googleapis.com/ResourceRecordSet`, `securitycenter.googleapis.com/Source`, ...)
are named like CAI types and mapped in `gcp_asset_types.yaml` (`deep`, marked `(API)`).

Phases: 0 runs `cloud_identity` (groups are principals), then the IAM policy search runs (it
reuses the group assets instead of creating placeholders), then phases 2 and 3 (`iam_roles` and
`dlp_discovery`, which read what earlier sources built). Inside a phase, sources run concurrently
in worker threads (`gcp.source_concurrency`).

| Source | Family | API | Maps |
|---|---|---|---|
| `cloud_identity` | identity | Cloud Identity `groups`, `memberships` | `IDENTITY_GROUP` per Google group with aliases `group:<email>` and `gcp-principal:group:<email>`; group `CONTAINS` each member |
| `iam_deny` | identity | IAM v2 `denypolicies` | `IAM_POLICY` that `GOVERNS / POLICY_DENIES_ACTION` its attachment point and every denied principal |
| `principal_access_boundary` | identity | IAM v3 `principalAccessBoundaryPolicies`, `policyBindings` | `IAM_POLICY` that `GOVERNS / PERMISSION_BOUNDARY_LIMITS` the allowed resources; the bound principal set `REFERENCES / PERMISSION_BOUNDARY_LIMITS` the policy |
| `pam` | identity | Privileged Access Manager `entitlements` | `PERMISSION_SET`: eligible principals `ASSUMES_ROLE / ROLE_ASSUMES_ROLE` it, it `GRANTS_ACCESS` the resource and `ROLE_HAS_POLICY` each role |
| `iam_roles` | identity | IAM `roles.get` | `IAM_ROLE` `//iam.googleapis.com/roles/<name>` per bound predefined role, with `included_permissions` |
| `scc` | security | Security Command Center management `securityCenterServices`, SCC v1 `sources`, `notificationConfigs`, `bigQueryExports`, v1beta2 `subscription` | `SECURITY_HUB` per activated parent (tier), one asset per service (ETD / CTD / VMTD as `THREAT_DETECTOR`, SHA as `CONFIG_RECORDER`, WSS as `VULNERABILITY_SCANNER`) that `MONITORS` the parent; placeholders where SCC is not activated |
| `artifact_analysis` | security | Service Usage, Container Analysis `occurrences` | `VULNERABILITY_SCANNER` per project that `MONITORS / MONITORED_BY` each image with severity counts; placeholder when scanning is off |
| `iam_recommender` | security | Recommender `google.iam.policy.Recommender` | `ACCESS_ANALYZER` per project; `MONITORS / FINDING_AFFECTS` each principal with an excess role |
| `dlp_discovery` | security | none (reads the listing) | Placeholder per project no Sensitive Data Protection discovery config covers |
| `audit_configs` | logging | Resource Manager v3 `getIamPolicy` | `CLOUDTRAIL` per organization, folder and project with Data Access logging, `MONITORS` it and `LOGS_TO` the `_Default` bucket; placeholder where Data Access logs are off |
| `monitoring` | logging | Monitoring v3 `alertPolicies`, `notificationChannels`, `uptimeCheckConfigs`; v1 `metricsScopes` | `ALARM` / `NOTIFICATION_TOPIC`; the scoping project `MONITORS` the projects in its metrics scope |
| `dns_records` | dns | Cloud DNS `rrsets` | `DNS_RECORD` per record set, contained by its zone, `ROUTE / DNS_RESOLVED` to the IPs and hosts it answers |
| `os_config` | ops | OS Config `patchDeployments`, `osPolicyAssignments`, `vulnerabilityReports` | `SCHEDULE`, `RUNBOOK` and `VULNERABILITY_SCANNER` |
| `cloud_scheduler` | integration | Cloud Scheduler `jobs` | `SCHEDULE` that `INVOKES / SCHEDULED_BY` its target |
| `backup_dr` | backup | Backup and DR `backupVaults`, `backupPlans`, `backupPlanAssociations`, `managementServers` | `BACKUP_VAULT` / `BACKUP_PLAN` |
| `firestore_backups` | backup | Firestore `backupSchedules`, `backups` | schedule `MANAGES / BACKUP_TO` the database |
| `apigee` | serverless | Apigee `environments`, `targetservers`, `deployments` | `API_DESTINATION` per target server; proxy `ATTACHED_TO` the environments it is deployed to |
| `infra_manager` | iac | Infrastructure Manager revision `resources` | deployment `MANAGES / OWNED_BY` every resource of its latest revision |
| `deployment_manager` | iac | Deployment Manager `deployments`, `resources` | `IAC_STACK` that `MANAGES / OWNED_BY` its resources |

Several sources also fill types that Cloud Asset Inventory can return (alert policies, OS Config,
Backup and DR, PAM, deny and boundary policies, SCC notification configs). For those the
listing wins and the source only adds what the listing missed.

The REST client is `GCPRestClient(credentials, *, session=None, timeout=60.0, max_retries=4, sleep=time.sleep)`
in `gcp_sources/rest.py`. It wraps google-auth's `AuthorizedSession`, so it needs nothing beyond the
`gcp` extra. `get()`, `post()` (read-only RPCs such as `getIamPolicy`) and `list()` (follows
`nextPageToken`, optional `max_items`) go through the resilience governor under
`gcp / <parent> / <api host>`, and retry 429 and 5xx answers with backoff (honouring `Retry-After`). Errors are `GCPApiError` (a `CollectionError`) with `status_code`, `error_code`,
`disabled` (the API is not enabled), `not_found` and `precondition`; HTTP 401 raises
`CredentialError`. Without credentials and without an injected `rest_client`, the client is not
built and the sources that need it are `SKIPPED`.

Every source is best effort. `SourceRun.call()` turns every API error into bookkeeping: a disabled API or a
failed precondition counts as "not in use", 404 as an empty answer, anything else as an error.
The source's coverage record `gcp_<name>` is then `SUCCESS`, `PARTIAL` (some calls failed),
`FAILED` (nothing answered, or the source raised) or `SKIPPED` (missing prerequisite, or the API
is off everywhere it was asked). A failing source never stops the run.

For services that are off, `ctx.placeholder(service, parent, asset_type, label)` builds the GCP
counterpart of `_disabled_asset()`: `arn = cloudg:gcp:<service>:<parent>:not-enabled`,
`enabled: false`, and the alias `gcp-security:<service>:<parent>` that the enabled asset of the
same service also carries (`gcp-security:` is a globally unique scheme for the linker).

### 9.7 Cross-asset passes (`gcp_sources/derived.py`)

`_finalize()` runs these before the base finalization (firewalls, project node, principal merge):

| Pass | Result |
|---|---|
| `fold_tag_bindings` | Each `TagBinding` becomes a `REFERENCES / TAGGED_WITH` relation from the bound resource to the tag value, plus `resource_manager_tags` metadata; the binding asset is dropped |
| `link_instance_policies` | Instance resource policies by kind: instance schedules `MANAGES / SCHEDULED_BY` the VM, snapshot schedules `MANAGES / BACKUP_TO`, placement policies are a `DEPENDS_ON` |
| `link_secret_rotation` | A secret with a rotation period `INVOKES / ROTATES_SECRET` every function, service or push endpoint that consumes one of its rotation topics |
| `link_managed_labels` | `goog-dm=<deployment>` labels: the Deployment Manager deployment `MANAGES / OWNED_BY` the resource; `managed-by-cnrm=true`: the project's one Config Connector cluster does |
| `fold_policy_bindings` | Principal Access Boundary bindings: the principal set `REFERENCES / PERMISSION_BOUNDARY_LIMITS` the policy |
| `link_os_config_filters` | Patch deployments and OS policy assignments `MANAGES / SCHEDULED_BY` the VMs their label, zone and name-prefix filters select |
| `authorizer_assets` | An `AUTHORIZER` per JWT provider in an API Gateway config (OpenAPI `x-google-issuer`, gRPC `authentication.providers`), contained by the config, `DEPENDS_ON` its issuer |
| `ensure_principal_placeholders` | Placeholders for `gcp-principal:<member>` relation targets (deny rules, PAM, group members) that are not assets |

`cap_images` keeps the newest `inventory.max_images_per_repository` Docker images per repository
before the records are built.

### 9.8 Service families and coverage

`gcp_tasks.py` gives every asset type a family: `type_families` in `gcp_asset_types.yaml` first,
then the API service in `families` (`compute.googleapis.com/...` is `compute`), else `other`.
`inventory.services` / `inventory.exclude_services` (`--services` / `--exclude-services`) accept
families, API services (`pubsub`), full asset types and source names, with the AWS rules:
`include` defaults to `all`, `exclude` always wins. Listed records are filtered in `_keep()`;
sources and the IAM policy search (`iam_policies`, family `identity`) by `is_selected()`. The
`hierarchy` family (organization, folders, projects) is kept unless it is excluded by name.

Coverage per run, besides `gcp_list_assets` and `gcp_full`:

| Record | Meaning |
|---|---|
| `gcp_assets_<family>` | Assets of the family built from the listing; status follows the listing (`PARTIAL` when it was truncated or fell back to `SearchAllResources`). One record per selected family, also when empty |
| `gcp_<source>` | One per selected API-backed source (see 9.6) |
| `gcp_iam_policies` | `SearchAllIamPolicies` |
| `gcp_derived_<pass>` | Only when a cross-asset pass raised (`FAILED`) |

### 9.9 Configuration

| Key | Default | Effect |
|---|---|---|
| `gcp.deep_sources` | `true` | Run the API-backed sources at all |
| `gcp.rest_timeout_seconds` | `60` | Per-request timeout of the REST client |
| `gcp.cloud_identity_customer_id` | none | Cloud Identity customer (`C0xxxxx`); otherwise read from the organization |
| `gcp.max_dns_records_per_zone` | `5000` | Record sets read per managed zone |
| `gcp.max_vulnerability_occurrences` | `5000` | Artifact Analysis occurrences read per project |
| `gcp.max_groups`, `gcp.max_group_members` | `2000`, `5000` | Cloud Identity groups, and members per group |
| `gcp.expand_predefined_roles`, `gcp.max_role_expansions` | `true`, `500` | Read the permissions of bound predefined roles |
| `gcp.max_scheduler_locations` | `25` | Regions asked for Cloud Scheduler jobs (where the project has resources, plus the App Engine location) |
| `gcp.source_concurrency` | `4` | Sources run at the same time |
| `inventory.services`, `inventory.exclude_services` | all, none | Families, services, types and sources to map or skip |
| `inventory.max_images_per_repository` | `20` | Newest Docker images kept per Artifact Registry repository |

Permissions the sources need, read-only: `roles/securitycenter.adminViewer`,
`roles/cloudidentity.groups.viewer` (or a Workspace groups reader), `roles/iam.denyReviewer`,
`roles/iam.principalAccessBoundaryViewer`, `roles/privilegedaccessmanager.viewer`,
`roles/monitoring.viewer`, `roles/dns.reader`, `roles/osconfig.viewer`,
`roles/containeranalysis.occurrences.viewer`, `roles/backupdr.viewer`,
`roles/cloudscheduler.viewer`, `roles/apigee.readOnlyAdmin`, `roles/config.viewer`,
`roles/deploymentmanager.viewer`, `roles/recommender.iamViewer` and
`roles/resourcemanager.organizationViewer` / `folderViewer`. A missing one shows as that
source's `FAILED` record.
<!-- end GCP parity -->

## 10. Hierarchies beyond AWS

**Azure** (`discover_azure_hierarchy(credential, graph_client_factory=None, *,
include_policies=True, errors=None)`): one Resource Graph query over `resourcecontainers`
returns the management group tree and every subscription with its ancestor chain; one over
`policyresources` returns policy assignments and exemptions at every scope.

- Management groups: `ORG_UNIT`, `/providers/Microsoft.Management/managementGroups/<name>`,
  `is_tenant_root`, `landing_zone` when named after an Azure Landing Zones archetype.
- Subscriptions: `CLOUD_ACCOUNT`, `/subscriptions/<id>` (the same identifier the subscription
  collector uses, so they deduplicate), contained by their management group.
- Policy assignments and exemptions: `GUARDRAIL` that `GOVERNS / COMPLIANCE_GOVERNS` its scope.

**GCP** (`discover_gcp_hierarchy(credentials, organization_id, client=None, *, coverage=None,
org_policies=True, access_policies=True)`): the organization (`ORGANIZATION`), folders
(`ORG_UNIT`) and projects (`CLOUD_ACCOUNT`, aliases `projects/<number>`, `<number>`,
`projects/<id>`) with `CONTAINS`; organization policies as `ORG_POLICY` that `GOVERN` their
resource; VPC Service Controls perimeters as `GUARDRAIL` that `GOVERN` their member projects and
networks.

## 11. Post-processing

- **`deduplicate(assets, edges)`**: keyed on `arn`. The first copy is kept unless it came from a
  sweep / placeholder (`discovered_via`) and the new one did not, in which case they swap.
  `relations` and `aliases` are unioned onto the kept copy, `is_internet_exposed` is OR-ed, and
  edges are re-pointed to the kept copy. An edge is dropped only when it became a self-loop or an
  exact repeat of an earlier one: same endpoints, `edge_type`, `port_range`, `ports`,
  `protocol`, `cidr` and `direction`. Parallel security group, NACL and internet-exposure rules
  for different ports or protocols are kept. This is what merges an S3 bucket seen
  from every region, an account seen as an organization member and as a trust principal, or an
  Azure subscription seen by the hierarchy and by the subscription collector.
- **`add_account_hierarchy(assets, edges)`**: one `CLOUD_ACCOUNT` per `(provider, account_id)`,
  reusing an existing node with the canonical identifier (`arn:aws:iam::<id>:root`,
  `/subscriptions/<id>`, `//cloudresourcemanager.googleapis.com/projects/<id>`); every asset
  that nothing `CONTAINS` gets an account `CONTAINS / ACCOUNT_CONTAINS_REGION` edge with
  `properties.hierarchy: true`. Hierarchy-type assets are never contained this way.

## 12. Dependency analysis

`DependencyGraph` turns each edge into `dependent → dependency` with `DEPENDENCY_DIRECTION`
([reference table](INVENTORY_REFERENCE.md#6-edge-types-and-direction)). The rule of thumb: for
"uses" edges (references, attachment, routes, images, roles, logs, targets, grants, trust) the
source needs the target; for "acts on" edges (contains, invokes, protects, monitors, manages,
governs) the target needs the source. So a function needs its role, its image, its key, its log
group, and the queue that triggers it; an ALB needs the WAF protecting it; a resource needs the
stack managing it; an account needs the SCPs governing it.

- `depends_on(x)` walks upstream, `dependents(x)` downstream (the blast radius).
- Hierarchy containment is excluded by default (it says where, not what breaks).
- Security group rule, NACL rule and internet exposure edges carry no dependency meaning and
  are ignored.

This is an availability / change-impact view. Compromise propagation goes the other way along
identity edges (a compromised function exposes its role); for that, walk `IAM_TRUST`,
`ASSUMES_ROLE` and `GRANTS_ACCESS` edges directly, or use the attack path analysis of
`GraphBuilder`.

To change how an edge type participates, edit `DEPENDENCY_DIRECTION`; a new `EdgeType` without
an entry is ignored by dependency analysis until you add one.

## 13. Reference catalogs

Reference data lives in YAML under `cloudg/inventory/catalogs/`, loaded by
`load_catalog(name)` (cached per process):

| File | Keys | Used by |
|---|---|---|
| `aws_cloudcontrol.yaml` | `covered_types` (mapping of group → CloudFormation types a deep collector already covers), `global_prefixes` (types listed once per account), `asset_types` (CloudFormation type → AssetType), `sensitive_fields` (type → top-level properties to drop) | Cloud Control sweep |
| `aws_arn_types.yaml` | `arn_types` (`service:resource-type` or `service` → AssetType) | `asset_type_from_arn` (Tagging API and Cloud Control hits) |
| `azure_arm_types.yaml` | `arm_types` (lower-case ARM type → AssetType) | `asset_type_from_arm` |
| `gcp_asset_types.yaml` | `base` (standard collector), `deep` (inventory, overrides `base`) | GCP collectors |

Overlays: put a file with the same name in `$CLOUDG_CATALOG_DIR`; mappings merge key by key
(recursively), lists are extended without duplicates. AssetType names are validated by
`asset_type_map()` at import time, so a typo fails loudly with the catalog, key and value.
Because catalogs are read when the modules are imported, set `$CLOUDG_CATALOG_DIR` before
importing cloudg.

When you add a deep collector for a resource type that Cloud Control also lists, add the type
to `covered_types` so the sweep skips it.

## 14. Graph, ontology and viewer integration

- `GraphBuilder.build(assets, edges)` adds `account_id` to node attributes and `relationship` /
  `description` to edge attributes; endpoints that are not assets become `EXTERNAL` nodes. The
  graph keeps one edge per source and target: parallel `SECURITY_GROUP_RULE`, `NACL_RULE` and
  `INTERNET_EXPOSED` edges with the same `cidr` and `direction` are merged (ports and protocols
  become comma lists, descriptions are joined with `"; "`), and any other parallel edge replaces
  the earlier one. Graph exports therefore have fewer edges than the map
  ([reference](INVENTORY_REFERENCE.md#15-inventory-graphjson)).
- The ontology (`cloudg/graph/ontology.py`) creates OWL classes for every asset type
  automatically and uses an edge's declared `relationship` first. On `CONTAINS`, `ATTACHED_TO`
  and the typed edges (`INVOKES`, `REFERENCES`, `PROTECTS` and the rest) the declared relation
  replaces inference; on `SECURITY_GROUP_RULE`, `IAM_TRUST`, `IAM_POLICY_ATTACHMENT`,
  `LOAD_BALANCER_TARGET`, `ROUTE`, `PEERING` and `INTERNET_EXPOSED` edges the inferred relations
  are added after it. Inferred containment relations check both endpoint types (a
  `VPC_CONTAINS_SUBNET` needs a VPC or VNet and a subnet; anything that matches no specific
  relation is plain `CONTAINS`), and port relations come from the parsed port ranges
  (`cloudg.graph.ports`). New relationship values must therefore be
  `RelationType` names; add a new name to `ontology_rules.RelationType` (and its group) before
  using it.
- `docs/viewer.html` reads `inventory-graph.json`: node `type`, `account_id`, `is_external`
  and link `type` / `relationship` drive its colouring and filters.

## 15. Recipes

### 15.1 Add an AWS service collector

1. Pick the package by domain (`application`, `containers`, `data_ml`, `governance`,
   `network_ext`, `platform`, `security`, `serverless`) and add a module, or extend one that has
   room under the size limits ([17](#17-code-quality-constraints)).
2. Write a mixin with one `_collect_<task>` coroutine per task, built only from the helpers:

   ```python
   from cloudg.inventory.aws_services._base import AWSServiceMixin, gather_limited, rel
   from cloudg.schema.models import AssetType, CloudAsset, EdgeType


   class WidgetCollectorsMixin(AWSServiceMixin):
       async def _collect_widgets(self) -> list[CloudAsset]:
           assets: list[CloudAsset] = []
           async with self._client("widgets") as client:
               async for w in self._paginate(client, "list_widgets", "Widgets"):
                   assets.append(
                       self._asset(
                           arn=w["WidgetArn"],
                           name=w["Name"],
                           asset_type=AssetType.OTHER,
                           tags=w.get("Tags"),
                           metadata={"status": w.get("Status")},
                           relations=[
                               rel(
                                   w.get("RoleArn"),
                                   EdgeType.ASSUMES_ROLE,
                                   "RUNS_ON",
                                   description="widget role",
                               ),
                               rel(w.get("KmsKeyId"), EdgeType.REFERENCES, "ENCRYPTED_BY_KMS"),
                               rel(
                                   w.get("SourceQueueArn"),
                                   EdgeType.INVOKES,
                                   "TRIGGERED_BY",
                                   reverse=True,
                               ),
                           ],
                       )
                   )
           return assets
   ```

   Use `_pages()` when the operation has no paginator, `gather_limited()` for per-item describe
   calls, `_disabled_asset()` for security services that can be off.
3. Add the mixin to the package's composite mixin and register the task in the package registry:
   `"widgets": (self._collect_widgets, "<family>", <is_global>)`.
4. If Cloud Control lists the type, add it to `covered_types` in `aws_cloudcontrol.yaml`.
5. If the ARN shape is new, add it to `aws_arn_types.yaml`.
6. Test with moto when it supports the service, otherwise with a stubbed client
   ([18](#18-testing)). Assert on the asset and on the linked edge.
7. Add the task to the family table in DOCUMENTATION.md if it is user-visible.

### 15.2 Add a service family

Use the new family name in the registry entries; `SERVICE_FAMILIES` picks it up and
`--services <family>` works immediately. Document it in the family table.

### 15.3 Add an Azure extractor

```python
from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import _get, _rid
from cloudg.inventory.azure_graph.registry import _Draft, _set_exposure, extractor
from cloudg.schema.models import EdgeType


@extractor("microsoft.widgets/widgets")
def _widget(d: _Draft, b) -> None:
    d.md["tier"] = _get(d.props, "tier")
    d.add(
        rel(
            _rid(_get(d.props, "subnet")),
            EdgeType.CONTAINS,
            "SUBNET_CONTAINS_INSTANCE",
            reverse=True,
        )
    )
    _set_exposure(d)
```

Put it in the module for its area (the module must be imported by `azure_graph/__init__.py`),
add the ARM type to `azure_arm_types.yaml`, and test it with a recorded Resource Graph row passed
through `build_assets(rows, subscription_id)`.

<!-- Azure parity -->
#### Add an Azure child resource kind

When the type is not in Resource Graph (a proxy resource under another one), add a `ChildSpec`
to `azure_graph/children.py` and give it a task name in `families.AZURE_TASK_FAMILIES`:

```python
ChildSpec("widgets", ("microsoft.widgets/factories",), "widgets", "2024-01-01")
```

The rows come back ARM-shaped, so the `@extractor("microsoft.widgets/factories/widgets")` above
applies to them unchanged. If the rows only link other assets and should not become assets
themselves, register a handler instead:

```python
from cloudg.inventory.azure_graph.registry import relation_row


@relation_row("microsoft.widgets/factories/links")
def _widget_link(row, b) -> None:
    b.defer(parent_resource_id(row["id"]), rel(_get(row["properties"], "targetId"), EdgeType.REFERENCES, "DEPENDS_ON"))
```

Test it with `tests/azure_fakes.py`: `collect_linked(tables, arm_routes)` runs the collector
against a `TypedFakeGraph` and a `FakeArm` keyed by request path, and returns the linked graph and
the coverage records.
<!-- end Azure parity -->

### 15.4 Add a GCP extractor

```python
from cloudg.inventory.gcp_relations.context import Extracted, GCPContext, _extractor
from cloudg.inventory.gcp_relations.names import full_name
from cloudg.schema.models import EdgeType


@_extractor("widgets.googleapis.com/Widget")
def _widget(ctx: GCPContext, out: Extracted) -> None:
    out.sa(ctx.data.get("serviceAccount"), ctx)
    out.add(full_name(ctx.data.get("network"), "compute"), EdgeType.ATTACHED_TO)
    if ctx.data.get("publicAccess"):
        out.expose("public widget endpoint", protocol="tcp", ports=["443"])
```

Add the type to `gcp_asset_types.yaml` (`deep`), and test with a recorded `list_assets` record.

<!-- GCP parity -->
Registering a second extractor for a type that already has one is fine: both run, in import
order, on the same `Extracted`, and a failing one does not stop the other. A type that only a
service API returns gets a source in `gcp_sources/` (9.6) that hands its records to
`ctx.build()`, plus an entry marked `(API)` in the catalog. Put the type's family in
`families` or `type_families` so `--services` can select it.
<!-- end GCP parity -->

### 15.5 Add an asset type

1. Add the value to `AssetType` in `cloudg/schema/models.py`, in the right section, with a
   comment naming the native resources it covers.
2. Map native types to it in the catalogs.
3. If it is a security service, give its assets `security_service` / `enabled`.
4. If it should be scanned or protected, review `security_coverage()`.
5. Regenerate [INVENTORY_CATALOG.md](INVENTORY_CATALOG.md) entries by hand or with the capture
   procedure in [18.4](#184-capturing-real-shapes).

### 15.6 Declare relations from your own collector or plugin

Any asset that reaches the linker can declare relations; no cloudg code change is needed:

```python
asset.metadata["relations"] = [
    {
        "target": "arn:aws:iam::123456789012:role/app",
        "edge": "ASSUMES_ROLE",
        "relationship": "RUNS_ON",
    },
    {"target": "sg-0123456789abcdef0", "edge": "ATTACHED_TO", "relationship": "PROTECTED_BY_SG"},
]
asset.metadata["aliases"] = ["my-internal-id-42"]
edges = RelationshipLinker(all_assets).link()
```

### 15.7 Extend the catalogs without code

```bash
export CLOUDG_CATALOG_DIR=/etc/cloudg/catalogs
cat > $CLOUDG_CATALOG_DIR/aws_cloudcontrol.yaml <<'EOF'
asset_types:
  AWS::MyCorp::Widget: OTHER
covered_types:
  internal:
    - AWS::MyCorp::Gadget
EOF
cloudg map -p aws --regions all
```

## 16. Security rules for collectors

These rules are enforced in review and by CodeQL; follow them in every collector:

1. **Never collect secret values.** Record names, ARNs and metadata, never values: no SSM
   parameter values, no environment variable values (`environment_keys` and `identifier_refs`
   only), no passwords, pre-shared keys, auth keys, webhook secrets, connection strings, user
   data. Cloud Control properties go through `redact()`.
2. **Never log secrets or secret names in a way that looks like one.** Log identifiers and error
   codes; do not interpolate values that came from secret-bearing fields.
3. **Strip credentials from URLs.** Use `_clean_url()` / `url_alias()`; repository URLs can
   embed tokens, and query strings can carry signatures.
4. **Judge URLs on the parsed host.** Use `urlsplit()` and an anchored, full-match regular
   expression on the host (as `_is_sqs_queue_url` and `_image_registry_host` do), never
   substring checks on the whole string.
5. **No regular expressions with nested quantifiers** on attacker-influenced input (resource
   names, tags, policy documents). Prefer splitting and parsing.
6. **Read-only calls only.** No `Create*`, `Put*`, `Update*`, `Delete*`, and in Kubernetes only
   `GET`.
7. **Do not widen permissions in docs or defaults.** Recommend read-only roles.

## 17. Code quality constraints

The repository is checked by Codacy and CodeQL on every pull request. Code that passes them:

| Limit | Value |
|---|---|
| Function length | at most 50 lines of code (NLOC) |
| Parameters per function | at most 8 (use an options dataclass or `**options` validated by a dataclass, as `AWSDeepInventoryCollector` and `GCPCollector` do) |
| File length | at most 500 lines of code; split a package module before it grows past it |
| Cyclomatic complexity | at most 15 per function (move branches into helpers or lookup tables) |
| Duplication | no cloned blocks; factor shared shapes into the package `_common.py` |
| Re-exports | names imported only to re-export must be listed in `__all__` |
| Hard-coded binds | no `0.0.0.0` literals in code (use a constant from an existing module) |
| Names | no variables or keyword arguments named like credentials (`token`, `password`) holding non-secrets; Bandit flags them |

Formatting and linting: `ruff format` and `ruff check` must be clean.

## 18. Testing

### 18.1 Layout

| File | Covers |
|---|---|
| `tests/test_inventory.py` | Mapper, linker, dependency analysis, exports, organization discovery (moto). |
| `tests/test_inventory_deep.py` | Deep AWS collectors: containers, serverless, security, identity, Kubernetes mapping. |
| `tests/test_aws_application.py`, `test_aws_data_ml.py`, `test_aws_governance.py`, `test_aws_network_ext.py` | The newer AWS packages, with moto or stubbed clients. |
| `tests/test_catalogs_cloudcontrol.py` | Catalog loading, overlays, Cloud Control selection and redaction. |
| `tests/test_azure_inventory.py` | Resource Graph rows → assets and relations, hierarchy, SDK fallback. |
| `tests/test_gcp_inventory.py` | Cloud Asset Inventory records → assets, extractors, IAM, firewall evaluation, hierarchy. |

### 18.2 moto and aiobotocore

`tests/conftest.py` has three autouse fixtures that make moto work with the async collectors:

- `patch_aiobotocore_for_moto` replaces aiobotocore's `convert_to_response_dict` with a version
  that accepts moto's synchronous response bodies;
- `skip_ddb_crc32_under_moto` disables DynamoDB's CRC32 response check, which awaits a
  synchronous body under moto;
- `isolate_cloudcontrol_cache` points `$CLOUDG_CACHE_DIR` at a temporary directory and resets
  the in-process Cloud Control type cache, so tests never read or write the user's cache.

A typical deep collector test:

```python
import asyncio

import boto3
from moto import mock_aws

from cloudg.inventory import AWSDeepInventoryCollector, RelationshipLinker


@mock_aws
def test_function_runs_as_role():
    iam = boto3.client("iam", region_name="us-east-1")
    role = iam.create_role(RoleName="r", AssumeRolePolicyDocument="{}")["Role"]
    ...  # create the function with that role
    collector = AWSDeepInventoryCollector(
        boto3.Session(region_name="us-east-1"),
        "us-east-1",
        "123456789012",
        tagging_sweep=False,
        services=["identity", "serverless"],
        cloud_control=False,
    )
    assets = asyncio.run(collector.collect())
    edges = RelationshipLinker(assets).link()
    ...  # assert on the ASSUMES_ROLE edge
```

Narrow `services` and disable `cloud_control` / `tagging_sweep` to keep tests fast and focused.
For services moto does not implement, patch `_client` with a stub that returns recorded
responses.

### 18.3 Azure and GCP

No live cloud is needed: Azure tests feed Resource Graph rows (dicts shaped like ARM resources)
into `build_assets()` or inject a `graph_client_factory`; GCP tests inject a fake
`AssetServiceClient` through the `client` option returning recorded `list_assets` /
`search_all_iam_policies` pages.

<!-- GCP parity -->
The API-backed sources get a `GCPRestClient(session=FakeSession(routes))` through the
`rest_client` option (`tests/gcp_fakes.py`): routes map a URL to a JSON body, an error response
or a list of pages. `tests/test_gcp_parity_extractors.py` asserts one linked edge per new
extractor; `tests/test_gcp_sources.py` covers every source, the coverage records, service
filtering and the REST client.
<!-- end GCP parity -->

<!-- Azure parity -->
The Azure depth tests share `tests/azure_fakes.py`:

- `TypedFakeGraph(tables)` answers Resource Graph queries by table and applies the `type =~`,
  `type in~` and `subscriptionId =~` clauses, as ARG does, so one table can hold rows for several
  queries. `fail={...}` makes tables raise.
- `FakeArm(routes, forbidden=...)` answers ARM REST, Microsoft Graph and data-plane calls by path,
  with 404 for unknown paths and 403 for paths ending in a `forbidden` suffix.
- `collect_linked(tables, arm_routes, dataplane=..., **options)` runs `AzureDeepInventoryCollector`
  against both and returns the linked `_Graph` and the coverage records.

`test_azure_parity_graph.py` covers the Resource Graph tables, coverage and filtering,
`test_azure_parity_rest.py` the REST children, `test_azure_parity_extractors.py` the row
extractors through `AzureAssetBuilder`, `test_azure_entra.py` Microsoft Graph,
`test_azure_kubernetes.py` in-cluster AKS and `test_azure_rest.py` the REST client.
<!-- end Azure parity -->

### 18.4 Capturing real shapes

[INVENTORY_CATALOG.md](INVENTORY_CATALOG.md) was produced by running the suite with a small
pytest plugin that wraps `CloudAsset.__init__` (recording type, provider, metadata keys and
value types, declared relations) and `RelationshipLinker._add` (recording the source type, edge
type, relationship and target type of each linked edge), plus an end-to-end map of a simulated
Organization. Rerun the same procedure after large collector changes to refresh the catalog.

### 18.5 Before opening a pull request

```bash
ruff format --check .
ruff check .
pytest -q
```

## 19. Public API and compatibility

Kept stable across 0.6.x (breaking them needs a minor version bump and a changelog entry):

- `cloudg.inventory` exports and their constructor signatures:
  `AWSDeepInventoryCollector(session, region="us-east-1", account_id=None, tagging_sweep=True, **options)`,
  `AzureDeepInventoryCollector(credential, subscription_id, graph_client_factory=None, **options)` (`use_resource_graph` is a keyword option),
  `GCPDeepInventoryCollector(project_id, credentials=None, **options)`,
  `InventoryMapper(config, tagging_sweep=None)`, `RelationshipLinker(assets, materialize_external=True)`,
  `DependencyGraph(assets, edges, include_hierarchy=False)`,
  `discover_organization(session, control_tower=True, home_region=None)`.
- `InventoryResult` fields, methods and the exported file formats
  ([reference](INVENTORY_REFERENCE.md#22-stability-and-compatibility)).
- Module paths that were split keep re-exporting the old names (for example
  `cloudg.inventory.mapper` re-exports `InventoryResult`, `cloudg.inventory.linker` re-exports
  `IdentifierIndex`, `cloudg.inventory.aws_deep` re-exports the task catalog), declared in each
  module's `__all__`.
- Options are validated: unknown keyword options raise `TypeError` rather than being ignored.

Internal (may change without notice): anything prefixed with `_`, the per-package module
layout under `aws_services/`, `azure_graph/` and `gcp_relations/`, and the exact metadata keys of
each asset type.
