# Opt-in analyses: identity edges, attack paths, port exposure

By default, cloudg walks network hops from the internet and reports what is exposed. Version 1.0.0 adds four analyses on top of the same inventory. All of them are opt-in and off by default. With nothing turned on, every command, output file, finding and exit status is exactly what it was before.

- **Identity edges** answer "who can become whom, and who can control what". They cover AWS IAM (policy evaluation and a catalogue of privilege-escalation primitives, plus trust policies), Azure RBAC and Entra ID, and GCP IAM (with project, folder and organization inheritance).
- **Attack paths** rank the most likely routes from internet entry points and principals to crown jewels, across network hops and identity edges together. They also name the choke points that many routes share.
- **Port exposure** says which protocols and ports the internet can carry to each node, by intersecting the rules along the path.
- **Snapshot diff** (`cloudg diff`) compares two runs and reports new or closed exposure.

## Turning them on

There are three ways, and they all write the same files:

1. On a saved output directory, run `cloudg paths`. It always derives identity edges and ranks attack paths; `--ports` adds the port walk.
2. In `config.yaml`, set switches in the `analysis` section. With any switch on, `cloudg run` and `cloudg map` write the analysis files into their output directory after everything else.

   ```yaml
   analysis:
     identity_paths: false    # identity-graph.json and the CLOUDG-IAM-* findings
     attack_paths: false      # attack-paths.json and the CLOUDG-PATH-* findings
     port_reachability: false # the port section of attack-paths.json and CLOUDG-NET-001
     known_accounts_file: null  # known vendor AWS accounts, kept out of CLOUDG-IAM-005
     max_hops: 8              # longest attack path, in moves (at most 16)
     top_k: 10                # most likely paths kept besides the best path per target (at most 50)
   ```

3. On the command line of `cloudg run` and `cloudg map`, use `--identity-paths`, `--attack-paths` and `--port-reachability`, or their `--no-` forms. A flag overrides the config; when a flag is not given, the config decides.

These analyses never change `findings.json`, `raw-findings.json`, the reports or any other existing file; their findings go to `paths-findings.json` only. If the analysis step of `cloudg run` or `cloudg map` fails, cloudg shows an error panel and logs it. The command's own outputs and exit status stay as they are.

Attack paths always run over the identity layer, which is derived for them even when `identity_paths` is off. The `identity_paths` switch only decides whether `identity-graph.json` and the `CLOUDG-IAM-*` findings are written.

Two collection options give the analyses more data. Both are off by default:

- `aws.iam_policy_documents: true` makes `cloudg map` keep every IAM principal's inline policy documents, attached policy ARNs and permissions boundary, and every version of each customer-managed policy.
  - Without it, the AWS identity layer still finds administrators (from attached AWS-managed policies and the collector's admin flags), group membership, trust-based role assumption and workload roles.
  - With it, every policy is evaluated and the escalation primitives can match.
- `aws.extended_network_edges: true` adds IPv6, security-group-reference and prefix-list rule edges, NACL allow entries and route state. The exposure walk, the port walk and the attack paths then see them. It is a separate switch because it also adds exposure findings to the existing outputs; for example, an opening that exists only over IPv6 is missed today.

Azure needs no option. Map the tenant with Entra: `cloudg map` with the Microsoft Graph read permissions `Directory.Read.All`, `Application.Read.All`, `RoleManagement.Read.Directory` and `RoleEligibilitySchedule.Read.Directory`. GCP works best when mapped at organization scope, so that folders, the organization and every project's IAM policy are read.

## cloudg paths

```
cloudg paths [-i INPUT] [-o DIR] [-p aws|azure|gcp ...] [-k N] [--max-hops N]
             [--target-type TYPE ...] [--crown-jewel ID_OR_ARN ...] [--ports]
             [--known-accounts FILE] [--time-budget SECONDS] [--json] [--fail-on SEVERITY]
```

| Option | Default | Meaning |
|---|---|---|
| `-i, --input` | `./reports` | Output directory of `cloudg run` or `cloudg map`, or one of its files: `findings.json`, `inventory-map.json`, `inventory-<provider>.json`. A directory is read from `findings.json` when it holds assets, else from `inventory-map.json`, else from the `inventory-<provider>.json` files of `cloudg collect`, merged. |
| `-o, --output-dir` | the input directory | Where the three files go. |
| `-p, --provider` | every provider with assets | Derive identity edges for this provider only. Repeatable. Attack paths still run over the whole inventory graph. |
| `-k, --top` | 10 | Most likely paths kept besides the best path per target (0 to 50). |
| `--max-hops` | 8 | Longest attack path, in moves (1 to 16). |
| `--target-type` | none | Also treat assets of this type (`S3_BUCKET`, `SERVICE_PRINCIPAL` ...) as crown jewels. Repeatable. |
| `--crown-jewel` | none | Also treat this asset, by id or ARN, as a crown jewel. Repeatable. |
| `--ports` | off | Add the port-aware exposure walk and `CLOUDG-NET-001`. |
| `--known-accounts` | none | Known vendor AWS accounts, kept out of `CLOUDG-IAM-005`. The file uses the fwd:cloudsec `known_aws_accounts` YAML format (https://github.com/fwdcloudsec/known_aws_accounts): a list of `{name, accounts, enabled?}`. cloudg ships no list. |
| `--time-budget` | 30 | Seconds the path search may take. When it runs out, the result is marked `truncated`. |
| `--json` | off | Print a summary, the ranked paths and every new finding as JSON on stdout. The console output moves to stderr. |
| `--fail-on` | `never` | Exit 1 when an attack path finding (`CLOUDG-PATH-*`) is at or above this severity: `critical`, `high`, `medium`, `low`, `info` or `never`. Identity and port findings do not count. |

Exit status:
- 0 on success.
- 1 with `--fail-on`, when a path finding is at or above the threshold.
- 2 when the input or `--known-accounts` can't be read, or on a usage error.
- 3 when one provider's analysis failed. The message names the provider.

Crown jewels by default (before `--target-type` and `--crown-jewel` add more):
- tier zero nodes from the identity layer
- principals flagged as admin
- nodes tagged `cloudg:crown-jewel` with an empty value, `true`, `1` or `yes`
- secret stores (KMS keys, secrets, key vaults)
- the sensitive data stores of the exposure analysis

Paths start from every internet entry point and from every principal that is not tier zero.

```bash
cloudg run -p aws -o reports
cloudg paths -i reports
cloudg paths -i reports/inventory-map.json --ports -k 20
cloudg paths -i reports --crown-jewel arn:aws:s3:::payroll --fail-on high
```

## cloudg diff

```
cloudg diff OLD NEW [--json] [-o FILE] [--fail-on-new-exposure] [--min-severity LEVEL]
```

It compares two output directories, or two of their files, and lists:
- added, removed and changed assets and edges
- rules that open more ports
- assets that became, or stopped being, reachable from the internet, with the edges that caused it
- new or resolved findings

Assets are matched by ARN, or by a key built from provider, account, region, type and name, never by the random ids a collection assigns. `-o` writes Markdown when the file name ends in `.md`, and JSON otherwise.

Exit status: 0; with `--fail-on-new-exposure`, 1 when something regressed at `--min-severity` or above; 2 when an input can't be read.

## Output files

Each file is a JSON object whose first key is `"schema_version": "1.0"`, with every other key sorted. Two runs over the same inventory write byte-for-byte the same `identity-graph.json` and `attack-paths.json`. `paths-findings.json` differs only in the `detected_at` time of each finding.

### identity-graph.json

The top-level keys are `providers`, `nodes` (`id`, `arn`, `name`, `asset_type`, `provider`, `account_id`, `tier_zero`, `tier_zero_reasons`), `tier_zero` (node ids) and `edges`. Each edge has `source`, `target`, `kind`, `provider`, `primitive_id`, `confidence`, `pim_eligible`, `possibly_denied`, `description`, `evidence` and `source_url`.

Node ids are the inventory's asset ids, so they join with `inventory-map.json` and `findings.json`. Principals and scopes that are not assets get stable string ids:
- AWS: `aws-account:<id>`, `aws-account-admin:<id>`, `aws-any-principal`, `oidc:<issuer>`, `saml:<provider>`, `aws-service:<name>`
- Azure: `azure-scope:<scope>`, `entra:tenant/<id>`
- GCP: `gcp-scope:<kind>/<id>`, `gcp-public:allUsers`

Edge kinds read as "source can &lt;verb&gt; target": `MEMBER_OF`, `CAN_ASSUME`, `CAN_IMPERSONATE`, `CAN_CREATE_KEY`, `CAN_PASS_ROLE`, `CAN_DEPLOY_AS`, `CAN_CONTROL_WORKLOAD`, `RUNS_AS`, `CAN_ADD_CREDENTIAL`, `CAN_ADD_MEMBER`, `CAN_GRANT_ROLE`, `CAN_MODIFY_POLICY`, `CAN_RESET_PASSWORD`, `CAN_READ_SECRETS`, `CAN_ELEVATE`, `CAN_FEDERATE`, `ADMIN_TO`, `TRUSTS`. They are kept separate from the inventory's `EdgeType` so that the MCP catalog and the ontology stay unchanged.

`confidence` is `definite` when nothing could block the permission, and `conditional` when it holds only under conditions cloudg can't check offline. `pim_eligible` marks Azure PIM and GCP PAM grants that must be activated first. `possibly_denied` marks grants that a deny assignment or deny policy may block.

### attack-paths.json

| Key | Content |
|---|---|
| `parameters` | The settings used: `k`, `max_hops`, `time_budget_s`, `providers`, `crown_jewels`, `target_types`, `identity`, `attack_paths`, `ports`. |
| `paths` | Ranked paths, best first. Each has a stable `id` (UUID5), `source`, `target` and `target_class` (`tier_zero`, `admin`, `crown_jewel`, `secret_store`, `data_store` or `selected_type`). It also has `nodes`, `edges` (each with `label`, `layer`, `likelihood`, `primitive_id`, `confidence`, `reversed`), `hops`, `likelihood`, `impact`, `score` (0 to 10) and `explanation`. |
| `choke_points` | Nodes and edges shared by the most paths, with `path_count`, `share` (percent) and `path_ids`. |
| `tier_zero_exposure` | `principals`, `exposed`, `exposed_count`, `share` (percent) and `targets`. |
| `sources`, `targets` | The node ids searched from, and the crown jewels with their class. |
| `search` | `pruned_nodes`, `pruned_edges`, `sources`, `targets` and `truncated`. |
| `note` | A reminder that likelihoods rank paths and are not calibrated probabilities. |
| `port_reachability` | Only with ports on. `nodes` lists one entry per node the internet reaches, with `asset_key`, `asset_type`, `id`, `name`, `ports` (merged ranges per protocol, for example `{"tcp": ["22"]}`) and `summary` (`tcp:22;udp:53`). |

### paths-findings.json

The keys are `counts` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) and `findings`. Each finding has the same fields as in `findings.json`:
- `source_finding_id` holds the rule id.
- `source_tool` is `cloudg-identity`, `cloudg-paths` or `cloudg-reachability-ports`.
- `id` is a UUID5 of the rule and a stable key (an ARN or resource path), so it stays the same across collections and `cloudg diff` can match it.

Findings are sorted by rule, then resource, then id.

## Rules

| Rule | Provider | Severity | Finding |
|---|---|---|---|
| CLOUDG-NET-001 | all | high; critical for data stores | A sensitive port reaches a workload through the rules on its path. |
| CLOUDG-IAM-001 | AWS | critical | Role assumable by any AWS principal, with no condition. |
| CLOUDG-IAM-002 | AWS | high | Role assumable by any AWS principal; the conditions don't restrict the caller. |
| CLOUDG-IAM-003 | AWS | low | Role trusts a whole external account. |
| CLOUDG-IAM-004 | AWS | medium | Cross-account trust without ExternalId or an organisation guard. |
| CLOUDG-IAM-005 | AWS | medium | Trusted account is outside the organisation and not a known vendor. |
| CLOUDG-IAM-006 | AWS | critical or high | OIDC trust without a condition on an identifying claim. |
| CLOUDG-IAM-007 | AWS | high | OIDC trust with a wildcard subject. |
| CLOUDG-IAM-008 | AWS | medium | OIDC trust without an `aud` condition. |
| CLOUDG-IAM-009 | AWS | medium | SAML trust without `SAML:aud`. |
| CLOUDG-IAM-010 | AWS | medium | EKS Pod Identity trust without namespace or service-account conditions. |
| CLOUDG-IAM-011 | AWS | low | Policy names a deleted principal. |
| CLOUDG-IAM-012 | AWS | high | Allow statement with NotPrincipal. |
| CLOUDG-IAM-020 | AWS | high | Public resource policy. |
| CLOUDG-IAM-021 | AWS | medium | Resource policy open to any principal; the conditions don't restrict the caller. |
| CLOUDG-IAM-022 | AWS | medium | Service principal grant without source scoping. |
| CLOUDG-IAM-101 | AWS | critical; high if conditional | A principal can escalate to account administrator. |
| CLOUDG-IAM-102 | AWS | critical; high if conditional | A principal can pass an administrator role to a new workload. |
| CLOUDG-IAM-103 | AWS | critical; high if conditional | A principal can take over a workload that runs as administrator. |
| CLOUDG-IAM-201 | GCP | medium; high at folder or org | Service account impersonation, keys or actAs granted at project, folder or org level. |
| CLOUDG-IAM-202 | GCP | high or medium | Workload identity provider on a shared issuer without an attribute condition. |
| CLOUDG-IAM-203 | GCP | high or medium | Default service account with Editor on workloads. |
| CLOUDG-IAM-204 | GCP | high; critical if tier zero | User-managed key on a privileged service account. |
| CLOUDG-IAM-205 | GCP | critical | Public members can impersonate or act as service accounts. |
| CLOUDG-IAM-206 | GCP | high | Principal is one hop from an owner-level service account. |
| CLOUDG-IAM-207 | GCP | medium | GKE workload identity shared across clusters. |
| CLOUDG-IAM-301 | Azure | high; critical if tier zero | Privileged service principal has owners. |
| CLOUDG-IAM-302 | Azure | high; critical if tier zero | A non-admin can add credentials to a privileged service principal. |
| CLOUDG-IAM-303 | Azure | high | External app holds privileged permissions. |
| CLOUDG-IAM-304 | Azure | high or medium | Privileged identity trusts a broad federated credential. |
| CLOUDG-IAM-305 | Azure | high; critical if tier zero | Admin managed identity on a workload a non-admin controls. |
| CLOUDG-IAM-306 | Azure | medium | Access-policy Key Vault writable by non-admins. |
| CLOUDG-IAM-307 | Azure | info | PIM-eligible holders of tier zero roles. |
| CLOUDG-PATH-001 | all | from the path score | Internet entry point to crown jewel. |
| CLOUDG-PATH-002 | all | from the path score | Principal to tier zero or admin. |

`CLOUDG-PATH-*` findings are produced one per source class and target, from the best path. Severity follows the path score: critical at 9 or more, high at 7 or more, medium at 4 or more, low below that. Remediation advice for each rule is in its provider module (`cloudg/identity/aws_trust.py`, `aws_privesc.py`, `azure.py`, `gcp.py`, `cloudg/graph/port_reachability.py`, `cloudg/graph/attack_paths.py`). The escalation primitives are data, with a source for each row, in `cloudg/identity/data/*.yaml`.

## Python API

```python
from cloudg.graph.builder import GraphBuilder
from cloudg.identity import engine

graph = GraphBuilder(max_nodes_warn=0).build(assets, edges)
identity = engine.build_identity_graph(assets, edges)
iam = engine.identity_findings(identity, assets)
paths = engine.run_attack_paths(graph, identity, options=engine.AttackPathOptions(k=20))
ports = engine.run_port_reachability(graph)
```

`IdentityOptions(known_accounts, scp_levels, mode)` passes known vendor accounts, AWS SCP documents and the AWS evaluator mode to the derivers. `cloudg.cli_paths` holds the file layer that the commands share: `load_inventory`, `AnalysisPlan`, `analyse`, `write_outputs`, `plan_from_config` and `write_configured_analysis`.

## Limits

- **Offline evaluation.** Conditions on source IP, MFA, time or tags, Azure ABAC conditions and GCP IAM conditions can't be checked without the request, so such grants give `conditional` edges. Deny assignments and GCP deny policies mark edges `possibly_denied` rather than removing them.
- **What was collected.**
  - Without `aws.iam_policy_documents`, AWS policies are not evaluated.
  - SCPs apply only when they are passed in.
  - Resource policies count only where the collector kept the document.
  - GCP domain-wide delegation is not collected.
- **Likelihoods are a ranking heuristic,** not probabilities. Multiplying them assumes the steps are independent.
- **The search is bounded:** `k` is at most 50, hops at most 16, and the time budget defaults to 30 s, after which the result is marked `truncated`. The best path to every target is still found.
- **The port walk** intersects ingress security group and NACL rules along the path, and can only narrow what the default walk reports. Stateful replies, NACL rule order and deny rules, and NSG and firewall priority are not modelled by it.
- **Microsoft first-party service principals** are left out of `CAN_ADD_CREDENTIAL`, since adding credentials to them has been blocked since July 2024.

## Sources

- AWS policy evaluation: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
- AWS privilege escalation: https://github.com/DataDog/pathfinding.cloud, https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/, https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/, https://github.com/nccgroup/PMapper
- Known vendor accounts: https://github.com/fwdcloudsec/known_aws_accounts
- Entra roles: https://learn.microsoft.com/azure/active-directory/roles/permissions-reference
- BloodHound edges and tier zero: https://bloodhound.specterops.io/resources/edges/traversable-edges.md, https://bloodhound.specterops.io/analyze-data/findings/attack-paths.md, https://bloodhound.specterops.io/get-started/security-boundaries/tier-zero-members.md
- GCP: https://docs.cloud.google.com/iam/docs/service-account-permissions, https://docs.cloud.google.com/iam/docs/service-accounts-actas, https://docs.cloud.google.com/iam/docs/deny-overview, https://docs.cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation
- MulVAL: https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou_html/index.html
- Network rules: https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html, https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html
- Batfish differential questions: https://batfish.readthedocs.io/en/latest/notebooks/differentialQuestions.html
