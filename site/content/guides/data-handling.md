---
title: Data handling
description: What cloudg reads, what it sends where, which files it writes and how sensitive each one is. Written for the security questionnaire that comes before a new tool is approved.
---

What cloudg reads, what it sends where, which files it writes and how sensitive each one is. This page is written for the vendor security questionnaire, and every answer on it was checked against the code.
{ .lede }

**Applies to** cloudg 0.8.0 and later, the PyPI package and `ghcr.io/morpheuslord/cloudg:0.8.0` &middot; **Related** [SECURITY.md](https://github.com/morpheuslord/cloudg/blob/main/SECURITY.md)
{ .page-meta }

cloudg is a command-line tool and a Python library that runs on infrastructure you control: a laptop, a CI runner, a container. There is no cloudg service, no account to create and no backend. Nothing it collects goes to the cloudg project or to anyone else unless you send it there.

## What leaves the machine

cloudg itself talks only to the cloud provider APIs you point it at. A search of the source for HTTP clients finds the cloud SDKs (boto3 and aioboto3, azure-identity and the azure-mgmt packages, google-auth and google-cloud-asset) and three places that use Python's `urllib` directly:

- `cloudg/inventory/azure_graph/rest.py`, the Azure REST client. It calls `management.azure.com`, `graph.microsoft.com` and Azure data-plane hosts, and refuses to follow a link to any other host.
- `cloudg/collectors/azure.py`, which lists subscriptions on `management.azure.com` when `azure-mgmt-resource` is missing.
- `cloudg/inventory/kubernetes.py`, which reads the Kubernetes API of EKS, AKS and GKE clusters when `inventory.kubernetes` is on.

There is no telemetry, no usage reporting, no crash reporting and no update check in cloudg. It does not contact PyPI, GitHub or any cloudg domain at run time. (`https://cloudg.io/...` appears in the code, but only as an RDF namespace in the ontology export; nothing is fetched from it.)

The scanners are separate programs with their own habits. cloudg starts them, but it does not control their network use:

| Scanner | Outbound calls besides the cloud APIs | How to turn them off |
|---|---|---|
| Trivy | Downloads its vulnerability DB (`mirror.gcr.io/aquasec/trivy-db`, falling back to `ghcr.io/aquasecurity/trivy-db`), the Java DB, and the misconfiguration checks bundle. Trivy 0.77 also has an announcements and version check, and sends anonymous usage data to Aqua unless told not to | `--skip-db-update`, `--skip-java-db-update` and `--skip-check-update` once the cache is filled; `--offline-scan`; `--skip-version-check`; `--disable-telemetry`. Or mirror the databases internally with `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` and `TRIVY_CHECKS_BUNDLE_REPOSITORY` |
| Checkov | Without an API key: one GET to `api0.prismacloud.io` for policy metadata (no code or results are sent) and a version check against `pypi.org` | `BC_SKIP_MAPPING=TRUE` (or `--skip-download`) and `CKV_SKIP_PACKAGE_UPDATE_CHECK=true` |
| Prowler | `ip-ranges.amazonaws.com/ip-ranges.json` for a few AWS checks (EC2 security groups, Route 53 dangling IPs); a GitHub API call only for `prowler --version` | nothing to set for normal runs |

Pass scanner flags through `config.yaml`, for example:

```yaml title="config.yaml"
scanners:
  trivy_extra_args: ["--skip-db-update", "--skip-java-db-update", "--skip-check-update",
                     "--skip-version-check", "--disable-telemetry"]
  checkov_extra_args: ["--skip-download"]
```

Set `CKV_SKIP_PACKAGE_UPDATE_CHECK=true` in the environment, since Checkov reads it before parsing arguments. Trivy refuses `--skip-db-update` on the very first run, when no DB is cached yet (`The first run cannot skip downloading DB`), so fill the cache once from a machine with access, or point `TRIVY_DB_REPOSITORY` at an internal mirror. In the container, Trivy's cache is `/home/cloudg/.cache/trivy`; mount a volume there to keep it between runs. ScoutSuite is not bundled in the image and was not reviewed for this page.

`report.html` is self-contained by default: the data, Chart.js and D3 are embedded, so opening it makes no requests. With `report.inline_js: false` the browser loads the two libraries from `cdn.jsdelivr.net` when the report is opened. The standalone graph viewer in the repository, `docs/viewer.html`, loads D3 from `cdnjs.cloudflare.com` and fonts from `fonts.googleapis.com`.

For proxies and private CAs, see [corporate networks](corporate-networks.md).

## What cloudg does in your cloud

It reads. Collection uses describe, list and get calls; the Azure REST client issues GET, plus POST only for list-style actions that the Azure API defines as POST. The documented setup is read-only roles (`SecurityAudit` and `ViewOnlyAccess` on AWS, `Reader` on Azure, `roles/cloudasset.viewer` on GCP), listed with their scope in [least-privilege permissions](authentication.md#least-privilege-permissions). The [onboarding templates](onboarding.md) grant exactly those.

Two things are worth knowing when you review the permissions:

- Read-only does not mean harmless to disclose. `SecurityAudit` can read IAM policies, bucket policies and resource configuration, which is the point of the tool, and it all ends up in the output files.
- For AKS clusters with Microsoft Entra integration, the Azure inventory calls `listClusterUserCredential`, a read-only POST action, and parses only the API server URL and CA certificate out of the kubeconfig it returns. For Entra-integrated clusters that kubeconfig holds no secret. Clusters with local accounts only are skipped, because their kubeconfig would.

Secret values are removed during collection: parameter values, environment variable values, passwords, VPN pre-shared keys, connection strings, user data and Cloud Control properties that match the secret pattern (`password`, `secret`, `token`, `privatekey`, `credential`, `apikey`, `connectionstring`, `userdata` and similar) are dropped or replaced with `<redacted>`. The full rule is in the [inventory reference](../reference/inventory/stability-and-compatibility.md). Environment variable names are kept, because they show which resource a function talks to.

## Credentials

cloudg takes credentials from the places [authentication](authentication.md) lists: CLI flags, `config.yaml`, environment variables, AWS profiles and SSO caches, Azure CLI logins, Application Default Credentials, instance and workload identities, and OIDC token files. All of it is resolved in `cloudg/credentials.py`, and that module only reads: the one file it opens itself is the web identity token file.

cloudg does not write credentials anywhere. It has no credential cache and does not put keys in reports, logs or exported files. When Prowler or ScoutSuite need a role session, cloudg assumes the role and hands the temporary keys to the child process in its environment, not through a file. The logs name the identity in use (for example `AWS auth: assuming role arn:aws:iam::...`, or an Azure client ID) but never a secret.

Two places where secrets can end up on disk are under your control, not cloudg's: a `config.yaml` with `secret_access_key` or `client_secret` filled in, and shell history. Prefer environment variables or federation, and keep such a `config.yaml` out of version control.

## Files cloudg writes

Everything goes to the output directory (`-o`, default `./reports`) unless noted. The [output files reference](../reference/output-files.md) lists which command writes which file; this table rates them.

| File | Written by | What it reveals | Sensitivity |
|---|---|---|---|
| `inventory-map.json`, `inventory-map.graphml`, `inventory-graph.json` | `cloudg map` | Every collected resource with its identifiers, network placement, tags, IAM and resource policies, trust relationships and the edges between them | High |
| `inventory-dependencies.json`, `inventory-organization.json` | `cloudg map` | Blast radius, cross-account trust, the AWS Organization and OU tree, SCPs | High |
| `inventory-<provider>.json` | `cloudg collect` | Raw collector output | High |
| `findings.json`, `raw-findings.json`, `asset-map.json`, `compliance-map.json` | `run`, `scan`, `ingest`, `report`, `map --findings` | Assets plus every finding: what is misconfigured or exposed, and where. A ready-made attack list | High |
| `findings.csv` | `report.formats` with `csv` (new in this release) | The findings as one row each | High |
| `report.html`, `topology.svg` | render phase | The findings and the topology, in a page anyone can open | High |
| `cloudg.sarif` | `cloudg gate --sarif` | Findings, for code scanning | High |
| `topology.graphml`, `topology-cytoscape.json` | graph phase | The asset graph | High |
| `ontology.ttl`, `ontology.jsonld` (and `.rdf`, `.nt`) | ontology phase | Assets, relations and findings as RDF | High |
| `rag_chunks.jsonl`, `rag_metadata_index.json` | RAG export | A prose description of every asset, relationship and finding, written for an LLM to retrieve. Treat any vector store you load it into as holding the same data | High |
| `terraform/*.tf.json`, `terraform/import_commands.sh` | `--terraform` | Terraform that recreates the collected resources: the whole estate as code, with every resource ID | High |
| `prowler/<provider>/`, `scoutsuite/<provider>/` | the scanners | Each scanner's own full report | High |
| log file (`--log-file` or `log_file`) | any command | Account IDs, role ARNs, client IDs, resource IDs in errors, coverage | Medium |
| MCP audit log (`--audit-log`) | `cloudg mcp serve` | Who called which tool, argument names, HMAC hashes of argument values | Medium |
| MCP pseudonym vault (`vault.path`) | `cloudg mcp serve` with a pseudonymising policy | The mapping from pseudonyms back to real identifiers, encrypted by default | High if decrypted |
| `~/.cache/cloudg/cloudcontrol-types.json` | AWS Cloud Control sweep | The list of resource type names your account can enumerate | Low |

The scanners keep their own caches as well: Trivy's under `~/.cache/trivy`, which after an image scan includes the package inventory of that image.

Output files carry a `schema_version` field from this release on, and `--log-format json` writes the log as JSON lines; neither changes what is in them.

### Permissions and encryption

Files are written unencrypted. cloudg does not set their permissions, so they get whatever the process umask allows: with the common umask of `022`, files are `0644` and directories `0755`, readable by every user on the host. The image runs as `cloudg` with umask `022`. Three files are the exception: the MCP audit log and the pseudonym vault are created with mode `0600` (the vault's directory with `0700`), and `import_commands.sh` is made executable (`0755`).

Retention is entirely up to you. cloudg never deletes old output; it overwrites files with the same name in the same directory and leaves everything else.

### Recommendations

- Write reports to a directory only the scanning user can read. `umask 077` before the run, or `chmod 700 reports` up front, covers every file cloudg creates in it.
- Keep that directory on encrypted storage: an encrypted volume on the host, an encrypted bucket with restricted access if you archive reports.
- Never commit reports. Add the output directory to `.gitignore` in any repository where cloudg runs.
- In CI, keep artifacts short-lived and private. The cloudg GitHub Action's `retention-days` input defaults to 14; GitLab's `artifacts:expire_in` does the same job. Anyone with read access to the repository can download Actions artifacts, so a public repository is the wrong place for a posture run.
- Skip what you do not need. `--no-rag-export` and `--no-ontology` on `cloudg run`, and no `--terraform` unless you want it, reduce the number of high-sensitivity files.
- Treat the MCP server like the reports: it serves the same data to whatever agent connects. Pick a privacy profile (below) before connecting an agent you do not run yourself.

## The MCP server

`cloudg mcp serve` exposes a dataset and, optionally, live tools to an MCP client. Its policy layer can redact, pseudonymise or deny fields before they reach the client, through built-in profiles. That is covered in its own reference, and this page does not repeat it: see [built-in profiles](../mcp/privacy/built-in-profiles.md) and the [privacy threat model](../mcp/privacy/threat-model-and-goals.md). The server writes no files unless you ask for an audit log, a vault or an export.

## Questionnaire quick answers

| Question | Answer |
|---|---|
| Is it SaaS? Where is data processed? | No. It runs on your machine, runner or container. Nothing is processed elsewhere |
| Does it send telemetry or usage data? | cloudg: no. Trivy sends anonymous usage data unless run with `--disable-telemetry`. Checkov and Prowler do not send usage data, but make the calls listed above |
| Does it call home or check for updates? | cloudg: no. Checkov checks PyPI for a newer version unless `CKV_SKIP_PACKAGE_UPDATE_CHECK=true`; Trivy shows version notices unless `--skip-version-check` |
| Can it run with no internet access? | Collection needs the cloud APIs, which can be private endpoints. Scanners can run offline with a cached or mirrored Trivy DB and Checkov's downloads turned off |
| Does it modify cloud resources? | No. It makes read calls only and is documented for read-only roles |
| What permissions does it need? | `SecurityAudit` and `ViewOnlyAccess` (AWS), `Reader` (Azure), `roles/cloudasset.viewer` (GCP). See [least-privilege permissions](authentication.md#least-privilege-permissions) |
| Does it store credentials? | No. It reads them from the standard places at run time and keeps them in memory only |
| Does it support short-lived credentials? | Yes: OIDC web identity, Azure workload identity federation, GCP Workload Identity Federation and impersonation, instance identities |
| What does it store, and where? | Report files in the output directory you choose, listed above. No database |
| Are stored files encrypted? | No. Use encrypted storage and restrictive permissions |
| Does output contain secrets? | Secret values are dropped at collection. Output does contain full configuration, policies and findings, so treat it as confidential |
| Does output contain personal data? | It can: IAM user names on AWS, Entra ID display names and user principal names on Azure, `user:` and `group:` email addresses in GCP IAM policies, and whatever people put in resource names and tags |
| Retention and deletion? | Up to you. cloudg deletes nothing |
| Logging? | To stderr, and to a file with `--log-file`. Logs name identities and resources, never secrets |
| Where does the code come from? | Open source on GitHub; PyPI releases use trusted publishing with attestations. See [SECURITY.md](https://github.com/morpheuslord/cloudg/blob/main/SECURITY.md) |
