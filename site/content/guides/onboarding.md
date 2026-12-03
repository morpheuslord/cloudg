---
title: Onboarding templates
description: Templates that create the read-only identities cloudg needs, with GitHub Actions OIDC trust: a CloudFormation template for AWS accounts and organizations, and az and gcloud scripts for Azure and GCP.
---

Ready-made templates for the identity cloudg runs as: a CloudFormation template for AWS that also deploys as a StackSet, and two shell scripts for Azure and GCP. Each one grants the read-only roles from the permissions table and nothing more, and can set up GitHub Actions OIDC so no long-lived key exists.
{ .lede }

**Templates** [`deploy/onboarding/`](https://github.com/morpheuslord/cloudg/tree/main/deploy/onboarding) &middot; **Permissions** [least-privilege table](authentication.md#least-privilege-permissions) &middot; **CI** [CI and automation](ci-automation.md)
{ .page-meta }

| Cloud | Template | Grants | GitHub trust |
|---|---|---|---|
| AWS | `deploy/onboarding/aws/cloudg-readonly-role.yaml` | `SecurityAudit`, `ViewOnlyAccess`; Organizations and Control Tower read for the hub role only | IAM OIDC provider and a `sub` condition |
| Azure | `deploy/onboarding/azure/cloudg-reader.sh` | `Reader` at a subscription or management group | federated credential on the app registration |
| GCP | `deploy/onboarding/gcp/cloudg-viewer.sh` | `roles/cloudasset.viewer` at a project, folder or organization | Workload Identity Federation pool, provider and `principalSet` binding |

Clone the repository (or download the one file you need) and run the commands below from its root. Everything is idempotent enough to run twice: the CloudFormation stacks update in place, and the scripts reuse what already exists.

## How the GitHub trust works

All three clouds use the same exchange. GitHub signs a short-lived token for the job, the cloud checks the signature and the claims you pinned, and returns credentials for the read-only identity. Nothing secret is stored in GitHub.

```mermaid
sequenceDiagram
  participant J as GitHub Actions job
  participant G as token.actions.githubusercontent.com
  participant C as Cloud STS
  participant R as Read-only identity
  J->>G: request OIDC token (id-token: write)
  G-->>J: JWT with sub = repo:acme/cloud-posture:ref:refs/heads/main
  J->>C: exchange the JWT
  C->>C: check issuer, audience and the pinned repo and ref
  C-->>J: short-lived credentials for R
  J->>R: cloudg run: describe, list, get
```
The token exchange behind configure-aws-credentials, azure/login and google-github-actions/auth
{ .diagram-caption }

What each cloud pins:

| Cloud | Audience | Repository and ref check |
|---|---|---|
| AWS | `sts.amazonaws.com` | `token.actions.githubusercontent.com:sub` like `repo:<org>/<repo>:<GitHubSubject>` in the role's trust policy |
| Azure | `api://AzureADTokenExchange` | the federated credential's `subject`, matched exactly |
| GCP | the provider's default | the provider's attribute condition on `assertion.repository` and `assertion.ref`, plus a binding for `attribute.repository/<org>/<repo>` |

Keep the subject narrow. `ref:refs/heads/main` or a deployment environment (`environment:cloud-audit`) is right for a posture workflow; a wildcard lets any branch, and any pull request from a branch, read your estate.

## AWS

The template creates one IAM role, `cloudg-readonly` by default, with the two managed policies attached. The parameters decide who may assume it, and at least one must be set:

| Parameter | Default | Use |
|---|---|---|
| `GitHubOrg`, `GitHubRepo` | empty | trust that repository's workflows |
| `GitHubSubject` | `ref:refs/heads/main` | the part of the `sub` claim after `repo:<org>/<repo>:` |
| `CreateGitHubOIDCProvider` | `false` | create the `token.actions.githubusercontent.com` provider; an account can only hold it once |
| `TrustedPrincipalArn` | empty | another principal, such as the hub role that runs `cloudg map --org` |
| `ExternalId` | empty | an `sts:ExternalId` that principal must send |
| `IncludeOrganizationRead` | `false` | the hub role only: `organizations:Describe*`, `organizations:List*`, `controltower:List*`, `controltower:Get*`, and `sts:AssumeRole` on `role/<MemberRoleName>` in any account |
| `RoleName` | `cloudg-readonly` | keep one name everywhere, since `--org-role` looks member roles up by name; empty lets CloudFormation choose |
| `MaxSessionDuration` | `3600` | up to 43200 for long organization runs from CI |

??? example "The template"

    ```yaml title="deploy/onboarding/aws/cloudg-readonly-role.yaml"
    --8<-- "deploy/onboarding/aws/cloudg-readonly-role.yaml"
    ```

The template passes `cfn-lint` and Checkov's CloudFormation checks. It has no account IDs in it (ARNs are built from `AWS::Partition` and `AWS::AccountId`), so the same file works in every account and as a StackSet.

### One account, from GitHub Actions

```bash
aws cloudformation deploy \
  --stack-name cloudg-readonly \
  --template-file deploy/onboarding/aws/cloudg-readonly-role.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides GitHubOrg=acme GitHubRepo=cloud-posture CreateGitHubOIDCProvider=true

aws cloudformation describe-stacks --stack-name cloudg-readonly \
  --query "Stacks[0].Outputs[?OutputKey=='RoleArn'].OutputValue" --output text
```

Leave `CreateGitHubOIDCProvider` at `false` when the account already has the GitHub provider; the stack then points at the existing one through its standard ARN. Put the role ARN into the workflow from [the GitHub Action](ci-automation.md#the-github-action) as `role-to-assume`.

### A third-party auditor

The auditor gives you the ARN they run from and you agree on an external ID:

```bash
aws cloudformation deploy \
  --stack-name cloudg-auditor \
  --template-file deploy/onboarding/aws/cloudg-readonly-role.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides RoleName=cloudg-auditor \
    TrustedPrincipalArn=arn:aws:iam::210987654321:role/ThirdPartyAudit \
    ExternalId=7f2c1a9e-audit-2026
```

They run `cloudg run -p aws --aws-role-arn <your role ARN> --aws-external-id 7f2c1a9e-audit-2026`, as in [role assumption and external IDs](authentication.md#role-assumption-and-external-ids).

### A whole organization with StackSets

`cloudg map --org` runs as one role in the management account and assumes a member role, by name, in every other account ([AWS Organizations](aws-organizations.md) explains the flow). That takes two deployments of the same template.

<div class="steps" markdown>

### Deploy the hub role in the management account

```bash
aws cloudformation deploy \
  --stack-name cloudg-hub \
  --template-file deploy/onboarding/aws/cloudg-readonly-role.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides RoleName=cloudg-hub IncludeOrganizationRead=true \
    GitHubOrg=acme GitHubRepo=cloud-posture CreateGitHubOIDCProvider=true
```

The hub gets `SecurityAudit` and `ViewOnlyAccess` too, because cloudg maps the management account with the hub's own credentials. Drop the GitHub parameters and set `TrustedPrincipalArn` instead if people run cloudg from their own SSO role.

Create it before the member StackSet. IAM refuses a trust policy that names a role that does not exist yet, so the StackSet would fail without it.

### Turn on trusted access for StackSets

Once per organization:

```bash
aws cloudformation activate-organizations-access
```

### Create the member stack set

```bash
aws cloudformation create-stack-set \
  --stack-set-name cloudg-readonly \
  --template-body file://deploy/onboarding/aws/cloudg-readonly-role.yaml \
  --parameters ParameterKey=TrustedPrincipalArn,ParameterValue=arn:aws:iam::111122223333:role/cloudg-hub \
  --capabilities CAPABILITY_NAMED_IAM \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --managed-execution Active=true
```

`111122223333` is the management account. With auto-deployment on, accounts that join the targeted OUs later get the role without anyone running anything.

### Deploy it to your OUs

IAM is global, so one region is enough. A second region would try to create the same role again and fail.

```bash
aws cloudformation create-stack-instances \
  --stack-set-name cloudg-readonly \
  --deployment-targets OrganizationalUnitIds=ou-abcd-11111111,ou-abcd-22222222 \
  --regions us-east-1 \
  --operation-preferences FailureTolerancePercentage=10,MaxConcurrentPercentage=25
```

Target the root ID (`r-...`) to cover every OU. Service-managed StackSets never deploy to the management account itself, which is why the hub is a stack of its own. From a delegated StackSets administrator account, add `--call-as DELEGATED_ADMIN` to the last two commands.

### Map the organization

```bash
cloudg -v map -p aws --org --org-role cloudg-readonly --regions all
```

</div>

Accounts where the stack instance failed show up in the run's coverage table as a failed `sts_assume_role`; `aws cloudformation list-stack-instances --stack-set-name cloudg-readonly` shows why.

## Azure

The script creates an app registration and service principal (`cloudg-reader`), assigns `Reader` at one subscription or one management group, and, when you name a GitHub repository, adds a federated credential for it. It needs the Azure CLI and a login that may create app registrations and assign roles at that scope (Owner or User Access Administrator there).

```bash
az login

# One subscription, GitHub Actions on main
SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000000 \
GITHUB_ORG=acme GITHUB_REPO=cloud-posture \
  bash deploy/onboarding/azure/cloudg-reader.sh
```

```bash
# Everything under a management group, for a deployment environment
SCOPE_KIND=management-group MANAGEMENT_GROUP_ID=mg-platform \
GITHUB_ORG=acme GITHUB_REPO=cloud-posture GITHUB_SUBJECT=environment:cloud-audit \
  bash deploy/onboarding/azure/cloudg-reader.sh
```

Reader at a management group reaches every subscription below it and also lets cloudg map the management group tree and Azure Policy, which needs Reader at the groups themselves. The script prints `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and, for a subscription, `AZURE_SUBSCRIPTION_ID`. They are identifiers, not secrets: store them as repository variables for `azure/login`, as in the [Azure and GCP workflow](ci-automation.md#azure-and-gcp).

Without a GitHub repository the service principal has no credential at all. For a runner that cannot use OIDC, add a certificate with `az ad app credential reset --id <client id> --create-cert` and pass it to cloudg with `--azure-cert-path`.

The Entra ID part of the map (users, groups, applications, directory roles) reads Microsoft Graph, which `Reader` does not cover. The cloudg docs do not list a Graph permission set, so the script grants none, and those listings are recorded as "Graph permission missing" while the rest of the map is complete.

## GCP

The script creates a service account in a host project, grants it `roles/cloudasset.viewer` on a project, folder or the organization, and, when you name a GitHub repository, creates a Workload Identity Federation pool and OIDC provider for it. It also enables the Cloud Asset, IAM, IAM Credentials and STS APIs in the host project; Cloud Asset calls made as the service account count against that project.

```bash
gcloud auth login

# One project, GitHub Actions on main
HOST_PROJECT=sec-tools TARGET_PROJECT=prod-app-123 \
GITHUB_ORG=acme GITHUB_REPO=cloud-posture \
  bash deploy/onboarding/gcp/cloudg-viewer.sh
```

```bash
# The whole organization, for people who impersonate the account
HOST_PROJECT=sec-tools SCOPE_KIND=organization ORGANIZATION_ID=123456789012 \
IMPERSONATOR=group:secops@example.com \
  bash deploy/onboarding/gcp/cloudg-viewer.sh
```

The provider's attribute condition admits only tokens from `GITHUB_ORG/GITHUB_REPO` and, by default, `refs/heads/main` (set `GITHUB_REF=` to allow any ref). The service account then grants `roles/iam.workloadIdentityUser` to that repository's `principalSet`, which is what lets `google-github-actions/auth` act as it. The script prints the `workload_identity_provider` and `service_account` values the action takes.

`IMPERSONATOR` grants `roles/iam.serviceAccountTokenCreator` on the service account, the one role [impersonation](authentication.md#gcp) needs. `cloudg map` has no impersonation flag, so put it in the config; with `organization_id` set, one Cloud Asset listing covers every project:

```yaml title="config.yaml"
providers: [gcp]
gcp:
  organization_id: "123456789012"
  impersonate_service_account: cloudg-reader@sec-tools.iam.gserviceaccount.com
```

```bash
cloudg -c config.yaml -v map -p gcp
```

## What the templates leave to you

- Scanner permissions. Prowler, ScoutSuite and Checkov document their own; the templates grant only what cloudg's collectors need. Add extra roles in the `ROLES` array of the Azure and GCP scripts, or as another managed policy on the AWS role, if you run a scanner that asks for them.
- Kubernetes. Mapping workloads inside EKS needs an EKS access entry with `AmazonEKSViewPolicy` for the role, and AKS needs Azure Kubernetes Service RBAC Reader or a `view` binding inside the cluster, plus the `listClusterUserCredential` action on the cluster resource, which `Reader` does not include (the built-in Azure Kubernetes Service Cluster User Role has it). None of this is in the templates.
- Microsoft Graph permissions for the Entra ID listings, as above.
- Anything that writes. None of the templates grant it, and cloudg never needs it.

## Check the result

Run a map with `-v` from where cloudg will run. The first lines name the identity each provider resolved, and the coverage table at the end shows what that identity could not read:

```bash
cloudg -v map -p aws --regions us-east-1
cloudg -v map -p azure --subscription-id 00000000-0000-0000-0000-000000000000
cloudg -v map -p gcp --project-id prod-app-123
```

A service that shows `FAILED` with `AccessDenied`, `AuthorizationFailed` or `PERMISSION_DENIED` is a permission the identity does not have. Behind a proxy, check the network path first with the commands on [corporate networks](corporate-networks.md#quick-connectivity-checks).

<div class="grid cards link-cards" markdown>

-   [**Authentication**](authentication.md)

    Every way cloudg finds credentials, in order.

-   [**CI and automation**](ci-automation.md)

    The GitHub Action and the workflows that use these identities.

-   [**AWS Organizations**](aws-organizations.md)

    Mapping every account from the management account.

-   [**Data handling**](data-handling.md)

    What the identity can read ends up in the reports.

</div>
