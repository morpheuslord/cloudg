# AWS: cloudg-readonly-role.yaml

A CloudFormation template for the IAM role cloudg runs as. It attaches the two AWS managed policies the cloudg docs ask for, `SecurityAudit` and `ViewOnlyAccess`, and nothing that can write.

The parameters decide who may assume it.

| Parameter | Default | Effect |
|---|---|---|
| `GitHubOrg`, `GitHubRepo` | empty | Trust GitHub Actions OIDC tokens from this repository (audience `sts.amazonaws.com`) |
| `GitHubSubject` | `ref:refs/heads/main` | The rest of the `sub` claim after `repo:<org>/<repo>:`. Use `environment:<name>` to tie it to a deployment environment |
| `CreateGitHubOIDCProvider` | `false` | Create the `token.actions.githubusercontent.com` provider. An account holds it once, so leave it off where it exists |
| `TrustedPrincipalArn` | empty | Another principal allowed to assume the role, such as the hub role that runs `cloudg map --org` |
| `ExternalId` | empty | Required `sts:ExternalId` for that principal (third-party auditors) |
| `IncludeOrganizationRead` | `false` | Adds `organizations:Describe*`, `organizations:List*`, `controltower:List*`, `controltower:Get*` and `sts:AssumeRole` on `role/<MemberRoleName>` in any account. Only for the hub role in the management account |
| `RoleName` | `cloudg-readonly` | Keep one name across the organization: `--org-role` finds member roles by name. Empty lets CloudFormation pick one |
| `MaxSessionDuration` | `3600` | Up to 43200 for long organization-wide runs |

Set the GitHub pair, `TrustedPrincipalArn`, or both. A role nobody can assume is refused by the template's `Rules` section.

## One account, from GitHub Actions

```bash
aws cloudformation deploy \
  --stack-name cloudg-readonly \
  --template-file deploy/onboarding/aws/cloudg-readonly-role.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides GitHubOrg=acme GitHubRepo=cloud-posture CreateGitHubOIDCProvider=true
```

## A whole organization

Two deployments. First the hub role, as a plain stack in the management account; service-managed StackSets never deploy there. Then the member role everywhere else, with a StackSet. Order matters, since IAM rejects a trust policy that names a role it cannot find.

```bash
# 1. Hub role in the management account
aws cloudformation deploy \
  --stack-name cloudg-hub \
  --template-file deploy/onboarding/aws/cloudg-readonly-role.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides RoleName=cloudg-hub IncludeOrganizationRead=true \
    GitHubOrg=acme GitHubRepo=cloud-posture CreateGitHubOIDCProvider=true

# 2. Trusted access for StackSets, once per organization
aws cloudformation activate-organizations-access

# 3. Member role in every account of the target OUs, now and later
aws cloudformation create-stack-set \
  --stack-set-name cloudg-readonly \
  --template-body file://deploy/onboarding/aws/cloudg-readonly-role.yaml \
  --parameters ParameterKey=TrustedPrincipalArn,ParameterValue=arn:aws:iam::111122223333:role/cloudg-hub \
  --capabilities CAPABILITY_NAMED_IAM \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --managed-execution Active=true

# IAM is global: one region is enough
aws cloudformation create-stack-instances \
  --stack-set-name cloudg-readonly \
  --deployment-targets OrganizationalUnitIds=ou-abcd-11111111,ou-abcd-22222222 \
  --regions us-east-1 \
  --operation-preferences FailureTolerancePercentage=10,MaxConcurrentPercentage=25
```

Run from a delegated StackSets administrator account instead, add `--call-as DELEGATED_ADMIN` to both StackSet commands. Then run cloudg as the hub role with `cloudg map -p aws --org --org-role cloudg-readonly`.

Mapping Kubernetes workloads (`inventory.kubernetes`) also needs an EKS access entry with `AmazonEKSViewPolicy` for the role in each cluster. That is cluster configuration. The template leaves it alone.

## Checked with

`cfn-lint` 1.57.0 and `checkov` 3.4.14 (`checkov -f cloudg-readonly-role.yaml --framework cloudformation`): no errors, 7 checks passed.

The full walkthrough is on the [onboarding page](https://morpheuslord.github.io/cloudg/guides/onboarding/).
