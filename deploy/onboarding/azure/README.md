# Azure: cloudg-reader.sh

An Azure CLI script that sets up the identity cloudg reads Azure with:

1. an app registration and its service principal (`cloudg-reader` by default);
2. the `Reader` role at one subscription or one management group;
3. when `GITHUB_ORG` and `GITHUB_REPO` are set, a federated credential that accepts GitHub Actions OIDC tokens for `repo:<org>/<repo>:<GITHUB_SUBJECT>`, so the workflow logs in with `azure/login` and no client secret exists anywhere.

`Reader` is the only role the cloudg docs ask for. Assign it at a management group to cover every subscription below it; cloudg also needs Reader at the management group itself to map the management group tree and Azure Policy. Prowler and ScoutSuite have their own requirements, and so does the Entra ID part of the inventory: the Microsoft Graph listings (users, groups, applications, directory roles) need Graph application permissions that this script does not grant. Without them those coverage records show "Graph permission missing" and the rest of the map is unaffected.

The person running it needs rights to create app registrations and to assign roles at the scope (Owner or User Access Administrator there). Re-running is safe.

```bash
az login

# One subscription, GitHub Actions on main
SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000000 \
GITHUB_ORG=acme GITHUB_REPO=cloud-posture \
  bash deploy/onboarding/azure/cloudg-reader.sh

# A management group, from a deployment environment
SCOPE_KIND=management-group MANAGEMENT_GROUP_ID=mg-platform \
GITHUB_ORG=acme GITHUB_REPO=cloud-posture GITHUB_SUBJECT=environment:cloud-audit \
  bash deploy/onboarding/azure/cloudg-reader.sh
```

The script ends by printing `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and, for a subscription scope, `AZURE_SUBSCRIPTION_ID`. Store them as GitHub repository variables (they are identifiers, not secrets) for `azure/login`.

Without a GitHub repository the service principal has no credential at all. Add a certificate with `az ad app credential reset --id <client id> --create-cert` if cloudg runs somewhere OIDC is not available, and pass it with `--azure-cert-path`.

## Checked with

ShellCheck 0.11.0 (no findings), and every `az` call parsed against azure-cli 2.94.0 without a login. The script has not been run against a live tenant from this repository's CI.

The full walkthrough is on the [onboarding page](https://morpheuslord.github.io/cloudg/guides/onboarding/).
