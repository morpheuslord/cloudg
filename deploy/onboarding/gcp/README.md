# GCP: cloudg-viewer.sh

A gcloud script that sets up the identity cloudg reads GCP with:

1. a service account, `cloudg-reader@<HOST_PROJECT>.iam.gserviceaccount.com` by default;
2. `roles/cloudasset.viewer` on a project, a folder or the organization;
3. optionally, `roles/iam.serviceAccountTokenCreator` on that service account for one person or group (`IMPERSONATOR`), for `--gcp-impersonate-sa`;
4. when `GITHUB_ORG` and `GITHUB_REPO` are set, a Workload Identity Federation pool and OIDC provider whose attribute condition accepts only that repository (and `GITHUB_REF`, `refs/heads/main` by default), plus `roles/iam.workloadIdentityUser` for that repository's `principalSet`, so `google-github-actions/auth` can impersonate the service account. No key file is created.

`roles/cloudasset.viewer` is the role the cloudg docs list: it covers the Cloud Asset Inventory listings of resources, IAM policies, org policies and access policies. The extra REST sources of the deep collector (Cloud Identity groups, Security Command Center, Recommender and others) are best effort; where this role is not enough they record a failed coverage entry and the map carries on. Prowler documents its own GCP roles if you run it too.

The script enables `cloudasset.googleapis.com`, `iam.googleapis.com`, `iamcredentials.googleapis.com` and `sts.googleapis.com` in `HOST_PROJECT`. Asset API quota is charged there.

```bash
gcloud auth login

# One project, GitHub Actions on main
HOST_PROJECT=sec-tools TARGET_PROJECT=prod-app-123 \
GITHUB_ORG=acme GITHUB_REPO=cloud-posture \
  bash deploy/onboarding/gcp/cloudg-viewer.sh

# The whole organization, impersonated by the security team
HOST_PROJECT=sec-tools SCOPE_KIND=organization ORGANIZATION_ID=123456789012 \
IMPERSONATOR=group:secops@example.com \
  bash deploy/onboarding/gcp/cloudg-viewer.sh
```

With GitHub set, the script ends by printing the `workload_identity_provider` and `service_account` values for `google-github-actions/auth`. Re-running is safe. Existing objects are reused, and IAM bindings are only ever added. An existing provider keeps its attribute condition; change it in the console or with `gcloud iam workload-identity-pools providers update-oidc`.

## Checked with

ShellCheck 0.11.0 (no findings), and a dry run against a stub `gcloud` to check the call sequence. The gcloud flags were not checked against a local gcloud install, which was not available while this was written.

The full walkthrough is on the [onboarding page](https://morpheuslord.github.io/cloudg/guides/onboarding/).
