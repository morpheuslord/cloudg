#!/usr/bin/env bash
# Creates a service account for cloudg, grants it roles/cloudasset.viewer on a
# project, folder or organization, and, when a GitHub repository is set, adds
# a Workload Identity Federation pool and provider so a GitHub Actions
# workflow can act as that service account without a key file.
#
# Run it with gcloud, logged in as someone who can create service accounts and
# workload identity pools in HOST_PROJECT and set IAM policy at the target
# scope. Running it twice is safe: existing objects are reused and IAM bindings
# are only added.
#
# Usage: edit the variables below (or export them), then
#   bash deploy/onboarding/gcp/cloudg-viewer.sh

set -euo pipefail

# ---- Where the service account lives ---------------------------------------
# The project that holds the service account and the identity pool. Cloud
# Asset API calls are billed to it, so the API is enabled here.
HOST_PROJECT="${HOST_PROJECT:-}"
SA_NAME="${SA_NAME:-cloudg-reader}"

# ---- What it may read ------------------------------------------------------
# "project", "folder" or "organization". Set the matching ID.
SCOPE_KIND="${SCOPE_KIND:-project}"
TARGET_PROJECT="${TARGET_PROJECT:-$HOST_PROJECT}"  # for SCOPE_KIND=project
FOLDER_ID="${FOLDER_ID:-}"                         # for SCOPE_KIND=folder
ORGANIZATION_ID="${ORGANIZATION_ID:-}"             # for SCOPE_KIND=organization

# roles/cloudasset.viewer is what cloudg documents. Add more here only if a
# scanner you run asks for them (Prowler documents its own GCP roles).
ROLES=("roles/cloudasset.viewer")

# ---- Impersonation (optional) ----------------------------------------------
# A principal that may impersonate the service account with
# --gcp-impersonate-sa, for example user:alice@example.com or
# group:secops@example.com. Empty skips it.
IMPERSONATOR="${IMPERSONATOR:-}"

# ---- GitHub Actions OIDC (optional) ----------------------------------------
# Leave GITHUB_REPO empty to skip Workload Identity Federation.
GITHUB_ORG="${GITHUB_ORG:-}"
GITHUB_REPO="${GITHUB_REPO:-}"
# Restrict to one ref as well, for example refs/heads/main. Empty allows any
# ref of the repository, pull requests from branches included.
GITHUB_REF="${GITHUB_REF:-refs/heads/main}"
POOL_ID="${POOL_ID:-github}"
PROVIDER_ID="${PROVIDER_ID:-github}"

# ---- Nothing to edit below -------------------------------------------------

fail() {
  echo "error: $*" >&2
  exit 1
}

command -v gcloud >/dev/null 2>&1 || fail "the Google Cloud CLI (gcloud) is not installed"
[[ -n "$HOST_PROJECT" ]] || fail "set HOST_PROJECT"

SA_EMAIL="${SA_NAME}@${HOST_PROJECT}.iam.gserviceaccount.com"
MEMBER="serviceAccount:${SA_EMAIL}"

echo "Enabling the APIs cloudg and federation need in ${HOST_PROJECT}"
gcloud services enable cloudasset.googleapis.com iam.googleapis.com \
  iamcredentials.googleapis.com sts.googleapis.com --project="$HOST_PROJECT"

echo "Service account ${SA_EMAIL}"
if gcloud iam service-accounts describe "$SA_EMAIL" --project="$HOST_PROJECT" >/dev/null 2>&1; then
  echo "  exists"
else
  gcloud iam service-accounts create "$SA_NAME" --project="$HOST_PROJECT" \
    --display-name="cloudg read-only inventory"
  echo "  created"
fi

for role in "${ROLES[@]}"; do
  case "$SCOPE_KIND" in
    project)
      [[ -n "$TARGET_PROJECT" ]] || fail "set TARGET_PROJECT"
      echo "Granting ${role} on project ${TARGET_PROJECT}"
      gcloud projects add-iam-policy-binding "$TARGET_PROJECT" \
        --member="$MEMBER" --role="$role" --condition=None --format=none
      ;;
    folder)
      [[ -n "$FOLDER_ID" ]] || fail "set FOLDER_ID"
      echo "Granting ${role} on folder ${FOLDER_ID}"
      gcloud resource-manager folders add-iam-policy-binding "$FOLDER_ID" \
        --member="$MEMBER" --role="$role" --condition=None --format=none
      ;;
    organization)
      [[ -n "$ORGANIZATION_ID" ]] || fail "set ORGANIZATION_ID"
      echo "Granting ${role} on organization ${ORGANIZATION_ID}"
      gcloud organizations add-iam-policy-binding "$ORGANIZATION_ID" \
        --member="$MEMBER" --role="$role" --condition=None --format=none
      ;;
    *)
      fail "SCOPE_KIND must be project, folder or organization, not '$SCOPE_KIND'"
      ;;
  esac
done

if [[ -n "$IMPERSONATOR" ]]; then
  echo "Letting ${IMPERSONATOR} impersonate ${SA_EMAIL}"
  gcloud iam service-accounts add-iam-policy-binding "$SA_EMAIL" --project="$HOST_PROJECT" \
    --member="$IMPERSONATOR" --role="roles/iam.serviceAccountTokenCreator" --format=none
fi

if [[ -n "$GITHUB_REPO" ]]; then
  [[ -n "$GITHUB_ORG" ]] || fail "set GITHUB_ORG together with GITHUB_REPO"
  REPOSITORY="${GITHUB_ORG}/${GITHUB_REPO}"
  PROJECT_NUMBER="$(gcloud projects describe "$HOST_PROJECT" --format='value(projectNumber)')"
  POOL_NAME="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}"

  echo "Workload identity pool ${POOL_ID}"
  if gcloud iam workload-identity-pools describe "$POOL_ID" --project="$HOST_PROJECT" \
    --location=global >/dev/null 2>&1; then
    echo "  exists"
  else
    gcloud iam workload-identity-pools create "$POOL_ID" --project="$HOST_PROJECT" \
      --location=global --display-name="GitHub Actions"
    echo "  created"
  fi

  # Only tokens from this repository (and ref, when set) are accepted at all.
  CONDITION="assertion.repository == '${REPOSITORY}'"
  if [[ -n "$GITHUB_REF" ]]; then
    CONDITION="${CONDITION} && assertion.ref == '${GITHUB_REF}'"
  fi

  echo "OIDC provider ${PROVIDER_ID} (${CONDITION})"
  if gcloud iam workload-identity-pools providers describe "$PROVIDER_ID" \
    --project="$HOST_PROJECT" --location=global --workload-identity-pool="$POOL_ID" \
    >/dev/null 2>&1; then
    echo "  exists (update its attribute condition by hand to change it)"
  else
    gcloud iam workload-identity-pools providers create-oidc "$PROVIDER_ID" \
      --project="$HOST_PROJECT" --location=global --workload-identity-pool="$POOL_ID" \
      --display-name="GitHub Actions" \
      --issuer-uri="https://token.actions.githubusercontent.com" \
      --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref" \
      --attribute-condition="$CONDITION"
    echo "  created"
  fi

  echo "Letting ${REPOSITORY} act as ${SA_EMAIL}"
  gcloud iam service-accounts add-iam-policy-binding "$SA_EMAIL" --project="$HOST_PROJECT" \
    --role="roles/iam.workloadIdentityUser" \
    --member="principalSet://iam.googleapis.com/${POOL_NAME}/attribute.repository/${REPOSITORY}" \
    --format=none

  cat <<EOF

Done. Values for google-github-actions/auth:
  workload_identity_provider: ${POOL_NAME}/providers/${PROVIDER_ID}
  service_account: ${SA_EMAIL}
EOF
else
  cat <<EOF

Done. Service account: ${SA_EMAIL}
Use it with --gcp-impersonate-sa, or attach it to the VM or GKE workload that runs cloudg.
EOF
fi
