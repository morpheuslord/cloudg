#!/usr/bin/env bash
# Creates an Entra ID app registration and service principal for cloudg,
# gives it Reader at one subscription or one management group, and, when a
# GitHub repository is set, adds a federated credential so a GitHub Actions
# workflow can log in through OIDC without a client secret.
#
# Run it with the Azure CLI, logged in as someone who can create app
# registrations and assign roles at the chosen scope (Owner or User Access
# Administrator there). Running it twice is safe: existing objects are reused.
#
# Usage: edit the variables below (or export them), then
#   bash deploy/onboarding/azure/cloudg-reader.sh

set -euo pipefail

# ---- What to create --------------------------------------------------------
APP_NAME="${APP_NAME:-cloudg-reader}"

# Scope of the role assignment: "subscription" or "management-group".
# A management group covers every subscription below it, and cloudg needs
# Reader at the management group itself to map the management group tree.
SCOPE_KIND="${SCOPE_KIND:-subscription}"
SUBSCRIPTION_ID="${SUBSCRIPTION_ID:-}"           # for SCOPE_KIND=subscription
MANAGEMENT_GROUP_ID="${MANAGEMENT_GROUP_ID:-}"   # for SCOPE_KIND=management-group

# Roles to assign. Reader is what cloudg documents. Add more here only if a
# scanner you run asks for them (Prowler and ScoutSuite document their own).
ROLES=("Reader")

# ---- GitHub Actions OIDC (optional) ----------------------------------------
# Leave GITHUB_REPO empty to skip the federated credential.
GITHUB_ORG="${GITHUB_ORG:-}"
GITHUB_REPO="${GITHUB_REPO:-}"
# What follows repo:<org>/<repo>: in the token's subject. Azure matches it
# exactly: ref:refs/heads/main, environment:cloud-audit, pull_request, ...
GITHUB_SUBJECT="${GITHUB_SUBJECT:-ref:refs/heads/main}"
FEDERATED_CREDENTIAL_NAME="${FEDERATED_CREDENTIAL_NAME:-github-cloudg}"

# ---- Nothing to edit below -------------------------------------------------

fail() {
  echo "error: $*" >&2
  exit 1
}

command -v az >/dev/null 2>&1 || fail "the Azure CLI (az) is not installed"
az account show --output none 2>/dev/null || fail "run 'az login' first"

case "$SCOPE_KIND" in
  subscription)
    [[ -n "$SUBSCRIPTION_ID" ]] || SUBSCRIPTION_ID="$(az account show --query id --output tsv)"
    SCOPE="/subscriptions/${SUBSCRIPTION_ID}"
    ;;
  management-group)
    [[ -n "$MANAGEMENT_GROUP_ID" ]] || fail "set MANAGEMENT_GROUP_ID"
    SCOPE="/providers/Microsoft.Management/managementGroups/${MANAGEMENT_GROUP_ID}"
    ;;
  *)
    fail "SCOPE_KIND must be 'subscription' or 'management-group', not '$SCOPE_KIND'"
    ;;
esac

TENANT_ID="$(az account show --query tenantId --output tsv)"

echo "App registration: ${APP_NAME}"
APP_ID="$(az ad app list --display-name "$APP_NAME" --query "[0].appId" --output tsv)"
if [[ -z "$APP_ID" ]]; then
  APP_ID="$(az ad app create --display-name "$APP_NAME" --sign-in-audience AzureADMyOrg \
    --query appId --output tsv)"
  echo "  created, client ID ${APP_ID}"
else
  echo "  exists, client ID ${APP_ID}"
fi

echo "Service principal"
if ! SP_OBJECT_ID="$(az ad sp show --id "$APP_ID" --query id --output tsv 2>/dev/null)"; then
  SP_OBJECT_ID="$(az ad sp create --id "$APP_ID" --query id --output tsv)"
  echo "  created, object ID ${SP_OBJECT_ID}"
else
  echo "  exists, object ID ${SP_OBJECT_ID}"
fi

for role in "${ROLES[@]}"; do
  echo "Role '${role}' at ${SCOPE}"
  existing="$(az role assignment list --assignee-object-id "$SP_OBJECT_ID" --role "$role" \
    --scope "$SCOPE" --query "length(@)" --output tsv)"
  if [[ "$existing" == "0" ]]; then
    # A new service principal can take a few seconds to reach every region
    # of Entra ID, so the first assignment is retried a few times.
    for attempt in 1 2 3 4 5; do
      if az role assignment create --assignee-object-id "$SP_OBJECT_ID" \
        --assignee-principal-type ServicePrincipal --role "$role" --scope "$SCOPE" \
        --output none; then
        echo "  assigned"
        break
      fi
      [[ "$attempt" -lt 5 ]] || fail "could not assign '${role}'"
      echo "  not visible yet, retrying in 10 seconds"
      sleep 10
    done
  else
    echo "  already assigned"
  fi
done

if [[ -n "$GITHUB_REPO" ]]; then
  [[ -n "$GITHUB_ORG" ]] || fail "set GITHUB_ORG together with GITHUB_REPO"
  SUBJECT="repo:${GITHUB_ORG}/${GITHUB_REPO}:${GITHUB_SUBJECT}"
  echo "Federated credential '${FEDERATED_CREDENTIAL_NAME}' for ${SUBJECT}"
  present="$(az ad app federated-credential list --id "$APP_ID" \
    --query "[?name=='${FEDERATED_CREDENTIAL_NAME}'] | length(@)" --output tsv)"
  if [[ "$present" == "0" ]]; then
    params="$(mktemp)"
    trap 'rm -f "$params"' EXIT
    cat >"$params" <<JSON
{
  "name": "${FEDERATED_CREDENTIAL_NAME}",
  "issuer": "https://token.actions.githubusercontent.com",
  "subject": "${SUBJECT}",
  "description": "GitHub Actions OIDC for cloudg",
  "audiences": ["api://AzureADTokenExchange"]
}
JSON
    az ad app federated-credential create --id "$APP_ID" --parameters "@${params}" --output none
    echo "  created"
  else
    echo "  already present (delete it first to change the subject)"
  fi
fi

cat <<EOF

Done. Values for cloudg and for azure/login:
  AZURE_TENANT_ID=${TENANT_ID}
  AZURE_CLIENT_ID=${APP_ID}
EOF
if [[ "$SCOPE_KIND" == "subscription" ]]; then
  echo "  AZURE_SUBSCRIPTION_ID=${SUBSCRIPTION_ID}"
fi
