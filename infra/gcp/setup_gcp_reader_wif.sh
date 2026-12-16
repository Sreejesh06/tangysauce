#!/usr/bin/env bash
# Keyless Microsoft Entra ID -> Google Cloud Workload Identity Federation (WIF) setup.
# - Creates isolated gcloud config `truvan` (never activates or touches `default`)
# - Checks `iam.disableServiceAccountKeyCreation` org policy
# - Creates read-only `sa-aispm-reader` (zero SA JSON keys ever created)
# - Creates WIF pool `aispm-entra-pool` + OIDC provider `entra-truvan`
# - Binds `roles/iam.workloadIdentityUser` to the Entra Reader Service Principal object ID
# - Writes GCP_PROJECT_IDS, GCP_WIF_AUDIENCE, GCP_READER_SA, GCP_AUTH_MODE, GCP_REGIONS to .env
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

GCLOUD_CFG="${GCP_GCLOUD_CONFIG:-aispm-gcp}"
GCP_ACCOUNT="${GCP_ACCOUNT:?ERROR: Set GCP_ACCOUNT in .env or environment}"
PROJECT_ID="${GCP_PROJECT_ID:-${GCP_PROJECT_IDS:-}}"
PROJECT_ID="${PROJECT_ID%%,*}"
PROJECT_ID="${PROJECT_ID:?ERROR: Set GCP_PROJECT_ID or GCP_PROJECT_IDS in .env or environment}"
REGION="${GCP_REGION:-asia-south1}"
SA_NAME="${GCP_READER_SA_NAME:-sa-aispm-reader}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
POOL_ID="${GCP_WIF_POOL_ID:-aispm-entra-pool}"
PROVIDER_ID="${GCP_WIF_PROVIDER_ID:-entra-oidc}"

ENTRA_TENANT_ID="${CONNECTOR_TENANT_ID:-${AZURE_TENANT_ID:?ERROR: Set CONNECTOR_TENANT_ID or AZURE_TENANT_ID}}"
ENTRA_CLIENT_ID="${CONNECTOR_CLIENT_ID:?ERROR: Set CONNECTOR_CLIENT_ID in .env or environment}"
AZURE_CFG_DIR="${AZURE_CONFIG_DIR:-$HOME/.azure-aispm}"

gcmd() {
  CLOUDSDK_ACTIVE_CONFIG_NAME="$GCLOUD_CFG" CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud "$@"
}

echo "[1/5] Ensuring isolated gcloud configuration '$GCLOUD_CFG' (without activating)..."
if ! gcloud config configurations describe "$GCLOUD_CFG" >/dev/null 2>&1; then
  gcloud config configurations create "$GCLOUD_CFG" --no-activate
fi
gcmd config set account "$GCP_ACCOUNT" >/dev/null
gcmd config set project "$PROJECT_ID" >/dev/null
gcmd config set compute/region "$REGION" >/dev/null

PROJECT_NUM="$(gcmd projects describe "$PROJECT_ID" --format='value(projectNumber)')"
echo "Project: $PROJECT_ID ($PROJECT_NUM) | Account: $GCP_ACCOUNT | Config: $GCLOUD_CFG"

echo "[2/5] Checking iam.disableServiceAccountKeyCreation org policy..."
gcmd org-policies describe iam.disableServiceAccountKeyCreation --project="$PROJECT_ID" --effective --format='json(spec.rules)' 2>/dev/null || true

echo "[3/5] Ensuring read-only service account $SA_EMAIL (zero SA keys)..."
if ! gcmd iam service-accounts describe "$SA_EMAIL" >/dev/null 2>&1; then
  gcmd iam service-accounts create "$SA_NAME" \
    --display-name="AI-SPM Read-Only Connector" \
    --description="Least-privilege read-only SA for AI-SPM connector via Entra WIF (no keys)"
fi

READ_ONLY_ROLES=(
  roles/cloudasset.viewer
  roles/aiplatform.viewer
  roles/discoveryengine.viewer
  roles/run.viewer
  roles/cloudfunctions.viewer
  roles/compute.networkViewer
  roles/dns.reader
  roles/logging.viewer
  roles/monitoring.viewer
  roles/cloudtrace.viewer
  roles/serviceusage.serviceUsageViewer
  roles/iam.securityReviewer
  roles/serviceusage.apiKeysViewer
  roles/orgpolicy.policyViewer
  roles/documentai.viewer
  roles/artifactregistry.reader
  roles/containeranalysis.occurrences.viewer
  roles/billing.viewer
)
# Optional (only when GCP_BILLING_BQ_TABLE BigQuery billing export is configured):
# grant roles/bigquery.dataViewer on the billing export dataset + roles/bigquery.jobUser on the query project.

for role in "${READ_ONLY_ROLES[@]}"; do
  gcmd projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="$role" \
    --condition=None \
    --quiet >/dev/null
done
echo "Bound ${#READ_ONLY_ROLES[@]} read-only IAM roles to $SA_EMAIL."

echo "[4/5] Verifying Entra App identifierUri & creating WIF pool/provider..."
ENTRA_SP_OBJECT_ID="${GCP_ENTRA_SP_OBJECT_ID:-}"
if command -v az >/dev/null 2>&1 && [[ -d "$AZURE_CFG_DIR" ]]; then
  CURRENT_URIS="$(AZURE_CONFIG_DIR="$AZURE_CFG_DIR" az ad app show --id "$ENTRA_CLIENT_ID" --query 'identifierUris' -o tsv 2>/dev/null || true)"
  if [[ "$CURRENT_URIS" != *"api://${ENTRA_CLIENT_ID}"* ]]; then
    AZURE_CONFIG_DIR="$AZURE_CFG_DIR" az ad app update --id "$ENTRA_CLIENT_ID" --identifier-uris "api://${ENTRA_CLIENT_ID}" >/dev/null
  fi
  if [[ -z "$ENTRA_SP_OBJECT_ID" ]]; then
    ENTRA_SP_OBJECT_ID="$(AZURE_CONFIG_DIR="$AZURE_CFG_DIR" az ad sp show --id "$ENTRA_CLIENT_ID" --query 'id' -o tsv 2>/dev/null || true)"
  fi
fi
ENTRA_SP_OBJECT_ID="${ENTRA_SP_OBJECT_ID:?ERROR: Set GCP_ENTRA_SP_OBJECT_ID or sign in to az CLI to resolve Entra SP object ID}"

gcmd iam workload-identity-pools describe "$POOL_ID" --location=global >/dev/null 2>&1 || \
  gcmd iam workload-identity-pools create "$POOL_ID" \
    --location=global \
    --display-name="AI-SPM Entra WIF Pool" \
    --description="Federates Entra Reader SP to sa-aispm-reader without SA keys"

gcmd iam workload-identity-pools providers describe "$PROVIDER_ID" \
  --workload-identity-pool="$POOL_ID" --location=global >/dev/null 2>&1 || \
  gcmd iam workload-identity-pools providers create-oidc "$PROVIDER_ID" \
    --workload-identity-pool="$POOL_ID" \
    --location=global \
    --display-name="Entra Reader OIDC" \
    --issuer-uri="https://sts.windows.net/${ENTRA_TENANT_ID}/" \
    --allowed-audiences="api://${ENTRA_CLIENT_ID},${ENTRA_CLIENT_ID}" \
    --attribute-mapping="google.subject=assertion.sub,attribute.appid=assertion.appid"

gcmd iam service-accounts add-iam-policy-binding "$SA_EMAIL" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principal://iam.googleapis.com/projects/${PROJECT_NUM}/locations/global/workloadIdentityPools/${POOL_ID}/subject/${ENTRA_SP_OBJECT_ID}" \
  --quiet >/dev/null

WIF_AUDIENCE="//iam.googleapis.com/projects/${PROJECT_NUM}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}"

echo "[5/5] Verifying zero user-managed SA keys and updating .env..."
USER_KEYS="$(gcmd iam service-accounts keys list --iam-account="$SA_EMAIL" --managed-by=user --format='value(name)')"
if [[ -n "$USER_KEYS" ]]; then
  echo "ERROR: Unexpected user-managed keys found on $SA_EMAIL!" >&2
  exit 1
fi

if [[ -f "$ENV_FILE" ]]; then
  python3 - "$ENV_FILE" "$PROJECT_ID" "$WIF_AUDIENCE" "$SA_EMAIL" <<'PY'
import sys
from pathlib import Path

env_path = Path(sys.argv[1])
updates = {
    "GCP_PROJECT_IDS": sys.argv[2],
    "GCP_WIF_AUDIENCE": sys.argv[3],
    "GCP_READER_SA": sys.argv[4],
    "GCP_AUTH_MODE": "wif_entra",
    "GCP_REGIONS": "us-central1,asia-south1",
}
lines = env_path.read_text().splitlines()
seen = set()
out = []
for line in lines:
    if "=" in line and not line.strip().startswith("#"):
        k = line.split("=", 1)[0].strip()
        if k in updates:
            out.append(f"{k}={updates[k]}")
            seen.add(k)
            continue
    out.append(line)
for k, v in updates.items():
    if k not in seen:
        out.append(f"{k}={v}")
env_path.write_text("\n".join(out) + "\n")
PY
fi

echo "=== GCP Reader WIF Setup Complete ==="
echo "Reader SA    : $SA_EMAIL (0 user-managed keys)"
echo "WIF Audience : $WIF_AUDIENCE"
echo "Entra Sub    : $ENTRA_SP_OBJECT_ID"
