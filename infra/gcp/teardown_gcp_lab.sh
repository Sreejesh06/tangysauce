#!/usr/bin/env bash
# One-command cleanup for the GCP AI-SPM lab environment (isolated gcloud config).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ -f "$ROOT_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ROOT_DIR/.env"
  set +a
fi

GCLOUD_CFG="${GCP_GCLOUD_CONFIG:-aispm-gcp}"
PROJECT_ID="${GCP_PROJECT_ID:-${GCP_PROJECT_IDS:-}}"
PROJECT_ID="${PROJECT_ID%%,*}"
PROJECT_ID="${PROJECT_ID:?ERROR: Set GCP_PROJECT_ID or GCP_PROJECT_IDS in .env or environment}"
REGION="${GCP_REGION:-asia-south1}"
VERTEX_REGION="${GCP_VERTEX_REGION:-us-central1}"
DOCAI_REGION="${GCP_DOCAI_REGION:-us}"
POOL_ID="${GCP_WIF_POOL_ID:-aispm-entra-pool}"
PROVIDER_ID="${GCP_WIF_PROVIDER_ID:-entra-oidc}"

gcmd() {
  CLOUDSDK_ACTIVE_CONFIG_NAME="$GCLOUD_CFG" CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud "$@"
}

TOKEN="$(gcmd auth print-access-token)"

echo "[1/7] Deleting Cloud Run services & Cloud Run Function..."
gcmd run services delete run-gemini-support-agent --region="$REGION" --quiet 2>/dev/null || true
gcmd run services delete run-shadow-groq-bot --region="$REGION" --quiet 2>/dev/null || true
gcmd functions delete fn-gemini-triage --region="$REGION" --gen2 --quiet 2>/dev/null || true

echo "[2/7] Deleting Artifact Registry repository (aispm-workloads)..."
gcmd artifacts repositories delete aispm-workloads --location="$REGION" --quiet 2>/dev/null || true

echo "[3/7] Deleting Vertex AI Endpoint & Model Registry entries..."
for ep in $(gcmd ai endpoints list --region="$VERTEX_REGION" --filter='displayName=aispm-baseline-endpoint' --format='value(name)' 2>/dev/null || true); do
  gcmd ai endpoints delete "$ep" --region="$VERTEX_REGION" --quiet 2>/dev/null || true
done
for mod in $(gcmd ai models list --region="$REGION" --filter='displayName=aispm-risk-classifier' --format='value(name)' 2>/dev/null || true); do
  gcmd ai models delete "$mod" --region="$REGION" --quiet 2>/dev/null || true
done

echo "[4/7] Deleting Discovery Engine app/datastore, Document AI processor & unrestricted API key..."
curl -sS -X DELETE -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" \
  "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/global/collections/default_collection/engines/app-aispm-policy-search" >/dev/null 2>&1 || true
sleep 3
curl -sS -X DELETE -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" \
  "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/global/collections/default_collection/dataStores/ds-aispm-policy-docs" >/dev/null 2>&1 || true

for proc in $(curl -sS -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" \
  "https://${DOCAI_REGION}-documentai.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DOCAI_REGION}/processors" | \
  python3 -c 'import json,sys; d=json.load(sys.stdin); print("\n".join(p["name"] for p in d.get("processors", []) if p.get("displayName")=="docai-aispm-ocr"))' 2>/dev/null || true); do
  curl -sS -X DELETE -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" \
    "https://${DOCAI_REGION}-documentai.googleapis.com/v1/${proc}" >/dev/null 2>&1 || true
done

for key_name in $(gcmd services api-keys list --filter='displayName=aispm-unrestricted-gemini-key' --format='value(name)' 2>/dev/null || true); do
  gcmd services api-keys delete "$key_name" --quiet 2>/dev/null || true
done

echo "[5/7] Deleting DNS policy, firewall rule, subnet & VPC..."
gcmd dns policies delete dns-policy-aispm --quiet 2>/dev/null || true
gcmd compute firewall-rules delete fw-aispm-allow-internal --quiet 2>/dev/null || true
gcmd compute networks subnets delete snet-aispm-workloads --region="$REGION" --quiet 2>/dev/null || true
gcmd compute networks delete vpc-aispm --quiet 2>/dev/null || true

echo "[6/7] Deleting WIF provider/pool & service accounts..."
gcmd iam workload-identity-pools providers delete "$PROVIDER_ID" \
  --workload-identity-pool="$POOL_ID" --location=global --quiet 2>/dev/null || true
gcmd iam workload-identity-pools delete "$POOL_ID" --location=global --quiet 2>/dev/null || true
gcmd iam service-accounts delete "sa-run-gemini-agent@${PROJECT_ID}.iam.gserviceaccount.com" --quiet 2>/dev/null || true
gcmd iam service-accounts delete "sa-cloudbuild-aispm@${PROJECT_ID}.iam.gserviceaccount.com" --quiet 2>/dev/null || true
gcmd iam service-accounts delete "sa-aispm-reader@${PROJECT_ID}.iam.gserviceaccount.com" --quiet 2>/dev/null || true

echo "[7/7] Teardown complete for project $PROJECT_ID (billing budget retained unless manually removed)."
