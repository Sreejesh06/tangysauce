#!/usr/bin/env bash
# End-to-end cost-guarded GCP AI-SPM Lab Provisioner (isolated gcloud config).
# - Uses CLOUDSDK_ACTIVE_CONFIG_NAME=truvan on every gcloud command (never touches default)
# - Enforces billing budget FIRST before creating paid workloads/endpoints
# - Configures Data Access audit logs, VPC/Flow Logs/DNS logging (no Cloud NAT, no GKE)
# - Calls setup_gcp_reader_wif.sh for keyless Entra -> GCP WIF reader SA
# - Creates Vertex Endpoint (logging OFF), Model Registry entry, Discovery Engine,
#   Document AI processor, 1 unrestricted API key (.env only), Artifact Registry image,
#   run-gemini-support-agent, run-shadow-groq-bot (unlabelled shadow), and fn-gemini-triage
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$ROOT_DIR/.env"

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

GCLOUD_CFG="${GCP_GCLOUD_CONFIG:-aispm-gcp}"
GCP_ACCOUNT="${GCP_ACCOUNT:?ERROR: Set GCP_ACCOUNT in .env or environment}"
PROJECT_ID="${GCP_PROJECT_ID:-${GCP_PROJECT_IDS%%,*}}"
PROJECT_ID="${PROJECT_ID:?ERROR: Set GCP_PROJECT_ID or GCP_PROJECT_IDS in .env or environment}"
BILLING_ACCOUNT="${GCP_BILLING_ACCOUNT:-}"
BUDGET_AMOUNT="${GCP_BUDGET_AMOUNT:-1000INR}"
REGION="${GCP_REGION:-asia-south1}"
VERTEX_REGION="${GCP_VERTEX_REGION:-us-central1}"
DOCAI_REGION="${GCP_DOCAI_REGION:-us}"
OWNER_LABEL="${GCP_OWNER_LABEL:-platform}"
ENV_LABEL="${GCP_ENV_LABEL:-test}"
PROJECT_LABEL="${GCP_PROJECT_LABEL:-aispm-demo}"
REPO_LABEL="${GCP_REPO_LABEL:-cloud-connector}"
COMMON_LABELS="project=${PROJECT_LABEL},owner=${OWNER_LABEL},env=${ENV_LABEL},repo=${REPO_LABEL}"
GROQ_API_KEY="${GROQ_API_KEY:?ERROR: Set GROQ_API_KEY in .env before deploying run-shadow-groq-bot}"

gcmd() {
  CLOUDSDK_ACTIVE_CONFIG_NAME="$GCLOUD_CFG" CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud "$@"
}

echo "[1/7] Ensuring isolated gcloud config '$GCLOUD_CFG' and enabling APIs..."
if ! gcloud config configurations describe "$GCLOUD_CFG" >/dev/null 2>&1; then
  gcloud config configurations create "$GCLOUD_CFG" --no-activate
fi
gcmd config set account "$GCP_ACCOUNT" >/dev/null
gcmd config set project "$PROJECT_ID" >/dev/null
gcmd config set compute/region "$REGION" >/dev/null

PROJECT_NUM="$(gcmd projects describe "$PROJECT_ID" --format='value(projectNumber)')"

gcmd services enable \
  billingbudgets.googleapis.com \
  aiplatform.googleapis.com \
  discoveryengine.googleapis.com \
  documentai.googleapis.com \
  run.googleapis.com \
  cloudfunctions.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  iam.googleapis.com \
  iamcredentials.googleapis.com \
  sts.googleapis.com \
  cloudresourcemanager.googleapis.com \
  apikeys.googleapis.com \
  generativelanguage.googleapis.com \
  orgpolicy.googleapis.com \
  dns.googleapis.com \
  cloudasset.googleapis.com \
  cloudtrace.googleapis.com \
  logging.googleapis.com \
  monitoring.googleapis.com \
  eventarc.googleapis.com \
  --quiet

echo "[2/7] COST GUARDRAIL GATE: Creating/verifying GCP Billing Budget ($BUDGET_AMOUNT)..."
if [[ -n "$BILLING_ACCOUNT" ]] && [[ -n "${GCP_BUDGET_ID:-}" ]] && gcmd billing budgets describe "$GCP_BUDGET_ID" --billing-account="$BILLING_ACCOUNT" >/dev/null 2>&1; then
  echo "Verified existing budget: billingAccounts/${BILLING_ACCOUNT}/budgets/${GCP_BUDGET_ID}"
elif [[ -n "$BILLING_ACCOUNT" ]]; then
  if ! gcmd billing budgets create \
    --billing-account="$BILLING_ACCOUNT" \
    --display-name="aispm-demo-budget" \
    --filter-projects="projects/${PROJECT_ID}" \
    --budget-amount="$BUDGET_AMOUNT" \
    --threshold-rule=percent=0.5 \
    --threshold-rule=percent=0.8 \
    --threshold-rule=percent=1.0 \
    --threshold-rule=percent=1.0,basis=forecasted-spend \
    --quiet; then
    echo "WARNING: Could not create billing budget (check billing account permissions or pass GCP_BUDGET_ID)." >&2
    if [[ "${GCP_ALLOW_QUOTA_FALLBACK:-false}" != "true" ]]; then
      echo "ERROR: Aborting paid resource provisioning until budget exists or GCP_ALLOW_QUOTA_FALLBACK=true." >&2
      exit 1
    fi
  fi
else
  echo "WARNING: GCP_BILLING_ACCOUNT not set; skipping billing budget creation." >&2
  if [[ "${GCP_ALLOW_QUOTA_FALLBACK:-false}" != "true" ]]; then
    echo "ERROR: Set GCP_BILLING_ACCOUNT (or GCP_ALLOW_QUOTA_FALLBACK=true) before provisioning." >&2
    exit 1
  fi
fi

echo "[3/7] Configuring Data Access audit logs & free VPC/Flow Logs/DNS policy (no Cloud NAT, no GKE)..."
TMP_IAM="$(mktemp)"
gcmd projects get-iam-policy "$PROJECT_ID" --format=json > "$TMP_IAM"
python3 - "$TMP_IAM" <<'PY'
import json, sys
p = sys.argv[1]
policy = json.load(open(p))
audit_configs = [
    c for c in policy.get("auditConfigs", [])
    if c.get("service") not in ("aiplatform.googleapis.com", "discoveryengine.googleapis.com")
]
for svc in ("aiplatform.googleapis.com", "discoveryengine.googleapis.com"):
    audit_configs.append({
        "service": svc,
        "auditLogConfigs": [
            {"logType": "ADMIN_READ"},
            {"logType": "DATA_READ"},
            {"logType": "DATA_WRITE"},
        ],
    })
policy["auditConfigs"] = audit_configs
json.dump(policy, open(p, "w"), indent=2)
PY
gcmd projects set-iam-policy "$PROJECT_ID" "$TMP_IAM" --quiet >/dev/null
rm -f "$TMP_IAM"

gcmd compute networks describe vpc-aispm >/dev/null 2>&1 || \
  gcmd compute networks create vpc-aispm --subnet-mode=custom --quiet >/dev/null

gcmd compute networks subnets describe snet-aispm-workloads --region="$REGION" >/dev/null 2>&1 || \
  gcmd compute networks subnets create snet-aispm-workloads \
    --network=vpc-aispm \
    --region="$REGION" \
    --range=10.20.0.0/24 \
    --enable-flow-logs \
    --logging-aggregation-interval=interval-5-sec \
    --logging-flow-sampling=1.0 \
    --logging-metadata=include-all \
    --quiet >/dev/null

gcmd compute firewall-rules describe fw-aispm-allow-internal >/dev/null 2>&1 || \
  gcmd compute firewall-rules create fw-aispm-allow-internal \
    --network=vpc-aispm \
    --allow=tcp,udp,icmp \
    --source-ranges=10.20.0.0/24 \
    --description="Allow internal VPC traffic for AI-SPM workloads" \
    --quiet >/dev/null

gcmd dns policies describe dns-policy-aispm >/dev/null 2>&1 || \
  gcmd dns policies create dns-policy-aispm \
    --networks=vpc-aispm \
    --enable-logging \
    --description="Enable Cloud DNS query logging on vpc-aispm" \
    --quiet >/dev/null

echo "[4/7] Setting up keyless Entra -> GCP WIF Reader SA..."
"$SCRIPT_DIR/setup_gcp_reader_wif.sh"

echo "[5/7] Provisioning Artifact Registry, Workload SA, Vertex AI, Discovery Engine, DocAI & API Key..."
RUN_SA_NAME="sa-run-gemini-agent"
RUN_SA_EMAIL="${RUN_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
gcmd iam service-accounts describe "$RUN_SA_EMAIL" >/dev/null 2>&1 || \
  gcmd iam service-accounts create "$RUN_SA_NAME" \
    --display-name="AI-SPM Gemini Workload Agent" \
    --description="Least-privilege SA for governed Cloud Run/Function Gemini workloads"
for r in roles/aiplatform.user roles/cloudtrace.agent roles/logging.logWriter; do
  gcmd projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:${RUN_SA_EMAIL}" --role="$r" --condition=None --quiet >/dev/null
done

BUILD_SA_NAME="sa-cloudbuild-aispm"
BUILD_SA_EMAIL="${BUILD_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
gcmd iam service-accounts describe "$BUILD_SA_EMAIL" >/dev/null 2>&1 || \
  gcmd iam service-accounts create "$BUILD_SA_NAME" \
    --display-name="AI-SPM Cloud Build SA" \
    --description="Dedicated build SA for Cloud Run Functions gen2 builds"
for r in roles/cloudbuild.builds.builder roles/artifactregistry.writer roles/storage.objectAdmin roles/logging.logWriter; do
  gcmd projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:${BUILD_SA_EMAIL}" --role="$r" --condition=None --quiet >/dev/null
done

gcmd artifacts repositories describe aispm-workloads --location="$REGION" >/dev/null 2>&1 || \
  gcmd artifacts repositories create aispm-workloads \
    --repository-format=docker \
    --location="$REGION" \
    --description="AI-SPM GCP workload container images" \
    --labels="$COMMON_LABELS" \
    --quiet >/dev/null

IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/aispm-workloads/gcp-workloads:v1"
DOCKER_CFG="$(mktemp -d)"
trap 'rm -rf "$DOCKER_CFG"' EXIT
DOCKER_CONFIG="$DOCKER_CFG" bash -c '
  CLOUDSDK_ACTIVE_CONFIG_NAME="'"$GCLOUD_CFG"'" gcloud auth print-access-token | docker login -u oauth2accesstoken --password-stdin "https://'"$REGION"'-docker.pkg.dev" >/dev/null
  docker build --platform=linux/amd64 -t "'"$IMAGE"'" "'"$ROOT_DIR/workloads/gcp"'"
  docker push "'"$IMAGE"'"
'

EXISTING_EP="$(gcmd ai endpoints list --region="$VERTEX_REGION" --filter='displayName=aispm-baseline-endpoint' --format='value(name)' 2>/dev/null || true)"
if [[ -z "$EXISTING_EP" ]]; then
  gcmd ai endpoints create \
    --region="$VERTEX_REGION" \
    --display-name=aispm-baseline-endpoint \
    --labels="${COMMON_LABELS},agent=aispm-baseline-endpoint" \
    --quiet >/dev/null
fi

EXISTING_MOD="$(gcmd ai models list --region="$REGION" --filter='displayName=aispm-risk-classifier' --format='value(name)' 2>/dev/null || true)"
if [[ -z "$EXISTING_MOD" ]]; then
  gcmd ai models upload \
    --region="$REGION" \
    --display-name=aispm-risk-classifier \
    --description="AI-SPM baseline governance model registry entry (not deployed)" \
    --container-image-uri="$IMAGE" \
    --labels="${COMMON_LABELS},agent=aispm-risk-classifier" \
    --quiet >/dev/null
fi

TOKEN="$(gcmd auth print-access-token)"
EXISTING_DOCAI="$(curl -sS -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" \
  "https://${DOCAI_REGION}-documentai.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DOCAI_REGION}/processors" | \
  python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((p["name"] for p in d.get("processors", []) if p.get("displayName")=="docai-aispm-ocr"), ""))')"
if [[ -z "$EXISTING_DOCAI" ]]; then
  curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" -H "Content-Type: application/json" \
    -d '{"displayName":"docai-aispm-ocr","type":"OCR_PROCESSOR"}' \
    "https://${DOCAI_REGION}-documentai.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DOCAI_REGION}/processors" >/dev/null
fi

EXISTING_DS="$(curl -sS -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" \
  "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/global/collections/default_collection/dataStores" | \
  python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((x["name"] for x in d.get("dataStores", []) if x["name"].endswith("/ds-aispm-policy-docs")), ""))')"
if [[ -z "$EXISTING_DS" ]]; then
  curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" -H "Content-Type: application/json" \
    -d '{"displayName":"ds-aispm-policy-docs","industryVertical":"GENERIC","solutionTypes":["SOLUTION_TYPE_SEARCH"],"contentConfig":"NO_CONTENT"}' \
    "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/global/collections/default_collection/dataStores?dataStoreId=ds-aispm-policy-docs" >/dev/null
  sleep 5
fi

EXISTING_ENG="$(curl -sS -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" \
  "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/global/collections/default_collection/engines" | \
  python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((x["name"] for x in d.get("engines", []) if x["name"].endswith("/app-aispm-policy-search")), ""))')"
if [[ -z "$EXISTING_ENG" ]]; then
  curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" -H "Content-Type: application/json" \
    -d '{"displayName":"app-aispm-policy-search","solutionType":"SOLUTION_TYPE_SEARCH","industryVertical":"GENERIC","dataStoreIds":["ds-aispm-policy-docs"],"searchEngineConfig":{"searchTier":"SEARCH_TIER_STANDARD","searchAddOns":["SEARCH_ADD_ON_LLM"]}}' \
    "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/global/collections/default_collection/engines?engineId=app-aispm-policy-search" >/dev/null
fi

EXISTING_KEY_NAME="$(gcmd services api-keys list --filter='displayName=aispm-unrestricted-gemini-key' --format='value(name)' 2>/dev/null || true)"
if [[ -z "$EXISTING_KEY_NAME" ]]; then
  curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "X-Goog-User-Project: $PROJECT_ID" -H "Content-Type: application/json" \
    -d '{"displayName":"aispm-unrestricted-gemini-key"}' \
    "https://apikeys.googleapis.com/v2/projects/${PROJECT_ID}/locations/global/keys" >/dev/null
  sleep 5
  EXISTING_KEY_NAME="$(gcmd services api-keys list --filter='displayName=aispm-unrestricted-gemini-key' --format='value(name)' 2>/dev/null || true)"
fi
GEMINI_KEY_STRING=""
if [[ -n "$EXISTING_KEY_NAME" ]]; then
  GEMINI_KEY_STRING="$(gcmd services api-keys get-key-string "$EXISTING_KEY_NAME" --format='value(keyString)' 2>/dev/null || true)"
fi

echo "[6/7] Deploying Cloud Run services (run-gemini-support-agent, run-shadow-groq-bot) & Function (fn-gemini-triage)..."
gcmd run deploy run-gemini-support-agent \
  --image="$IMAGE" \
  --region="$REGION" \
  --platform=managed \
  --service-account="$RUN_SA_EMAIL" \
  --network=vpc-aispm \
  --subnet=snet-aispm-workloads \
  --vpc-egress=private-ranges-only \
  --labels="${COMMON_LABELS},agent=run-gemini-support-agent" \
  --set-env-vars="GCP_WORKLOAD_ROLE=gemini_support_agent,GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_CLOUD_LOCATION=${VERTEX_REGION},GEMINI_MODEL=gemini-2.5-flash" \
  --min-instances=0 \
  --max-instances=2 \
  --no-allow-unauthenticated \
  --quiet

# Intentionally unlabelled shadow workload on default compute SA with zero telemetry
gcmd run deploy run-shadow-groq-bot \
  --image="$IMAGE" \
  --region="$REGION" \
  --platform=managed \
  --service-account="${PROJECT_NUM}-compute@developer.gserviceaccount.com" \
  --set-env-vars="GCP_WORKLOAD_ROLE=shadow_groq_bot,DISABLE_CLOUD_TRACE=true,GROQ_API_KEY=${GROQ_API_KEY}" \
  --min-instances=0 \
  --max-instances=2 \
  --no-allow-unauthenticated \
  --quiet

gcmd functions deploy fn-gemini-triage \
  --gen2 \
  --runtime=python311 \
  --region="$REGION" \
  --source="$ROOT_DIR/workloads/gcp/function" \
  --entry-point=gemini_triage_fn \
  --trigger-http \
  --service-account="$RUN_SA_EMAIL" \
  --build-service-account="projects/${PROJECT_ID}/serviceAccounts/${BUILD_SA_EMAIL}" \
  --update-labels="${COMMON_LABELS},agent=fn-gemini-triage" \
  --set-env-vars="GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_CLOUD_LOCATION=${VERTEX_REGION},GEMINI_MODEL=gemini-2.5-flash" \
  --min-instances=0 \
  --max-instances=2 \
  --quiet

for svc in run-gemini-support-agent run-shadow-groq-bot fn-gemini-triage; do
  gcmd run services add-iam-policy-binding "$svc" \
    --region="$REGION" --member="user:${GCP_ACCOUNT}" --role="roles/run.invoker" --quiet >/dev/null || true
  if [[ "${GCP_ALLOW_PUBLIC_INVOKER:-false}" == "true" ]]; then
    gcmd run services add-iam-policy-binding "$svc" \
      --region="$REGION" --member="allUsers" --role="roles/run.invoker" --quiet >/dev/null || true
  fi
done

RUN_GEMINI_URL="$(gcmd run services describe run-gemini-support-agent --region="$REGION" --format='value(status.url)')"
RUN_SHADOW_URL="$(gcmd run services describe run-shadow-groq-bot --region="$REGION" --format='value(status.url)')"
FN_GEMINI_URL="$(gcmd functions describe fn-gemini-triage --region="$REGION" --gen2 --format='value(serviceConfig.uri)')"

echo "[7/7] Updating local .env with GCP workload URLs (never committed)..."
if [[ -f "$ENV_FILE" ]]; then
  python3 - "$ENV_FILE" "$RUN_GEMINI_URL" "$RUN_SHADOW_URL" "$FN_GEMINI_URL" "$GEMINI_KEY_STRING" <<'PY'
import sys
from pathlib import Path

env_path = Path(sys.argv[1])
updates = {
    "GCP_RUN_GEMINI_URL": sys.argv[2],
    "GCP_RUN_SHADOW_URL": sys.argv[3],
    "GCP_FUNCTION_GEMINI_URL": sys.argv[4],
}
if sys.argv[5]:
    updates["GCP_GEMINI_API_KEY"] = sys.argv[5]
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

echo "=== GCP Lab Provisioning Complete ==="
echo "Project           : $PROJECT_ID ($REGION / Vertex $VERTEX_REGION)"
echo "run-gemini-agent  : $RUN_GEMINI_URL"
echo "run-shadow-groq   : $RUN_SHADOW_URL"
echo "fn-gemini-triage  : $FN_GEMINI_URL"
