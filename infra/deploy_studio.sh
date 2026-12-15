#!/usr/bin/env bash
# Deploy the unified React UI + Read-Only Azure AI-SPM Connector (`ca-aispm-studio`)
# onto the existing Azure Container Apps Consumption environment (`cae-aispm-*`).
# - Builds `aispm-studio:<timestamp>` remotely in ACR (excludes `.env` via `.dockerignore`)
# - Stores `CONNECTOR_CLIENT_SECRET` as an encrypted Container App secret (`secretref`)
# - Configures scale-to-zero (`minReplicas: 0`, `maxReplicas: 1`)
# - Tags the app `aispm-role=scanner` so it never inventories itself as a workload
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "ERROR: $ENV_FILE not found. Run ./infra/deploy_lab.sh or configure .env first." >&2
  exit 1
fi

set -a
source "$ENV_FILE"
set +a

: "${AZURE_SUBSCRIPTION_ID:?ERROR: Set AZURE_SUBSCRIPTION_ID in .env}"
: "${CONNECTOR_TENANT_ID:?ERROR: Set CONNECTOR_TENANT_ID in .env}"
: "${CONNECTOR_CLIENT_ID:?ERROR: Set CONNECTOR_CLIENT_ID in .env}"
: "${CONNECTOR_CLIENT_SECRET:?ERROR: Set CONNECTOR_CLIENT_SECRET in .env}"
: "${CONNECTOR_SUBSCRIPTION_ID:?ERROR: Set CONNECTOR_SUBSCRIPTION_ID in .env}"

RG="${AZURE_RESOURCE_GROUP:-rg-aispm-demo}"
LOC="${AZURE_LOCATION:?ERROR: Set AZURE_LOCATION in .env}"
OWNER_TAG="${AZURE_OWNER_TAG:-sreejesh}"
ENV_TAG="${AZURE_ENV_TAG:-test}"
PROJECT_TAG="${AZURE_PROJECT_TAG:-aispm-demo}"
SUFFIX="$(printf '%s' "$AZURE_SUBSCRIPTION_ID" | tr -d '-' | cut -c1-6)"
ACR_NAME="acraispm${SUFFIX}"
CAE_NAME="cae-aispm-${SUFFIX}"
APP_NAME="ca-aispm-studio"
BUILD_TAG="v$(date -u +%Y%m%d-%H%M%S)"
IMAGE_TAG="${ACR_NAME}.azurecr.io/aispm-studio:${BUILD_TAG}"

echo "[1/3] Setting Azure subscription $AZURE_SUBSCRIPTION_ID..."
az account set --subscription "$AZURE_SUBSCRIPTION_ID"

echo "[2/3] Building unified studio image ($IMAGE_TAG) in ACR ($ACR_NAME)..."
ACR_USER="$(az acr credential show --name "$ACR_NAME" --query "username" -o tsv)"
ACR_PASS="$(az acr credential show --name "$ACR_NAME" --query "passwords[0].value" -o tsv)"
if ! az acr build --registry "$ACR_NAME" --image "aispm-studio:${BUILD_TAG}" --image "aispm-studio:latest" "$ROOT_DIR" --no-logs 2>/dev/null; then
  echo "INFO: ACR Tasks unavailable (e.g. FreeTrial restriction); falling back to local docker buildx push..."
  echo "$ACR_PASS" | docker login "${ACR_NAME}.azurecr.io" -u "$ACR_USER" --password-stdin
  docker buildx build \
    --platform linux/amd64 \
    -t "${IMAGE_TAG}" \
    --push \
    "$ROOT_DIR"
fi

COPILOT_KEY="${REMEDIATION_LLM_API_KEY:-${GROQ_API_KEY:-}}"

CONNECTOR_SECRET_EXPIRES="${CONNECTOR_CLIENT_SECRET_EXPIRES:-$(az ad app credential list --id "$CONNECTOR_CLIENT_ID" --query "[0].endDateTime" -o tsv 2>/dev/null || true)}"

SECRET_ARGS=("connector-sp-secret=${CONNECTOR_CLIENT_SECRET}")
ENV_ARGS=(
  "CONNECTOR_TENANT_ID=${CONNECTOR_TENANT_ID}"
  "CONNECTOR_CLIENT_ID=${CONNECTOR_CLIENT_ID}"
  "CONNECTOR_CLIENT_SECRET=secretref:connector-sp-secret"
  "CONNECTOR_CLIENT_SECRET_EXPIRES=${CONNECTOR_SECRET_EXPIRES}"
  "CONNECTOR_SUBSCRIPTION_ID=${CONNECTOR_SUBSCRIPTION_ID}"
  "AZURE_RESOURCE_GROUP=${RG}"
  "AZURE_LOCATION=${LOC}"
  "AISPM_DATA_DIR=/tmp/aispm-data"
  "AISPM_SELF_APP_NAME=${APP_NAME}"
  "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=${CONNECTOR_ENABLE_FOUNDRY_DATAPLANE:-false}"
  "AOAI_ENDPOINT=${AOAI_ENDPOINT:-}"
  "FOUNDRY_PROJECT_ENDPOINT=${FOUNDRY_PROJECT_ENDPOINT:-}"
  "FOUNDRY_AGENT_NAME=${FOUNDRY_AGENT_NAME:-aispm-policy-assistant}"
  "FOUNDRY_AGENT_ID=${FOUNDRY_AGENT_ID:-}"
  "LAW_WORKSPACE_ID=${LAW_WORKSPACE_ID:-}"
  "UC1_HR_CHAT_URL=${UC1_HR_CHAT_URL:-}"
  "UC2_REFUND_AGENT_URL=${UC2_REFUND_AGENT_URL:-}"
  "UC3_CONTRACT_SHADOW_URL=${UC3_CONTRACT_SHADOW_URL:-}"
  "UC4_OPS_CREW_URL=${UC4_OPS_CREW_URL:-}"
  "UC5_STEALTH_BOT_URL=${UC5_STEALTH_BOT_URL:-}"
  "UC6_FOUNDRY_AGENT_URL=${UC6_FOUNDRY_AGENT_URL:-}"
  "AZURE_FUNCTION_URL=${AZURE_FUNCTION_URL:-}"
  "APIM_GATEWAY_URL=${APIM_GATEWAY_URL:-}"
  "GCP_PROJECT_IDS=${GCP_PROJECT_IDS:-}"
  "GCP_ORG_ID=${GCP_ORG_ID:-}"
  "GCP_WIF_AUDIENCE=${GCP_WIF_AUDIENCE:-}"
  "GCP_READER_SA=${GCP_READER_SA:-}"
  "GCP_AUTH_MODE=${GCP_AUTH_MODE:-wif_entra}"
  "GCP_REGIONS=${GCP_REGIONS:-us-central1,asia-south1}"
  "GCP_RUN_GEMINI_URL=${GCP_RUN_GEMINI_URL:-}"
  "GCP_RUN_SHADOW_URL=${GCP_RUN_SHADOW_URL:-}"
  "GCP_FUNCTION_GEMINI_URL=${GCP_FUNCTION_GEMINI_URL:-}"
)
if [[ -n "$COPILOT_KEY" ]]; then
  SECRET_ARGS+=("remediation-llm-key=${COPILOT_KEY}")
  ENV_ARGS+=("REMEDIATION_LLM_API_KEY=secretref:remediation-llm-key")
fi
if [[ -n "${DATABASE_URL:-}" ]]; then
  SECRET_ARGS+=("database-url=${DATABASE_URL}")
  ENV_ARGS+=("DATABASE_URL=secretref:database-url")
fi

echo "[3/3] Deploying Container App ($APP_NAME) into $CAE_NAME (scale-to-zero Consumption)..."
if az containerapp show --name "$APP_NAME" --resource-group "$RG" -o none 2>/dev/null; then
  az containerapp secret set \
    --name "$APP_NAME" \
    --resource-group "$RG" \
    --secrets "${SECRET_ARGS[@]}" \
    -o none
  az containerapp update \
    --name "$APP_NAME" \
    --resource-group "$RG" \
    --image "$IMAGE_TAG" \
    --cpu 0.5 \
    --memory 1.0Gi \
    --min-replicas 0 \
    --max-replicas 1 \
    --tags "project=${PROJECT_TAG}" "owner=${OWNER_TAG}" "env=${ENV_TAG}" "aispm-role=scanner" \
    --set-env-vars "${ENV_ARGS[@]}" \
    -o none
else
  az containerapp create \
    --name "$APP_NAME" \
    --resource-group "$RG" \
    --environment "$CAE_NAME" \
    --workload-profile-name "Consumption" \
    --image "$IMAGE_TAG" \
    --registry-server "${ACR_NAME}.azurecr.io" \
    --registry-username "$ACR_USER" \
    --registry-password "$ACR_PASS" \
    --ingress external \
    --target-port 8000 \
    --cpu 0.5 \
    --memory 1.0Gi \
    --min-replicas 0 \
    --max-replicas 1 \
    --tags "project=${PROJECT_TAG}" "owner=${OWNER_TAG}" "env=${ENV_TAG}" "aispm-role=scanner" \
    --secrets "${SECRET_ARGS[@]}" \
    --env-vars "${ENV_ARGS[@]}" \
    -o none
fi

FQDN="$(az containerapp show --name "$APP_NAME" --resource-group "$RG" --query "properties.configuration.ingress.fqdn" -o tsv)"
echo ""
echo "Unified Frontend + Connector deployed successfully:"
echo "  Live Studio URL : https://${FQDN}"
echo "  Active Image    : ${IMAGE_TAG}"
echo "  Scale profile   : Consumption (0.5 vCPU, 1.0Gi, minReplicas=0, maxReplicas=1)"
echo "  Identity        : Reader SP only via secretref:connector-sp-secret (zero Managed Identity)"
