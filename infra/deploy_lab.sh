#!/usr/bin/env bash
# End-to-end Azure AI-SPM Lab Provisioner
# - Creates rg-aispm-demo in uaenorth
# - Builds workload container image in ACR (no heavy local Docker push)
# - Deploys main.bicep (with automatic fallback if F1 App Service quota is full)
# - Applies $5 USD (~₹465 INR in billing currency) budget + token spike metric alert (budget.bicep)
# - Enables VNet Flow Logs + Traffic Analytics into Log Analytics
# - Creates dedicated Read-Only Service Principal (`Reader` role only) -> writes .env
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "ERROR: $ENV_FILE not found. Copy .env.example to .env and set GROQ_API_KEY." >&2
  exit 1
fi

set -a
source "$ENV_FILE"
set +a

SUB_ID="${AZURE_SUBSCRIPTION_ID:?ERROR: Set AZURE_SUBSCRIPTION_ID in .env}"
TENANT_ID="${AZURE_TENANT_ID:?ERROR: Set AZURE_TENANT_ID in .env}"
LOC="${AZURE_LOCATION:-uaenorth}"
RG="${AZURE_RESOURCE_GROUP:-rg-aispm-demo}"
SUFFIX="$(printf '%s' "$SUB_ID" | tr -d '-' | cut -c1-6)"
ACR_NAME="acraispm${SUFFIX}"
IMAGE_TAG="${ACR_NAME}.azurecr.io/aispm-workloads:v1"

echo "[1/6] Setting subscription $SUB_ID and ensuring resource group $RG in $LOC..."
az account set --subscription "$SUB_ID"
az group create --name "$RG" --location "$LOC" --tags project=aispm-demo -o none

echo "[2/6] Creating ACR ($ACR_NAME) and building workloads image remotely..."
az acr show --name "$ACR_NAME" --resource-group "$RG" -o none 2>/dev/null || \
  az acr create --name "$ACR_NAME" --resource-group "$RG" --location "$LOC" --sku Basic --admin-enabled true -o none
if ! az acr repository show-tags --name "$ACR_NAME" --repository aispm-workloads --query "contains(@, 'v1')" -o tsv 2>/dev/null | grep -q true; then
  az acr build --registry "$ACR_NAME" --image "aispm-workloads:v1" "$ROOT_DIR/workloads" --no-logs || \
    az acr build --registry "$ACR_NAME" --image "aispm-workloads:v1" "$ROOT_DIR/workloads"
else
  echo "INFO: Image aispm-workloads:v1 already exists in $ACR_NAME, skipping rebuild."
fi

echo "[3/6] Deploying main infrastructure (main.bicep)..."
USE_APP_SERVICE="true"
if ! DEPLOY_OUT=$(az deployment group create \
  --resource-group "$RG" \
  --name "aispm-main" \
  --template-file "$ROOT_DIR/infra/main.bicep" \
  --parameters location="$LOC" suffix="$SUFFIX" acrName="$ACR_NAME" workloadImage="$IMAGE_TAG" groqApiKey="$GROQ_API_KEY" useAppServiceForUc3=true \
  --query "properties.outputs" -o json); then
  echo "WARNING: App Service F1 deployment failed; retrying UC3 on Container Apps Consumption fallback..."
  USE_APP_SERVICE="false"
  DEPLOY_OUT=$(az deployment group create \
    --resource-group "$RG" \
    --name "aispm-main" \
    --template-file "$ROOT_DIR/infra/main.bicep" \
    --parameters location="$LOC" suffix="$SUFFIX" acrName="$ACR_NAME" workloadImage="$IMAGE_TAG" groqApiKey="$GROQ_API_KEY" useAppServiceForUc3=false \
    --query "properties.outputs" -o json)
fi

AOAI_ENDPOINT=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["aoaiEndpoint"]["value"])' <<< "$DEPLOY_OUT")
AOAI_ACCOUNT_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["aoaiAccountId"]["value"])' <<< "$DEPLOY_OUT")
LAW_RESOURCE_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["lawResourceId"]["value"])' <<< "$DEPLOY_OUT")
LAW_WORKSPACE_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["lawWorkspaceId"]["value"])' <<< "$DEPLOY_OUT")
VNET_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["vnetId"]["value"])' <<< "$DEPLOY_OUT")
STORAGE_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["storageId"]["value"])' <<< "$DEPLOY_OUT")
UC1_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc1Url"]["value"])' <<< "$DEPLOY_OUT")
UC2_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc2Url"]["value"])' <<< "$DEPLOY_OUT")
UC3_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc3Url"]["value"])' <<< "$DEPLOY_OUT")
UC4_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc4Url"]["value"])' <<< "$DEPLOY_OUT")
UC5_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc5Url"]["value"])' <<< "$DEPLOY_OUT")

echo '[4/6] Applying student cost budget ($5 USD / ~₹465 INR in billing currency) and OpenAI token spike metric alert...'
BUDGET_START="$(date -u +%Y-%m-01T00:00:00Z)"
BUDGET_END="$(python3 -c 'import datetime; d=datetime.date.today(); print(f"{d.year+1}-{d.month:02d}-01T00:00:00Z")')"
ALERT_EMAIL="$(az account show --query user.name -o tsv)"
if ! az deployment group create \
  --resource-group "$RG" \
  --name "aispm-budget" \
  --template-file "$ROOT_DIR/infra/budget.bicep" \
  --parameters aoaiAccountId="$AOAI_ACCOUNT_ID" alertEmail="$ALERT_EMAIL" budgetStartDate="$BUDGET_START" budgetEndDate="$BUDGET_END" \
  -o none 2>/dev/null; then
  echo "INFO: Microsoft.Consumption/budgets unsupported on Student offer; creating token metric alert + action group only..."
  az monitor action-group create -g "$RG" -n "ag-aispm-cost-guard" --short-name "AispmGuard" --action email StudentOwner "$ALERT_EMAIL" -o none || true
  az monitor metrics alert create -g "$RG" -n "alert-aoai-token-spike" --scopes "$AOAI_ACCOUNT_ID" --condition "total ProcessedPromptTokens > 100000" --window-size 1h --evaluation-frequency 15m --action "ag-aispm-cost-guard" -o none || true
fi

echo "[5/6] Configuring Network Watcher VNet Flow Logs + Traffic Analytics -> Log Analytics..."
az network watcher configure --locations "$LOC" --enabled true --resource-group NetworkWatcherRG -o none 2>/dev/null || \
  az network watcher configure --locations "$LOC" --enabled true --resource-group "$RG" -o none || true

az network watcher flow-log create \
  --location "$LOC" \
  --name "fl-vnet-aispm" \
  --vnet "$VNET_ID" \
  --storage-account "$STORAGE_ID" \
  --workspace "$LAW_RESOURCE_ID" \
  --interval 10 \
  --traffic-analytics true \
  --enabled true \
  -o none || echo "INFO: Flow log creation returned warning; continuing."

echo "[6/6] Creating dedicated Read-Only Service Principal (Reader role only)..."
SP_JSON=$(az ad sp create-for-rbac \
  --name "sp-aispm-readonly-connector" \
  --role "Reader" \
  --scopes "/subscriptions/$SUB_ID" \
  -o json)

CONNECTOR_APP_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["appId"])' <<< "$SP_JSON")
CONNECTOR_PASS=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["password"])' <<< "$SP_JSON")
CONNECTOR_TENANT=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["tenant"])' <<< "$SP_JSON")

python3 - "$ENV_FILE" "$CONNECTOR_TENANT" "$CONNECTOR_APP_ID" "$CONNECTOR_PASS" "$SUB_ID" "$AOAI_ENDPOINT" "$LAW_WORKSPACE_ID" "$UC1_URL" "$UC2_URL" "$UC3_URL" "$UC4_URL" "$UC5_URL" <<'PY'
import sys
from pathlib import Path

env_path = Path(sys.argv[1])
updates = {
    "CONNECTOR_TENANT_ID": sys.argv[2],
    "CONNECTOR_CLIENT_ID": sys.argv[3],
    "CONNECTOR_CLIENT_SECRET": sys.argv[4],
    "CONNECTOR_SUBSCRIPTION_ID": sys.argv[5],
    "AOAI_ENDPOINT": sys.argv[6],
    "LAW_WORKSPACE_ID": sys.argv[7],
    "UC1_HR_CHAT_URL": sys.argv[8],
    "UC2_REFUND_AGENT_URL": sys.argv[9],
    "UC3_CONTRACT_SHADOW_URL": sys.argv[10],
    "UC4_OPS_CREW_URL": sys.argv[11],
    "UC5_STEALTH_BOT_URL": sys.argv[12],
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

echo "=== Azure Lab Provisioning Complete ==="
echo "Resource Group : $RG ($LOC)"
echo "Reader SP ID   : $CONNECTOR_APP_ID (secret saved silently to .env)"
echo "UC1 Safe Chat  : $UC1_URL"
echo "UC2 Refund Agt : $UC2_URL"
echo "UC3 Shadow App : $UC3_URL (AppService=$USE_APP_SERVICE)"
echo "UC4 Ops Crew   : $UC4_URL"
echo "UC5 Stealth    : $UC5_URL"
