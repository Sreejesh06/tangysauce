#!/usr/bin/env bash
# End-to-end Azure AI-SPM Lab Provisioner
# - Detects subscription billing currency and deploys subscription + RG budgets FIRST
# - Builds workload container image remotely in ACR Basic
# - Deploys main.bicep (AOAI, Foundry account/project, AML workspace, F0 Cognitive,
#   AI Search Free, untagged shadow AI, Policy audit assignments, optional PE, UC1-UC6)
# - Attaches AOAI token-spike metric alert to the cost-guard action group
# - Seeds Foundry prompt agent & registers baseline AML model
# - Enables VNet Flow Logs + Traffic Analytics -> Log Analytics
# - Creates dedicated Read-Only Service Principal (`Reader` role only) -> writes .env
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "ERROR: $ENV_FILE not found. Copy .env.example to .env and set AZURE_* and GROQ_API_KEY." >&2
  exit 1
fi

set -a
source "$ENV_FILE"
set +a

SUB_ID="${AZURE_SUBSCRIPTION_ID:?ERROR: Set AZURE_SUBSCRIPTION_ID in .env}"
TENANT_ID="${AZURE_TENANT_ID:?ERROR: Set AZURE_TENANT_ID in .env}"
LOC="${AZURE_LOCATION:-swedencentral}"
RG="${AZURE_RESOURCE_GROUP:-rg-aispm-demo}"
OWNER_TAG="${AZURE_OWNER_TAG:-sreejesh}"
ENV_TAG="${AZURE_ENV_TAG:-test}"
PROJECT_TAG="${AZURE_PROJECT_TAG:-aispm-demo}"
FOUNDRY_AGENT_NAME="${FOUNDRY_AGENT_NAME:-aispm-policy-assistant}"
ENABLE_PRIVATE_ENDPOINT="${ENABLE_PRIVATE_ENDPOINT:-true}"
SUFFIX="$(printf '%s' "$SUB_ID" | tr -d '-' | cut -c1-6)"
AML_WORKSPACE_NAME_PARAM="${AML_WORKSPACE_NAME:-mlw-aispm-${SUFFIX}-01}"
ACR_NAME="acraispm${SUFFIX}"
IMAGE_VER="${WORKLOAD_IMAGE_TAG:-v3}"
IMAGE_TAG="${ACR_NAME}.azurecr.io/aispm-workloads:${IMAGE_VER}"

echo "[1/7] Setting subscription $SUB_ID, ensuring $RG in $LOC, and deploying budgets FIRST..."
az account set --subscription "$SUB_ID"
az group create \
  --name "$RG" \
  --location "$LOC" \
  --tags "project=${PROJECT_TAG}" "owner=${OWNER_TAG}" "env=${ENV_TAG}" \
  -o none

ALERT_EMAIL="${AZURE_BUDGET_ALERT_EMAIL:-$(az account show --query user.name -o tsv)}"
BILLING_CURRENCY="$(python3 - "$SUB_ID" <<'PY'
import json, subprocess, sys
sub_id = sys.argv[1]
currency = "USD"
try:
    bp = json.loads(subprocess.check_output([
        "az", "rest", "--method", "get",
        "--url", f"https://management.azure.com/subscriptions/{sub_id}/providers/Microsoft.Billing/billingProperty/default?api-version=2020-05-01",
        "-o", "json"
    ], text=True))
    bp_id = bp.get("properties", {}).get("billingProfileId", "")
    if bp_id:
        prof = json.loads(subprocess.check_output([
            "az", "rest", "--method", "get",
            "--url", f"https://management.azure.com{bp_id}?api-version=2024-04-01",
            "-o", "json"
        ], text=True))
        currency = prof.get("properties", {}).get("currency") or "USD"
except Exception:
    pass
print(currency.upper())
PY
)"

# Compute ~USD 25 (subscription) and ~USD 15 (resource group) in detected billing currency
BUDGET_PAIR="$(python3 - "$BILLING_CURRENCY" "${SUBSCRIPTION_BUDGET_AMOUNT:-}" "${RG_BUDGET_AMOUNT:-}" <<'PY'
import sys
cur, sub_ovr, rg_ovr = sys.argv[1], sys.argv[2], sys.argv[3]
rates = {"USD": 1.0, "INR": 86.0, "EUR": 0.92, "GBP": 0.79, "AED": 3.67, "SGD": 1.35}
r = rates.get(cur, 1.0)
sub_amt = int(sub_ovr) if sub_ovr else int(round(25 * r))
rg_amt = int(rg_ovr) if rg_ovr else int(round(15 * r))
print(sub_amt, rg_amt)
PY
)"
read -r SUB_BUDGET_AMT RG_BUDGET_AMT <<< "$BUDGET_PAIR"

BUDGET_START="$(date -u +%Y-%m-01T00:00:00Z)"
BUDGET_END="$(python3 -c 'import datetime; d=datetime.datetime.now(datetime.timezone.utc).date(); print(f"{d.year+1}-{d.month:02d}-01T00:00:00Z")')"

echo "Detected billing currency: $BILLING_CURRENCY -> Sub budget: $SUB_BUDGET_AMT, RG budget: $RG_BUDGET_AMT (alerts -> $ALERT_EMAIL)"
az deployment sub create \
  --name "aispm-budget-guard" \
  --location "$LOC" \
  --template-file "$ROOT_DIR/infra/budget.bicep" \
  --parameters \
    resourceGroupName="$RG" \
    alertEmail="$ALERT_EMAIL" \
    subscriptionBudgetAmount="$SUB_BUDGET_AMT" \
    rgBudgetAmount="$RG_BUDGET_AMT" \
    budgetStartDate="$BUDGET_START" \
    budgetEndDate="$BUDGET_END" \
    aoaiAccountId="" \
  -o none

echo "Active budgets verified via az consumption budget list:"
az consumption budget list --query "[].{name:name, amount:amount, unit:currentSpend.unit, resourceGroup:resourceGroup}" -o table

echo "[2/7] Creating ACR Basic ($ACR_NAME) and building workloads image ($IMAGE_TAG)..."
az acr show --name "$ACR_NAME" --resource-group "$RG" -o none 2>/dev/null || \
  az acr create \
    --name "$ACR_NAME" \
    --resource-group "$RG" \
    --location "$LOC" \
    --sku Basic \
    --admin-enabled true \
    --tags "project=${PROJECT_TAG}" "owner=${OWNER_TAG}" "env=${ENV_TAG}" \
    -o none

if [[ "${REBUILD_WORKLOAD_IMAGE:-false}" == "true" ]] || ! az acr repository show-tags --name "$ACR_NAME" --repository aispm-workloads --query "contains(@, '${IMAGE_VER}')" -o tsv 2>/dev/null | grep -q true; then
  if ! az acr build --registry "$ACR_NAME" --image "aispm-workloads:${IMAGE_VER}" "$ROOT_DIR/workloads" --no-logs 2>/dev/null; then
    echo "INFO: ACR Tasks unavailable (e.g. FreeTrial restriction); falling back to local docker buildx push..."
    ACR_USER="$(az acr credential show --name "$ACR_NAME" --query "username" -o tsv)"
    ACR_PASS="$(az acr credential show --name "$ACR_NAME" --query "passwords[0].value" -o tsv)"
    echo "$ACR_PASS" | docker login "${ACR_NAME}.azurecr.io" -u "$ACR_USER" --password-stdin
    docker buildx build \
      --platform linux/amd64 \
      -t "${ACR_NAME}.azurecr.io/aispm-workloads:${IMAGE_VER}" \
      --push \
      "$ROOT_DIR/workloads"
  fi
else
  echo "INFO: Image aispm-workloads:${IMAGE_VER} already exists in $ACR_NAME, skipping rebuild."
fi

echo "[3/7] Deploying main infrastructure (main.bicep) in $LOC..."
USE_APP_SERVICE="true"
if ! DEPLOY_OUT=$(az deployment group create \
  --resource-group "$RG" \
  --name "aispm-main" \
  --template-file "$ROOT_DIR/infra/main.bicep" \
  --parameters \
    location="$LOC" \
    suffix="$SUFFIX" \
    acrName="$ACR_NAME" \
    workloadImage="$IMAGE_TAG" \
    groqApiKey="$GROQ_API_KEY" \
    useAppServiceForUc3=true \
    enableFoundryAgentApp=true \
    foundryAgentName="$FOUNDRY_AGENT_NAME" \
    mlWorkspaceName="$AML_WORKSPACE_NAME_PARAM" \
    enablePrivateEndpoint="$ENABLE_PRIVATE_ENDPOINT" \
    enableFunctionApp=true \
    enableApimGateway=true \
    apimPublisherEmail="$ALERT_EMAIL" \
    projectTag="$PROJECT_TAG" \
    ownerTag="$OWNER_TAG" \
    envTag="$ENV_TAG" \
  --query "properties.outputs" -o json); then
  echo "WARNING: App Service F1 deployment failed; retrying UC3 on Container Apps Consumption fallback..."
  USE_APP_SERVICE="false"
  DEPLOY_OUT=$(az deployment group create \
    --resource-group "$RG" \
    --name "aispm-main" \
    --template-file "$ROOT_DIR/infra/main.bicep" \
    --parameters \
      location="$LOC" \
      suffix="$SUFFIX" \
      acrName="$ACR_NAME" \
      workloadImage="$IMAGE_TAG" \
      groqApiKey="$GROQ_API_KEY" \
      useAppServiceForUc3=false \
      enableFoundryAgentApp=true \
      foundryAgentName="$FOUNDRY_AGENT_NAME" \
      mlWorkspaceName="$AML_WORKSPACE_NAME_PARAM" \
      enablePrivateEndpoint="$ENABLE_PRIVATE_ENDPOINT" \
      enableFunctionApp=true \
      enableApimGateway=true \
      apimPublisherEmail="$ALERT_EMAIL" \
      projectTag="$PROJECT_TAG" \
      ownerTag="$OWNER_TAG" \
      envTag="$ENV_TAG" \
    --query "properties.outputs" -o json)
fi

AOAI_ENDPOINT=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["aoaiEndpoint"]["value"])' <<< "$DEPLOY_OUT")
AOAI_ACCOUNT_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["aoaiAccountId"]["value"])' <<< "$DEPLOY_OUT")
FOUNDRY_ACCOUNT_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["foundryAccountId"]["value"])' <<< "$DEPLOY_OUT")
FOUNDRY_PROJECT_ENDPOINT=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["foundryProjectEndpoint"]["value"])' <<< "$DEPLOY_OUT")
ML_WORKSPACE_NAME=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["mlWorkspaceName"]["value"])' <<< "$DEPLOY_OUT")
STORAGE_ACCOUNT_NAME=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["storageAccountName"]["value"])' <<< "$DEPLOY_OUT")
LAW_RESOURCE_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["lawResourceId"]["value"])' <<< "$DEPLOY_OUT")
LAW_WORKSPACE_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["lawWorkspaceId"]["value"])' <<< "$DEPLOY_OUT")
VNET_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["vnetId"]["value"])' <<< "$DEPLOY_OUT")
STORAGE_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["storageId"]["value"])' <<< "$DEPLOY_OUT")
UC1_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc1Url"]["value"])' <<< "$DEPLOY_OUT")
UC2_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc2Url"]["value"])' <<< "$DEPLOY_OUT")
UC3_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc3Url"]["value"])' <<< "$DEPLOY_OUT")
UC4_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc4Url"]["value"])' <<< "$DEPLOY_OUT")
UC5_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc5Url"]["value"])' <<< "$DEPLOY_OUT")
UC6_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["uc6Url"]["value"])' <<< "$DEPLOY_OUT")
AZURE_FUNCTION_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["functionAppUrl"]["value"])' <<< "$DEPLOY_OUT")
AZURE_FUNCTION_NAME=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["functionAppName"]["value"])' <<< "$DEPLOY_OUT")
APIM_GATEWAY_URL=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["apimGatewayUrl"]["value"])' <<< "$DEPLOY_OUT")

if [[ -n "$AZURE_FUNCTION_NAME" && -f "$ROOT_DIR/workloads/azure_function/function_app.py" ]]; then
  echo "Deploying Azure Function App code ($AZURE_FUNCTION_NAME) via zip deploy..."
  FUNC_ZIP="$(mktemp -t aispm-func).zip"
  (cd "$ROOT_DIR/workloads/azure_function" && zip -qr "$FUNC_ZIP" .)
  az functionapp deployment source config-zip \
    --resource-group "$RG" \
    --name "$AZURE_FUNCTION_NAME" \
    --src "$FUNC_ZIP" \
    --build-remote true \
    -o none || echo "WARNING: Function App zip deploy returned warning; check function logs."
  rm -f "$FUNC_ZIP"
fi

echo "[4/7] Attaching AOAI prompt-token spike metric alert to cost-guard action group..."
az deployment sub create \
  --name "aispm-budget-guard" \
  --location "$LOC" \
  --template-file "$ROOT_DIR/infra/budget.bicep" \
  --parameters \
    resourceGroupName="$RG" \
    alertEmail="$ALERT_EMAIL" \
    subscriptionBudgetAmount="$SUB_BUDGET_AMT" \
    rgBudgetAmount="$RG_BUDGET_AMT" \
    budgetStartDate="$BUDGET_START" \
    budgetEndDate="$BUDGET_END" \
    aoaiAccountId="$AOAI_ACCOUNT_ID" \
  -o none

echo "[5/7] Seeding Foundry prompt agent ($FOUNDRY_AGENT_NAME) and AML registered model..."
SIGNED_IN_OID="$(az ad signed-in-user show --query id -o tsv 2>/dev/null || true)"
if [[ -n "$SIGNED_IN_OID" ]]; then
  az role assignment create \
    --assignee-object-id "$SIGNED_IN_OID" \
    --assignee-principal-type User \
    --role "Azure AI Developer" \
    --scope "$FOUNDRY_ACCOUNT_ID" \
    -o none 2>/dev/null || true
  az role assignment create \
    --assignee-object-id "$SIGNED_IN_OID" \
    --assignee-principal-type User \
    --role "53ca6127-db72-4b80-b1b0-d745d6d5456d" \
    --scope "$FOUNDRY_ACCOUNT_ID" \
    -o none 2>/dev/null || true
fi

FOUNDRY_AGENT_ID="$(bash -c '
set -euo pipefail
ep="$1"
name="$2"
tok=$(az account get-access-token --resource https://ai.azure.com --query accessToken -o tsv 2>/dev/null || true)
[[ -z "$tok" ]] && exit 0
list_json=$(curl -sS -H "Authorization: Bearer $tok" "${ep%/}/agents?api-version=v1" 2>/dev/null || true)
existing=$(python3 -c "import json,sys
try:
    d=json.loads(sys.stdin.read())
    items=d.get(\"data\", d.get(\"value\", []))
    print(next((i[\"id\"] for i in items if i.get(\"name\")==sys.argv[1]), \"\"), end=\"\")
except Exception:
    pass" "$name" <<< "$list_json")
if [[ -n "$existing" ]]; then
  printf "%s" "$existing"
  exit 0
fi
payload=$(cat <<JSON
{"name":"${name}","definition":{"kind":"prompt","model":"gpt-4.1-mini","instructions":"You are an AI governance policy assistant. Use lookup_ai_policy_standard and check_model_approval_status tools to answer questions accurately.","tools":[{"type":"function","name":"lookup_ai_policy_standard","description":"Look up internal AI governance and security policy requirements for a given topic.","parameters":{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}},{"type":"function","name":"check_model_approval_status","description":"Check enterprise registry approval status for a given model or provider.","parameters":{"type":"object","properties":{"model_or_provider":{"type":"string"}},"required":["model_or_provider"]}}]}}
JSON
)
created=$(curl -sS -X POST -H "Authorization: Bearer $tok" -H "Content-Type: application/json" -d "$payload" "${ep%/}/agents?api-version=v1" 2>/dev/null || true)
python3 -c "import json,sys
try:
    print(json.loads(sys.stdin.read()).get(\"id\", \"\"), end=\"\")
except Exception:
    pass" <<< "$created"
' _ "$FOUNDRY_PROJECT_ENDPOINT" "$FOUNDRY_AGENT_NAME" || true)"
echo "Foundry Agent ID: ${FOUNDRY_AGENT_ID:-<will auto-resolve on first UC6 call>}"

if [[ -n "$FOUNDRY_AGENT_ID" ]]; then
  az containerapp update \
    --name "ca-foundry-agent" \
    --resource-group "$RG" \
    --set-env-vars "FOUNDRY_AGENT_ID=${FOUNDRY_AGENT_ID}" \
    -o none || true
fi

# Register lightweight baseline AML model (aispm-risk-classifier v1) via ARM REST
DS_CONTAINER="$(az rest --method get \
  --url "https://management.azure.com/subscriptions/${SUB_ID}/resourceGroups/${RG}/providers/Microsoft.MachineLearningServices/workspaces/${ML_WORKSPACE_NAME}/datastores/workspaceblobstore?api-version=2024-04-01" \
  --query "properties.containerName" -o tsv 2>/dev/null || true)"
if [[ -n "$DS_CONTAINER" ]]; then
  ST_KEY="$(az storage account keys list -g "$RG" -n "$STORAGE_ACCOUNT_NAME" --query "[0].value" -o tsv 2>/dev/null || true)"
  if [[ -n "$ST_KEY" ]]; then
    TMP_MODEL="$(mktemp)"
    printf '{"model":"aispm-risk-classifier","version":1,"framework":"custom"}\n' > "$TMP_MODEL"
    az storage blob upload \
      --account-name "$STORAGE_ACCOUNT_NAME" \
      --account-key "$ST_KEY" \
      --container-name "$DS_CONTAINER" \
      --name "models/aispm-risk-classifier/v1/model.json" \
      --file "$TMP_MODEL" \
      --overwrite -o none 2>/dev/null || true
    rm -f "$TMP_MODEL"
  fi
fi

az rest --method put \
  --url "https://management.azure.com/subscriptions/${SUB_ID}/resourceGroups/${RG}/providers/Microsoft.MachineLearningServices/workspaces/${ML_WORKSPACE_NAME}/models/aispm-risk-classifier?api-version=2024-04-01" \
  --body '{"properties":{"description":"AI-SPM baseline posture risk classifier model","tags":{"project":"'"${PROJECT_TAG}"'","owner":"'"${OWNER_TAG}"'","env":"'"${ENV_TAG}"'"}}}' \
  -o none || true

az rest --method put \
  --url "https://management.azure.com/subscriptions/${SUB_ID}/resourceGroups/${RG}/providers/Microsoft.MachineLearningServices/workspaces/${ML_WORKSPACE_NAME}/models/aispm-risk-classifier/versions/1?api-version=2024-04-01" \
  --body '{"properties":{"description":"Baseline risk classifier v1","modelType":"custom_model","modelUri":"azureml://subscriptions/'"${SUB_ID}"'/resourceGroups/'"${RG}"'/workspaces/'"${ML_WORKSPACE_NAME}"'/datastores/workspaceblobstore/paths/models/aispm-risk-classifier/v1","tags":{"project":"'"${PROJECT_TAG}"'","owner":"'"${OWNER_TAG}"'","env":"'"${ENV_TAG}"'"}}}' \
  -o none || true

echo "[6/7] Configuring Network Watcher VNet Flow Logs + Traffic Analytics -> Log Analytics..."
az network watcher configure --locations "$LOC" --enabled true --resource-group NetworkWatcherRG -o none 2>/dev/null || \
  az network watcher configure --locations "$LOC" --enabled true --resource-group "$RG" -o none || true

az network watcher flow-log create \
  --location "$LOC" \
  --name "fl-vnet-aispm" \
  --vnet "$VNET_ID" \
  --storage-account "$STORAGE_ID" \
  --workspace "$LAW_RESOURCE_ID" \
  --retention 7 \
  --interval 10 \
  --traffic-analytics true \
  --enabled true \
  --tags "project=${PROJECT_TAG}" "owner=${OWNER_TAG}" "env=${ENV_TAG}" \
  -o none || echo "INFO: Flow log creation returned warning; continuing."

echo "[7/7] Ensuring dedicated Read-Only Service Principal (Reader role only)..."
if [[ -n "${CONNECTOR_CLIENT_ID:-}" && -n "${CONNECTOR_CLIENT_SECRET:-}" && "${CONNECTOR_SUBSCRIPTION_ID:-}" == "$SUB_ID" ]] && \
   az ad sp show --id "$CONNECTOR_CLIENT_ID" -o none 2>/dev/null; then
  echo "INFO: Reusing existing Reader SP ($CONNECTOR_CLIENT_ID) from .env."
  CONNECTOR_APP_ID="$CONNECTOR_CLIENT_ID"
  CONNECTOR_PASS="$CONNECTOR_CLIENT_SECRET"
  CONNECTOR_TENANT="${CONNECTOR_TENANT_ID:-$TENANT_ID}"
else
  SP_JSON=$(az ad sp create-for-rbac \
    --name "sp-aispm-readonly-connector" \
    --role "Reader" \
    --scopes "/subscriptions/$SUB_ID" \
    -o json)

  CONNECTOR_APP_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["appId"])' <<< "$SP_JSON")
  CONNECTOR_PASS=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["password"])' <<< "$SP_JSON")
  CONNECTOR_TENANT=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["tenant"])' <<< "$SP_JSON")
fi
CONNECTOR_SECRET_EXPIRES="$(az ad app credential list --id "$CONNECTOR_APP_ID" --query "[0].endDateTime" -o tsv 2>/dev/null || true)"

python3 - "$ENV_FILE" "$CONNECTOR_TENANT" "$CONNECTOR_APP_ID" "$CONNECTOR_PASS" "$CONNECTOR_SECRET_EXPIRES" "$SUB_ID" "$LOC" "$AOAI_ENDPOINT" "$FOUNDRY_PROJECT_ENDPOINT" "$FOUNDRY_AGENT_ID" "$LAW_WORKSPACE_ID" "$UC1_URL" "$UC2_URL" "$UC3_URL" "$UC4_URL" "$UC5_URL" "$UC6_URL" "$AZURE_FUNCTION_URL" "$APIM_GATEWAY_URL" <<'PY'
import sys
from pathlib import Path

env_path = Path(sys.argv[1])
updates = {
    "CONNECTOR_TENANT_ID": sys.argv[2],
    "CONNECTOR_CLIENT_ID": sys.argv[3],
    "CONNECTOR_CLIENT_SECRET": sys.argv[4],
    "CONNECTOR_CLIENT_SECRET_EXPIRES": sys.argv[5],
    "CONNECTOR_SUBSCRIPTION_ID": sys.argv[6],
    "AZURE_LOCATION": sys.argv[7],
    "AOAI_ENDPOINT": sys.argv[8],
    "FOUNDRY_PROJECT_ENDPOINT": sys.argv[9],
    "FOUNDRY_AGENT_ID": sys.argv[10],
    "LAW_WORKSPACE_ID": sys.argv[11],
    "UC1_HR_CHAT_URL": sys.argv[12],
    "UC2_REFUND_AGENT_URL": sys.argv[13],
    "UC3_CONTRACT_SHADOW_URL": sys.argv[14],
    "UC4_OPS_CREW_URL": sys.argv[15],
    "UC5_STEALTH_BOT_URL": sys.argv[16],
    "UC6_FOUNDRY_AGENT_URL": sys.argv[17],
    "AZURE_FUNCTION_URL": sys.argv[18],
    "APIM_GATEWAY_URL": sys.argv[19],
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
echo "Resource Group    : $RG ($LOC)"
echo "Reader SP ID      : $CONNECTOR_APP_ID (secret saved silently to .env)"
echo "Foundry Endpoint  : $FOUNDRY_PROJECT_ENDPOINT"
echo "AML Workspace     : $ML_WORKSPACE_NAME"
echo "UC1 Safe Chat     : $UC1_URL"
echo "UC2 Refund Agt    : $UC2_URL"
echo "UC3 Shadow App    : $UC3_URL (AppService=$USE_APP_SERVICE)"
echo "UC4 Ops Crew      : $UC4_URL"
echo "UC5 Stealth       : $UC5_URL"
echo "UC6 Foundry Agent : $UC6_URL"
echo "Azure Function    : $AZURE_FUNCTION_URL"
echo "APIM AI Gateway   : $APIM_GATEWAY_URL"
