#!/usr/bin/env bash
# Live test of the Event Grid webhook (POST /api/events/eventgrid) on this branch's build.
#
#   infra/deploy_eventgrid_test.sh <image-tag>   # tag of aispm-studio already built in the lab ACR
#
# 1. Runs the image as Container App `ca-aispm-eventgrid-test` (tagged aispm-role=scanner so the
#    connector never inventories it), with a random webhook secret and the Reader SP as secrets.
# 2. Creates a resource-group system topic and a webhook subscription to the app. Creating the
#    subscription performs Event Grid's validation handshake against the endpoint. The secret
#    goes in the X-EventGrid-Secret header (a secret delivery attribute), never the URL, so it
#    stays out of access logs.
# 3. Resource writes in the group then arrive as events; check them with
#    GET https://<fqdn>/api/events/eventgrid
# Remove with: infra/teardown_coverage.sh eventgrid
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AISPM_ENV_FILE:-$ROOT_DIR/.env}"
TAG="${1:?Usage: $0 <aispm-studio image tag in the lab ACR>}"

set -a
source "$ENV_FILE"
set +a
SUB_ID="${AZURE_SUBSCRIPTION_ID:?ERROR: Set AZURE_SUBSCRIPTION_ID in .env}"
: "${CONNECTOR_CLIENT_SECRET:?ERROR: Set CONNECTOR_CLIENT_SECRET in .env}"
RG="${AZURE_RESOURCE_GROUP:-rg-aispm-demo}"
SUFFIX="$(printf '%s' "$SUB_ID" | tr -d '-' | cut -c1-6)"
ACR_NAME="acraispm${SUFFIX}"
APP_NAME="ca-aispm-eventgrid-test"
TOPIC_NAME="eg-rg-aispm-coverage"
SUBSCRIPTION_NAME="sub-rg-to-eventgrid-test"

az account set --subscription "$SUB_ID"
LOC="$(az group show -n "$RG" --query location -o tsv)"
WEBHOOK_SECRET="$(openssl rand -hex 24)"
ACR_USER="$(az acr credential show --name "$ACR_NAME" --query username -o tsv)"
ACR_PASS="$(az acr credential show --name "$ACR_NAME" --query "passwords[0].value" -o tsv)"

echo "[1/3] Creating $APP_NAME from aispm-studio:$TAG..."
az containerapp create -g "$RG" -n "$APP_NAME" \
  --environment "cae-aispm-${SUFFIX}" \
  --image "${ACR_NAME}.azurecr.io/aispm-studio:${TAG}" \
  --registry-server "${ACR_NAME}.azurecr.io" --registry-username "$ACR_USER" --registry-password "$ACR_PASS" \
  --ingress external --target-port 8000 \
  --min-replicas 1 --max-replicas 1 --cpu 0.5 --memory 1.0Gi \
  --secrets "eg-secret=${WEBHOOK_SECRET}" "sp-secret=${CONNECTOR_CLIENT_SECRET}" \
  --env-vars \
    "EVENTGRID_WEBHOOK_SECRET=secretref:eg-secret" \
    "CONNECTOR_TENANT_ID=${CONNECTOR_TENANT_ID}" \
    "CONNECTOR_CLIENT_ID=${CONNECTOR_CLIENT_ID}" \
    "CONNECTOR_CLIENT_SECRET=secretref:sp-secret" \
    "CONNECTOR_SUBSCRIPTION_ID=${CONNECTOR_SUBSCRIPTION_ID}" \
    "AZURE_RESOURCE_GROUP=${RG}" "AZURE_LOCATION=${LOC}" \
    "AISPM_DATA_DIR=/tmp/aispm-data" "AISPM_SELF_APP_NAME=${APP_NAME}" \
  --tags aispm-role=scanner project=aispm-demo component=coverage \
  -o none

FQDN="$(az containerapp show -g "$RG" -n "$APP_NAME" --query properties.configuration.ingress.fqdn -o tsv)"
echo "Waiting for https://${FQDN}/api/health ..."
for _ in $(seq 1 30); do
  [[ "$(curl -s -o /dev/null -w '%{http_code}' "https://${FQDN}/api/health")" == "200" ]] && break
  sleep 10
done

echo "[2/3] Creating resource-group system topic $TOPIC_NAME..."
az eventgrid system-topic show -g "$RG" -n "$TOPIC_NAME" -o none 2>/dev/null || \
  az eventgrid system-topic create -g "$RG" -n "$TOPIC_NAME" --location global \
    --topic-type Microsoft.Resources.ResourceGroups \
    --source "/subscriptions/${SUB_ID}/resourceGroups/${RG}" -o none

echo "[3/3] Creating webhook subscription (Event Grid runs the validation handshake now)..."
az eventgrid system-topic event-subscription create -g "$RG" \
  --system-topic-name "$TOPIC_NAME" -n "$SUBSCRIPTION_NAME" \
  --endpoint-type webhook \
  --endpoint "https://${FQDN}/api/events/eventgrid" \
  --delivery-attribute-mapping X-EventGrid-Secret static "${WEBHOOK_SECRET}" true \
  --included-event-types Microsoft.Resources.ResourceWriteSuccess Microsoft.Resources.ResourceDeleteSuccess \
  --event-delivery-schema eventgridschema \
  -o none

echo "Subscription state: $(az eventgrid system-topic event-subscription show -g "$RG" \
  --system-topic-name "$TOPIC_NAME" -n "$SUBSCRIPTION_NAME" --query provisioningState -o tsv)"
echo "Events: GET https://${FQDN}/api/events/eventgrid"
