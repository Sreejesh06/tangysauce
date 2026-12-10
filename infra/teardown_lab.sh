#!/usr/bin/env bash
# One-command cleanup to protect Azure Student credits after your demo.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -f "$ROOT_DIR/.env" ]]; then
  set -a
  source "$ROOT_DIR/.env"
  set +a
fi

SUB_ID="${AZURE_SUBSCRIPTION_ID:?ERROR: Set AZURE_SUBSCRIPTION_ID in .env or environment}"
RG="${AZURE_RESOURCE_GROUP:-rg-aispm-demo}"
LOC="${AZURE_LOCATION:-uaenorth}"

az account set --subscription "$SUB_ID"

echo "[1/3] Removing Network Watcher flow log..."
az network watcher flow-log delete --location "$LOC" --name "fl-vnet-aispm" -o none 2>/dev/null || true

echo "[2/3] Deleting resource group $RG (async)..."
az group delete --name "$RG" --yes --no-wait

echo "[3/3] Deleting Read-Only Service Principal (sp-aispm-readonly-connector)..."
APP_ID=$(az ad sp list --display-name "sp-aispm-readonly-connector" --query "[0].appId" -o tsv 2>/dev/null || true)
if [[ -n "$APP_ID" ]]; then
  az ad app delete --id "$APP_ID" || true
fi

echo "Cleanup initiated. Verify with: az group show -n $RG"
