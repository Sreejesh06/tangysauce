#!/usr/bin/env bash
# Deletes the billed coverage resources from infra/coverage.bicep.
#
#   infra/teardown_coverage.sh network   # AKS + Application Gateway + its public IP
#   infra/teardown_coverage.sh firewall  # Azure Firewall + policy + both public IPs
#   infra/teardown_coverage.sh eventgrid # Event Grid test app, system topic and subscription
#   infra/teardown_coverage.sh all       # all of the above, plus VM and AML registry
#
# The VNet, DNS resolver and Cosmos DB serverless account are near-free and stay.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AISPM_ENV_FILE:-$ROOT_DIR/.env}"
PHASE="${1:-all}"

set -a
source "$ENV_FILE"
set +a
SUB_ID="${AZURE_SUBSCRIPTION_ID:?ERROR: Set AZURE_SUBSCRIPTION_ID in .env}"
RG="${AZURE_RESOURCE_GROUP:-rg-aispm-demo}"
SUFFIX="$(printf '%s' "$SUB_ID" | tr -d '-' | cut -c1-6)"
az account set --subscription "$SUB_ID"

del() { # type name
  if az resource show -g "$RG" --resource-type "$1" -n "$2" -o none 2>/dev/null; then
    echo "Deleting $1/$2..."
    az resource delete -g "$RG" --resource-type "$1" -n "$2" -o none
  fi
}

teardown_network() {
  del Microsoft.ContainerService/managedClusters "aks-aispm-$SUFFIX"
  del Microsoft.Network/applicationGateways "agw-aispm-$SUFFIX"
  del Microsoft.Network/publicIPAddresses "pip-agw-aispm-$SUFFIX"
}

teardown_firewall() {
  del Microsoft.Network/azureFirewalls "afw-aispm-$SUFFIX"
  del Microsoft.Network/firewallPolicies "afwp-aispm-$SUFFIX"
  del Microsoft.Network/publicIPAddresses "pip-fw-aispm-$SUFFIX"
  del Microsoft.Network/publicIPAddresses "pip-fwmgmt-aispm-$SUFFIX"
}

teardown_eventgrid() {
  if az eventgrid system-topic show -g "$RG" -n eg-rg-aispm-coverage -o none 2>/dev/null; then
    echo "Deleting Event Grid system topic eg-rg-aispm-coverage (and its subscription)..."
    az eventgrid system-topic event-subscription delete -g "$RG" --system-topic-name eg-rg-aispm-coverage \
      -n sub-rg-to-eventgrid-test --yes -o none 2>/dev/null || true
    az eventgrid system-topic delete -g "$RG" -n eg-rg-aispm-coverage --yes -o none
  fi
  del Microsoft.App/containerApps ca-aispm-eventgrid-test
}

case "$PHASE" in
  network) teardown_network ;;
  eventgrid) teardown_eventgrid ;;
  firewall) teardown_firewall ;;
  all)
    teardown_network
    teardown_firewall
    teardown_eventgrid
    del Microsoft.Compute/virtualMachines "vm-aispm-$SUFFIX"
    del Microsoft.MachineLearningServices/registries "mlreg-aispm-$SUFFIX"
    ;;
  *) echo "Usage: $0 [network|firewall|eventgrid|all]" >&2; exit 1 ;;
esac
echo "Teardown '$PHASE' done."
