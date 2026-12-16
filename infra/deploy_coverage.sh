#!/usr/bin/env bash
# Deploys infra/coverage.bicep into the lab resource group, one phase at a time.
#
#   infra/deploy_coverage.sh base     # VNet, DNS resolver, Cosmos DB serverless, VM, AML registry
#   infra/deploy_coverage.sh network  # AKS + Application Gateway (one public IP each)
#   infra/deploy_coverage.sh firewall # Azure Firewall Basic (two public IPs; tear down `network` first)
#
# Sizes: COVERAGE_VM_SIZE / COVERAGE_AKS_NODE_SIZE override the template defaults when a size has no capacity.
# Then run: python scripts/verify_azure_realtime.py --extended
# And clean up: infra/teardown_coverage.sh [network|firewall|all]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AISPM_ENV_FILE:-$ROOT_DIR/.env}"
PHASE="${1:-base}"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "ERROR: $ENV_FILE not found (set AISPM_ENV_FILE to the lab .env)." >&2
  exit 1
fi
set -a
source "$ENV_FILE"
set +a

SUB_ID="${AZURE_SUBSCRIPTION_ID:?ERROR: Set AZURE_SUBSCRIPTION_ID in .env}"
RG="${AZURE_RESOURCE_GROUP:-rg-aispm-demo}"
SUFFIX="$(printf '%s' "$SUB_ID" | tr -d '-' | cut -c1-6)"

az account set --subscription "$SUB_ID"
LOC="$(az group show -n "$RG" --query location -o tsv)"

# Resource providers the coverage types need (one-time, per subscription).
for ns in Microsoft.Compute Microsoft.ContainerService Microsoft.DocumentDB; do
  if [[ "$(az provider show -n "$ns" --query registrationState -o tsv)" != "Registered" ]]; then
    echo "Registering $ns..."
    az provider register -n "$ns" --wait -o none
  fi
done

# Key-only SSH for the VM (it has no public IP). Only the public half is sent to Azure.
KEY_DIR="${AISPM_DATA_DIR:-$HOME/.azure-aispm}"
mkdir -p "$KEY_DIR"
KEY="$KEY_DIR/coverage_vm_ed25519"
[[ -f "$KEY" ]] || ssh-keygen -t ed25519 -N "" -C "aispm-coverage-vm" -f "$KEY" -q

FLAGS=(deployDnsResolver=true deployCosmos=true deployVm=true deployMlRegistry=true)
[[ -n "${COVERAGE_VM_SIZE:-}" ]] && FLAGS+=("vmSize=$COVERAGE_VM_SIZE")
[[ -n "${COVERAGE_AKS_NODE_SIZE:-}" ]] && FLAGS+=("aksNodeSize=$COVERAGE_AKS_NODE_SIZE")
case "$PHASE" in
  base) ;;
  network) FLAGS+=(deployAks=true deployAppGateway=true) ;;
  firewall)
    if az network application-gateway show -g "$RG" -n "agw-aispm-$SUFFIX" -o none 2>/dev/null \
       || az aks show -g "$RG" -n "aks-aispm-$SUFFIX" -o none 2>/dev/null; then
      echo "ERROR: run 'infra/teardown_coverage.sh network' first (public IP quota)." >&2
      exit 1
    fi
    FLAGS+=(deployFirewall=true) ;;
  *) echo "Usage: $0 [base|network|firewall]" >&2; exit 1 ;;
esac

echo "Deploying coverage phase '$PHASE' into $RG ($LOC)..."
az deployment group create \
  --resource-group "$RG" \
  --name "aispm-coverage-$PHASE" \
  --template-file "$ROOT_DIR/infra/coverage.bicep" \
  --parameters location="$LOC" suffix="$SUFFIX" sshPublicKey="$(cat "$KEY.pub")" "${FLAGS[@]}" \
  -o none

echo "Done. Verify with: python scripts/verify_azure_realtime.py --extended"
