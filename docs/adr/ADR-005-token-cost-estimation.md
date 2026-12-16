# ADR-005: Token Cost Estimation & Externalized Pricing Overrides

- **Status:** Accepted

## Context
Hardcoded pricing rates drift over time, while calling the Azure Retail Prices REST API (`https://prices.azure.com/api/retail/prices`) on the hot scan path adds network latency, misses external Shadow AI provider pricing, and depends on fragmented Azure meter names (`Azure Cognitive Services`, `Foundry Models`, Global Standard, Data Zone, Regional, PTU).

## Options
1. Hardcoded Python dictionaries only.
2. Live `prices.azure.com/api/retail/prices` requests during every scan/export.
3. Layered configuration in `registry.py` combining operator overrides (`AISPM_MODEL_PRICING_JSON` and `AISPM_POLICY_FILE["model_pricing_usd_per_1m"]`) with consolidated built-in defaults.

## Decision
Choose **Option 3**, keeping `prices.azure.com/api/retail/prices` available only for optional offline/CLI rate-table refreshes rather than hot-path scans.

## Evidence
- https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices

## Impact on Code
- `connector/registry.py`: Consolidate `MODEL_TOKEN_PRICING_USD_PER_1M`, add `get_model_token_pricing()` and `estimate_token_cost_with_source()` supporting `AISPM_MODEL_PRICING_JSON` and `AISPM_POLICY_FILE`, and have `estimate_token_cost_usd()` delegate to it.
- `connector/normalizer.py` (`_estimate_cost_usd`): Delegate to `registry.estimate_token_cost_with_source()` so `AIPassport.cost["pricing_source"]` accurately reports overrides vs. defaults.
