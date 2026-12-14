# ADR-006: CycloneDX 1.7 JSON Schema Compliance

- **Status:** Accepted

## Context
Validation against the official CycloneDX 1.7 JSON Schema (`http://cyclonedx.org/schema/bom-1.7.schema.json`) identified schema violations and edge-case hazards in `connector/aibom.py`:
1. `services[].x-trust-boundary` must be a `boolean` (`true`/`false`), whereas `trustZone` holds the string zone name.
2. `vulnerabilities[].advisories[]` enforces `required: ["url"]` and `additionalProperties: false`.
3. `vulnerabilities[].ratings[].severity` must be one of `critical`, `high`, `medium`, `low`, `info`, `none`, `unknown`.
4. Comma-joined `tls_sni` hosts produce invalid `iri-reference` values in `services[].endpoints`, and non-OpenAI Azure AI suffixes (`.services.ai.azure.com`, `.cognitiveservices.azure.com`, `.inference.ml.azure.com`) must be treated as native Azure endpoints (`x-trust-boundary: false`).

## Options
1. Emit unvalidated custom fields in `aibom.py`.
2. Enforce strict conformance to `bom-1.7.schema.json` across `services`, `vulnerabilities`, `modelCard`, and `metadata`.

## Decision
Choose **Option 2**.

## Evidence
- https://cyclonedx.org/schema/bom-1.7.schema.json
- https://cyclonedx.org/docs/1.7/json/

## Impact on Code
- `connector/aibom.py` (`build_cyclonedx_aibom`): Emit boolean `x-trust-boundary` + string `trustZone`, recognize all `NATIVE_AZURE_AI_SUFFIXES`, split multi-host strings cleanly, include canonical `url` on every advisory via `_advisory_url()`, and map severities through `_CDX_SEVERITY_MAP`.
- `connector/collectors/network_flow_miner.py` (`mine_network_flows`): Avoid comma-joining multiple matched hosts into a single `tls_sni` value.
- `tests/test_aibom_and_registry.py`: Assert boolean `x-trust-boundary`, `trustZone`, advisory `url`, and valid `severity` enum values.
