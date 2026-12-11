# Security Policy

## Read-Only Connector Boundary

The connector (`connector/` and `aispm` CLI) is designed to operate with zero write or data-plane permissions:

- Authentication uses `ClientSecretCredential` bound strictly to `CONNECTOR_*` environment variables, with no fallback to `DefaultAzureCredential` or developer `az login` sessions.
- Every scan verifies at runtime via `AuthorizationManagementClient` that the connector Service Principal holds only the built-in Azure `Reader` role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`) with `DataActions: []`.
- Secret environment variable values, storage blob contents, and API keys are never read by the scanner; discovery relies on ARM metadata, environment variable names, Log Analytics KQL queries, and VNet flow headers.
- When deployed via `infra/deploy_studio.sh`, `CONNECTOR_CLIENT_SECRET` is stored in an Azure Container Apps encrypted secret (`secretref:connector-sp-secret`) with no Managed Identity attached to the studio container.

## Target Lab Isolation

The simulated workloads in `infra/` and `workloads/` contain intentional misconfigurations (unapproved tool loops, over-privileged Managed Identities, and external test endpoints) for posture validation. Deploy the lab only inside an isolated demo resource group (`rg-aispm-demo`) and tear it down with `./infra/teardown_lab.sh` after testing.

## Reporting a Vulnerability

If you discover a security issue or accidental credential exposure in this repository, please open a private security advisory on GitHub or contact the repository owner directly rather than posting exploit details in public issues.
