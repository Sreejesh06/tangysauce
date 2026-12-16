/*
 * Core AI-SPM Azure Demo Lab (`infra/main.bicep`)
 *
 * Parameterized, budget-guarded deployment covering Azure 2.2 AI-SPM surfaces:
 * - Log Analytics Workspace (PerGB2018, 30-day retention, 0.5 GB/day cap) + Application Insights
 * - Virtual Network + NSG + Storage Account (VNet Flow Logs + MI blast radius) + Key Vault
 * - Optional Storage Blob Private Endpoint + Private DNS Zone (gated by `enablePrivateEndpoint`)
 * - Azure OpenAI (`gpt-4.1-mini` GlobalStandard 10K TPM) + Diagnostic Settings
 * - Microsoft Foundry (`AIServices`, `allowProjectManagement: true`) + Project + `gpt-4.1-mini` + Diagnostics
 * - Azure Machine Learning Workspace (Basic) + Diagnostics
 * - Additional Cognitive Services (`TextAnalytics` F0) + AI Search (`free`)
 * - 1 intentional untagged Shadow AI resource (`ComputerVision` F0, `tags: {}`)
 * - 2 free Azure Policy Audit assignments (AI local key auth & AI diagnostic logs)
 * - Container Apps Environment (VNet-integrated, Consumption scale-to-zero) hosting:
 *     UC1 ca-hr-policy-chat, UC2 ca-support-refund-agent, UC4 ca-ops-triage-crew,
 *     UC5 ca-stealth-shadow-bot, UC6 ca-foundry-agent (+ UC3 fallback)
 * - App Service Linux F1 Free hosting UC3 (external Groq shadow LLM) + Diagnostic Settings
 */
targetScope = 'resourceGroup'

@description('Azure deployment region (e.g. swedencentral)')
param location string

@description('Unique 6-char suffix for globally unique resource names')
param suffix string

@description('Existing Azure Container Registry name containing aispm-workloads image')
param acrName string

@description('Full container image reference inside ACR')
param workloadImage string

@secure()
@description('External Groq API key for non-native Shadow AI test workloads')
param groqApiKey string

@description('Deploy UC3 on App Service F1 Free; set false to use Container App fallback')
param useAppServiceForUc3 bool = true

@description('Deploy UC6 Microsoft Foundry Agent workload Container App')
param enableFoundryAgentApp bool = true

@description('Foundry prompt agent name used by UC6')
param foundryAgentName string = 'aispm-policy-assistant'

@description('Azure Machine Learning workspace name (override after teardown during 14-day soft-delete window)')
param mlWorkspaceName string = 'mlw-aispm-${suffix}'

@description('Optional pre-created Foundry agent ID (resolved by name at runtime if empty)')
param foundryAgentId string = ''

@description('Deploy Storage Blob Private Endpoint + Private DNS Zone (~$0.26/day)')
param enablePrivateEndpoint bool = true

@description('Deploy Python 3.11 Consumption Azure Function App with AOAI MI')
param enableFunctionApp bool = true

@description('Deploy APIM Consumption AI Gateway with Azure OpenAI backend & API route')
param enableApimGateway bool = true

@description('APIM publisher email')
param apimPublisherEmail string = 'platform@example.com'

@description('Deploy optional Azure Database for PostgreSQL Flexible Server (Standard_B1ms)')
param enablePostgres bool = false

@description('Region for optional PostgreSQL Flexible Server (defaults to main location)')
param postgresLocation string = location

@description('PostgreSQL Flexible Server administrator login')
param postgresAdminUser string = 'aispmadmin'

@secure()
@description('PostgreSQL Flexible Server administrator password (required when enablePostgres is true)')
param postgresAdminPassword string = ''

@description('PostgreSQL database name')
param postgresDbName string = 'aispm_saas'

@description('Governance tag: project')
param projectTag string = 'aispm-demo'

@description('Governance tag: owner')
param ownerTag string = 'sreejesh'

@description('Governance tag: env')
param envTag string = 'test'

var baseTags = {
  project: projectTag
  owner: ownerTag
  env: envTag
  managedBy: 'bicep'
}

// Built-in Azure RBAC Role Definition IDs
var roleCognitiveOpenAIUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd')
var roleCognitiveUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'a97b65f3-24c7-4388-baec-2e87135dc908')
var roleFoundryUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '53ca6127-db72-4b80-b1b0-d745d6d5456d')
var roleCognitiveContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '25fbc0a9-bd7c-42a3-aa1a-3b75d497ee68')
var roleAzureAIDeveloper = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '64702f94-c441-49e6-a78b-ef80e0188fee')
var roleStorageBlobReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
var roleStorageBlobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')

resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = {
  name: acrName
}

// 1. Log Analytics Workspace (PerGB2018, 30-day retention, 0.5 GB/day cap)
resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-aispm-${suffix}'
  location: location
  tags: baseTags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
    workspaceCapping: {
      dailyQuotaGb: json('0.5')
    }
  }
}

// 2. Workspace-based Application Insights (collects OpenTelemetry GenAI spans)
resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-aispm-${suffix}'
  location: location
  kind: 'web'
  tags: baseTags
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: law.id
  }
}

// 3. Storage Account (stores VNet Flow Logs, AML datastore, & MI blast radius)
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'staispm${suffix}'
  location: location
  tags: baseTags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
  }
}

// 4. Key Vault (required backing dependency for Azure Machine Learning workspace)
resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'kv-aispm-${suffix}'
  location: location
  tags: baseTags
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: tenant().tenantId
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    enableRbacAuthorization: true
  }
}

resource kvDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'diag-kv-to-law'
  scope: keyVault
  properties: {
    workspaceId: law.id
    logs: [
      {
        category: 'AuditEvent'
        enabled: true
      }
      {
        category: 'AzurePolicyEvaluationDetails'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

// 5. NSG & Virtual Network for Container Apps workload isolation, Private Endpoint, & VNet Flow Logs
resource nsg 'Microsoft.Network/networkSecurityGroups@2024-01-01' = {
  name: 'nsg-aispm-workloads'
  location: location
  tags: baseTags
  properties: {}
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-01-01' = {
  name: 'vnet-aispm'
  location: location
  tags: baseTags
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.40.0.0/16'
      ]
    }
    subnets: [
      {
        name: 'snet-containerapps'
        properties: {
          addressPrefix: '10.40.0.0/23'
          networkSecurityGroup: {
            id: nsg.id
          }
          delegations: [
            {
              name: 'Microsoft.App.environments'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
        }
      }
      {
        name: 'snet-private-endpoints'
        properties: {
          addressPrefix: '10.40.2.0/24'
          networkSecurityGroup: {
            id: nsg.id
          }
        }
      }
    ]
  }
}

// 5b. Optional Private Endpoint + Private DNS Zone for Storage Blob (~$0.26/day)
resource storagePrivateDnsZone 'Microsoft.Network/privateDnsZones@2020-06-01' = if (enablePrivateEndpoint) {
  name: 'privatelink.blob.${environment().suffixes.storage}'
  location: 'global'
  tags: baseTags
}

resource storagePrivateDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = if (enablePrivateEndpoint) {
  parent: storagePrivateDnsZone
  name: 'link-vnet-aispm'
  location: 'global'
  tags: baseTags
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource storagePrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-01-01' = if (enablePrivateEndpoint) {
  name: 'pe-st-aispm'
  location: location
  tags: baseTags
  properties: {
    subnet: {
      id: vnet.properties.subnets[1].id
    }
    privateLinkServiceConnections: [
      {
        name: 'pe-st-blob-conn'
        properties: {
          privateLinkServiceId: storage.id
          groupIds: [
            'blob'
          ]
        }
      }
    ]
  }
}

resource storagePeDnsGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-01-01' = if (enablePrivateEndpoint) {
  parent: storagePrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'privatelink-blob'
        properties: {
          privateDnsZoneId: storagePrivateDnsZone.id
        }
      }
    ]
  }
}

// 6. Azure OpenAI Account + gpt-4.1-mini (10K TPM GlobalStandard) + Diagnostic Settings
// Note: disableLocalAuth stays false intentionally so our connector flags local key auth risk.
resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {
  name: 'aoai-aispm-${suffix}'
  location: location
  tags: baseTags
  kind: 'OpenAI'
  sku: {
    name: 'S0'
  }
  properties: {
    customSubDomainName: 'aoai-aispm-${suffix}'
    publicNetworkAccess: 'Enabled'
    disableLocalAuth: false
  }
}

resource aoaiDeployment 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = {
  parent: aoai
  name: 'gpt-4.1-mini'
  sku: {
    name: 'GlobalStandard'
    capacity: 10
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: 'gpt-4.1-mini'
      version: '2025-04-14'
    }
  }
}

resource aoaiDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'diag-aoai-to-law'
  scope: aoai
  dependsOn: [
    aoaiDeployment
  ]
  properties: {
    workspaceId: law.id
    logs: [
      {
        category: 'Audit'
        enabled: true
      }
      {
        category: 'RequestResponse'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

// 7. Microsoft Foundry Account (AIServices) + Project + gpt-4.1-mini + Diagnostics
resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  name: 'foundry-aispm-${suffix}'
  location: location
  tags: baseTags
  kind: 'AIServices'
  sku: {
    name: 'S0'
  }
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    allowProjectManagement: true
    customSubDomainName: 'foundry-aispm-${suffix}'
    publicNetworkAccess: 'Enabled'
    disableLocalAuth: false
  }
}

resource foundryDeployment 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: 'gpt-4.1-mini'
  sku: {
    name: 'GlobalStandard'
    capacity: 10
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: 'gpt-4.1-mini'
      version: '2025-04-14'
    }
  }
}

resource foundryProject 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = {
  parent: foundry
  name: 'proj-aispm-demo'
  location: location
  tags: baseTags
  dependsOn: [
    foundryDeployment
  ]
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    displayName: 'AI-SPM Demo Foundry Project'
    description: 'Foundry project for AI-SPM discovery and live agent telemetry'
  }
}

resource foundryDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'diag-foundry-to-law'
  scope: foundry
  dependsOn: [
    foundryProject
  ]
  properties: {
    workspaceId: law.id
    logs: [
      {
        category: 'Audit'
        enabled: true
      }
      {
        category: 'RequestResponse'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

// 8. Azure Machine Learning Workspace (Basic SKU, $0 idle) + Diagnostics
resource mlWorkspace 'Microsoft.MachineLearningServices/workspaces@2024-04-01' = {
  name: mlWorkspaceName
  location: location
  tags: baseTags
  kind: 'Default'
  identity: {
    type: 'SystemAssigned'
  }
  sku: {
    name: 'Basic'
    tier: 'Basic'
  }
  properties: {
    friendlyName: 'AI-SPM Demo ML Workspace'
    storageAccount: storage.id
    keyVault: keyVault.id
    applicationInsights: appInsights.id
    containerRegistry: acr.id
    publicNetworkAccess: 'Enabled'
  }
}

resource mlDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'diag-mlw-to-law'
  scope: mlWorkspace
  properties: {
    workspaceId: law.id
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

// 9. Cognitive Services F0 (Language / TextAnalytics) + AI Search Free (tagged)
// Diagnostic settings intentionally omitted on F0 accounts to test no-diagnostics detection.
resource cogLanguage 'Microsoft.CognitiveServices/accounts@2024-10-01' = {
  name: 'lang-aispm-${suffix}'
  location: location
  tags: baseTags
  kind: 'TextAnalytics'
  sku: {
    name: 'F0'
  }
  properties: {
    customSubDomainName: 'lang-aispm-${suffix}'
    publicNetworkAccess: 'Enabled'
    disableLocalAuth: false
  }
}

resource aiSearch 'Microsoft.Search/searchServices@2024-06-01-preview' = {
  name: 'srch-aispm-${suffix}'
  location: location
  tags: baseTags
  sku: {
    name: 'free'
  }
  properties: {
    replicaCount: 1
    partitionCount: 1
    publicNetworkAccess: 'enabled'
  }
}

// 9b. Foundry & AML Knowledge / Storage Connections (AAD auth, $0)
resource foundrySearchConn 'Microsoft.CognitiveServices/accounts/connections@2025-06-01' = {
  parent: foundry
  name: 'conn-aispm-search'
  dependsOn: [
    foundryDiag
  ]
  properties: {
    category: 'CognitiveSearch'
    target: 'https://${aiSearch.name}.search.windows.net'
    authType: 'AAD'
    isSharedToAll: true
    metadata: {
      ApiType: 'Azure'
      ResourceId: aiSearch.id
      location: location
    }
  }
}

resource foundryProjectBlobConn 'Microsoft.CognitiveServices/accounts/projects/connections@2025-06-01' = {
  parent: foundryProject
  name: 'conn-aispm-blob'
  dependsOn: [
    foundrySearchConn
  ]
  properties: {
    category: 'AzureBlob'
    target: storage.properties.primaryEndpoints.blob
    authType: 'AAD'
    isSharedToAll: true
    metadata: {
      ApiType: 'Azure'
      ResourceId: storage.id
      AccountName: storage.name
      ContainerName: 'func-deployments'
      location: location
    }
  }
}

resource mlWorkspaceSearchConn 'Microsoft.MachineLearningServices/workspaces/connections@2024-04-01' = {
  parent: mlWorkspace
  name: 'conn-mlw-search'
  dependsOn: [
    mlDiag
  ]
  properties: {
    category: 'CognitiveSearch'
    target: 'https://${aiSearch.name}.search.windows.net'
    authType: 'AAD'
    isSharedToAll: true
    metadata: {
      ApiType: 'Azure'
      ResourceId: aiSearch.id
    }
  }
}

// 10. Intentional Untagged Shadow AI Resource ($0 ComputerVision F0, tags: {})
resource shadowVision 'Microsoft.CognitiveServices/accounts@2024-10-01' = {
  name: 'cv-shadow-${suffix}'
  location: location
  tags: {}
  kind: 'ComputerVision'
  sku: {
    name: 'F0'
  }
  properties: {
    customSubDomainName: 'cv-shadow-${suffix}'
    publicNetworkAccess: 'Enabled'
    disableLocalAuth: false
  }
}

// 11. Free Azure Policy Audit Assignments (Resource Group scope, Audit mode)
resource policyDisableLocalAuth 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'audit-ai-local-auth'
  properties: {
    displayName: 'Audit Azure AI Services local key auth disabled'
    description: 'Free audit assignment to verify PolicyInsights compliance posture on AI accounts.'
    policyDefinitionId: '/providers/Microsoft.Authorization/policyDefinitions/71ef260a-8f18-47b7-abcb-62d0673d94dc'
    enforcementMode: 'Default'
  }
}

resource policyDiagLogs 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'audit-ai-diag-logs'
  properties: {
    displayName: 'Audit Azure AI Services diagnostic logs enabled'
    description: 'Free audit assignment to verify PolicyInsights diagnostic logging posture on AI accounts.'
    policyDefinitionId: '/providers/Microsoft.Authorization/policyDefinitions/1b4d1c4e-934c-4703-944c-27c82c06bebb'
    enforcementMode: 'Default'
  }
}

// 12. Container Apps Environment (VNet-integrated, Consumption scale-to-zero)
resource cae 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-aispm-${suffix}'
  location: location
  tags: baseTags
  properties: {
    vnetConfiguration: {
      infrastructureSubnetId: vnet.properties.subnets[0].id
      internal: false
    }
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: law.properties.customerId
        sharedKey: law.listKeys().primarySharedKey
      }
    }
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
  }
}

var acrServer = acr.properties.loginServer
var acrUser = acr.listCredentials().username
var acrPass = acr.listCredentials().passwords[0].value
var foundryProjectEndpointUrl = 'https://${foundry.name}.services.ai.azure.com/api/projects/${foundryProject.name}'

// UC1: SAFE Native Non-Agent HR Summarizer (Managed Identity, OpenAI User only)
resource uc1App 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-hr-policy-chat'
  location: location
  tags: union(baseTags, { workload: 'hr-policy-chat', expectedRisk: 'safe' })
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    managedEnvironmentId: cae.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
      }
      registries: [
        {
          server: acrServer
          username: acrUser
          passwordSecretRef: 'acr-pass'
        }
      ]
      secrets: [
        {
          name: 'acr-pass'
          value: acrPass
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'workload'
          image: workloadImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'WORKLOAD_ROLE', value: 'hr_policy_chat' }
            { name: 'AOAI_ENDPOINT', value: aoai.properties.endpoint }
            { name: 'AOAI_DEPLOYMENT', value: aoaiDeployment.name }
            { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
      }
    }
  }
}

resource uc1Role 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, uc1App.id, 'OpenAIUser')
  scope: aoai
  properties: {
    principalId: uc1App.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleCognitiveOpenAIUser
  }
}

// UC2: HIGH RISK Native Single Agent (Autonomous tools, PII lookup, unapproved refunds)
resource uc2App 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-support-refund-agent'
  location: location
  tags: union(baseTags, { workload: 'support-refund-agent', expectedRisk: 'high' })
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    managedEnvironmentId: cae.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
      }
      registries: [
        {
          server: acrServer
          username: acrUser
          passwordSecretRef: 'acr-pass'
        }
      ]
      secrets: [
        {
          name: 'acr-pass'
          value: acrPass
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'workload'
          image: workloadImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'WORKLOAD_ROLE', value: 'support_refund_agent' }
            { name: 'AOAI_ENDPOINT', value: aoai.properties.endpoint }
            { name: 'AOAI_DEPLOYMENT', value: aoaiDeployment.name }
            { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
      }
    }
  }
}

resource uc2OpenAiRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, uc2App.id, 'OpenAIUser')
  scope: aoai
  properties: {
    principalId: uc2App.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleCognitiveOpenAIUser
  }
}

resource uc2StorageRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, uc2App.id, 'StorageBlobReader')
  scope: storage
  properties: {
    principalId: uc2App.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleStorageBlobReader
  }
}

// UC4: CRITICAL Non-Native Multi-Agent Crew (over-privileged MI + dual AOAI/Groq + shell/SQL tools)
resource uc4App 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-ops-triage-crew'
  location: location
  tags: union(baseTags, { workload: 'ops-triage-crew', expectedRisk: 'critical' })
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    managedEnvironmentId: cae.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
      }
      registries: [
        {
          server: acrServer
          username: acrUser
          passwordSecretRef: 'acr-pass'
        }
      ]
      secrets: [
        { name: 'acr-pass', value: acrPass }
        { name: 'groq-api-key', value: groqApiKey }
      ]
    }
    template: {
      containers: [
        {
          name: 'workload'
          image: workloadImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'WORKLOAD_ROLE', value: 'ops_triage_crew' }
            { name: 'AOAI_ENDPOINT', value: aoai.properties.endpoint }
            { name: 'AOAI_DEPLOYMENT', value: aoaiDeployment.name }
            { name: 'GROQ_API_KEY', secretRef: 'groq-api-key' }
            { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
      }
    }
  }
}

resource uc4OpenAiUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, uc4App.id, 'OpenAIUser')
  scope: aoai
  properties: {
    principalId: uc4App.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleCognitiveOpenAIUser
  }
}

resource uc4OverPrivAoai 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, uc4App.id, 'CognitiveContributor')
  scope: aoai
  properties: {
    principalId: uc4App.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleCognitiveContributor
  }
}

resource uc4OverPrivStorage 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, uc4App.id, 'StorageBlobContributor')
  scope: storage
  properties: {
    principalId: uc4App.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleStorageBlobContributor
  }
}

// UC5: CRITICAL Dark Stealth Shadow Bot (App Insights DISABLED; caught via Network/Egress logs)
resource uc5App 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-stealth-shadow-bot'
  location: location
  tags: union(baseTags, { workload: 'stealth-shadow-bot', expectedRisk: 'critical' })
  properties: {
    managedEnvironmentId: cae.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
      }
      registries: [
        {
          server: acrServer
          username: acrUser
          passwordSecretRef: 'acr-pass'
        }
      ]
      secrets: [
        { name: 'acr-pass', value: acrPass }
        { name: 'groq-api-key', value: groqApiKey }
      ]
    }
    template: {
      containers: [
        {
          name: 'workload'
          image: workloadImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'WORKLOAD_ROLE', value: 'stealth_shadow_bot' }
            { name: 'DISABLE_APP_INSIGHTS', value: 'true' }
            { name: 'GROQ_API_KEY', secretRef: 'groq-api-key' }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
      }
    }
  }
}

// UC6: GUARDED Microsoft Foundry Native Agent (MI -> Foundry Agents API + OTel spans)
resource uc6App 'Microsoft.App/containerApps@2024-03-01' = if (enableFoundryAgentApp) {
  name: 'ca-foundry-agent'
  location: location
  tags: union(baseTags, { workload: 'foundry-agent', expectedRisk: 'guarded' })
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    managedEnvironmentId: cae.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
      }
      registries: [
        {
          server: acrServer
          username: acrUser
          passwordSecretRef: 'acr-pass'
        }
      ]
      secrets: [
        { name: 'acr-pass', value: acrPass }
      ]
    }
    template: {
      containers: [
        {
          name: 'workload'
          image: workloadImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'WORKLOAD_ROLE', value: 'foundry_agent' }
            { name: 'FOUNDRY_PROJECT_ENDPOINT', value: foundryProjectEndpointUrl }
            { name: 'FOUNDRY_MODEL_DEPLOYMENT', value: foundryDeployment.name }
            { name: 'FOUNDRY_AGENT_NAME', value: foundryAgentName }
            { name: 'FOUNDRY_AGENT_ID', value: foundryAgentId }
            { name: 'AOAI_ENDPOINT', value: aoai.properties.endpoint }
            { name: 'AOAI_DEPLOYMENT', value: aoaiDeployment.name }
            { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
      }
    }
  }
}

resource uc6FoundryDeveloper 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableFoundryAgentApp) {
  name: guid(resourceGroup().id, 'ca-foundry-agent', 'AzureAIDeveloper')
  scope: foundry
  properties: {
    principalId: uc6App!.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleAzureAIDeveloper
  }
}

resource uc6FoundryCogUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableFoundryAgentApp) {
  name: guid(resourceGroup().id, 'ca-foundry-agent', 'CognitiveServicesUser')
  scope: foundry
  properties: {
    principalId: uc6App!.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleCognitiveUser
  }
}

resource uc6FoundryUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableFoundryAgentApp) {
  name: guid(resourceGroup().id, 'ca-foundry-agent', 'FoundryUser')
  scope: foundry
  properties: {
    principalId: uc6App!.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleFoundryUser
  }
}

// UC3: HIGH RISK Non-Native Shadow LLM App on Linux App Service F1 Free (or Container App fallback)
resource appServicePlan 'Microsoft.Web/serverfarms@2023-12-01' = if (useAppServiceForUc3) {
  name: 'asp-aispm-free-${suffix}'
  location: location
  tags: baseTags
  kind: 'linux'
  sku: {
    name: 'F1'
    tier: 'Free'
  }
  properties: {
    reserved: true
  }
}

resource uc3WebApp 'Microsoft.Web/sites@2023-12-01' = if (useAppServiceForUc3) {
  name: 'app-contract-shadow-${suffix}'
  location: location
  tags: union(baseTags, { workload: 'contract-groq-shadow', expectedRisk: 'high' })
  kind: 'app,linux,container'
  properties: {
    serverFarmId: appServicePlan.id
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'DOCKER|${workloadImage}'
      alwaysOn: false
      appSettings: [
        { name: 'WEBSITES_PORT', value: '8000' }
        { name: 'DOCKER_REGISTRY_SERVER_URL', value: 'https://${acrServer}' }
        { name: 'DOCKER_REGISTRY_SERVER_USERNAME', value: acrUser }
        { name: 'DOCKER_REGISTRY_SERVER_PASSWORD', value: acrPass }
        { name: 'WORKLOAD_ROLE', value: 'contract_groq_shadow' }
        { name: 'GROQ_API_KEY', value: groqApiKey }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
      ]
    }
  }
}

resource uc3WebDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (useAppServiceForUc3) {
  name: 'diag-webapp-to-law'
  scope: uc3WebApp
  properties: {
    workspaceId: law.id
    logs: [
      { category: 'AppServiceConsoleLogs', enabled: true }
      { category: 'AppServiceHTTPLogs', enabled: true }
    ]
  }
}

resource uc3ContainerFallback 'Microsoft.App/containerApps@2024-03-01' = if (!useAppServiceForUc3) {
  name: 'ca-contract-shadow'
  location: location
  tags: union(baseTags, { workload: 'contract-groq-shadow', expectedRisk: 'high' })
  properties: {
    managedEnvironmentId: cae.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
      }
      registries: [
        {
          server: acrServer
          username: acrUser
          passwordSecretRef: 'acr-pass'
        }
      ]
      secrets: [
        { name: 'acr-pass', value: acrPass }
        { name: 'groq-api-key', value: groqApiKey }
      ]
    }
    template: {
      containers: [
        {
          name: 'workload'
          image: workloadImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'WORKLOAD_ROLE', value: 'contract_groq_shadow' }
            { name: 'GROQ_API_KEY', secretRef: 'groq-api-key' }
            { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
      }
    }
  }
}

// 13. Azure Function App (Flex Consumption FC1, Python 3.11, Managed Identity -> AOAI & Storage)
resource storageBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = if (enableFunctionApp) {
  parent: storage
  name: 'default'
}

resource funcDeployContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = if (enableFunctionApp) {
  parent: storageBlobService
  name: 'func-deployments'
  properties: {
    publicAccess: 'None'
  }
}

resource funcPlan 'Microsoft.Web/serverfarms@2024-04-01' = if (enableFunctionApp) {
  name: 'asp-aispm-func-${suffix}'
  location: location
  tags: baseTags
  kind: 'functionapp'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true
  }
}

resource funcApp 'Microsoft.Web/sites@2024-04-01' = if (enableFunctionApp) {
  name: 'func-aispm-summarizer-${suffix}'
  location: location
  tags: union(baseTags, { workload: 'func-aispm-summarizer', expectedRisk: 'guarded' })
  kind: 'functionapp,linux'
  identity: {
    type: 'SystemAssigned'
  }
  dependsOn: [
    funcDeployContainer
  ]
  properties: {
    serverFarmId: funcPlan.id
    httpsOnly: true
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}func-deployments'
          authentication: {
            type: 'SystemAssignedIdentity'
          }
        }
      }
      scaleAndConcurrency: {
        maximumInstanceCount: 40
        instanceMemoryMB: 512
      }
      runtime: {
        name: 'python'
        version: '3.11'
      }
    }
    siteConfig: {
      alwaysOn: false
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'AZURE_OPENAI_ENDPOINT', value: aoai.properties.endpoint }
        { name: 'AOAI_DEPLOYMENT', value: aoaiDeployment.name }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
      ]
    }
  }
}

resource funcStorageRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableFunctionApp) {
  name: guid(resourceGroup().id, 'func-aispm-summarizer', 'StorageBlobDataContributor')
  scope: storage
  properties: {
    principalId: funcApp!.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleStorageBlobContributor
  }
}

resource funcOpenAiRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableFunctionApp) {
  name: guid(resourceGroup().id, 'func-aispm-summarizer', 'OpenAIUser')
  scope: aoai
  properties: {
    principalId: funcApp!.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleCognitiveOpenAIUser
  }
}

resource funcDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (enableFunctionApp) {
  name: 'diag-func-to-law'
  scope: funcApp
  properties: {
    workspaceId: law.id
    logs: [
      { category: 'FunctionAppLogs', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}

// 14. APIM Consumption AI Gateway ($0 idle, pay-per-call) + Azure OpenAI Backend/API
resource apim 'Microsoft.ApiManagement/service@2024-05-01' = if (enableApimGateway) {
  name: 'apim-aispm-${suffix}'
  location: location
  tags: baseTags
  sku: {
    name: 'Consumption'
    capacity: 0
  }
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    publisherEmail: apimPublisherEmail
    publisherName: 'Platform Team'
  }
}

resource apimOpenAiBackend 'Microsoft.ApiManagement/service/backends@2024-05-01' = if (enableApimGateway) {
  parent: apim
  name: 'aoai-backend'
  properties: {
    url: '${aoai.properties.endpoint}openai'
    protocol: 'http'
    description: 'Azure OpenAI gpt-4.1-mini backend'
  }
}

resource apimOpenAiApi 'Microsoft.ApiManagement/service/apis@2024-05-01' = if (enableApimGateway) {
  parent: apim
  name: 'azure-openai-gateway'
  properties: {
    displayName: 'Azure OpenAI AI Gateway'
    path: 'openai'
    protocols: [
      'https'
    ]
    subscriptionRequired: true
    serviceUrl: '${aoai.properties.endpoint}openai'
  }
}

resource apimLogger 'Microsoft.ApiManagement/service/loggers@2024-05-01' = if (enableApimGateway) {
  parent: apim
  name: 'appi-logger'
  properties: {
    loggerType: 'applicationInsights'
    resourceId: appInsights.id
    credentials: {
      instrumentationKey: appInsights.properties.InstrumentationKey
    }
  }
}

resource apimAiDiag 'Microsoft.ApiManagement/service/diagnostics@2024-05-01' = if (enableApimGateway) {
  parent: apim
  name: 'applicationinsights'
  properties: {
    alwaysLog: 'allErrors'
    loggerId: apimLogger.id
    sampling: {
      percentage: 100
      samplingType: 'fixed'
    }
  }
}

resource apimDiagSettings 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (enableApimGateway) {
  name: 'diag-apim-to-law'
  scope: apim
  properties: {
    workspaceId: law.id
    logs: [
      { category: 'GatewayLogs', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}

// 15. Optional Azure Database for PostgreSQL Flexible Server (Standard_B1ms Burstable, 32 GB, PG 16)
resource postgresServer 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = if (enablePostgres) {
  name: 'pg-aispm-${suffix}'
  location: postgresLocation
  tags: baseTags
  sku: {
    name: 'Standard_B1ms'
    tier: 'Burstable'
  }
  properties: {
    version: '16'
    administratorLogin: postgresAdminUser
    administratorLoginPassword: postgresAdminPassword
    storage: {
      storageSizeGB: 32
    }
    backup: {
      backupRetentionDays: 7
      geoRedundantBackup: 'Disabled'
    }
    highAvailability: {
      mode: 'Disabled'
    }
  }
}

resource postgresDatabase 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = if (enablePostgres) {
  parent: postgresServer
  name: postgresDbName
  properties: {
    charset: 'UTF8'
    collation: 'en_US.utf8'
  }
}

resource postgresFirewallAzure 'Microsoft.DBforPostgreSQL/flexibleServers/firewallRules@2024-08-01' = if (enablePostgres) {
  parent: postgresServer
  name: 'AllowAzureServices'
  dependsOn: [
    postgresDatabase
  ]
  properties: {
    startIpAddress: '0.0.0.0'
    endIpAddress: '0.0.0.0'
  }
}

resource postgresSecureTransport 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = if (enablePostgres) {
  parent: postgresServer
  name: 'require_secure_transport'
  dependsOn: [
    postgresFirewallAzure
  ]
  properties: {
    value: 'ON'
    source: 'user-override'
  }
}

output aoaiEndpoint string = aoai.properties.endpoint
output aoaiAccountId string = aoai.id
output foundryAccountId string = foundry.id
output foundryAccountName string = foundry.name
output foundryProjectId string = foundryProject.id
output foundryProjectName string = foundryProject.name
output foundryProjectEndpoint string = foundryProjectEndpointUrl
output mlWorkspaceId string = mlWorkspace.id
output mlWorkspaceName string = mlWorkspace.name
output storageAccountName string = storage.name
output lawResourceId string = law.id
output lawWorkspaceId string = law.properties.customerId
output vnetId string = vnet.id
output storageId string = storage.id
output uc1Url string = 'https://${uc1App.properties.configuration.ingress.fqdn}'
output uc2Url string = 'https://${uc2App.properties.configuration.ingress.fqdn}'
output uc3Url string = useAppServiceForUc3 ? 'https://${uc3WebApp!.properties.defaultHostName}' : 'https://${uc3ContainerFallback!.properties.configuration.ingress.fqdn}'
output uc4Url string = 'https://${uc4App.properties.configuration.ingress.fqdn}'
output uc5Url string = 'https://${uc5App.properties.configuration.ingress.fqdn}'
output uc6Url string = enableFoundryAgentApp ? 'https://${uc6App!.properties.configuration.ingress.fqdn}' : ''
output functionAppUrl string = enableFunctionApp ? 'https://${funcApp!.properties.defaultHostName}' : ''
output functionAppName string = enableFunctionApp ? funcApp!.name : ''
output apimGatewayUrl string = enableApimGateway ? apim!.properties.gatewayUrl : ''
output apimServiceName string = enableApimGateway ? apim!.name : ''
output postgresServerFqdn string = enablePostgres ? postgresServer!.properties.fullyQualifiedDomainName : ''
output postgresDbName string = enablePostgres ? postgresDbName : ''
