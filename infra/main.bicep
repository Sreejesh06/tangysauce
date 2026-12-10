/*
 * Core AI-SPM Azure Demo Lab (`infra/main.bicep`)
 *
 * Provisions in `uaenorth` (Student-safe, scale-to-zero, <$0.30/day):
 * - Log Analytics Workspace (200 MB/day cap) + Application Insights
 * - Virtual Network + NSG + Storage Account (for VNet Flow Logs & RBAC blast radius)
 * - 1x Azure OpenAI (`gpt-4o-mini` GlobalStandard 10K TPM) + Diagnostic Settings
 * - Container Apps Environment (VNet-integrated) hosting UC1, UC2, UC4, UC5 (+ UC3 fallback)
 * - App Service Linux F1 Free hosting UC3 (external Groq shadow LLM) + Diagnostic Settings
 */
targetScope = 'resourceGroup'

@description('Deployment region (must match subscription policy)')
param location string = 'uaenorth'

@description('Unique 6-char suffix for globally unique resource names')
param suffix string

@description('Existing Azure Container Registry name containing aispm-workloads:v1')
param acrName string

@description('Full container image reference inside ACR')
param workloadImage string

@secure()
@description('External Groq API key for non-native Shadow AI test workloads')
param groqApiKey string

@description('Deploy UC3 on App Service F1 Free; set false to use Container App fallback')
param useAppServiceForUc3 bool = true

var tags = {
  project: 'aispm-demo'
  managedBy: 'bicep'
}

// Built-in Azure RBAC Role Definition IDs
var roleCognitiveOpenAIUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd')
var roleCognitiveContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '25fbc0a9-bd7c-42a3-aa1a-3b75d497ee68')
var roleStorageBlobReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
var roleStorageBlobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')

resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = {
  name: acrName
}

// 1. Log Analytics Workspace (hard-capped at 200 MB/day to stay well inside 5 GB/mo free tier)
resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-aispm-${suffix}'
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
    workspaceCapping: {
      dailyQuotaGb: json('0.2')
    }
  }
}

// 2. Workspace-based Application Insights (collects OpenTelemetry GenAI spans)
resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-aispm-${suffix}'
  location: location
  kind: 'web'
  tags: tags
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: law.id
  }
}

// 3. Storage Account (stores VNet Flow Logs + demonstrates MI blast radius)
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'staispm${suffix}'
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
  }
}

// 4. NSG & Virtual Network for Container Apps workload isolation + VNet Flow Logs
resource nsg 'Microsoft.Network/networkSecurityGroups@2024-01-01' = {
  name: 'nsg-aispm-workloads'
  location: location
  tags: tags
  properties: {}
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-01-01' = {
  name: 'vnet-aispm'
  location: location
  tags: tags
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
    ]
  }
}

// 5. Single Azure OpenAI Account + gpt-4o-mini (10K TPM cap) + Diagnostic Settings
// Note: disableLocalAuth stays false intentionally so our connector flags local key auth risk.
resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {
  name: 'aoai-aispm-${suffix}'
  location: location
  tags: tags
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

// 6. Container Apps Environment (VNet-integrated, Consumption scale-to-zero)
resource cae 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-aispm-${suffix}'
  location: location
  tags: tags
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

// UC1: SAFE Native Non-Agent HR Summarizer (Managed Identity, OpenAI User only)
resource uc1App 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-hr-policy-chat'
  location: location
  tags: union(tags, { workload: 'hr-policy-chat', expectedRisk: 'safe' })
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
  tags: union(tags, { workload: 'support-refund-agent', expectedRisk: 'high' })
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
  tags: union(tags, { workload: 'ops-triage-crew', expectedRisk: 'critical' })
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
  tags: union(tags, { workload: 'stealth-shadow-bot', expectedRisk: 'critical' })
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

// UC3: HIGH RISK Non-Native Shadow LLM App on Linux App Service F1 Free (or Container App fallback)
resource appServicePlan 'Microsoft.Web/serverfarms@2023-12-01' = if (useAppServiceForUc3) {
  name: 'asp-aispm-free-${suffix}'
  location: location
  tags: tags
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
  tags: union(tags, { workload: 'contract-groq-shadow', expectedRisk: 'high' })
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
  tags: union(tags, { workload: 'contract-groq-shadow', expectedRisk: 'high' })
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

output aoaiEndpoint string = aoai.properties.endpoint
output aoaiAccountId string = aoai.id
output lawResourceId string = law.id
output lawWorkspaceId string = law.properties.customerId
output vnetId string = vnet.id
output storageId string = storage.id
output uc1Url string = 'https://${uc1App.properties.configuration.ingress.fqdn}'
output uc2Url string = 'https://${uc2App.properties.configuration.ingress.fqdn}'
output uc3Url string = useAppServiceForUc3 ? 'https://${uc3WebApp!.properties.defaultHostName}' : 'https://${uc3ContainerFallback!.properties.configuration.ingress.fqdn}'
output uc4Url string = 'https://${uc4App.properties.configuration.ingress.fqdn}'
output uc5Url string = 'https://${uc5App.properties.configuration.ingress.fqdn}'
