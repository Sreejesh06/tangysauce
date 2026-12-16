// Deployable Azure Policy Pack for AI Governance (Control column for R025, R026, R027, R028)
// Defaults to Audit mode (`effect = 'Audit'`) so teams can roll out safely before switching to `Deny`.
//
// Deploy at subscription scope:
//   az deployment sub create --location swedencentral \
//     --template-file infra/control/azure_ai_policies.bicep \
//     --parameters policyEffect=Audit

targetScope = 'subscription'

@allowed([
  'Audit'
  'Deny'
])
@description('Start in Audit mode; switch to Deny after an amnesty period.')
param policyEffect string = 'Audit'

@description('Allowed Azure regions for AI services and ML workspaces.')
param allowedLocations array = [
  'swedencentral'
  'eastus'
  'eastus2'
  'westeurope'
  'northeurope'
  'uaenorth'
]

resource disableLocalAuthDef 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'aispm-require-disable-local-auth-ai'
  properties: {
    displayName: 'AI-SPM: Cognitive Services & Foundry accounts should disable local key auth'
    policyType: 'Custom'
    mode: 'Indexed'
    metadata: {
      category: 'Cognitive Services'
      version: '1.0.0'
    }
    parameters: {
      effect: {
        type: 'String'
        defaultValue: 'Audit'
        allowedValues: [
          'Audit'
          'Deny'
          'Disabled'
        ]
      }
    }
    policyRule: {
      if: {
        allOf: [
          {
            field: 'type'
            equals: 'Microsoft.CognitiveServices/accounts'
          }
          {
            field: 'Microsoft.CognitiveServices/accounts/disableLocalAuth'
            notEquals: true
          }
        ]
      }
      then: {
        effect: '[parameters(\'effect\')]'
      }
    }
  }
}

resource requirePrivateAccessDef 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'aispm-require-private-access-ai'
  properties: {
    displayName: 'AI-SPM: Foundry, Cognitive Services & AML workspaces should disable public network access'
    policyType: 'Custom'
    mode: 'Indexed'
    metadata: {
      category: 'Cognitive Services'
      version: '1.0.0'
    }
    parameters: {
      effect: {
        type: 'String'
        defaultValue: 'Audit'
        allowedValues: [
          'Audit'
          'Deny'
          'Disabled'
        ]
      }
    }
    policyRule: {
      if: {
        allOf: [
          {
            field: 'type'
            in: [
              'Microsoft.CognitiveServices/accounts'
              'Microsoft.MachineLearningServices/workspaces'
            ]
          }
          {
            field: 'Microsoft.CognitiveServices/accounts/publicNetworkAccess'
            notEquals: 'Disabled'
          }
        ]
      }
      then: {
        effect: '[parameters(\'effect\')]'
      }
    }
  }
}

resource requireOwnerTagDef 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'aispm-require-owner-tag-ai'
  properties: {
    displayName: 'AI-SPM: AI resources must carry an owner governance tag'
    policyType: 'Custom'
    mode: 'Indexed'
    metadata: {
      category: 'Tags'
      version: '1.0.0'
    }
    parameters: {
      effect: {
        type: 'String'
        defaultValue: 'Audit'
        allowedValues: [
          'Audit'
          'Deny'
          'Disabled'
        ]
      }
    }
    policyRule: {
      if: {
        allOf: [
          {
            field: 'type'
            in: [
              'Microsoft.CognitiveServices/accounts'
              'Microsoft.MachineLearningServices/workspaces'
              'Microsoft.Search/searchServices'
            ]
          }
          {
            field: 'tags[\'owner\']'
            exists: false
          }
        ]
      }
      then: {
        effect: '[parameters(\'effect\')]'
      }
    }
  }
}

resource allowedRegionsDef 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'aispm-allowed-regions-ai'
  properties: {
    displayName: 'AI-SPM: Restrict AI services and ML workspaces to approved regions'
    policyType: 'Custom'
    mode: 'Indexed'
    metadata: {
      category: 'General'
      version: '1.0.0'
    }
    parameters: {
      effect: {
        type: 'String'
        defaultValue: 'Audit'
        allowedValues: [
          'Audit'
          'Deny'
          'Disabled'
        ]
      }
      listOfAllowedLocations: {
        type: 'Array'
      }
    }
    policyRule: {
      if: {
        allOf: [
          {
            field: 'type'
            in: [
              'Microsoft.CognitiveServices/accounts'
              'Microsoft.MachineLearningServices/workspaces'
            ]
          }
          {
            field: 'location'
            notIn: '[parameters(\'listOfAllowedLocations\')]'
          }
        ]
      }
      then: {
        effect: '[parameters(\'effect\')]'
      }
    }
  }
}

resource assignDisableLocalAuth 'Microsoft.Authorization/policyAssignments@2023-04-01' = {
  name: 'aispm-assign-no-local-auth'
  properties: {
    displayName: 'AI-SPM: Disable local API keys on Cognitive/Foundry'
    policyDefinitionId: disableLocalAuthDef.id
    parameters: {
      effect: {
        value: policyEffect
      }
    }
  }
}

resource assignRequireOwnerTag 'Microsoft.Authorization/policyAssignments@2023-04-01' = {
  name: 'aispm-assign-owner-tag'
  properties: {
    displayName: 'AI-SPM: Require owner tag on AI resources'
    policyDefinitionId: requireOwnerTagDef.id
    parameters: {
      effect: {
        value: policyEffect
      }
    }
  }
}

resource assignAllowedRegions 'Microsoft.Authorization/policyAssignments@2023-04-01' = {
  name: 'aispm-assign-ai-regions'
  properties: {
    displayName: 'AI-SPM: Allowed regions for AI resources'
    policyDefinitionId: allowedRegionsDef.id
    parameters: {
      effect: {
        value: policyEffect
      }
      listOfAllowedLocations: {
        value: allowedLocations
      }
    }
  }
}
