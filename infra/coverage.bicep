/*
 * Coverage lab additions (`infra/coverage.bicep`)
 *
 * Deploys the resource types the connector supports but the core lab (main.bicep) does not
 * have, so `scripts/verify_azure_realtime.py --extended` can check them live.
 * Lives in its own VNet so it never touches the core lab network.
 *
 * Cost (swedencentral, list prices, approximate):
 * - Free or near-free, safe to keep: coverage VNet, DNS Private Resolver (no endpoints),
 *   Cosmos DB serverless (billed per request; idle is ~0).
 * - Short-lived, delete after verifying (infra/teardown_coverage.sh):
 *   VM D2as_v5 (~$0.09/h), AML registry (system-created Premium ACR, ~$0.07/h),
 *   AKS Free tier + 1 D2as_v5 node (~$0.09/h), Application Gateway Standard_v2 (~$0.25/h),
 *   Azure Firewall Basic (~$0.40/h).
 *
 * Public IP quota: AKS (outbound LB) and Application Gateway take one each, Firewall Basic
 * takes two. With a quota of 3 and one IP in use, deploy AKS + App Gateway first, tear them
 * down, then deploy the Firewall (see infra/deploy_coverage.sh phases).
 */
targetScope = 'resourceGroup'

@description('Deployment region (must match the core lab)')
param location string = resourceGroup().location

@description('Unique 6-char suffix, same as the core lab')
param suffix string

@description('SSH public key for the lab VM (no public IP; key only, no password)')
param sshPublicKey string = ''

@description('Admin user on the lab VM (SSH key only)')
param vmAdminUsername string = 'azureuser'

param deployDnsResolver bool = true
param deployCosmos bool = true
param deployVm bool = false
param deployMlRegistry bool = false
param deployAks bool = false
param deployAppGateway bool = false
param deployFirewall bool = false

// B-series sizes were blocked or out of capacity in swedencentral for this subscription.
param vmSize string = 'Standard_D2as_v5'
param aksNodeSize string = 'Standard_D2as_v5'

var tags = {
  project: 'aispm-demo'
  managedBy: 'bicep'
  component: 'coverage'
}

// 1. Coverage VNet: one subnet per service so nothing shares a subnet with the core lab.
resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-aispm-coverage'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.60.0.0/16']
    }
    subnets: [
      { name: 'snet-vm', properties: { addressPrefix: '10.60.1.0/24' } }
      { name: 'AzureFirewallSubnet', properties: { addressPrefix: '10.60.2.0/26' } }
      { name: 'AzureFirewallManagementSubnet', properties: { addressPrefix: '10.60.2.64/26' } }
      { name: 'snet-appgw', properties: { addressPrefix: '10.60.3.0/24' } }
      { name: 'snet-aks', properties: { addressPrefix: '10.60.4.0/22' } }
    ]
  }
}

// 2. DNS Private Resolver with no endpoints (endpoints are what is billed).
resource dnsResolver 'Microsoft.Network/dnsResolvers@2022-07-01' = if (deployDnsResolver) {
  name: 'dnspr-aispm-${suffix}'
  location: location
  tags: tags
  properties: {
    virtualNetwork: {
      id: vnet.id
    }
  }
}

// 3. Cosmos DB serverless, key auth off, no public access.
resource cosmos 'Microsoft.DocumentDB/databaseAccounts@2024-11-15' = if (deployCosmos) {
  name: 'cosmos-aispm-${suffix}'
  location: location
  tags: tags
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    locations: [
      { locationName: location, failoverPriority: 0, isZoneRedundant: false }
    ]
    capabilities: [
      { name: 'EnableServerless' }
    ]
    disableLocalAuth: true
    publicNetworkAccess: 'Disabled'
    minimalTlsVersion: 'Tls12'
  }
}

// 4. Linux VM with a system-assigned identity, no public IP.
resource vmNic 'Microsoft.Network/networkInterfaces@2024-05-01' = if (deployVm) {
  name: 'nic-vm-aispm-${suffix}'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: { id: '${vnet.id}/subnets/snet-vm' }
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = if (deployVm) {
  name: 'vm-aispm-${suffix}'
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    hardwareProfile: { vmSize: vmSize }
    osProfile: {
      computerName: 'vm-aispm'
      adminUsername: vmAdminUsername
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            { path: '/home/${vmAdminUsername}/.ssh/authorized_keys', keyData: sshPublicKey }
          ]
        }
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        deleteOption: 'Delete'
        managedDisk: { storageAccountType: 'Standard_LRS' }
      }
    }
    networkProfile: {
      networkInterfaces: [
        { id: vmNic.id, properties: { deleteOption: 'Delete' } }
      ]
    }
  }
}

// 5. Azure ML registry (Azure creates its storage account and ACR in a managed RG).
resource mlRegistry 'Microsoft.MachineLearningServices/registries@2024-10-01' = if (deployMlRegistry) {
  name: 'mlreg-aispm-${suffix}'
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    publicNetworkAccess: 'Enabled'
    regionDetails: [
      {
        location: location
        storageAccountDetails: [
          { systemCreatedStorageAccount: { storageAccountType: 'Standard_LRS', storageAccountHnsEnabled: false } }
        ]
        acrDetails: [
          { systemCreatedAcrAccount: { acrAccountSku: 'Premium' } }
        ]
      }
    ]
  }
}

// 6. AKS, Free tier control plane, one small node, OIDC + workload identity on.
resource aks 'Microsoft.ContainerService/managedClusters@2024-09-01' = if (deployAks) {
  name: 'aks-aispm-${suffix}'
  location: location
  tags: tags
  sku: {
    name: 'Base'
    tier: 'Free'
  }
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    dnsPrefix: 'aks-aispm-${suffix}'
    agentPoolProfiles: [
      {
        name: 'system'
        mode: 'System'
        count: 1
        vmSize: aksNodeSize
        osType: 'Linux'
        osDiskSizeGB: 30
        type: 'VirtualMachineScaleSets'
        vnetSubnetID: '${vnet.id}/subnets/snet-aks'
      }
    ]
    networkProfile: {
      networkPlugin: 'azure'
      networkPluginMode: 'overlay'
      podCidr: '192.168.0.0/16'
      serviceCidr: '172.16.0.0/16'
      dnsServiceIP: '172.16.0.10'
    }
    oidcIssuerProfile: { enabled: true }
    securityProfile: {
      workloadIdentity: { enabled: true }
    }
  }
}

// 7. Application Gateway Standard_v2, capacity 1, one HTTP listener, empty backend.
var agwName = 'agw-aispm-${suffix}'

resource agwPip 'Microsoft.Network/publicIPAddresses@2024-05-01' = if (deployAppGateway) {
  name: 'pip-agw-aispm-${suffix}'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource appGateway 'Microsoft.Network/applicationGateways@2024-05-01' = if (deployAppGateway) {
  name: agwName
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'Standard_v2'
      tier: 'Standard_v2'
      capacity: 1
    }
    gatewayIPConfigurations: [
      { name: 'gwip', properties: { subnet: { id: '${vnet.id}/subnets/snet-appgw' } } }
    ]
    frontendIPConfigurations: [
      { name: 'fe', properties: { publicIPAddress: { id: agwPip.id } } }
    ]
    frontendPorts: [
      { name: 'p80', properties: { port: 80 } }
    ]
    backendAddressPools: [
      { name: 'pool' }
    ]
    backendHttpSettingsCollection: [
      {
        name: 'http'
        properties: { port: 80, protocol: 'Http', cookieBasedAffinity: 'Disabled', requestTimeout: 30 }
      }
    ]
    httpListeners: [
      {
        name: 'listener'
        properties: {
          frontendIPConfiguration: { id: resourceId('Microsoft.Network/applicationGateways/frontendIPConfigurations', agwName, 'fe') }
          frontendPort: { id: resourceId('Microsoft.Network/applicationGateways/frontendPorts', agwName, 'p80') }
          protocol: 'Http'
        }
      }
    ]
    requestRoutingRules: [
      {
        name: 'rule'
        properties: {
          ruleType: 'Basic'
          priority: 100
          httpListener: { id: resourceId('Microsoft.Network/applicationGateways/httpListeners', agwName, 'listener') }
          backendAddressPool: { id: resourceId('Microsoft.Network/applicationGateways/backendAddressPools', agwName, 'pool') }
          backendHttpSettings: { id: resourceId('Microsoft.Network/applicationGateways/backendHttpSettingsCollection', agwName, 'http') }
        }
      }
    ]
  }
}

// 8. Azure Firewall Basic with a Basic policy (needs a data and a management public IP).
resource fwPip 'Microsoft.Network/publicIPAddresses@2024-05-01' = if (deployFirewall) {
  name: 'pip-fw-aispm-${suffix}'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource fwMgmtPip 'Microsoft.Network/publicIPAddresses@2024-05-01' = if (deployFirewall) {
  name: 'pip-fwmgmt-aispm-${suffix}'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource fwPolicy 'Microsoft.Network/firewallPolicies@2024-05-01' = if (deployFirewall) {
  name: 'afwp-aispm-${suffix}'
  location: location
  tags: tags
  properties: {
    sku: { tier: 'Basic' }
    threatIntelMode: 'Alert'
  }
}

resource firewall 'Microsoft.Network/azureFirewalls@2024-05-01' = if (deployFirewall) {
  name: 'afw-aispm-${suffix}'
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'AZFW_VNet'
      tier: 'Basic'
    }
    threatIntelMode: 'Alert'
    firewallPolicy: { id: fwPolicy.id }
    ipConfigurations: [
      {
        name: 'fw-ipconfig'
        properties: {
          subnet: { id: '${vnet.id}/subnets/AzureFirewallSubnet' }
          publicIPAddress: { id: fwPip.id }
        }
      }
    ]
    managementIpConfiguration: {
      name: 'fw-mgmt-ipconfig'
      properties: {
        subnet: { id: '${vnet.id}/subnets/AzureFirewallManagementSubnet' }
        publicIPAddress: { id: fwMgmtPip.id }
      }
    }
  }
}

output vnetId string = vnet.id
