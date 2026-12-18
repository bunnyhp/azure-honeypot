param location string
param sshKey string
param vmSize string

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-demo'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    workspaceCapping: { dailyQuotaGb: json('0.1') } // the brake: after this the workspace takes no more logs that day
  }
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-09-01' = {
  scope: logs
  name: 'default'
  properties: {}
}

var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'eventid', type: 'string' }
  { name: 'src_ip', type: 'string' }
  { name: 'session', type: 'string' }
  { name: 'protocol', type: 'string' }
  { name: 'username', type: 'string' }
  { name: 'password', type: 'string' }
  { name: 'input', type: 'string' }
  { name: 'url', type: 'string' }
  { name: 'shasum', type: 'string' }
]

resource table 'Microsoft.OperationalInsights/workspaces/tables@2023-09-01' = {
  parent: logs
  name: 'Cowrie_CL'
  properties: { schema: { name: 'Cowrie_CL', columns: columns } }
}

resource endpoint 'Microsoft.Insights/dataCollectionEndpoints@2023-03-11' = {
  name: 'dce-lab'
  location: location
  kind: 'Linux'
  properties: { networkAcls: { publicNetworkAccess: 'Enabled' } }
}

resource collect 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-cowrie'
  location: location
  kind: 'Linux'
  properties: {
    dataCollectionEndpointId: endpoint.id
    streamDeclarations: {
      'Custom-Cowrie': { columns: concat([{ name: 'timestamp', type: 'string' }], filter(columns, c => c.name != 'TimeGenerated')) }
    }
    dataSources: {
      logFiles: [{ name: 'cowrie', streams: ['Custom-Cowrie'], filePatterns: ['/opt/cowrie/log/cowrie.json'], format: 'json' }]
    }
    destinations: { logAnalytics: [{ name: 'law', workspaceResourceId: logs.id }] }
    dataFlows: [
      {
        streams: ['Custom-Cowrie']
        destinations: ['law']
        transformKql: 'source | extend TimeGenerated = todatetime(timestamp) | project-away timestamp'
        outputStream: 'Custom-Cowrie_CL'
      }
    ]
  }
  dependsOn: [table]
}

resource firewall 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-honeypot'
  location: location
  properties: {
    securityRules: [
      { name: 'in-honeypot', properties: { priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'Internet', sourcePortRange: '*', destinationAddressPrefix: '*', destinationPortRanges: ['22', '23'] } }
      { name: 'in-nothing-else', properties: { priority: 200, direction: 'Inbound', access: 'Deny', protocol: '*', sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: '*', destinationPortRange: '*' } }
      // out: only what the installation and the log agent need, so a break-out could not attack others with it
      { name: 'out-web', properties: { priority: 100, direction: 'Outbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: 'Internet', destinationPortRanges: ['80', '443'] } }
      { name: 'out-nothing-else', properties: { priority: 200, direction: 'Outbound', access: 'Deny', protocol: '*', sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: 'Internet', destinationPortRange: '*' } }
    ]
  }
}

resource net 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-honeypot'
  location: location
  properties: {
    addressSpace: { addressPrefixes: ['10.0.0.0/24'] }
    subnets: [{ name: 'honeypot', properties: { addressPrefix: '10.0.0.0/27', networkSecurityGroup: { id: firewall.id } } }]
  }
}

resource address 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'ip-honeypot'
  location: location
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource card 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: 'nic-honeypot'
  location: location
  properties: {
    ipConfigurations: [{ name: 'main', properties: { subnet: { id: net.properties.subnets[0].id }, publicIPAddress: { id: address.id } } }]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: 'srv1' // what an attacker sees
  location: location
  identity: { type: 'SystemAssigned' } // only for the log agent; it has no rights in the subscription
  properties: {
    hardwareProfile: { vmSize: vmSize }
    storageProfile: {
      imageReference: { publisher: 'Canonical', offer: 'ubuntu-24_04-lts', sku: 'server', version: 'latest' }
      osDisk: { createOption: 'FromImage', diskSizeGB: 30, managedDisk: { storageAccountType: 'StandardSSD_LRS' }, deleteOption: 'Delete' }
    }
    osProfile: {
      computerName: 'srv1'
      #disable-next-line adminusername-should-not-be-literal // no SSH service, no password, no open door for it
      adminUsername: 'azureuser'
      customData: loadFileAsBase64('honeypot.yaml')
      linuxConfiguration: { disablePasswordAuthentication: true, ssh: { publicKeys: [{ path: '/home/azureuser/.ssh/authorized_keys', keyData: sshKey }] } }
    }
    networkProfile: { networkInterfaces: [{ id: card.id, properties: { deleteOption: 'Delete' } }] }
  }
}

resource agent 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = {
  parent: vm
  name: 'AzureMonitorLinuxAgent'
  location: location
  properties: { publisher: 'Microsoft.Azure.Monitor', type: 'AzureMonitorLinuxAgent', typeHandlerVersion: '1.33', autoUpgradeMinorVersion: true, enableAutomaticUpgrade: true }
}

resource link 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = {
  scope: vm
  name: 'cowrie'
  properties: { dataCollectionRuleId: collect.id }
}

output workspaceId string = logs.id
