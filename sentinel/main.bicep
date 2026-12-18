// Microsoft Sentinel with a honeypot that brings it real attacks. Everything sits in one resource group; the budget is made first.
// up.sh runs this. teardown.sh sentinel deletes it.
targetScope = 'subscription'

param location string = 'eastus'
param alertEmail string
@description('A throwaway key: nobody can sign in with it, the machine has no SSH service of its own')
param sshKey string
param vmSize string = 'Standard_B2ats_v2'
param firstOfMonth string = utcNow('yyyy-MM-01')

resource budget 'Microsoft.Consumption/budgets@2023-11-01' = {
  name: 'demo-10usd'
  properties: {
    category: 'Cost'
    amount: 10
    timeGrain: 'Monthly'
    timePeriod: { startDate: firstOfMonth }
    notifications: {
      half: { enabled: true, operator: 'GreaterThan', threshold: 50, thresholdType: 'Actual', contactEmails: [alertEmail] }
      soon: { enabled: true, operator: 'GreaterThan', threshold: 100, thresholdType: 'Forecasted', contactEmails: [alertEmail] }
      full: { enabled: true, operator: 'GreaterThan', threshold: 100, thresholdType: 'Actual', contactEmails: [alertEmail] }
    }
  }
}

resource group 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: 'rg-demo-sentinel'
  location: location
  tags: { purpose: 'demo-lab', lab: 'sentinel' }
  dependsOn: [budget]
}

module lab 'lab.bicep' = {
  scope: group
  params: { location: location, sshKey: sshKey, vmSize: vmSize }
}

// Who changed what in your own subscription: free to keep in Sentinel
resource activity 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'activity-to-sentinel'
  properties: {
    workspaceId: lab.outputs.workspaceId
    logs: [for category in ['Administrative', 'Security', 'Policy', 'Alert']: { category: category, enabled: true }]
  }
}
