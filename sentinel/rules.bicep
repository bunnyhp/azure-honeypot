// Detections as code, and a page with a world map. Deployed after lab.bicep, because Sentinel checks each query against the tables that exist.
param location string = resourceGroup().location

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = { name: 'law-demo' }

var rules = [
  {
    id: 'a1f4c9d2-52a1-4f0e-9c55-0d8f1a6b7c01'
    name: 'Honeypot: signed in and left a file'
    text: 'An attacker got into the fake server and left something: a file fetched from an address, the usual start of a botnet infection (High), a script typed in by hand (Medium), or only a test file to find out where he may write (Low).'
    severity: 'High'
    details: { alertDisplayNameFormat: 'Honeypot: signed in and {{did}}', alertSeverityColumnName: 'severity' }
    tactics: ['CommandAndControl', 'Execution']
    techniques: ['T1105', 'T1059']
    query: loadTextContent('kql/honeypot-download.kql')
    ip: 'src_ip'
  }
  {
    id: 'a1f4c9d2-52a1-4f0e-9c55-0d8f1a6b7c02'
    name: 'Honeypot: password guessing from one address'
    text: 'More than 20 different names and passwords from one address within an hour.'
    severity: 'Low'
    tactics: ['CredentialAccess']
    techniques: ['T1110']
    query: loadTextContent('kql/honeypot-guessing.kql')
    ip: 'src_ip'
  }
  {
    id: 'a1f4c9d2-52a1-4f0e-9c55-0d8f1a6b7c03'
    name: 'Subscription: somebody received new rights'
    text: 'A role was assigned in your own subscription. Yours if you did it yourself, else a sign of a taken-over account.'
    severity: 'Medium'
    tactics: ['Persistence', 'PrivilegeEscalation']
    techniques: ['T1098']
    query: loadTextContent('kql/azure-new-rights.kql')
    ip: 'CallerIpAddress'
  }
  {
    id: 'a1f4c9d2-52a1-4f0e-9c55-0d8f1a6b7c04'
    name: 'Subscription: command sent into a machine'
    text: 'Run Command was used on a virtual machine: it runs as root without any sign-in on that machine.'
    severity: 'Medium'
    tactics: ['Execution']
    techniques: ['T1651']
    query: loadTextContent('kql/azure-run-command.kql')
    ip: 'CallerIpAddress'
  }
]

resource rule 'Microsoft.SecurityInsights/alertRules@2024-09-01' = [for r in rules: {
  scope: logs
  name: r.id
  kind: 'Scheduled'
  properties: {
    displayName: r.name
    description: r.text
    severity: r.severity
    enabled: true
    query: r.query
    queryFrequency: 'PT1H'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT5H'
    suppressionEnabled: false
    tactics: r.tactics
    techniques: r.techniques
    eventGroupingSettings: { aggregationKind: 'AlertPerResult' }   // one alert for each attacker, so that its name and severity fit
    #disable-next-line BCP187
    alertDetailsOverride: r.?details
    entityMappings: [{ entityType: 'IP', fieldMappings: [{ identifier: 'Address', columnName: r.ip }] }]
    incidentConfiguration: { createIncident: true, groupingConfiguration: { enabled: true, reopenClosedIncident: false, lookbackDuration: 'P1D', matchingMethod: 'AllEntities' } }
  }
}]

var week = { durationMs: 604800000 }
var parts = [
  { title: 'Where the attackers come from', query: loadTextContent('kql/page-map.kql'), as: 'map', more: { mapSettings: { locInfo: 'LatLong', latitude: 'latitude', longitude: 'longitude', sizeSettings: 'tries', sizeAggregation: 'Sum', labelSettings: 'country', legendMetric: 'tries', legendAggregation: 'Sum' } } }
  { title: 'Tries per hour', query: loadTextContent('kql/page-hours.kql'), as: 'timechart', more: {} }
  { title: 'Passwords they try most', query: loadTextContent('kql/page-passwords.kql'), as: 'table', more: {} }
  { title: 'What they type after signing in', query: loadTextContent('kql/page-commands.kql'), as: 'table', more: {} }
]

resource page 'Microsoft.Insights/workbooks@2023-06-01' = {
  name: guid(logs.id, 'honeypot')
  location: location
  kind: 'shared'
  properties: {
    displayName: 'Honeypot: who knocks'
    category: 'sentinel'
    sourceId: logs.id
    serializedData: string({
      version: 'Notebook/1.0'
      items: map(parts, p => {
        type: 3
        name: p.title
        content: union({ version: 'KqlItem/1.0', title: p.title, query: p.query, size: 0, timeContext: week, queryType: 0, resourceType: 'microsoft.operationalinsights/workspaces', visualization: p.as }, p.more)
      })
      fallbackResourceIds: [logs.id]
      '$schema': 'https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json'
    })
  }
}
