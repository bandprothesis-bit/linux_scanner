// What the customers' servers may do with the gateway of main.bicep: a budget for each key.
// gateway.sh deploys this file each time a customer is added, changed or removed.

@description('Name of the gateway')
param name string

@description('The model behind "ask-vulnagent", as it is registered in the gateway')
param provider string
param model string

@description('US dollars each month for each customer. The name is the one of the customer\'s key.')
param customers { name: string, monthlyUsd: int }[]

@description('Requests each minute for each key. A question needs about 3 to 5.')
param requestsPerMinute int = 60

resource gateway 'Microsoft.ApiManagement/aigateways@2026-11-01' existing = {
  name: name

  resource workspace 'workspaces' existing = {
    name: 'default'

    // The servers ask for "ask-vulnagent", so another model can be put behind it here, for all of them at once
    resource alias 'aliases' = {
      name: 'ask-vulnagent'
      properties: {
        aliasName: 'ask-vulnagent'
        description: 'The model of Ask VulnAgent'
        backendModels: [
          { resourceId: resourceId('Microsoft.ApiManagement/aigateways/workspaces/modelProviders/models', name, 'default', provider, model) }
        ]
        policies: [
          {
            type: 'costLimit'
            id: 'monthly-budget'
            counterKey: ['identity']
            period: 'month'
            amount: 1 // for a key that is not in the list
            overrides: [
              for customer in customers: {
                amount: customer.monthlyUsd
                apiKeyResourceId: resourceId('Microsoft.ApiManagement/aigateways/apiKeys', name, customer.name)
              }
            ]
          }
          { type: 'requestRateLimit', counterKey: ['identity'], period: 'minute', count: requestsPerMinute }
        ]
      }
    }

    // Who uses how much. Without payloadCapture, no question, answer or finding is kept in Azure
    resource telemetry 'telemetryExporters' = {
      name: 'usage'
      properties: {
        telemetryExporterType: 'ApplicationInsights'
        applicationInsights: { connectionString: usage.properties.ConnectionString, resourceId: usage.id }
        payloadCapture: false
      }
    }
  }
}

resource usage 'Microsoft.Insights/components@2020-02-02' existing = {
  name: '${name}-usage'
}
