// The AI service of Ask VulnAgent, for the DefectDojo servers of all customers: one Claude model in
// Microsoft Foundry, and one Azure AI Gateway in front of it. No server has a key of the model: the
// gateway uses the model with its own identity, and each customer's server has a key of the gateway.
//
// gateway.sh deploys this file, connects the two, and adds the customers (customers.bicep).

@description('Name of the gateway. The name of the model\'s account comes from it and must be free in all of Azure.')
@minLength(3)
@maxLength(24)
param name string

@description('Claude is offered in a few regions only. The model itself may run in any region ("Global Standard").')
param location string

@description('The Claude model. Version 2 is the one that Azure hosts, version 1 runs at Anthropic.')
param modelName string
param modelVersion string

@description('Thousands of tokens each minute, for all customers together.')
param capacity int

@description('Anthropic asks who uses the model. Deploying it with these also accepts its terms in the Azure Marketplace.')
param organizationName string
@description('Two letters, for example GR.')
@minLength(2)
@maxLength(2)
param countryCode string
@allowed(['technology', 'finance', 'healthcare', 'education', 'retail', 'manufacturing', 'government', 'media', 'other'])
param industry string

var tags = { application: 'ask-vulnagent' }

resource foundry 'Microsoft.CognitiveServices/accounts@2025-10-01-preview' = {
  name: '${name}-models'
  location: location
  kind: 'AIServices'
  sku: { name: 'S0' }
  identity: { type: 'SystemAssigned' }
  tags: tags
  properties: {
    customSubDomainName: '${name}-models'
    disableLocalAuth: true // no keys for the model exist: only identities with a role can use it
    publicNetworkAccess: 'Enabled'
  }
}

resource model 'Microsoft.CognitiveServices/accounts/deployments@2025-10-01-preview' = {
  parent: foundry
  name: modelName
  sku: { name: 'GlobalStandard', capacity: capacity }
  properties: {
    model: { format: 'Anthropic', name: modelName, version: modelVersion }
    #disable-next-line BCP037 // Microsoft's own templates send it, but it is missing in Bicep's types
    modelProviderData: { organizationName: organizationName, countryCode: countryCode, industry: industry }
  }
}

resource gateway 'Microsoft.ApiManagement/aigateways@2026-11-01' = {
  name: name
  location: location
  identity: { type: 'SystemAssigned' }
  tags: tags
  properties: { publicNetworkAccess: 'Enabled' } // the customers' servers reach it over the internet
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${name}-logs'
  location: location
  tags: tags
  properties: { sku: { name: 'PerGB2018' }, retentionInDays: 30 }
}

resource usage 'Microsoft.Insights/components@2020-02-02' = {
  name: '${name}-usage'
  location: location
  kind: 'web'
  tags: tags
  properties: { Application_Type: 'web', WorkspaceResourceId: logs.id }
}
