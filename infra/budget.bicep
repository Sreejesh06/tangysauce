/*
 * Student Credit Cost-Protection Template (`infra/budget.bicep`)
 *
 * 1. Resource-Group Monthly Budget (465 in billing currency, ~₹465 INR ≈ $5 USD) with 50% / 80% / 100% email alerts.
 * 2. Azure Monitor Metric Alert firing if Azure OpenAI prompt tokens exceed 100K/hr.
 */
targetScope = 'resourceGroup'

@description('Azure OpenAI account resource ID to guard against token spikes')
param aoaiAccountId string

@description('Alert recipient email address')
param alertEmail string

@description('Monthly spend cap in your Billing Profile currency (Microsoft.Consumption/budgets has no currency field; 465 ≈ $5 USD on INR profiles)')
param monthlyBudgetAmount int = 465

@description('Budget window start date (first of current month, ISO-8601 UTC)')
param budgetStartDate string

@description('Budget window end date (ISO-8601 UTC)')
param budgetEndDate string

resource costAlertGroup 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: 'ag-aispm-cost-guard'
  location: 'Global'
  properties: {
    groupShortName: 'AispmGuard'
    enabled: true
    emailReceivers: [
      {
        name: 'StudentOwner'
        emailAddress: alertEmail
        useCommonAlertSchema: true
      }
    ]
  }
}

resource tokenSpikeAlert 'Microsoft.Insights/metricAlerts@2018-03-01' = {
  name: 'alert-aoai-token-spike'
  location: 'Global'
  properties: {
    description: 'Alert if Azure OpenAI ProcessedPromptTokens exceeds 100,000 in 1 hour.'
    severity: 2
    enabled: true
    scopes: [
      aoaiAccountId
    ]
    evaluationFrequency: 'PT15M'
    windowSize: 'PT1H'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: 'PromptTokenSpike'
          metricName: 'ProcessedPromptTokens'
          metricNamespace: 'Microsoft.CognitiveServices/accounts'
          operator: 'GreaterThan'
          threshold: 100000
          timeAggregation: 'Total'
          criterionType: 'StaticThresholdCriterion'
        }
      ]
    }
    actions: [
      {
        actionGroupId: costAlertGroup.id
      }
    ]
  }
}

resource rgBudget 'Microsoft.Consumption/budgets@2023-11-01' = {
  name: 'budget-rg-aispm-demo'
  properties: {
    category: 'Cost'
    amount: monthlyBudgetAmount
    timeGrain: 'Monthly'
    timePeriod: {
      startDate: budgetStartDate
      endDate: budgetEndDate
    }
    filter: {
      dimensions: {
        name: 'ResourceGroupName'
        operator: 'In'
        values: [
          resourceGroup().name
        ]
      }
    }
    notifications: {
      Actual_50_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 50
        thresholdType: 'Actual'
        contactEmails: [
          alertEmail
        ]
      }
      Actual_80_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 80
        thresholdType: 'Actual'
        contactEmails: [
          alertEmail
        ]
      }
      Forecasted_100_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 100
        thresholdType: 'Forecasted'
        contactEmails: [
          alertEmail
        ]
      }
    }
  }
}
