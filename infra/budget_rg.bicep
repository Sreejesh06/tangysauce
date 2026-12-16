/*
 * Resource-Group Cost-Protection Module (`infra/budget_rg.bicep`)
 *
 * 1. Action Group (`ag-aispm-cost-guard`) emailing `alertEmail`.
 * 2. Resource-Group Monthly Budget (~USD 15 equivalent in billing currency) with
 *    Actual 50% / 80% / 100% and Forecasted 100% notifications routed to the action group.
 * 3. Optional Azure Monitor Metric Alert firing if Azure OpenAI prompt tokens exceed 100K/hr.
 */
targetScope = 'resourceGroup'

@description('Alert recipient email address')
param alertEmail string

@description('Monthly resource-group budget amount in billing profile currency')
param rgBudgetAmount int

@description('Budget window start date (first of current month, ISO-8601 UTC)')
param budgetStartDate string

@description('Budget window end date (ISO-8601 UTC)')
param budgetEndDate string

@description('Optional Azure OpenAI account resource ID to guard against token spikes')
param aoaiAccountId string = ''

resource costAlertGroup 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: 'ag-aispm-cost-guard'
  location: 'Global'
  properties: {
    groupShortName: 'AispmGuard'
    enabled: true
    emailReceivers: [
      {
        name: 'CostAlertOwner'
        emailAddress: alertEmail
        useCommonAlertSchema: true
      }
    ]
  }
}

resource tokenSpikeAlert 'Microsoft.Insights/metricAlerts@2018-03-01' = if (!empty(aoaiAccountId)) {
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
    amount: rgBudgetAmount
    timeGrain: 'Monthly'
    timePeriod: {
      startDate: budgetStartDate
      endDate: budgetEndDate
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
        contactGroups: [
          costAlertGroup.id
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
        contactGroups: [
          costAlertGroup.id
        ]
      }
      Actual_100_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 100
        thresholdType: 'Actual'
        contactEmails: [
          alertEmail
        ]
        contactGroups: [
          costAlertGroup.id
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
        contactGroups: [
          costAlertGroup.id
        ]
      }
    }
  }
}

output actionGroupId string = costAlertGroup.id
