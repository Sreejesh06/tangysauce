/*
 * Subscription & Resource-Group Cost-Protection Template (`infra/budget.bicep`)
 *
 * Deploys:
 * 1. Resource-group Action Group (`ag-aispm-cost-guard`), RG Monthly Budget (~USD 15 in billing currency),
 *    and optional AOAI prompt-token spike Metric Alert via `budget_rg.bicep`.
 * 2. Subscription Monthly Budget (~USD 25 in billing currency) with Actual 50% / 80% / 100% and
 *    Forecasted 100% alerts routed to the action group and email recipient.
 */
targetScope = 'subscription'

@description('Resource group name for the RG-scoped budget, action group, and metric alert')
param resourceGroupName string

@description('Alert recipient email address')
param alertEmail string

@description('Monthly subscription budget amount in billing profile currency')
param subscriptionBudgetAmount int = 2150

@description('Monthly resource-group budget amount in billing profile currency')
param rgBudgetAmount int = 1300

@description('Budget window start date (first of current month, ISO-8601 UTC)')
param budgetStartDate string

@description('Budget window end date (ISO-8601 UTC)')
param budgetEndDate string

@description('Optional Azure OpenAI account resource ID to guard against token spikes')
param aoaiAccountId string = ''

module rgBudgetModule 'budget_rg.bicep' = {
  name: 'aispm-rg-budget'
  scope: resourceGroup(resourceGroupName)
  params: {
    alertEmail: alertEmail
    rgBudgetAmount: rgBudgetAmount
    budgetStartDate: budgetStartDate
    budgetEndDate: budgetEndDate
    aoaiAccountId: aoaiAccountId
  }
}

resource subBudget 'Microsoft.Consumption/budgets@2023-11-01' = {
  name: 'budget-sub-aispm-demo'
  properties: {
    category: 'Cost'
    amount: subscriptionBudgetAmount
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
          rgBudgetModule.outputs.actionGroupId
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
          rgBudgetModule.outputs.actionGroupId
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
          rgBudgetModule.outputs.actionGroupId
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
          rgBudgetModule.outputs.actionGroupId
        ]
      }
    }
  }
}

output actionGroupId string = rgBudgetModule.outputs.actionGroupId
