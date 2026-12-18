resource "azurerm_ai_foundry" "hub" {
  name                = local.foundry_name
  location            = "eastus2"
  resource_group_name = "rg-ai-foundry-${var.env}"
  tags                = local.common_tags
}

resource "azurerm_cognitive_account" "openai" {
  name                = local.openai_account_name
  location            = "eastus2"
  resource_group_name = "rg-ai-foundry-${var.env}"
  kind                = "OpenAI"
  sku_name            = "S0"
  tags                = local.common_tags
}

resource "azurerm_cognitive_deployment" "gpt4o" {
  name                 = local.deployment_name
  cognitive_account_id = azurerm_cognitive_account.openai.id

  tags = merge(local.common_tags, {
    owner = var.owner
    team  = var.team
  })
}
