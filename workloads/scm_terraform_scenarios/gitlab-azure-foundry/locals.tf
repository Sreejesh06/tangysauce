locals {
  foundry_name        = "az-foundry-${var.env}-hub"
  openai_account_name = "aoai-foundry-${var.env}-01"
  deployment_name     = "gpt4o-foundry-${var.env}"
  common_tags = {
    owner   = var.owner
    team    = var.team
    env     = var.env
    service = "foundry-hub"
  }
}
