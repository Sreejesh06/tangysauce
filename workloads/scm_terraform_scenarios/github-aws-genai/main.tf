module "bedrock_agent" {
  source           = "./modules/bedrock_agent"
  agent_name       = local.bedrock_agent_name
  foundation_model = var.foundation_model
  owner            = var.owner
  team             = var.team
  env              = var.env
}

resource "aws_sagemaker_endpoint" "reranker" {
  for_each             = toset(["primary"])
  name                 = local.sagemaker_endpoint_name
  endpoint_config_name = "reranker-cfg-${var.env}"

  tags = merge(local.common_tags, {
    owner = var.owner
  })
}
