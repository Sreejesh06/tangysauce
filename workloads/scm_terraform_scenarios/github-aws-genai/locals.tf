locals {
  service_prefix          = "acme-genai"
  bedrock_agent_name      = "${local.service_prefix}-${var.env}-support-agent"
  sagemaker_endpoint_name = format("%s-%s-reranker-ep", local.service_prefix, var.env)
  common_tags = {
    owner   = var.owner
    team    = var.team
    env     = var.env
    service = "support-copilot"
  }
}
