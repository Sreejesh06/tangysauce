variable "agent_name" {
  type = string
}

variable "foundation_model" {
  type    = string
  default = "anthropic.claude-3-5-sonnet-20241022-v2:0"
}

variable "owner" {
  type = string
}

variable "team" {
  type = string
}

variable "env" {
  type    = string
  default = "prod"
}

resource "aws_bedrockagent_agent" "support_agent" {
  agent_name       = var.agent_name
  foundation_model = var.foundation_model
  idle_session_ttl_in_seconds = 600

  tags = {
    owner = var.owner
    team  = var.team
    env   = var.env
  }
}
