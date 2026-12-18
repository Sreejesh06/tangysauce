variable "env" {
  description = "Deployment environment"
  type        = string
  default     = "prod"
}

variable "owner" {
  description = "Workload owner email"
  type        = string
  default     = "genai-platform@example.com"
}

variable "team" {
  description = "Owning engineering team"
  type        = string
  default     = "applied-ai"
}

variable "foundation_model" {
  description = "Bedrock foundation model identifier"
  type        = string
  default     = "anthropic.claude-3-5-sonnet-20241022-v2:0"
}

variable "bedrock_api_token" {
  description = "Sensitive token placeholder (never populated in VCS)"
  type        = string
  sensitive   = true
}
