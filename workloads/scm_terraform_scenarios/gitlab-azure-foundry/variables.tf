variable "env" {
  description = "Deployment environment"
  type        = string
  default     = "prod"
}

variable "owner" {
  description = "Workload owner email"
  type        = string
  default     = "foundry-ops@example.com"
}

variable "team" {
  description = "Owning team"
  type        = string
  default     = "azure-ai-platform"
}
