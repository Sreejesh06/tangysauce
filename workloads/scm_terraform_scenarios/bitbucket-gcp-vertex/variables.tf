variable "env" {
  description = "Deployment environment"
  type        = string
  default     = "prod"
}

variable "owner" {
  description = "Workload owner email"
  type        = string
  default     = "vertex-ml@example.com"
}

variable "team" {
  description = "Owning team"
  type        = string
  default     = "search-and-rag"
}
