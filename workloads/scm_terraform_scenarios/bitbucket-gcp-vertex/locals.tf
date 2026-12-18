locals {
  vertex_endpoint_name  = "gcp-vertex-${var.env}-rag-ep"
  discovery_engine_name = "gcp-search-${var.env}-kb"
  common_labels = {
    owner   = var.owner
    team    = var.team
    env     = var.env
    service = "vertex-rag"
  }
}
