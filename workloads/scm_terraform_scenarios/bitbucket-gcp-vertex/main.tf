resource "google_vertex_ai_endpoint" "rag_endpoint" {
  name         = local.vertex_endpoint_name
  display_name = local.vertex_endpoint_name
  location     = "us-central1"
  labels       = local.common_labels
}

resource "google_discovery_engine_search_engine" "kb_search" {
  engine_id    = local.discovery_engine_name
  display_name = local.discovery_engine_name
  location     = "global"

  labels = merge(local.common_labels, {
    owner = var.owner
    team  = var.team
  })
}
