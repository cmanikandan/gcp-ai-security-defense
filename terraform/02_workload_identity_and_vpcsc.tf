# -----------------------------------------------------------------------------
# Layer 1 (Keyless Identity) & Layer 3 (VPC Service Controls Perimeter)
# Replaces shared default SAs and JSON keys with least-privilege Workload
# Identity Federation, and puts Vertex AI behind a VPC-SC network fence.
# -----------------------------------------------------------------------------

# 1. Dedicated, least-privilege Service Account (ZERO static keys!)
resource "google_service_account" "support_bot_sa" {
  project      = var.project_id
  account_id   = "support-bot-vertex-sa"
  display_name = "Support Bot Vertex AI Runtime SA"
  description  = "Least-privilege identity for calling Vertex AI and Model Armor only."
}

# Grant ONLY the exact roles needed — never roles/editor or roles/owner
resource "google_project_iam_member" "support_bot_vertex_user" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.support_bot_sa.email}"
}

resource "google_project_iam_member" "support_bot_model_armor_user" {
  project = var.project_id
  role    = "roles/modelarmor.user"
  member  = "serviceAccount:${google_service_account.support_bot_sa.email}"
}

# 2. Keyless CI/CD & external workload auth via Workload Identity Federation
resource "google_iam_workload_identity_pool" "github_pool" {
  project                   = var.project_id
  workload_identity_pool_id = "github-actions-pool"
  display_name              = "GitHub Actions Pool"
}

resource "google_iam_workload_identity_pool_provider" "github_provider" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github_pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  display_name                       = "GitHub OIDC Provider"

  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
    "attribute.ref"        = "assertion.ref"
  }

  # Only allow tokens minted by your exact repository on the main branch
  attribute_condition = "assertion.repository == '${var.github_repo}' && assertion.ref == 'refs/heads/main'"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "github_wif_binding" {
  service_account_id = google_service_account.support_bot_sa.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github_pool.name}/attribute.repository/${var.github_repo}"
}

# 3. Layer 3: VPC Service Controls Access Level + Service Perimeter
#    Start with spec (dry-run) first in production, verify zero false blocks
#    in Cloud Audit Logs, then promote to status (enforced).
resource "google_access_context_manager_access_level" "trusted_corp_network" {
  parent = "accessPolicies/${var.access_policy_id}"
  name   = "accessPolicies/${var.access_policy_id}/accessLevels/trusted_corp_network"
  title  = "Trusted Corporate Network"

  basic {
    conditions {
      ip_subnetworks = var.corp_egress_cidrs
    }
  }
}

resource "google_access_context_manager_service_perimeter" "ai_prod_perimeter" {
  parent = "accessPolicies/${var.access_policy_id}"
  name   = "accessPolicies/${var.access_policy_id}/servicePerimeters/ai_prod_perimeter"
  title  = "Enterprise AI Production Perimeter"

  # Dry-run config: logs violations without breaking live traffic during rollout
  use_explicit_dry_run_spec = true
  spec {
    resources = [
      "projects/${var.project_number}",
    ]
    restricted_services = [
      "aiplatform.googleapis.com",
      "storage.googleapis.com",
      "bigquery.googleapis.com",
    ]
    access_levels = [
      google_access_context_manager_access_level.trusted_corp_network.name,
    ]
  }
}
