# -----------------------------------------------------------------------------
# Optional Multi-Cloud Module: Google Cloud Apigee AI Gateway for AWS + Claude
#
# Disabled by default (`var.enable_apigee_ai_gateway = false`) so single-cloud
# Vertex AI readers do NOT incur Apigee provisioning costs unless they opt in.
#
# When enabled, provisions the supporting Google Cloud & Apigee environment
# configuration required to deploy `apigee/ai-gateway-claude-proxy/`:
#   1. Dedicated least-privilege Service Account for the Apigee AI proxy
#      (Model Armor User/Viewer, Vertex AI User for Semantic Cache, Log Writer)
#   2. Multi-Cloud Model Armor template for screening AWS -> Anthropic Claude
#   3. Apigee Environment Group + Attachment for the AI Gateway hostname
#   4. Apigee TargetServer pointing at Amazon Bedrock Mantle (TLS enabled)
#   5. Encrypted Apigee Environment KeyValueMap (`ai-gateway-config`)
#   6. Apigee API Product with manual approval and daily token governance
#
# Prerequisite: An existing Apigee organization and a Comprehensive Apigee
# environment (required for Model Armor & Semantic Caching policies).
# -----------------------------------------------------------------------------

locals {
  apigee_org_path = "organizations/${var.apigee_org_id}"
  apigee_env_path = "organizations/${var.apigee_org_id}/environments/${var.apigee_environment}"
}

# 1. Least-privilege Service Account used when deploying the Apigee AI proxy
resource "google_service_account" "apigee_ai_gateway_sa" {
  count        = var.enable_apigee_ai_gateway ? 1 : 0
  project      = var.project_id
  account_id   = "apigee-ai-gateway-sa"
  display_name = "Apigee Multi-Cloud AI Gateway Proxy SA"
  description  = "Least-privilege SA for Apigee Model Armor, Vertex AI Semantic Cache, and Cloud Logging policies."
}

resource "google_project_iam_member" "apigee_ai_gateway_roles" {
  for_each = var.enable_apigee_ai_gateway ? toset([
    "roles/modelarmor.user",
    "roles/modelarmor.viewer",
    "roles/aiplatform.user",
    "roles/logging.logWriter",
  ]) : toset([])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.apigee_ai_gateway_sa[0].email}"
}

# 2. Dedicated Model Armor template for multi-cloud AWS -> Anthropic Claude traffic
resource "google_model_armor_template" "apigee_multicloud_guardrail" {
  count       = var.enable_apigee_ai_gateway ? 1 : 0
  project     = var.project_id
  location    = var.region
  template_id = "apigee-multicloud-claude-guardrail"

  filter_config {
    pi_and_jailbreak_filter_settings {
      filter_enforcement = "ENABLED"
      confidence_level   = "MEDIUM_AND_ABOVE"
    }

    malicious_uri_filter_settings {
      filter_enforcement = "ENABLED"
    }

    sdp_settings {
      basic_config {
        filter_enforcement = "ENABLED"
      }
    }

    rai_settings {
      rai_filters {
        filter_type      = "DANGEROUS"
        confidence_level = "MEDIUM_AND_ABOVE"
      }
      rai_filters {
        filter_type      = "HATE_SPEECH"
        confidence_level = "MEDIUM_AND_ABOVE"
      }
    }
  }

  template_metadata {
    log_template_operations = true
    log_sanitize_operations = true
  }
}

# 3. Apigee Environment Group & Attachment exposing the AI Gateway HTTPS hostname
resource "google_apigee_envgroup" "ai_gateway_envgroup" {
  count     = var.enable_apigee_ai_gateway ? 1 : 0
  org_id    = local.apigee_org_path
  name      = "ai-gateway-envgroup"
  hostnames = [var.apigee_ai_gateway_hostname]
}

resource "google_apigee_envgroup_attachment" "ai_gateway_envgroup_attachment" {
  count       = var.enable_apigee_ai_gateway ? 1 : 0
  envgroup_id = google_apigee_envgroup.ai_gateway_envgroup[0].id
  environment = var.apigee_environment
}

# 4. Apigee TargetServer for Anthropic Claude on Amazon Bedrock Mantle (or api.anthropic.com)
resource "google_apigee_target_server" "aws_bedrock_claude" {
  count       = var.enable_apigee_ai_gateway ? 1 : 0
  env_id      = local.apigee_env_path
  name        = "aws-bedrock-claude"
  description = "Anthropic Claude 5.5 upstream endpoint (Amazon Bedrock Mantle or Anthropic Messages API)"
  host        = var.claude_upstream_host
  port        = 443
  protocol    = "HTTP"
  is_enabled  = true

  s_sl_info {
    enabled = true
  }
}

# 5. Encrypted Apigee Environment KeyValueMap for runtime config (populate secrets outside git!)
resource "google_apigee_environment_keyvaluemaps" "ai_gateway_config_kvm" {
  count  = var.enable_apigee_ai_gateway ? 1 : 0
  env_id = local.apigee_env_path
  name   = "ai-gateway-config"
}

# 6. Apigee API Product governing AWS workloads calling the Claude AI Gateway proxy
resource "google_apigee_api_product" "claude_ai_gateway_product" {
  count           = var.enable_apigee_ai_gateway ? 1 : 0
  org_id          = local.apigee_org_path
  name            = "enterprise-claude-ai-gateway"
  display_name    = "Enterprise Multi-Cloud Claude AI Gateway"
  description     = "Governed access for AWS workloads to Anthropic Claude 5.5 via Model Armor + LLMTokenQuota."
  approval_type   = "manual"
  environments    = [var.apigee_environment]
  proxies         = ["ai-gateway-claude-proxy"]
  quota           = "500000"
  quota_interval  = "1"
  quota_time_unit = "day"
}
