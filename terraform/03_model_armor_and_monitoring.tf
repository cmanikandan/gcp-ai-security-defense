# -----------------------------------------------------------------------------
# Layer 4 (Model Armor + SDP) & Layer 5 (Audit Logs + Monitoring + Billing Cap)
# Screens every prompt/response for prompt injection & PII, enables Vertex AI
# Data Access audit logs, and wires up a billing budget Pub/Sub circuit breaker.
# -----------------------------------------------------------------------------

# 1. Layer 4: Model Armor Template (Prompt Injection, Jailbreak, URLs, PII)
resource "google_model_armor_template" "enterprise_ai_guardrail" {
  project     = var.project_id
  location    = var.region
  template_id = "enterprise-ai-guardrail"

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

# 2. Layer 4: Project-level Model Armor Floor Settings
#    Automatically screens ALL Vertex AI and Google MCP Server calls in this project!
resource "google_model_armor_floorsetting" "project_floor" {
  parent                           = "projects/${var.project_id}"
  location                         = "global"
  enable_floor_setting_enforcement = true

  integrated_services = [
    "AI_PLATFORM",
    "GOOGLE_MCP_SERVER",
  ]

  ai_platform_floor_setting {
    inspect_and_block    = true
    enable_cloud_logging = true
  }

  google_mcp_server_floor_setting {
    inspect_and_block    = true
    enable_cloud_logging = true
  }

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
  }
}

# 3. Layer 5: Enable Data Access Audit Logs for Vertex AI
#    Disabled by default! Required to trace WHICH service account called WHICH
#    model from WHICH source IP during low-and-slow probing or a 1,000x spike.
resource "google_project_iam_audit_config" "vertex_ai_data_access_logs" {
  project = var.project_id
  service = "aiplatform.googleapis.com"

  audit_log_config {
    log_type = "ADMIN_READ"
  }
  audit_log_config {
    log_type = "DATA_READ"
  }
  audit_log_config {
    log_type = "DATA_WRITE"
  }
}

# 4. Layer 5: Cloud Billing Budget -> Pub/Sub Circuit Breaker Topic
resource "google_pubsub_topic" "billing_killswitch" {
  project = var.project_id
  name    = "ai-billing-killswitch-events"
}

resource "google_billing_budget" "ai_sandbox_budget" {
  billing_account = var.billing_account_id
  display_name    = "AI Sandbox Hard Cap ($500/mo)"

  budget_filter {
    projects = ["projects/${var.project_id}"]
    services = ["services/C7E2-9256-1C43"] # Vertex AI service ID
  }

  amount {
    specified_amount {
      currency_code = "USD"
      units         = "500"
    }
  }

  # Alert early at 25% and 50%; trigger automated circuit breaker at 100%
  threshold_rules {
    threshold_percent = 0.25
  }
  threshold_rules {
    threshold_percent = 0.50
  }
  threshold_rules {
    threshold_percent = 1.00
  }

  all_updates_rule {
    pubsub_topic = google_pubsub_topic.billing_killswitch.id
  }
}
