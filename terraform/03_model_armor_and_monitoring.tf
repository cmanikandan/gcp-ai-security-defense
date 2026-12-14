# -----------------------------------------------------------------------------
# Layer 4 (Model Armor + SDP) & Layer 5 (Audit Logs + Monitoring + Billing Cap)
# Screens every prompt/response for prompt injection & PII, enables Data Access
# audit logs on BOTH Vertex AI and Gemini Developer API, adds a per-credential
# Monitoring alert policy, and wires up a Billing Budget Pub/Sub circuit breaker.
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

# 3. Layer 5: Enable Data Access Audit Logs on BOTH Vertex AI AND Gemini API
#    Disabled by default! Must be enabled BEFORE an incident to capture
#    principalEmail, callerIp, callerSuppliedUserAgent, and methodName.
resource "google_project_iam_audit_config" "ai_data_access_logs" {
  for_each = toset([
    "aiplatform.googleapis.com",
    "generativelanguage.googleapis.com",
  ])

  project = var.project_id
  service = each.value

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

# 4. Layer 5: Cloud Monitoring Alert Policy on Consumed API Request Count
#    Mirrors the exact Metrics Explorer forensic view (grouped by credential_id
#    across aiplatform.googleapis.com and generativelanguage.googleapis.com) so
#    you catch runaway API keys (keyId) or Service Accounts (uniqueId) immediately.
resource "google_monitoring_alert_policy" "ai_credential_spike_alert" {
  project      = var.project_id
  display_name = "AI API Request Spike by Credential ID (LLMjacking Guard)"
  combiner     = "OR"
  severity     = "CRITICAL"

  conditions {
    display_name = "Anomalous AI API request rate per credential_id"

    condition_threshold {
      filter = <<-EOT
        resource.type = "consumed_api"
        AND metric.type = "serviceruntime.googleapis.com/api/request_count"
        AND (
          resource.labels.service = "aiplatform.googleapis.com"
          OR resource.labels.service = "generativelanguage.googleapis.com"
        )
      EOT

      duration        = "300s"
      comparison      = "COMPARISON_GT"
      threshold_value = 5000

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
        group_by_fields      = ["metric.label.credential_id", "resource.label.service"]
      }
    }
  }

  documentation {
    content = "Anomalous Vertex AI or Gemini API traffic detected for a single credential_id (API keyId or Service Account numeric uniqueId). Run scripts/forensic_triage.sh immediately to map credential_id to an identity and inspect callerIp/methodName."
  }
}

# 5. Layer 5: Cloud Billing Budget -> Pub/Sub Circuit Breaker Topic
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
