# -----------------------------------------------------------------------------
# Optional Sandbox Pattern: Strictly Restricted API Key (ONLY if keyless WIF /
# ADC cannot be used in a legacy or hackathon sandbox!)
#
# Never create an unrestricted API key. Always lock every API key to:
#   1. A single approved API target (e.g., generativelanguage.googleapis.com)
#   2. Specific corporate server egress IPs (or HTTP referrers for web clients)
# -----------------------------------------------------------------------------

resource "google_apikeys_key" "sandbox_restricted_gemini_key" {
  count        = var.create_sandbox_restricted_api_key ? 1 : 0
  project      = var.project_id
  name         = "sandbox-restricted-gemini-key"
  display_name = "Sandbox Restricted Gemini API Key (IP + API Locked)"

  restrictions {
    api_targets {
      service = "generativelanguage.googleapis.com"
    }

    server_key_restrictions {
      allowed_ips = var.corp_egress_cidrs
    }
  }
}
