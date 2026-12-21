# -----------------------------------------------------------------------------
# Layer 1 & Layer 2: Google Cloud Organization Policies for AI Security
# Prevents static key sprawl, locks down default service accounts, blocks raw
# AI Studio keys in enterprise folders, and allowlists approved Vertex AI models.
# -----------------------------------------------------------------------------

# 1. Ban creation of new user-managed Service Account JSON keys & HMAC keys
resource "google_org_policy_policy" "disable_sa_key_creation" {
  name   = "folders/${var.ai_folder_id}/policies/iam.managed.disableServiceAccountKeyCreation"
  parent = "folders/${var.ai_folder_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# 2. Ban uploading external public keys to Service Accounts
resource "google_org_policy_policy" "disable_sa_key_upload" {
  name   = "folders/${var.ai_folder_id}/policies/iam.managed.disableServiceAccountKeyUpload"
  parent = "folders/${var.ai_folder_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# 3. Ban creating API keys bound to Service Accounts
resource "google_org_policy_policy" "disable_sa_api_key_creation" {
  name   = "folders/${var.ai_folder_id}/policies/iam.managed.disableServiceAccountApiKeyCreation"
  parent = "folders/${var.ai_folder_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# 4. Stop Google Cloud from auto-granting Editor to default Service Accounts
resource "google_org_policy_policy" "no_default_sa_editor" {
  name   = "folders/${var.ai_folder_id}/policies/iam.automaticIamGrantsForDefaultServiceAccounts"
  parent = "folders/${var.ai_folder_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# 5. Automatically disable any exposed key Google detects on public sites (e.g., GitHub)
resource "google_org_policy_policy" "auto_disable_exposed_keys" {
  name   = "organizations/${var.organization_id}/policies/iam.serviceAccountKeyExposureResponse"
  parent = "organizations/${var.organization_id}"

  spec {
    rules {
      values {
        allowed_values = ["DISABLE_KEY"]
      }
    }
  }
}

# 6. Block raw AI Studio (Gemini Developer API) in enterprise folders so teams
#    must use IAM-authenticated Vertex AI (aiplatform.googleapis.com) instead.
resource "google_org_policy_policy" "block_raw_gemini_api" {
  name   = "folders/${var.ai_folder_id}/policies/gcp.restrictServiceUsage"
  parent = "folders/${var.ai_folder_id}"

  spec {
    rules {
      values {
        denied_values = [
          "generativelanguage.googleapis.com",
        ]
      }
    }
  }
}

# 7. Layer 2: Allowlist ONLY the exact Gemini models your teams approved.
#    Gemini Helium (gemini-helium) succeeds Gemini Hydrogen (gemini-4-hydrogen)
#    for fast high-volume workloads. Even if a credential leaks, attackers cannot
#    invoke unapproved frontier models (gemini-4-neon or gemini-4-carbon).
resource "google_org_policy_policy" "vertex_allowed_models" {
  name   = "folders/${var.ai_folder_id}/policies/vertexai.allowedModels"
  parent = "folders/${var.ai_folder_id}"

  spec {
    rules {
      values {
        allowed_values = [
          "publishers/google/models/gemini-helium:predict",
          "publishers/google/models/gemini-4-hydrogen:predict",
        ]
      }
    }
  }
}
