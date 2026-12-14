# -----------------------------------------------------------------------------
# Shared Input Variables for the Modular Google Cloud AI Security Stack
# -----------------------------------------------------------------------------

variable "organization_id" {
  description = "Numeric Google Cloud Organization ID (e.g., 123456789012)"
  type        = string
}

variable "ai_folder_id" {
  description = "Numeric Folder ID containing enterprise AI projects"
  type        = string
}

variable "project_id" {
  description = "Target Google Cloud Project ID for AI workload hardening"
  type        = string
}

variable "project_number" {
  description = "Numeric Google Cloud Project Number (used by VPC Service Controls)"
  type        = string
}

variable "region" {
  description = "Primary Google Cloud region for Model Armor and Vertex AI resources"
  type        = string
  default     = "us-central1"
}

variable "access_policy_id" {
  description = "Access Context Manager policy ID for your organization"
  type        = string
}

variable "billing_account_id" {
  description = "Cloud Billing Account ID (format: 012345-6789AB-CDEF01)"
  type        = string
}

variable "github_repo" {
  description = "Trusted GitHub repository in owner/repo format for keyless CI/CD WIF"
  type        = string
  default     = "your-org/your-ai-app"
}

variable "corp_egress_cidrs" {
  description = "Corporate VPN / Cloud NAT egress IP ranges allowed into the VPC-SC perimeter"
  type        = list(string)
  default     = ["203.0.113.0/24"]
}

variable "create_sandbox_restricted_api_key" {
  description = "Set true ONLY in isolated sandboxes that require an IP- and API-restricted API key instead of keyless WIF"
  type        = bool
  default     = false
}
