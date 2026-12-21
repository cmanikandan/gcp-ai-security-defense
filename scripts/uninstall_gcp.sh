#!/usr/bin/env bash
# =============================================================================
# Safe Teardown / Uninstall Script for Sandbox POC Resources
#
# Safely removes project-scoped POC resources created by this repository
# (Model Armor template/floor setting, Pub/Sub kill-switch topic, Cloud Run
# circuit breaker function, dedicated WIF pool/SA, and optional Terraform state)
# so ongoing sandbox billing drops back to $0.
#
# IMPORTANT SAFETY GUARDRAIL:
#   By default this script DOES NOT delete Organization- or Folder-level
#   Organization Policies (like iam.managed.disableServiceAccountKeyCreation),
#   because stripping Org Policies can accidentally weaken Google Cloud's
#   secure-by-default protections across other projects. Pass --include-org-policies
#   ONLY if you intentionally created a dedicated throwaway test folder.
#
# Usage:
#   ./scripts/uninstall_gcp.sh --dry-run <PROJECT_ID>
#   ./scripts/uninstall_gcp.sh --execute <PROJECT_ID> [--region us-central1]
# =============================================================================
set -euo pipefail

MODE="dry-run"
REGION="us-central1"
INCLUDE_ORG_POLICIES=false
PROJECT_ID=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --execute)
      MODE="execute"
      shift
      ;;
    --region)
      REGION="${2:-us-central1}"
      shift 2
      ;;
    --include-org-policies)
      INCLUDE_ORG_POLICIES=true
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--dry-run | --execute] <PROJECT_ID> [--region us-central1] [--include-org-policies]"
      exit 0
      ;;
    *)
      PROJECT_ID="$1"
      shift
      ;;
  esac
done

PROJECT_ID="${PROJECT_ID:-${GOOGLE_CLOUD_PROJECT:-}}"
if [[ -z "$PROJECT_ID" ]]; then
  echo "Error: Please provide a <PROJECT_ID> (or export GOOGLE_CLOUD_PROJECT)."
  echo "Usage: $0 [--dry-run | --execute] <PROJECT_ID>"
  exit 1
fi

run_cmd() {
  if [[ "$MODE" == "dry-run" ]]; then
    echo "  [DRY-RUN] $*"
  else
    echo "  [EXEC] $*"
    "$@" || echo "    (skipped or already deleted)"
  fi
}

MODE_UPPER=$(printf '%s' "$MODE" | tr '[:lower:]' '[:upper:]')

echo "=================================================================="
echo " Google Cloud AI Security POC — Safe Uninstall (${MODE_UPPER})"
echo " Target Project : $PROJECT_ID"
echo " Region         : $REGION"
echo "=================================================================="

echo ""
echo "[1/6] Removing Cloud Run billing circuit breaker function (if deployed)..."
run_cmd gcloud functions delete ai-billing-circuit-breaker \
  --gen2 --region="$REGION" --project="$PROJECT_ID" --quiet

echo ""
echo "[2/6] Removing Pub/Sub billing kill-switch topic..."
run_cmd gcloud pubsub topics delete ai-billing-killswitch-events \
  --project="$PROJECT_ID" --quiet

echo ""
echo "[3/6] Disabling project Model Armor Floor Settings & deleting POC template..."
run_cmd env CLOUDSDK_API_ENDPOINT_OVERRIDES_MODELARMOR="https://modelarmor.googleapis.com/" \
  gcloud model-armor floorsettings update \
  --full-uri="projects/${PROJECT_ID}/locations/global/floorSetting" \
  --enable-floor-setting-enforcement=false
run_cmd env CLOUDSDK_API_ENDPOINT_OVERRIDES_MODELARMOR="https://modelarmor.${REGION}.rep.googleapis.com/" \
  gcloud model-armor templates delete enterprise-ai-guardrail \
  --location="$REGION" --project="$PROJECT_ID" --quiet

echo ""
echo "[4/6] Removing Workload Identity Pool & dedicated POC Service Account..."
run_cmd gcloud iam workload-identity-pools providers delete github-oidc \
  --workload-identity-pool=github-actions-pool --location=global \
  --project="$PROJECT_ID" --quiet
run_cmd gcloud iam workload-identity-pools delete github-actions-pool \
  --location=global --project="$PROJECT_ID" --quiet
run_cmd gcloud iam service-accounts delete \
  "support-bot-vertex-sa@${PROJECT_ID}.iam.gserviceaccount.com" \
  --project="$PROJECT_ID" --quiet

echo ""
echo "[5/6] Checking Terraform state in ./terraform (project-scoped resources)..."
if [[ -f "terraform/terraform.tfstate" ]]; then
  if [[ "$INCLUDE_ORG_POLICIES" == "true" ]]; then
    run_cmd terraform -chdir=terraform destroy -auto-approve
  else
    echo "  [SAFE] Preserving org/folder Org Policies; targeting project resources only."
    run_cmd terraform -chdir=terraform destroy -auto-approve \
      -target=google_billing_budget.ai_sandbox_budget \
      -target=google_pubsub_topic.billing_killswitch \
      -target=google_model_armor_floorsetting.project_floor \
      -target=google_model_armor_template.enterprise_ai_guardrail \
      -target=google_iam_workload_identity_pool_provider.github_provider \
      -target=google_iam_workload_identity_pool.github_pool \
      -target=google_service_account.support_bot_sa
  fi
else
  echo "  (No local terraform/terraform.tfstate found; gcloud cleanup above handles POC resources.)"
fi

echo ""
echo "[6/6] Organization Policies & VPC-SC safety check..."
if [[ "$INCLUDE_ORG_POLICIES" == "false" ]]; then
  echo "  [PROTECTED] Org/Folder Policies (disableServiceAccountKeyCreation, vertexai.allowedModels)"
  echo "              and VPC-SC perimeters were NOT removed automatically to avoid weakening"
  echo "              your organization's security baseline."
fi

echo ""
if [[ "$MODE" == "dry-run" ]]; then
  echo "DRY-RUN complete. No cloud resources were modified."
  echo "Re-run with '--execute $PROJECT_ID' when ready to tear down."
else
  echo "Teardown complete. Verify in Google Cloud Billing that sandbox spend is $0."
fi
