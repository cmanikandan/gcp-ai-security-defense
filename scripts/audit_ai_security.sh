#!/usr/bin/env bash
# =============================================================================
# Google Cloud AI Security Posture Audit (100% Read-Only, $0 Cost)
# Checks a project for the exact misconfigurations exploited in real-world
# LLMjacking, credential-theft, and prompt-injection incidents.
#
# Usage: ./scripts/audit_ai_security.sh <YOUR_GCP_PROJECT_ID>
# =============================================================================
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
if [[ -z "$PROJECT_ID" ]]; then
  echo "Usage: $0 <GCP_PROJECT_ID>"
  exit 1
fi

echo "=================================================================="
echo " Google Cloud AI Security Read-Only Audit"
echo " Project: $PROJECT_ID"
echo "=================================================================="

echo ""
echo "[1/7] Checking for long-lived user-managed Service Account keys..."
SA_LIST=$(gcloud iam service-accounts list --project="$PROJECT_ID" --format="value(email)" 2>/dev/null || true)
KEY_COUNT=0
for SA in $SA_LIST; do
  KEYS=$(gcloud iam service-accounts keys list \
    --iam-account="$SA" \
    --managed-by=user \
    --format="value(name.basename(),validAfterTime)" 2>/dev/null || true)
  if [[ -n "$KEYS" ]]; then
    echo "  [HIGH RISK] Static user-managed key(s) found on: $SA"
    echo "$KEYS" | sed 's/^/      - /'
    KEY_COUNT=$((KEY_COUNT + 1))
  fi
done
if [[ "$KEY_COUNT" -eq 0 ]]; then
  echo "  [PASS] Zero user-managed Service Account keys found."
fi

echo ""
echo "[2/7] Checking for over-privileged roles on default Service Accounts..."
gcloud projects get-iam-policy "$PROJECT_ID" \
  --flatten="bindings[].members" \
  --filter="bindings.members:compute@developer.gserviceaccount.com OR bindings.members:appspot.gserviceaccount.com" \
  --format="table(bindings.role,bindings.members)" 2>/dev/null || true

echo ""
echo "[3/7] Checking API keys and whether they are unrestricted or bound to Gemini..."
gcloud services api-keys list \
  --project="$PROJECT_ID" \
  --format="table(uid,displayName,restrictions.apiTargets.service,restrictions.serverKeyRestrictions.allowedIps)" 2>/dev/null || true

echo ""
echo "[4/7] Checking whether Vertex AI Model Allowlist (vertexai.allowedModels) is set..."
gcloud org-policies describe vertexai.allowedModels \
  --project="$PROJECT_ID" --effective 2>/dev/null || \
  echo "  [WARN] No effective vertexai.allowedModels policy found (all Model Garden models callable!)."

echo ""
echo "[5/7] Checking whether Data Access Audit Logs are enabled for Vertex AI & Gemini API..."
gcloud projects get-iam-policy "$PROJECT_ID" --format=json 2>/dev/null | \
  python3 -c '
import json, sys
p = json.load(sys.stdin)
targets = {"aiplatform.googleapis.com", "generativelanguage.googleapis.com", "allServices"}
cfgs = [c for c in p.get("auditConfigs", []) if c.get("service") in targets]
found = {c.get("service") for c in cfgs}
if "allServices" in found or {"aiplatform.googleapis.com", "generativelanguage.googleapis.com"} <= found:
    print("  [PASS] Data Access Audit Logs enabled for both AI APIs:", json.dumps(cfgs))
else:
    print("  [HIGH RISK] Missing Data Access Audit Logs! Found:", list(found))
    print("              Enable DATA_READ & DATA_WRITE on aiplatform.googleapis.com AND generativelanguage.googleapis.com.")
'

echo ""
echo "[6/7] Checking project-level Model Armor Floor Settings (Vertex AI + Google MCP Server)..."
CLOUDSDK_API_ENDPOINT_OVERRIDES_MODELARMOR="https://modelarmor.googleapis.com/" \
  gcloud model-armor floorsettings describe \
  --full-uri="projects/${PROJECT_ID}/locations/global/floorSetting" \
  --format="yaml(enableFloorSettingEnforcement,integratedServices,aiPlatformFloorSetting,googleMcpServerFloorSetting)" 2>/dev/null || \
  echo "  [WARN] Model Armor floor settings not configured on this project."

echo ""
echo "[7/7] Checking for dormant / departed-employee Service Account keys (Activity Analyzer)..."
gcloud policy-intelligence query-activity \
  --activity-type=serviceAccountKeyLastAuthentication \
  --project="$PROJECT_ID" \
  --format="table(fullResourceName,activity.lastAuthenticatedTime)" 2>/dev/null || \
  echo "  [INFO] Enable policyanalyzer.googleapis.com (roles/policyanalyzer.activityAnalysisViewer) to spot dormant keys (>90d/180d idle) and purge keys created by departed employees."

echo ""
echo "=================================================================="
echo " Audit complete. Zero changes were made to your project."
echo "=================================================================="
