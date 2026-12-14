#!/usr/bin/env bash
# =============================================================================
# Read-Only Forensic Triage Helper for AI API / Key Compromises ($0)
#
# Helps responders quickly answer the four questions needed during an AI
# credential incident (and before requesting a Billing dispute/transfer):
#   1. Which Service Account email matches a numeric `uniqueId` from Metrics Explorer?
#   2. Which API key (`uid` / `keyId`) exists and what restrictions does it have?
#   3. Which `principalEmail`, `callerIp`, `callerSuppliedUserAgent`, and
#      `methodName` called `aiplatform.googleapis.com` or
#      `generativelanguage.googleapis.com` over the last N days?
#   4. Are Data Access Audit Logs enabled on BOTH AI APIs?
#
# Usage: ./scripts/forensic_triage.sh <PROJECT_ID> [LOOKBACK_DAYS=7]
# =============================================================================
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
LOOKBACK_DAYS="${2:-7}"

if [[ -z "$PROJECT_ID" ]]; then
  echo "Usage: $0 <GCP_PROJECT_ID> [LOOKBACK_DAYS]"
  exit 1
fi

echo "=================================================================="
echo " Google Cloud AI Forensic Triage (Read-Only, Last ${LOOKBACK_DAYS} Days)"
echo " Project: $PROJECT_ID"
echo "=================================================================="

echo ""
echo "[1/4] Mapping Metrics Explorer numeric credential_id (uniqueId) -> Service Account email:"
gcloud iam service-accounts list \
  --project="$PROJECT_ID" \
  --format="table(uniqueId,email,disabled)" 2>/dev/null || true

echo ""
echo "[2/4] Listing API keys (uid matches Metrics Explorer keyId) and restrictions:"
gcloud services api-keys list \
  --project="$PROJECT_ID" \
  --format="table(uid,displayName,restrictions.apiTargets.service,restrictions.serverKeyRestrictions.allowedIps,restrictions.browserKeyRestrictions.allowedReferrers)" 2>/dev/null || true

echo ""
echo "[3/4] Querying Cloud Audit Logs (Data Access) across BOTH Vertex AI & Gemini API:"
echo "      Fields: timestamp | principalEmail | callerIp | userAgent | methodName | insertId"
gcloud logging read \
  'protoPayload.serviceName=("generativelanguage.googleapis.com" OR "aiplatform.googleapis.com") AND logName:"cloudaudit.googleapis.com%2Fdata_access"' \
  --project="$PROJECT_ID" \
  --freshness="${LOOKBACK_DAYS}d" \
  --limit=50 \
  --format='table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.requestMetadata.callerIp,protoPayload.requestMetadata.callerSuppliedUserAgent,protoPayload.methodName,insertId)' 2>/dev/null || \
  echo "  (No Data Access logs returned — verify DATA_READ / DATA_WRITE audit logs are enabled!)"

echo ""
echo "[4/4] Next forensic step in Cloud Console -> Monitoring -> Metrics Explorer:"
echo "      - Resource type : Consumed API"
echo "      - Metric        : Request count (serviceruntime.googleapis.com/api/request_count)"
echo "      - Filter        : service = generativelanguage.googleapis.com OR aiplatform.googleapis.com"
echo "      - Aggregate #1  : Sum by credential_id  (identifies exact abused keyId or SA uniqueId)"
echo "      - Aggregate #2  : Filter credential_id = <ABUSED_ID>, then Sum by method"
echo "      - Also check Google AI Studio Logs & Datasets if Gemini Developer API logging was enabled."
echo "=================================================================="
