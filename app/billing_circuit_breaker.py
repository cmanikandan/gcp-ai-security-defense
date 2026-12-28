"""
Automated AI Billing Circuit Breaker (Cloud Run Function triggered by Pub/Sub).

When a dev or sandbox project crosses 100% of its monthly Vertex AI budget,
this function automatically disables aiplatform.googleapis.com so an overnight
LLMjacking attack stops in seconds instead of burning $50,000 before morning.

IMPORTANT: Deploy this kill switch on dev/sandbox projects. For production
projects, page your on-call team and revoke ONLY the anomalous identity
instead of disabling the entire Vertex AI API!
"""

import base64
import json
import os
import functions_framework
from google.cloud import service_usage_v1

TARGET_PROJECT_ID = os.environ["SANDBOX_PROJECT_ID"]
# Fail-safe default: treat unspecified or unrecognized environments as production
# (alert-only) so a typo like ENVIRONMENT=prod can NEVER disable live AI traffic.
ALLOWED_KILLSWITCH_ENV = os.environ.get("ENVIRONMENT", "production").strip().lower()
SANDBOX_KILLSWITCH_ENVS = frozenset({"sandbox", "dev"})
VERTEX_SERVICE = f"projects/{TARGET_PROJECT_ID}/services/aiplatform.googleapis.com"


@functions_framework.cloud_event
def handle_billing_alert(cloud_event):
    raw_data = base64.b64decode(cloud_event.data["message"]["data"]).decode("utf-8")
    payload = json.loads(raw_data)

    cost_amount = float(payload.get("costAmount", 0))
    budget_amount = float(payload.get("budgetAmount", 1))
    budget_name = payload.get("budgetDisplayName", "unknown")

    print(
        f"[CircuitBreaker] Budget='{budget_name}' "
        f"Spend=${cost_amount:.2f} / Cap=${budget_amount:.2f}"
    )

    # Fail-safe allowlist: ONLY auto-disable APIs in explicit sandbox/dev projects
    if ALLOWED_KILLSWITCH_ENV not in SANDBOX_KILLSWITCH_ENVS:
        print(
            f"[CircuitBreaker] Safe mode (ENVIRONMENT={ALLOWED_KILLSWITCH_ENV!r}): "
            "alert only, skipping API disable."
        )
        return

    if cost_amount < budget_amount:
        print("[CircuitBreaker] Under hard cap; monitoring only.")
        return

    # Spend reached or exceeded 100% of sandbox budget -> trip the breaker!
    client = service_usage_v1.ServiceUsageClient()
    req = service_usage_v1.DisableServiceRequest(
        name=VERTEX_SERVICE,
        disable_dependent_services=False,
    )
    operation = client.disable_service(request=req)
    operation.result(timeout=120)
    print(f"[CircuitBreaker] TRIPPED: Disabled {VERTEX_SERVICE} to stop runaway spend.")
