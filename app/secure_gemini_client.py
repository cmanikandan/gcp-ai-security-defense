"""
Keyless, Model-Armor-protected Gemini client on Google Cloud Vertex AI.

Notice what is MISSING from this file:
  - ZERO API keys
  - ZERO Service Account JSON key files
  - ZERO hardcoded secrets

Authentication happens automatically via Application Default Credentials (ADC),
which uses the attached Cloud Run / GKE Workload Identity short-lived token.
"""

import os
from google import genai
from google.api_core.client_options import ClientOptions
from google.cloud import modelarmor_v1

PROJECT_ID = os.environ["GOOGLE_CLOUD_PROJECT"]
LOCATION = os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1")
MODEL_ID = os.environ.get("APPROVED_MODEL_ID", "gemini-2.5-flash")
TEMPLATE_ID = os.environ.get("MODEL_ARMOR_TEMPLATE_ID", "enterprise-ai-guardrail")

# 1. Keyless Vertex AI client (uses Workload Identity / ADC automatically)
genai_client = genai.Client(
    vertexai=True,
    project=PROJECT_ID,
    location=LOCATION,
)

# 2. Regional Model Armor client
armor_client = modelarmor_v1.ModelArmorClient(
    client_options=ClientOptions(
        api_endpoint=f"modelarmor.{LOCATION}.rep.googleapis.com"
    )
)

TEMPLATE_NAME = (
    f"projects/{PROJECT_ID}/locations/{LOCATION}/templates/{TEMPLATE_ID}"
)


def is_safe_prompt(user_prompt: str) -> tuple[bool, str]:
    """Screen untrusted user input BEFORE it ever reaches the LLM."""
    req = modelarmor_v1.SanitizeUserPromptRequest(
        name=TEMPLATE_NAME,
        user_prompt_data=modelarmor_v1.DataItem(text=user_prompt),
    )
    resp = armor_client.sanitize_user_prompt(request=req)
    result = resp.sanitization_result

    if result.filter_match_state == modelarmor_v1.FilterMatchState.MATCH_FOUND:
        triggered = [
            name
            for name, detail in result.filter_results.items()
            if "MATCH_FOUND" in str(detail)
        ]
        return False, f"Blocked by Model Armor input filters: {', '.join(triggered)}"
    return True, "OK"


def is_safe_response(model_text: str) -> tuple[bool, str]:
    """Screen the LLM output BEFORE returning it to the user or an agent tool."""
    req = modelarmor_v1.SanitizeModelResponseRequest(
        name=TEMPLATE_NAME,
        model_response_data=modelarmor_v1.DataItem(text=model_text),
    )
    resp = armor_client.sanitize_model_response(request=req)
    result = resp.sanitization_result

    if result.filter_match_state == modelarmor_v1.FilterMatchState.MATCH_FOUND:
        return False, "Response redacted by Model Armor output guardrail."
    return True, model_text


def ask_enterprise_assistant(user_prompt: str) -> str:
    """End-to-end hardened inference: Input Guard -> Vertex AI -> Output Guard."""
    ok, reason = is_safe_prompt(user_prompt)
    if not ok:
        return f"Request denied. ({reason})"

    response = genai_client.models.generate_content(
        model=MODEL_ID,
        contents=user_prompt,
    )

    ok_out, safe_text = is_safe_response(response.text or "")
    if not ok_out:
        return safe_text
    return safe_text


if __name__ == "__main__":
    print(ask_enterprise_assistant("Summarize our Q3 onboarding checklist."))
