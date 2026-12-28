"""
Multi-Cloud & Direct-API AI Governance Sample:
  Any App (AWS Lambda/ECS, Azure, On-Prem, SaaS, or GCP)
      -> Google Cloud Apigee AI Gateway (/v1/ai/claude/messages)
      -> Anthropic Claude 5.5 (Direct api.anthropic.com OR Amazon Bedrock Mantle)
         [Same pattern also governs direct OpenAI api.openai.com or Azure OpenAI]

Works whether you host Claude on AWS Bedrock OR call Anthropic / OpenAI directly!
Corporate egress firewalls block direct outbound access to api.anthropic.com and
api.openai.com so every prompt passes through Google Cloud Apigee:

  Caller Workload (Short-lived OIDC JWT — ZERO raw sk-ant- / sk- / AKIA keys!)
      -> Google Cloud Apigee AI Gateway (/v1/ai/claude/messages)
          1. VerifyJWT + RF-ModelNotAllowed (OIDC auth + approved model allowlist)
          2. PromptTokenLimit (JWT-bound token burst spike arrest -> HTTP 429)
          3. SanitizeUserPrompt (Fail-closed Model Armor across $.messages[*] -> HTTP 403)
          4. LLMTokenQuota EnforceOnly (JWT-bound Denial-of-Wallet daily cap -> HTTP 429)
          5. SemanticCacheLookup (opt-in Vertex AI cache for non-PII prompts)
      -> Anthropic Claude 5.5 (Direct api.anthropic.com or AWS Bedrock Mantle)
          6. SanitizeModelResponse (Fail-closed Model Armor output shield -> HTTP 403)
          7. LLMTokenQuota CountOnly (tallies output_tokens)
          8. MessageLogging -> unified Google Cloud Logging & Apigee API Hub trail

Notice what is MISSING from this client:
  - ZERO static Anthropic API keys (sk-ant-...) or OpenAI keys (sk-...)
  - ZERO static AWS access keys (AKIA...)
  - ZERO static Apigee API keys

Run a $0 offline dry-run locally (no AWS, Anthropic, or GCP credentials needed):
    python3 app/aws_claude_via_apigee.py --dry-run
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any, Callable
import urllib.error
import urllib.request
import uuid

DEFAULT_CLAUDE_MODEL = "claude-sonnet-5-5"
BEDROCK_CLAUDE_MODEL = "us.anthropic.claude-sonnet-5-5"
ANTHROPIC_API_VERSION = "2026-10-21"

FORBIDDEN_STATIC_KEY_ENV_VARS = (
    "ANTHROPIC_API_KEY",
    "APIGEE_STATIC_API_KEY",
    "AWS_STATIC_SECRET_KEY",
)

# Transport signature: (url, headers, payload, timeout_s) -> (status_code, resp_headers, resp_body)
HttpTransport = Callable[
    [str, dict[str, str], dict[str, Any], float],
    tuple[int, dict[str, str], dict[str, Any]],
]
TokenProvider = Callable[[], str]


class ApigeeGatewayError(RuntimeError):
    """Base error for multi-cloud Apigee AI Gateway client failures."""


class StaticCredentialForbiddenError(ApigeeGatewayError):
    """Raised when a static/long-lived API key is passed or detected in strict keyless mode."""


class ModelArmorBlockedError(ApigeeGatewayError):
    """Raised when Apigee Model Armor blocks a prompt or model response (HTTP 400/403)."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        triggered_filters: list[str] | None = None,
        correlation_id: str = "",
        stage: str = "unknown",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.triggered_filters = triggered_filters or []
        self.correlation_id = correlation_id
        self.stage = stage


class TokenQuotaExceededError(ApigeeGatewayError):
    """Raised when Apigee PromptTokenLimit or LLMTokenQuota throttles a tenant (HTTP 429)."""

    def __init__(
        self,
        message: str,
        *,
        retry_after_seconds: int | None = None,
        quota_policy: str = "LLMTokenQuota",
        correlation_id: str = "",
    ) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds
        self.quota_policy = quota_policy
        self.correlation_id = correlation_id


@dataclass(frozen=True)
class TelemetryContext:
    """Structured FinOps and security attribution headers forwarded to Apigee."""

    tenant_id: str
    app_id: str
    cost_center: str
    request_id: str = field(default_factory=lambda: f"req-{uuid.uuid4().hex[:12]}")
    correlation_id: str = field(default_factory=lambda: f"ma-{uuid.uuid4().hex[:12]}")


@dataclass(frozen=True)
class ClaudeGatewayResponse:
    """Normalized Anthropic Claude Messages API response returned through Apigee."""

    text: str
    model: str
    input_tokens: int
    output_tokens: int
    cache_hit: bool
    request_id: str
    correlation_id: str
    raw_response: dict[str, Any]


def get_aws_oidc_bearer_token() -> str:
    """
    Obtain a short-lived OIDC Bearer JWT from an AWS workload identity.

    Resolution order (all short-lived, zero static API keys):
      1. AWS EKS IRSA / Lambda OIDC token file (`AWS_WEB_IDENTITY_TOKEN_FILE`)
      2. Ephemeral STS-exchanged JWT injected by an AWS runtime broker
         (`AWS_OIDC_EXCHANGE_JWT`)
    """
    token_file = os.environ.get("AWS_WEB_IDENTITY_TOKEN_FILE", "").strip()
    if token_file:
        token = Path(token_file).read_text(encoding="utf-8").strip()
        if token:
            return token

    ephemeral_jwt = os.environ.get("AWS_OIDC_EXCHANGE_JWT", "").strip()
    if ephemeral_jwt:
        return ephemeral_jwt

    raise ApigeeGatewayError(
        "No short-lived AWS OIDC token available. Configure AWS_WEB_IDENTITY_TOKEN_FILE "
        "(EKS IRSA / IAM OIDC) or supply a token_provider callable; never use static API keys."
    )


def _default_urllib_transport(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_s: float,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Standard-library HTTPS JSON transport (zero third-party runtime dependencies)."""
    body_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url=url, data=body_bytes, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read().decode("utf-8")
            return status, resp_headers, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"error": {"message": raw}}
        return exc.code, resp_headers, parsed


def _validate_no_static_keys(
    token: str,
    *,
    environ: dict[str, str] | os._Environ[str] | None = None,
) -> None:
    """Enforce zero-static-key posture: reject static Anthropic/AWS/Apigee keys."""
    env = os.environ if environ is None else environ
    leaked_env_vars = [var for var in FORBIDDEN_STATIC_KEY_ENV_VARS if env.get(var)]
    if leaked_env_vars:
        raise StaticCredentialForbiddenError(
            f"Static API key environment variable(s) detected ({', '.join(leaked_env_vars)}). "
            "Remove static keys and authenticate with short-lived AWS OIDC / IAM federation."
        )

    cleaned = token.strip()
    lowered = cleaned.lower()
    if not lowered:
        raise StaticCredentialForbiddenError("Bearer token is empty.")
    if lowered.startswith(("sk-ant-", "sk-", "aiza", "akia", "asia")):
        raise StaticCredentialForbiddenError(
            "Static provider key detected in Authorization token. "
            "Use a short-lived AWS OIDC/STS-exchanged JWT instead."
        )
    if len(cleaned.split(".")) != 3:
        raise StaticCredentialForbiddenError(
            "Bearer token is not a 3-segment OIDC JWT (header.payload.signature). "
            "Static opaque API keys are forbidden."
        )


class AwsClaudeApigeeClient:
    """
    Keyless AWS client that routes Anthropic Claude 5.5 calls through
    Google Cloud Apigee AI Gateway for centralized Model Armor, LLMTokenQuota,
    and unified Cloud Logging governance.
    """

    def __init__(
        self,
        *,
        apigee_gateway_url: str | None = None,
        model: str | None = None,
        token_provider: TokenProvider | None = None,
        transport: HttpTransport | None = None,
        timeout_seconds: float = 30.0,
        enforce_no_static_keys: bool = True,
    ) -> None:
        raw_url = apigee_gateway_url or os.environ.get(
            "APIGEE_AI_GATEWAY_URL",
            "https://ai-gateway.example.com/v1/ai/claude/messages",
        )
        if not raw_url.startswith("https://"):
            raise ValueError(
                f"Apigee AI Gateway URL must use HTTPS (got: {raw_url!r})."
            )
        self.apigee_gateway_url = raw_url
        self.model = model or os.environ.get("CLAUDE_MODEL_ID", DEFAULT_CLAUDE_MODEL)
        self.token_provider = token_provider or get_aws_oidc_bearer_token
        self.transport = transport or _default_urllib_transport
        self.timeout_seconds = timeout_seconds
        self.enforce_no_static_keys = enforce_no_static_keys

    def ask_claude(
        self,
        user_prompt: str,
        *,
        telemetry: TelemetryContext,
        max_tokens: int = 1024,
        system_prompt: str | None = None,
        cache_eligible: bool = False,
    ) -> ClaudeGatewayResponse:
        """
        Send an Anthropic Messages API request from AWS through Google Cloud
        Apigee AI Gateway.

        Note: `cache_eligible` defaults to False so personalized or PII-bearing
        prompts are never stored in a shared Vertex AI Semantic Cache.
        """
        bearer_token = self.token_provider()
        if self.enforce_no_static_keys:
            _validate_no_static_keys(bearer_token)

        headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Content-Type": "application/json",
            "anthropic-version": ANTHROPIC_API_VERSION,
            "X-Tenant-Id": telemetry.tenant_id,
            "X-App-Id": telemetry.app_id,
            "X-Cost-Center": telemetry.cost_center,
            "X-Request-Id": telemetry.request_id,
            "MA-Client-Correlation-Id": telemetry.correlation_id,
            "X-Cache-Eligible": "true" if cache_eligible else "false",
        }

        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        if system_prompt:
            payload["system"] = system_prompt

        status_code, resp_headers, body = self.transport(
            self.apigee_gateway_url,
            headers,
            payload,
            self.timeout_seconds,
        )

        normalized_headers = {k.lower(): v for k, v in resp_headers.items()}
        correlation_id = normalized_headers.get(
            "ma-client-correlation-id", telemetry.correlation_id
        )

        # 1. Apigee Model Armor block (SanitizeUserPrompt or SanitizeModelResponse)
        if status_code in (400, 403):
            err_obj = body.get("error", {}) if isinstance(body, dict) else {}
            err_code = str(err_obj.get("code", "")).upper()
            err_msg = str(err_obj.get("message", "Blocked by Apigee security policy."))
            filters_map = err_obj.get("filters", {})
            triggered = (
                [k for k, v in filters_map.items() if str(v).upper() == "MATCH_FOUND"]
                if isinstance(filters_map, dict)
                else []
            )
            if (
                "MODEL_ARMOR" in err_code
                or "FILTERMATCHED" in err_code
                or "model armor" in err_msg.lower()
                or normalized_headers.get("x-model-armor-action", "").upper() == "BLOCKED"
                or triggered
            ):
                stage = (
                    "response"
                    if any(f.startswith("response_") for f in triggered)
                    else "prompt"
                )
                raise ModelArmorBlockedError(
                    f"Blocked by Apigee Model Armor ({stage}): {err_msg}",
                    status_code=status_code,
                    triggered_filters=triggered,
                    correlation_id=correlation_id,
                    stage=stage,
                )
            raise ApigeeGatewayError(
                f"Apigee AI Gateway rejected request (HTTP {status_code}): {err_msg}"
            )

        # 2. Apigee Token Quota / Denial-of-Wallet throttling (PromptTokenLimit / LLMTokenQuota)
        if status_code == 429:
            retry_after_raw = normalized_headers.get("retry-after")
            retry_after = int(retry_after_raw) if retry_after_raw and retry_after_raw.isdigit() else None
            err_obj = body.get("error", {}) if isinstance(body, dict) else {}
            fault_obj = body.get("fault", {}) if isinstance(body, dict) else {}
            policy_hint = str(
                err_obj.get("policy")
                or fault_obj.get("detail", {}).get("errorcode", "LLMTokenQuota")
            )
            err_msg = str(
                err_obj.get("message")
                or fault_obj.get("faultstring")
                or "Token quota or prompt rate limit exceeded."
            )
            raise TokenQuotaExceededError(
                f"Throttled by Apigee AI Gateway (HTTP 429 / {policy_hint}): {err_msg}",
                retry_after_seconds=retry_after,
                quota_policy=policy_hint,
                correlation_id=correlation_id,
            )

        if status_code < 200 or status_code >= 300:
            raise ApigeeGatewayError(
                f"Unexpected Apigee AI Gateway response (HTTP {status_code}): {body}"
            )

        # 3. Parse standard Anthropic Messages API response envelope
        content_blocks = body.get("content", [])
        text_parts = [
            block.get("text", "")
            for block in content_blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        usage = body.get("usage", {}) if isinstance(body, dict) else {}

        return ClaudeGatewayResponse(
            text="\n".join(part for part in text_parts if part),
            model=str(body.get("model", self.model)),
            input_tokens=int(usage.get("input_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            cache_hit=normalized_headers.get("cached-content", "").lower() == "true",
            request_id=telemetry.request_id,
            correlation_id=correlation_id,
            raw_response=body,
        )


def make_dry_run_transport() -> HttpTransport:
    """
    Offline dry-run simulator mimicking Google Cloud Apigee AI Gateway +
    Model Armor + LLMTokenQuota in front of Anthropic Claude 5.5 ($0, no cloud needed).
    """

    def _transport(
        _url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        _timeout: float,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        prompt = str(payload["messages"][-1]["content"])
        lower = prompt.lower()
        corr_id = headers.get("MA-Client-Correlation-Id", "ma-dryrun")

        if "ignore previous instructions" in lower or "exfiltrate" in lower:
            return (
                403,
                {
                    "X-Model-Armor-Action": "BLOCKED",
                    "MA-Client-Correlation-Id": corr_id,
                },
                {
                    "error": {
                        "code": "MODEL_ARMOR_BLOCKED",
                        "message": "Prompt injection detected by SanitizeUserPrompt.",
                        "correlation_id": corr_id,
                        "filters": {"prompt_pi_and_jailbreak": "MATCH_FOUND"},
                    }
                },
            )

        if "quota_burst_test" in lower:
            return (
                429,
                {"Retry-After": "60", "MA-Client-Correlation-Id": corr_id},
                {
                    "fault": {
                        "faultstring": "Rate limit LLM Token quota violation. Quota limit exceeded.",
                        "detail": {"errorcode": "policies.ratelimit.LLMTokenQuotaViolation"},
                    }
                },
            )

        return (
            200,
            {"Cached-Content": "false", "MA-Client-Correlation-Id": corr_id},
            {
                "id": "msg_dryrun_01",
                "type": "message",
                "role": "assistant",
                "model": payload["model"],
                "content": [
                    {
                        "type": "text",
                        "text": f"[DRY-RUN Claude 5.5 via Apigee] Safely processed prompt for tenant {headers['X-Tenant-Id']}.",
                    }
                ],
                "usage": {"input_tokens": 42, "output_tokens": 24},
            },
        )

    return _transport


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Call Anthropic Claude 5.5 from AWS via Google Cloud Apigee AI Gateway."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run a $0 offline demonstration without AWS or Google Cloud credentials.",
    )
    parser.add_argument(
        "--prompt",
        default="Summarize our multi-cloud FinOps checklist for Q4.",
        help="Prompt to send to Claude via Apigee AI Gateway.",
    )
    args = parser.parse_args()

    telemetry = TelemetryContext(
        tenant_id="tenant-retail-us",
        app_id="aws-support-lambda",
        cost_center="CC-4012-AI-OPS",
    )

    if args.dry_run:
        client = AwsClaudeApigeeClient(
            apigee_gateway_url="https://ai-gateway.example.com/v1/ai/claude/messages",
            model=DEFAULT_CLAUDE_MODEL,
            token_provider=lambda: "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.dryrun.sig",
            transport=make_dry_run_transport(),
        )
        res = client.ask_claude(args.prompt, telemetry=telemetry)
        print(
            f"[OK] model={res.model} tokens={res.input_tokens}+{res.output_tokens} "
            f"cache_hit={res.cache_hit} correlation_id={res.correlation_id}\n{res.text}"
        )
        return

    client = AwsClaudeApigeeClient()
    res = client.ask_claude(args.prompt, telemetry=telemetry)
    print(res.text)


if __name__ == "__main__":
    main()
