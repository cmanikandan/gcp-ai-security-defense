# Apigee AI Gateway Proxy: Multi-Cloud AWS + Anthropic Claude

This Apigee API Proxy bundle (`apiproxy/`) governs Anthropic Claude inference traffic originating from **AWS workloads** (Lambda, ECS Fargate, or EKS) through **Google Cloud Apigee AI Management**, giving security and FinOps teams a single control plane across Google Cloud (Gemini Helium / Hydrogen / Neon / Carbon) and AWS (Anthropic Claude 5.5).

## Policy Execution Flow

1. **`VJ-VerifyAwsOidcJwt`** — Validates a short-lived OIDC/federated Bearer JWT from the AWS workload (zero static API keys in AWS app code).
2. **`KVM-GetAiGatewayConfig`** — Loads the Model Armor template path, Vertex AI Semantic Cache endpoints, and upstream auth token from the encrypted Apigee environment KVM (`ai-gateway-config`).
3. **`EV-ExtractClaudeRequest` + `RF-ModelNotAllowed`** — Extracts Anthropic Messages API fields (`$.model`, `$.messages[-1].content`) and FinOps telemetry headers, and enforces an explicit Claude model allowlist (`claude-sonnet-5-5` / `claude-haiku-5-5`) so attackers cannot pivot to unapproved frontier tiers.
4. **`PTL-PromptTokenLimit`** — Enforces prompt token burst limits (`20,000 tokens/min`) keyed to the **cryptographically verified JWT subject** (`jwt.VJ-VerifyAwsOidcJwt.claim.sub`, never a spoofable client header) across `$.messages[*]` (HTTP `429`).
5. **`SUP-SanitizeUserPrompt` + `RF-ModelArmorBlocked`** — Screens the entire `$.messages[*]` array with **Google Cloud Model Armor** *before* calling Claude; **fails closed** (HTTP `403`) on any filter match *or* Model Armor error, emitting a tamper-proof `gateway_message_id`.
6. **`LTQ-EnforceTokenQuota`** — Enforces a shared daily LLM token quota (`500,000 tokens/day`) bound to the verified JWT subject to prevent Denial-of-Wallet attacks (HTTP `429`).
7. **`SCL-SemanticCacheLookup`** — Opt-in Vertex AI Semantic Cache lookup (runs only when `X-Cache-Eligible: true` so personalized or PII responses are never shared across tenants).
8. **`AM-PrepareClaudeUpstream` → TargetServer `aws-bedrock-claude`** — Strips internal caller JWT/telemetry headers, sets `anthropic-version: 2026-10-21`, and forwards approved `$.model` requests cleanly to Amazon Bedrock Mantle (`bedrock-mantle.<region>.api.aws/anthropic/v1/messages`) or Anthropic Messages API (`api.anthropic.com/v1/messages`).
9. **`SMR-SanitizeModelResponse` + `RF-ModelArmorBlocked`** — Screens Claude's response with **Model Armor** (failing closed on error or match) before returning it to AWS.
10. **`LTQ-CountTokenUsage`** — Tallies Anthropic's `$.usage.output_tokens` into the shared verified-JWT daily counter.
11. **`SCP-SemanticCachePopulate`** — Indexes clean, cache-eligible responses in Vertex AI Vector Search (`TTLInSeconds=3600`).
12. **`ML-CloudLoggingAudit` (`PostClientFlow`)** — Emits structured metadata, token counts, and Model Armor verdicts (never raw PII) to **Google Cloud Logging**.

## Prerequisites & Deployment Example

1. Enable the optional Terraform module in `terraform/terraform.tfvars`:
   ```hcl
   enable_apigee_ai_gateway = true
   apigee_org_id            = "your-apigee-org-id"
   apigee_environment       = "ai-prod"
   ```
   *(Model Armor and Semantic Caching policies require a **Comprehensive** Apigee environment.)*
2. Populate encrypted KVM entries in `ai-gateway-config` (never commit secrets to git).
3. Import and deploy with [`apigeecli`](https://github.com/apigee/apigeecli) using the Terraform-created least-privilege Service Account:
   ```bash
   apigeecli apis create bundle \
     --org "$APIGEE_ORG" \
     --name ai-gateway-claude-proxy \
     --proxy-folder apigee/ai-gateway-claude-proxy/apiproxy

   apigeecli apis deploy \
     --org "$APIGEE_ORG" \
     --env "$APIGEE_ENV" \
     --name ai-gateway-claude-proxy \
     --rev 1 \
     --sa "apigee-ai-gateway-sa@${GOOGLE_CLOUD_PROJECT}.iam.gserviceaccount.com" \
     --wait
   ```

Refer to the [official Apigee AI Management documentation](https://cloud.google.com/apigee/docs/api-platform/get-started/ai-capabilities) for current policy schemas, environment tiers, and quotas.
