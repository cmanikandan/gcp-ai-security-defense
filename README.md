# Enterprise AI & LLM Security on Google Cloud (Shift-Left + Shift-Right + Multi-Cloud Reference Architecture)

> [!IMPORTANT]
> **Unofficial Personal Reference — Disclaimer:** This repository shares **personal architectural advice** by Mani Chandrasekaran and must be treated as **unofficial** (the author's personal views, not official Google or Google Cloud guidance or a turn-key production deployment). Cloud features, policies, preview capabilities, quotas, and pricing evolve rapidly — **your mileage will vary**. Always verify against the **[official Google Cloud documentation](https://cloud.google.com/docs)** and the **[Google Cloud Pricing Calculator](https://cloud.google.com/products/calculator)**. For production architectures, security reviews, and compliance rollouts, **engage directly with Google Cloud or an official Google Cloud Partner**.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Terraform](https://img.shields.io/badge/Terraform-Google_Provider_8.x-7B42BC.svg)](https://registry.terraform.io/providers/hashicorp/google/latest/docs)
[![Gemini 4](https://img.shields.io/badge/Gemini_4-Interactions_API_v1-4285F4.svg)](https://docs.cloud.google.com/gemini/platform/models/start/get-started-with-gemini-4)
[![Apigee AI Gateway](https://img.shields.io/badge/Apigee_AI_Gateway-Multi--Cloud_Claude_5.5-0F9D58.svg)](https://docs.cloud.google.com/apigee/docs/api-platform/get-started/ai-capabilities)
[![Local Test](https://img.shields.io/badge/Local_Simulator-%240_No_GCP_Needed-34A853.svg)](#quick-start-0-local-simulator-25-case-security-evals--unit-tests)

A modular, plain-English **Shift-Left + Shift-Right + Multi-Cloud** reference stack for securing **Vertex AI / Gemini 4** workloads — plus optional **AWS + Anthropic Claude 5.5** governance via **Google Cloud Apigee AI Gateway** — against LLMjacking, prompt injection, MCP tool poisoning, memory poisoning, PII leaks, and Denial-of-Wallet spikes.

![5-Layer Defense-in-Depth Architecture for Enterprise AI on Google Cloud](diagrams/02_five_layer_gcp_ai_defense.png)

---

## Use Each Layer Independently — or Deploy End-to-End

Security does not have to be an all-or-nothing rewrite. Every control in this repository is designed to be **modular**: you can adopt individual recommendations independently based on your immediate business priorities, risk profile, and sprint capacity—or implement all layers together for full code-to-cloud and multi-cloud defense.

| Priority / Goal | Independent Module to Adopt First | Files in This Repo | Extra GCP Cost |
| :--- | :--- | :--- | :--- |
| **Stop LLMjacking & leaked keys today** | **Layer 1:** Ban static SA/API keys, strip default SA `Editor`, switch to Workload Identity Federation | `terraform/01_org_policies.tf`, `terraform/02_workload_identity_and_vpcsc.tf` | **$0** |
| **Block unapproved frontier model bills** | **Layer 2:** Allowlist only approved models (`gemini-4-hydrogen`, `gemini-3.8-flash`) via `vertexai.allowedModels` | `terraform/01_org_policies.tf` | **$0** |
| **Eliminate incident blind spots** | **Layer 5:** Enable Vertex AI Data Access Audit Logs + Dev/Sandbox Billing Circuit Breaker | `terraform/03_model_armor_and_monitoring.tf`, `app/billing_circuit_breaker.py` | Free tier + usage |
| **Catch agent flaws & secrets before merge** | **Shift-Left:** Run Google Cloud CodeMender (`cm find --diff`, `cm verify`, `cm fix`) in PRs via keyless WIF | `.github/workflows/codemender-pr-guard.yml` | Token-based (Preview) |
| **Stop off-network token replay** | **Layer 3:** Wrap `aiplatform.googleapis.com` in a VPC Service Controls perimeter (dry-run first!) | `terraform/02_workload_identity_and_vpcsc.tf` | **$0** |
| **Block prompt injection, PII & MCP hijack** | **Layer 4:** Enable Model Armor Floor Settings (`AI_PLATFORM` + `GOOGLE_MCP_SERVER`) + Cloud DLP | `terraform/03_model_armor_and_monitoring.tf`, `app/secure_gemini_client.py` | Usage-based |
| **Govern AWS + Anthropic Claude centrally** | **Multi-Cloud (Optional):** Route AWS workloads through Google Cloud **Apigee AI Gateway** (`SanitizeUserPrompt`, `SanitizeModelResponse`, `PromptTokenLimit`, `LLMTokenQuota`, `SemanticCache`) | `apigee/ai-gateway-claude-proxy/`, `app/aws_claude_via_apigee.py`, `terraform/05_apigee_ai_gateway.tf` | Apigee Comprehensive / Pay-as-you-go |

---

## Shift-Left to Shift-Right Closed Loop

![Nipping AI Risks in the Bud: Shift-Left CodeMender + Shift-Right Runtime Loop](diagrams/06_shift_left_codemender_cicd.png)

---

## Repository Layout

```text
.
├── BLOG_POST.md                                  # Complete plain-English how-to guide
├── .github/workflows/
│   ├── ci-tests.yml                              # Automated CI: simulator, 25-case evals, pytest & terraform validate
│   └── codemender-pr-guard.yml                   # Shift-Left: CodeMender PR diff scan, verify & autofix via keyless WIF
├── apigee/
│   └── ai-gateway-claude-proxy/                  # Multi-Cloud Apigee AI Gateway proxy bundle for AWS -> Anthropic Claude 5.5
│       ├── README.md                             # Proxy architecture, KVM prerequisites & apigeecli deployment steps
│       └── apiproxy/
│           ├── ai-gateway-claude-proxy.xml       # Proxy manifest
│           ├── proxies/default.xml               # PreFlow (VerifyJWT, PromptTokenLimit, Model Armor, LLMTokenQuota, SemanticCache) + PostClientFlow
│           ├── targets/default.xml               # TLS TargetServer routing to aws-bedrock-claude (Bedrock Mantle / Anthropic API)
│           └── policies/                         # 13 official Apigee XML policies (SanitizeUserPrompt, SanitizeModelResponse, LLMTokenQuota, etc.)
├── terraform/
│   ├── versions.tf                               # Terraform >= 1.10.0 & hashicorp/google ~> 8.12.0
│   ├── variables.tf                              # Shared Terraform input variables (including optional Apigee toggles)
│   ├── terraform.tfvars.example                  # Sample variables file (never commit real secrets!)
│   ├── 01_org_policies.tf                        # Layer 1 & 2: Ban static keys, block raw AI Studio API, allowlist Gemini 4
│   ├── 02_workload_identity_and_vpcsc.tf         # Layer 1 & 3: Dedicated least-privilege SA, GitHub WIF, VPC-SC (dry-run)
│   ├── 03_model_armor_and_monitoring.tf          # Layer 4 & 5: Model Armor Floor Settings, Dual-API Audit Logs, Credential Spike Alert & Budget Pub/Sub
│   ├── 04_optional_restricted_api_key.tf         # Optional Sandbox Pattern: IP- and API-restricted API key (disabled by default)
│   └── 05_apigee_ai_gateway.tf                   # Optional Multi-Cloud Module: Apigee SA, Model Armor template, TargetServer, KVM & API Product (disabled by default)
├── app/
│   ├── secure_gemini_client.py                   # Keyless Gemini 4 (google-genai >= 3.8.0 Interactions API, store=False) + Model Armor
│   ├── aws_claude_via_apigee.py                  # Keyless AWS Lambda/ECS client calling Claude 5.5 via Apigee AI Gateway (zero static keys, --dry-run)
│   └── billing_circuit_breaker.py                # Cloud Run function: auto-disables sandbox Vertex AI API at 100% budget cap
├── scripts/
│   ├── simulate_ai_attacks.py                    # Free ($0) 60-second local simulator replaying 11 AI & multi-cloud attacks + 2 benign controls
│   ├── audit_ai_security.sh                      # 100% read-only ($0) gcloud security posture audit (keys, logs, AI & MCP Model Armor floors)
│   ├── forensic_triage.sh                        # 100% read-only ($0) incident helper: maps SA uniqueId, lists API keys & queries dual-API audit logs
│   └── uninstall_gcp.sh                          # Safe sandbox teardown script (--dry-run default, preserves org defaults)
├── tests/
│   ├── eval_security_suite.py                    # 25-case Red-Team AI Security Eval Scorecard (100% block / 0% false positives)
│   └── test_security_stack.py                    # Automated pytest unit test suite (simulator, Gemini client, AWS->Apigee Claude client, XML validation, circuit breaker)
└── diagrams/                                     # High-DPI Google Cloud Architecture Center diagrams + generator script
    ├── 01_llmjacking_attack_chain.png
    ├── 02_five_layer_gcp_ai_defense.png
    ├── 03_keyless_identity_and_vpcsc.png
    ├── 04_model_armor_agent_flow.png
    ├── 05_detection_and_killswitch.png
    ├── 06_shift_left_codemender_cicd.png
    ├── 07_apigee_multicloud_ai_gateway.png
    └── generate_diagrams.py
```

---

## Quick Start: `$0` Local Simulator, 25-Case Security Evals & Unit Tests

You do **not** need a live Google Cloud or AWS account to run the simulator, multi-cloud Apigee dry-run, red-team eval scorecard, or unit tests locally:

```bash
git clone https://github.com/cmanikandan/gcp-ai-security-defense.git
cd gcp-ai-security-defense

# 1. Run the 60-second local Shift-Left + Shift-Right + Multi-Cloud attack simulator ($0)
python3 scripts/simulate_ai_attacks.py

# 2. Run the AWS -> Apigee AI Gateway -> Anthropic Claude 5.5 offline dry-run ($0)
python3 app/aws_claude_via_apigee.py --dry-run

# 3. Run the 25-case Red-Team AI Security Eval Scorecard ($0)
python3 tests/eval_security_suite.py

# 4. Run the full automated pytest unit test suite (mocks cloud SDKs & validates Apigee XML)
pytest -v
```

### Audit or Run Forensic Triage on Any Live Google Cloud Project (100% Read-Only, `$0`)

```bash
# Proactive posture audit (finds static SA keys, default SA Editor, unrestricted API keys, missing logs, AI & MCP Model Armor floors)
./scripts/audit_ai_security.sh <YOUR_GCP_PROJECT_ID>

# Incident forensic triage (maps Metrics Explorer numeric SA uniqueId -> email & queries dual-API callerIp/userAgent logs)
./scripts/forensic_triage.sh <YOUR_GCP_PROJECT_ID> 14
```

---

## Approximate Cost of Implementing This Architecture

Most preventative guardrails in Google Cloud are **$0**. Only token/inspection-based runtime services, optional multi-cloud Apigee environments, and high-volume logging incur usage charges (all figures below are approximate US list-price estimates excluding model inference itself):

| Security Layer | Google Cloud Services | 2-Hour Sandbox POC | Typical Monthly (Small Team / ~1M Prompts) | Official Pricing Reference |
| :--- | :--- | :--- | :--- | :--- |
| **Local Simulator, Evals & Audit** | Local Python + Read-only `gcloud` | **$0** | **$0** | — |
| **Shift-Left: Code & PR Guard** | CodeMender (Preview on Gemini Enterprise Agent Platform) | **~$0.10–$0.50** (a few PR scans) | **~$5–$25/mo** (diff scans only) | [Vertex AI pricing](https://cloud.google.com/vertex-ai/generative-ai/pricing) |
| **Layer 1: Identity & Org Policies** | Organization Policy, Cloud IAM, Workload Identity Federation | **$0** | **$0** | Included with Google Cloud |
| **Layer 2: Model Governance** | `vertexai.allowedModels`, Vertex AI Quotas | **$0** | **$0** | Included with Google Cloud |
| **Layer 3: Network Perimeter** | VPC Service Controls *(optional: Cloud Armor Standard)* | **$0** *(+$0.05 Armor)* | **$0** *(+$7/mo Armor)* | [Cloud Armor pricing](https://cloud.google.com/armor/pricing) |
| **Layer 4: Runtime Shield** | Model Armor + Sensitive Data Protection (Cloud DLP) | **<$0.50** | **~$15–$50/mo** (depends on DLP infoTypes) | [Model Armor](https://cloud.google.com/security/products/model-armor) / [Cloud DLP pricing](https://cloud.google.com/sensitive-data-protection/pricing) |
| **Layer 5: Audit & Kill Switch** | Data Access Audit Logs, Cloud Billing Budgets, Pub/Sub, Cloud Run | **$0** (free tier) | **$0–$10/mo** (50 GiB/mo free logs; $0 budgets) | [Cloud Logging pricing](https://cloud.google.com/stackdriver/pricing) |
| **Optional Multi-Cloud Gateway** | Apigee AI Gateway (Comprehensive env / Pay-as-you-go; `enable_apigee_ai_gateway = false` by default) | **$0** *(60-day Eval org or opt-in)* | Usage-based (Pay-as-you-go API calls + env) | [Apigee pricing](https://cloud.google.com/apigee/pricing) |
| **Estimated Total (Core GCP Stack)** | **Full Shift-Left + 5-Layer GCP Runtime Stack** | **~$0–$2 total** | **~$20–$85/mo** *(vs. $10k+ per LLMjacking spike)* | [Google Cloud Pricing Calculator](https://cloud.google.com/products/calculator) |

---

## Deploying & Safely Uninstalling Sandbox POC Resources

> **Billing & Rollout Safety Notice:** Always start **VPC Service Controls** in dry-run mode (`use_explicit_dry_run_spec = true`, which is the default in `terraform/02_workload_identity_and_vpcsc.tf`) and **Model Armor** in inspect-only mode before flipping enforcement on in production. The optional Apigee AI Gateway module (`terraform/05_apigee_ai_gateway.tf`) is **disabled by default** (`enable_apigee_ai_gateway = false`). Never deploy `app/billing_circuit_breaker.py` in `sandbox` mode against a production project—use `ENVIRONMENT=production` (alert-only) for production workloads.

```bash
# Deploy with Terraform
cd terraform
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform validate
terraform plan
# terraform apply

# Tear down sandbox POC resources cleanly when finished (~$0 ongoing cost)
cd ..
./scripts/uninstall_gcp.sh --dry-run <YOUR_SANDBOX_PROJECT_ID>   # Preview first!
./scripts/uninstall_gcp.sh --execute <YOUR_SANDBOX_PROJECT_ID>   # Execute teardown
```

> **Org Policy Protection:** By default, `uninstall_gcp.sh` removes only project-scoped POC resources and **preserves** your organization/folder Organization Policies (`disableServiceAccountKeyCreation`, `vertexai.allowedModels`) so you do not accidentally weaken Google Cloud's secure defaults.

---

## Official Google Cloud Documentation References

Always refer to official documentation for current policies, quotas, and pricing (and engage **Google Cloud** or an **official Google Cloud Partner** for production rollouts):

| Area | Authoritative References |
| :--- | :--- |
| **Identity, Models & Perimeter** | [Security Best Practices](https://cloud.google.com/security/best-practices) · [Org Policies for Service Accounts](https://docs.cloud.google.com/organization-policy/restrict-service-accounts) · [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation) · [`vertexai.allowedModels`](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/control-model-access) · [VPC Service Controls](https://docs.cloud.google.com/vpc-service-controls/docs/overview) |
| **Runtime Shield & Shift-Left** | [Model Armor Floor Settings](https://docs.cloud.google.com/model-armor/configure-floor-settings) · [Sensitive Data Protection (DLP)](https://cloud.google.com/sensitive-data-protection/docs) · [CodeMender CI/CD](https://docs.cloud.google.com/gemini-enterprise-agent-platform/agents/codemender/integrate-with-cicd) · [OWASP Agentic Top 10 (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) |
| **Multi-Cloud Apigee AI Gateway** | [Apigee AI Capabilities](https://docs.cloud.google.com/apigee/docs/api-platform/get-started/ai-capabilities) · [Model Armor + Apigee](https://docs.cloud.google.com/model-armor/model-armor-apigee-integration) · [LLM Token Policies](https://docs.cloud.google.com/apigee/docs/api-platform/tutorials/using-ai-token-policies) · [Semantic Caching](https://docs.cloud.google.com/apigee/docs/api-platform/tutorials/using-semantic-caching-policies) · [Apigee MCP Overview](https://docs.cloud.google.com/apigee/docs/api-platform/apigee-mcp/apigee-mcp-overview) |
| **Monitoring, Audit & Pricing** | [Vertex AI Audit Logging](https://docs.cloud.google.com/vertex-ai/docs/general/audit-logging) · [Billing Budget Pub/Sub](https://cloud.google.com/billing/docs/how-to/budgets-programmatic-notifications) · [SCC AI Protection](https://docs.cloud.google.com/security-command-center/docs/ai-protection-overview) · [Pricing Calculator](https://cloud.google.com/products/calculator) |

---

## License

This unofficial personal reference project is licensed under the [Apache 2.0 License](LICENSE).
