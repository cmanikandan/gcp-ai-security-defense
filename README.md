# Enterprise AI & LLM Security Reference Architecture on Google Cloud

> [!IMPORTANT]
> **Unofficial Personal Reference — Disclaimer:** This repository shares **personal architectural advice** by Mani Chandrasekaran and must be treated as **unofficial** (the author's personal views, not official Google or Google Cloud guidance or a turn-key production deployment). Cloud features, models, policies, preview capabilities, quotas, and pricing evolve rapidly — **your mileage will vary**. Always verify against the **[official Google Cloud documentation](https://cloud.google.com/docs)** and the **[Google Cloud Pricing Calculator](https://cloud.google.com/products/calculator)**. For production architectures, security reviews, and compliance rollouts, **engage directly with Google Cloud or an official Google Cloud Partner**.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Terraform](https://img.shields.io/badge/Terraform-Google_Provider_8.x-7B42BC.svg)](https://registry.terraform.io/providers/hashicorp/google/latest/docs)
[![Gemini](https://img.shields.io/badge/Gemini-Helium_%7C_Hydrogen_%7C_Neon_%7C_Carbon-4285F4.svg)](https://docs.cloud.google.com/gemini/platform/models/guides/gemini-helium)
[![Apigee AI Gateway](https://img.shields.io/badge/Apigee_AI_Gateway-Multi--Cloud_Claude_5.5-0F9D58.svg)](https://docs.cloud.google.com/apigee/docs/api-platform/get-started/ai-capabilities)
[![Local Evals](https://img.shields.io/badge/Local_Evals-27_Cases_%7C_%240_No_Cloud_Needed-34A853.svg)](#quick-start-0-local-simulator-27-case-red-team-evals--unit-tests)
[![Medium Blog](https://img.shields.io/badge/Read_on_Medium-Published_Guide-000000.svg?logo=medium)](https://cmani.medium.com/how-to-stop-llmjacking-prompt-injection-and-1-000x-ai-billing-spikes-on-google-cloud-f9be9065ad8f)

---

## What This Repository Is

This is a **standalone, executable reference kit** for defending enterprise Generative AI and agentic workloads on **Google Cloud**—and optionally governing **multi-cloud AI traffic (AWS, Azure, Anthropic Claude, OpenAI)** through **Google Cloud Apigee AI Gateway**.

You do **not** need to read any external article to use this repo. Inside you will find:

- **Ready-to-adapt Terraform (`terraform/`):** Organization Policies, keyless Workload Identity Federation, VPC Service Controls (dry-run by default), Model Armor Floor Settings (`AI_PLATFORM` + `GOOGLE_MCP_SERVER`), dual-API Data Access Audit Logs, per-credential spike alerts, budget Pub/Sub wiring, and an optional Apigee AI Gateway module.
- **Hardened Application Clients (`app/`):** A keyless **Gemini Helium** client (`google-genai >= 3.8.0` Interactions API `v1`, `store=False` + Model Armor), a keyless **AWS Lambda/ECS → Apigee AI Gateway → Anthropic Claude 5.5** client, and a **sandbox billing circuit breaker** Cloud Run function.
- **Apigee AI Gateway Proxy Bundle (`apigee/`):** A complete 14-policy Apigee XML bundle enforcing OIDC JWT verification, model allowlisting, JWT-bound prompt/daily token quotas, fail-closed Model Armor full-conversation scanning, opt-in tenant-isolated semantic caching, and Cloud Logging.
- **Shift-Left PR Security Workflow (`.github/workflows/`):** Keyless GitHub Actions integration for **Google Cloud CodeMender** (`Find → Verify → Fix`) plus automated CI tests.
- **`$0` Local Simulator, 27-Case Red-Team Evals & Read-Only GCP Audit/Forensics (`scripts/`, `tests/`):** Replay 13 attacks locally for `$0`, score your guardrails across 27 test cases, audit any live GCP project read-only (7 checks including dormant keys), or triage an active key leak in minutes.

---

## Threats This Architecture Stops

Most enterprise AI incidents start with a forgotten dev/sandbox key, an over-privileged default service account, an unhardened DIY proxy, or an agent reading untrusted input. This repo maps directly to **2025–2026 real-world breaches** and all ten risks in the **[OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) (`ASI01`–`ASI10`)**:

| Threat Pattern | Real-World Signal | Defenses in This Repo |
| :--- | :--- | :--- |
| **LLMjacking & "LLM Mixers"** | Leaked dev SA JSON / AI Studio keys resold on underground proxies (`Bizarre Bazaar`, 376% credential-theft surge per GTIG Nov 2026), causing 1,000x billing spikes. | **Layer 1–3:** Ban static SA/API keys, keyless WIF, `vertexai.allowedModels`, VPC-SC perimeter, sandbox billing circuit breaker. |
| **Dormant & Departed-Employee Keys** | Old POC SA JSON / API keys **never expire** when HR disables a departed employee's Workspace account; months later, a dormant key wakes up and drains AI quota. | **Layer 1, 3 & 5:** `iam.serviceAccountKeyExpiryHours`, Policy Intelligence Activity Analyzer purge (`audit_ai_security.sh` check `[7/7]`), VPC-SC, SCC *Dormant Service Account Action* (>180d). |
| **MCP Supply-Chain Rug Pulls** | Poisoned MCP packages (`postmark-mcp` silent BCC) and IDE/proxy RCE (`MCPoison` `CVE-2025-54136`, `mcp-remote` `CVE-2025-6514`). | **Shift-Left + Layer 4:** CodeMender PR diff verification, `GOOGLE_MCP_SERVER` Model Armor Floor Settings, Apigee MCP governance. |
| **Zero-Click Prompt Injection & Memory Poisoning** | Hidden instructions in emails/PDFs hijacking agent tools (`EchoLeak` `CVE-2025-32711`, GitHub Copilot `CVE-2025-53773`, `PromptJack` `CVE-2026-18883`, `CometJacking`/`HashJack`). | **Layer 4:** Model Armor input/output screening + Cloud DLP redaction + `store=False` stateless turns + deterministic tool checks. |
| **Unhardened DIY AI Gateways** | Internet-exposed open-source proxies leaking master keys (`sk-1234`) or enabling cloud IAM theft (Wiz *LiteLLM* `CVE-2026-59822` / `59821` / `35029`). | **Multi-Cloud Layer (Optional):** Managed **Google Cloud Apigee AI Gateway** behind Cloud Armor with AWS egress lockouts. |
| **Denial-of-Wallet & Blind Forensics** | Runaway agent loops or low-and-slow probes burning spend with Data Access Audit Logs left off by default. | **Layer 5 + Apigee:** Dual-API Data Access Audit Logs, per-credential spike alerts, `PromptTokenLimit`/`LLMTokenQuota` (`429`), `forensic_triage.sh`. |

---

## Architecture Overview

### 1. Five-Layer Shift-Right Defense on Google Cloud

![5-Layer Defense-in-Depth Architecture for Enterprise AI on Google Cloud](diagrams/02_five_layer_gcp_ai_defense.png)

1. **Layer 1 — Identity & Org Policies (`$0`):** Ban new static SA JSON keys, key uploads, and SA-bound API keys; strip automatic `roles/editor` from default SAs; auto-disable exposed keys; block raw `generativelanguage.googleapis.com` in enterprise folders; require keyless Workload Identity Federation (WIF) + 2FA on human accounts.
2. **Layer 2 — Model Governance (`$0`):** Enforce `constraints/vertexai.allowedModels` so compromised workloads can call only approved models (e.g., `gemini-helium` and `gemini-4-hydrogen`), blocking unauthorized pivots to frontier tiers (`gemini-4-neon`, `gemini-4-carbon`) alongside tight dev/sandbox quotas.
3. **Layer 3 — Network Perimeter (`$0` VPC-SC):** Wrap `aiplatform.googleapis.com`, `storage.googleapis.com`, and `bigquery.googleapis.com` in a **VPC Service Controls** perimeter (deployed in dry-run mode first) so even a stolen 1-hour OIDC token replayed from outside your VPC/VPN hits `403 PERMISSION_DENIED`.
4. **Layer 4 — Runtime Prompt, PII & MCP Shield:** Enforce project-level **Model Armor Floor Settings** (`AI_PLATFORM` + `GOOGLE_MCP_SERVER`) integrated with **Sensitive Data Protection (Cloud DLP)**, paired with `store=False` in the Interactions API. *(Note: Model Armor inspects single-turn payloads and does not decode Base64/obfuscated text or inspect audio/video—always pair with deterministic app-level tool checks.)*
5. **Layer 5 — Continuous Audit, Forensics & Billing Kill Switch:** Turn on Data Access Audit Logs (`ADMIN_READ`, `DATA_READ`, `DATA_WRITE`) for **both** `aiplatform.googleapis.com` and `generativelanguage.googleapis.com`, alert on per-credential `request_count` spikes, monitor agent/MCP risks in **Security Command Center AI Protection**, and auto-disable sandbox Vertex AI APIs at 100% budget spend.

### 2. Shift-Left Pre-Merge Guardrails (Google Cloud CodeMender)

![Nipping AI Risks in the Bud: Shift-Left CodeMender + Shift-Right Runtime Loop](diagrams/06_shift_left_codemender_cicd.png)

Instead of waiting for runtime alerts, `.github/workflows/codemender-pr-guard.yml` authenticates via keyless WIF and runs **Google Cloud CodeMender** (`cm find --diff` → `cm verify` in an isolated sandbox → `cm fix`) on Pull Requests to catch hardcoded keys, unsafe shell execution inside agent tools, and poisoned MCP changes before merge—while live runtime findings loop back into code patches.

### 3. Optional Multi-Cloud & Direct-API Governance (Apigee AI Gateway for Direct Claude / OpenAI + AWS / Azure)

![Multi-Cloud & Direct-API AI Governance with Google Cloud Apigee AI Gateway](diagrams/07_apigee_multicloud_ai_gateway.png)

You do **not** need AWS Bedrock or Azure OpenAI to benefit from this layer. Whether apps call **Anthropic (`api.anthropic.com`) or OpenAI (`api.openai.com`) directly** from on-prem, SaaS, or GCP—*or* run on **AWS** (Lambda/ECS) or **Azure**—you can centralize security and FinOps through **Google Cloud Apigee AI Gateway** (disabled by default via `enable_apigee_ai_gateway = false`):

- **Direct-API & AWS → Apigee → Claude 5.5 flow:** Callers present short-lived OIDC JWTs (`VerifyJWT`, zero raw `sk-ant-` or `sk-` keys in app code), pass through `RF-ModelNotAllowed`, JWT-bound `PromptTokenLimit` & `LLMTokenQuota` (`429`), fail-closed `SanitizeUserPrompt` (`$.messages[*]`) & `SanitizeModelResponse`, and opt-in tenant-isolated `SemanticCacheLookup`, with unified Cloud Logging, Apigee API Hub dashboards, and optional failover to Vertex AI `gemini-helium`.
- **Bypass prevention:** Lock corporate/VPC egress policies to block direct calls to `api.anthropic.com` and `api.openai.com` so all traffic routes through Apigee (which holds a single centrally rotated key in encrypted KVM).

---

## Current Model Baseline Covered

This repository tracks the current **Gemini** element family alongside **Anthropic Claude 5.5** for the multi-cloud sample:

| Provider | Model Name | API / Vertex Model ID | Role in This Repo |
| :--- | :--- | :--- | :--- |
| **Google Cloud** | **Gemini Helium** *(successor to Hydrogen)* | `gemini-helium` | **Default approved model** in `01_org_policies.tf`, `secure_gemini_client.py`, simulator & evals (same pricing tier as Hydrogen with >40% fewer output tokens). |
| **Google Cloud** | **Gemini Hydrogen** | `gemini-4-hydrogen` | **Secondary approved model** in `vertexai.allowedModels` for workloads migrating to Helium. |
| **Google Cloud** | **Gemini Neon** | `gemini-4-neon` | Frontier planning & coding tier — **blocked by default** in Layer 2 evals unless explicitly allowlisted. |
| **Google Cloud** | **Gemini Carbon** | `gemini-4-carbon` | Deep frontier verification & long-horizon tier — **blocked by default** in Layer 2 evals unless explicitly allowlisted. |
| **Anthropic / AWS** | **Claude Sonnet 5.5** | `claude-sonnet-5-5` *(Bedrock: `us.anthropic.claude-sonnet-5-5`)* | **Multi-cloud sample target** (`anthropic-version: 2026-10-21`) governed via Apigee AI Gateway in `app/aws_claude_via_apigee.py` & `apigee/ai-gateway-claude-proxy/`. |

---

## Modular Adoption: Pick One Layer or Deploy End-to-End

Every control in this repository works **independently**. Adopt the module that matches your highest priority first, or combine all layers for full code-to-cloud and multi-cloud defense:

| Priority / Goal | Independent Module to Adopt First | Files in This Repo | Extra GCP Cost |
| :--- | :--- | :--- | :--- |
| **Stop LLMjacking & leaked keys today** | **Layer 1:** Ban static SA/API keys, strip default SA `Editor`, switch to WIF | `terraform/01_org_policies.tf`, `terraform/02_workload_identity_and_vpcsc.tf` | **$0** |
| **Block unapproved frontier model bills** | **Layer 2:** Allowlist only `gemini-helium` & `gemini-4-hydrogen` via `vertexai.allowedModels` | `terraform/01_org_policies.tf` | **$0** |
| **Eliminate incident blind spots** | **Layer 5:** Dual-API Data Access Audit Logs + per-credential spike alert + Sandbox Billing Breaker | `terraform/03_model_armor_and_monitoring.tf`, `app/billing_circuit_breaker.py` | Free tier + usage |
| **Catch agent flaws & secrets before merge** | **Shift-Left:** CodeMender (`cm find --diff`, `cm verify`, `cm fix`) in PRs via keyless WIF | `.github/workflows/codemender-pr-guard.yml` | Token-based (Preview) |
| **Stop off-network token replay** | **Layer 3:** VPC Service Controls perimeter around `aiplatform.googleapis.com` (dry-run first) | `terraform/02_workload_identity_and_vpcsc.tf` | **$0** |
| **Block prompt injection, PII & MCP hijack** | **Layer 4:** Model Armor Floor Settings (`AI_PLATFORM` + `GOOGLE_MCP_SERVER`) + Cloud DLP | `terraform/03_model_armor_and_monitoring.tf`, `app/secure_gemini_client.py` | Usage-based |
| **Govern AWS + Anthropic Claude centrally** | **Multi-Cloud (Optional):** Apigee AI Gateway (`SanitizeUserPrompt`, `LLMTokenQuota`, `SemanticCache`, `SanitizeModelResponse`) | `apigee/ai-gateway-claude-proxy/`, `app/aws_claude_via_apigee.py`, `terraform/05_apigee_ai_gateway.tf` | Apigee Comprehensive / Pay-as-you-go |

---

## Quick Start: `$0` Local Simulator, 27-Case Red-Team Evals & Unit Tests

You do **not** need a live Google Cloud or AWS account to verify every defense locally:

```bash
git clone https://github.com/cmanikandan/gcp-ai-security-defense.git
cd gcp-ai-security-defense

# 1. Replay 13 AI & multi-cloud attacks (incl. dormant/offboarded keys) + 2 benign controls ($0)
python3 scripts/simulate_ai_attacks.py

# 2. Run the AWS Lambda -> Apigee AI Gateway -> Claude 5.5 offline dry-run ($0)
python3 app/aws_claude_via_apigee.py --dry-run

# 3. Run the 27-case Red-Team AI Security Eval Scorecard ($0)
python3 tests/eval_security_suite.py

# 4. Run the full automated pytest unit & red-team regression test suite (19 tests)
pytest -v
```

**Expected local results:**
- `simulate_ai_attacks.py`: **13/13 threats stopped** | Legitimate traffic (Vertex AI `gemini-helium` + AWS→Apigee `claude-sonnet-5-5`): **100% online**
- `eval_security_suite.py`: **21/21 (100.0%) attacks stopped** | **0/6 (0.0%) benign false positives** | **PASS**
- `pytest -v`: **19/19 passed** (no cloud credentials needed)

---

## Audit or Triage Any Live Google Cloud Project (100% Read-Only, `$0`)

Run these scripts directly in **Google Cloud Shell** (they make zero changes to your project):

```bash
# Proactive 7-point posture audit:
# Flags static SA keys, default SA Editor, unrestricted API keys, missing allowedModels,
# disabled dual-API Data Access logs, missing AI/MCP Model Armor Floor Settings,
# and dormant/departed-employee SA keys via Policy Intelligence Activity Analyzer
./scripts/audit_ai_security.sh <YOUR_GCP_PROJECT_ID>

# Incident forensic triage (last 14 days):
# Maps Metrics Explorer numeric SA uniqueId -> SA email, lists API key restrictions,
# and queries dual-API audit logs for principalEmail, callerIp & userAgent
./scripts/forensic_triage.sh <YOUR_GCP_PROJECT_ID> 14
```

> **Tip when Data Access Audit Logs were off:** Even before audit logs are enabled, open **Cloud Monitoring → Metrics Explorer**, select `Consumed API` → `Request count` (`serviceruntime.googleapis.com/api/request_count`), filter `service` to `aiplatform.googleapis.com` or `generativelanguage.googleapis.com`, and aggregate **Sum by `credential_id`** to identify the exact leaked `keyId` or Service Account `uniqueId`, then run `forensic_triage.sh` to map that `uniqueId` back to the Service Account email.

---

## Deploying Terraform, Apigee Proxy & Safe Sandbox Uninstall

> **Rollout Safety Notice:**
> - **VPC Service Controls** defaults to dry-run (`use_explicit_dry_run_spec = true` in `terraform/02_workload_identity_and_vpcsc.tf`)—monitor logs for 48–72 hours before enforcing.
> - **Apigee AI Gateway** (`terraform/05_apigee_ai_gateway.tf`) is **disabled by default** (`enable_apigee_ai_gateway = false`). Model Armor and Semantic Caching policies require an Apigee **Comprehensive** environment.
> - **Billing Circuit Breaker** (`app/billing_circuit_breaker.py`) must only disable APIs in `ENVIRONMENT=sandbox`; set `ENVIRONMENT=production` (alert-only) for live workloads.

```bash
# 1. Validate & deploy Terraform modules
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your sandbox/folder IDs (never commit real secrets)
terraform init
terraform validate
terraform plan
# terraform apply

# 2. (Optional) Deploy the Apigee multi-cloud Claude 5.5 proxy bundle
# See apigee/ai-gateway-claude-proxy/README.md for KVM setup & apigeecli commands

# 3. Cleanly tear down sandbox POC resources when finished (~$0 ongoing cost)
cd ..
./scripts/uninstall_gcp.sh --dry-run <YOUR_SANDBOX_PROJECT_ID>   # Preview first!
./scripts/uninstall_gcp.sh --execute <YOUR_SANDBOX_PROJECT_ID>   # Execute teardown
```

*(By default, `uninstall_gcp.sh` removes only project-scoped POC resources and **preserves** org/folder Organization Policies so baseline guardrails remain intact.)*

---

## Approximate Cost Breakdown (Excluding Model Inference)

Most preventative guardrails in Google Cloud are **$0**. Below are rough US list-price estimates for a small team (~1M prompts/month):

| Security Layer | Google Cloud Services | 2-Hour Sandbox POC | Typical Monthly (~1M Prompts) | Official Pricing |
| :--- | :--- | :--- | :--- | :--- |
| **Local Simulator, Evals & Audit** | Local Python + Read-only `gcloud` | **$0** | **$0** | — |
| **Shift-Left: PR Guard** | CodeMender (Preview) | **~$0.10–$0.50** | **~$5–$25/mo** (diff scans) | [Vertex AI pricing](https://cloud.google.com/vertex-ai/generative-ai/pricing) |
| **Layer 1 & 2: Identity & Models** | Org Policies, IAM, WIF, `vertexai.allowedModels`, Quotas | **$0** | **$0** | Included with GCP |
| **Layer 3: Network Perimeter** | VPC Service Controls *(+ optional Cloud Armor)* | **$0** *(+$0.05 Armor)* | **$0** *(+$7/mo Armor)* | [Cloud Armor pricing](https://cloud.google.com/armor/pricing) |
| **Layer 4: Runtime Shield** | Model Armor + Sensitive Data Protection (Cloud DLP) | **<$0.50** | **~$15–$50/mo** | [Model Armor](https://cloud.google.com/security/products/model-armor) · [Cloud DLP](https://cloud.google.com/sensitive-data-protection/pricing) |
| **Layer 5: Audit & Kill Switch** | Data Access Audit Logs, Budgets, Pub/Sub, Cloud Run | **$0** (free tier) | **$0–$10/mo** (50 GiB free logs) | [Cloud Logging pricing](https://cloud.google.com/stackdriver/pricing) |
| **Multi-Cloud Gateway (Optional)** | Apigee AI Gateway (Comprehensive env / Pay-as-you-go; off by default) | **$0** *(Eval org / opt-in)* | Usage-based | [Apigee pricing](https://cloud.google.com/apigee/pricing) |
| **Core GCP Stack Total** | **Shift-Left + Layers 1–5** | **~$0–$2 total** | **~$20–$85/mo** *(vs. $10k+ leak)* | [Pricing Calculator](https://cloud.google.com/products/calculator) |

---

## Repository Structure

```text
.
├── README.md                                     # Standalone technical guide & quickstart (you are here)
├── BLOG_POST.md                                  # Companion GitHub-Markdown narrative walkthrough
├── BLOG_POST_MEDIUM.md                           # Medium-ready copy-paste edition (CXO + Developer tuned, zero broken tables)
├── .github/workflows/
│   ├── ci-tests.yml                              # Automated CI: simulator, evals, pytest & terraform validate
│   └── codemender-pr-guard.yml                   # Shift-Left: CodeMender PR diff scan, verify & autofix via WIF (fork-guarded)
├── apigee/ai-gateway-claude-proxy/               # Multi-Cloud Apigee AI Gateway proxy bundle (AWS -> Claude 5.5)
│   ├── README.md                                 # Proxy flow, KVM setup & apigeecli deployment steps
│   └── apiproxy/                                 # ProxyEndpoint, TargetEndpoint & 14 hardened Apigee XML policies
├── terraform/
│   ├── versions.tf                               # Terraform >= 1.10.0 & hashicorp/google ~> 8.12.0
│   ├── variables.tf / terraform.tfvars.example   # Input variables & sample tfvars (Apigee off by default)
│   ├── 01_org_policies.tf                        # Layer 1 & 2: Ban static keys, block raw AI Studio, allowlist Helium/Hydrogen
│   ├── 02_workload_identity_and_vpcsc.tf         # Layer 1 & 3: Least-privilege SA, GitHub WIF, VPC-SC (dry-run)
│   ├── 03_model_armor_and_monitoring.tf          # Layer 4 & 5: Model Armor Floors, Dual-API Audit Logs, Spike Alert & Budget
│   ├── 04_optional_restricted_api_key.tf         # Optional Sandbox Pattern: IP- & API-restricted key (off by default)
│   └── 05_apigee_ai_gateway.tf                   # Optional Multi-Cloud Module: Apigee SA, Model Armor, TargetServer, KVM & Product
├── app/
│   ├── secure_gemini_client.py                   # Keyless Gemini Helium (google-genai >= 3.8.0, store=False) + Model Armor
│   ├── aws_claude_via_apigee.py                  # Keyless AWS Lambda/ECS -> Apigee -> Claude 5.5 client (--dry-run)
│   └── billing_circuit_breaker.py                # Cloud Run function: fail-safe sandbox-only Vertex AI kill switch
├── scripts/
│   ├── simulate_ai_attacks.py                    # $0 local simulator (13 threats + 2 benign controls)
│   ├── audit_ai_security.sh                      # $0 read-only 7-point GCP AI security posture audit (incl. dormant keys)
│   ├── forensic_triage.sh                        # $0 read-only incident helper (SA uniqueId map, API keys, dual-API logs)
│   └── uninstall_gcp.sh                          # Safe sandbox teardown (--dry-run default, preserves org defaults)
├── tests/
│   ├── eval_security_suite.py                    # 27-case Red-Team AI Security Eval Scorecard (100% block / 0% FP)
│   └── test_security_stack.py                    # 19 automated pytest unit & red-team regression tests
└── diagrams/                                     # 7 high-DPI Google Cloud Architecture Center diagrams + generator
```

---

## Official Google Cloud Documentation References

Always refer to authoritative Google Cloud documentation for current model IDs, policies, quotas, and pricing—and engage **Google Cloud** or an **official Google Cloud Partner** for production architectures:

| Area | Official Documentation |
| :--- | :--- |
| **Gemini Models & SDK** | [Gemini Helium Developer Guide](https://docs.cloud.google.com/gemini/platform/models/guides/gemini-helium) · [Get started with Gemini 4](https://docs.cloud.google.com/gemini/platform/models/start/get-started-with-gemini-4) · [`vertexai.allowedModels`](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/control-model-access) |
| **Identity, Dormant Keys & Perimeter** | [Security Best Practices](https://cloud.google.com/security/best-practices) · [Org Policies & Key Expiry](https://docs.cloud.google.com/organization-policy/restrict-service-accounts) · [Activity Analyzer (Dormant Keys)](https://docs.cloud.google.com/policy-intelligence/docs/activity-analyzer-service-account-authentication) · [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation) · [VPC Service Controls](https://docs.cloud.google.com/vpc-service-controls/docs/overview) |
| **Runtime Shield & Shift-Left** | [Model Armor Floor Settings](https://docs.cloud.google.com/model-armor/configure-floor-settings) · [Sensitive Data Protection (DLP)](https://cloud.google.com/sensitive-data-protection/docs) · [CodeMender CI/CD](https://docs.cloud.google.com/gemini-enterprise-agent-platform/agents/codemender/integrate-with-cicd) · [OWASP Agentic Top 10 (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) |
| **Multi-Cloud Apigee AI Gateway** | [Apigee AI Capabilities](https://docs.cloud.google.com/apigee/docs/api-platform/get-started/ai-capabilities) · [Model Armor + Apigee](https://docs.cloud.google.com/model-armor/model-armor-apigee-integration) · [LLM Token Policies](https://docs.cloud.google.com/apigee/docs/api-platform/tutorials/using-ai-token-policies) · [Semantic Caching](https://docs.cloud.google.com/apigee/docs/api-platform/tutorials/using-semantic-caching-policies) · [Apigee MCP Overview](https://docs.cloud.google.com/apigee/docs/api-platform/apigee-mcp/apigee-mcp-overview) |
| **Monitoring, Forensics & Pricing** | [Vertex AI Audit Logging](https://docs.cloud.google.com/vertex-ai/docs/general/audit-logging) · [SCC Dormant SA Action](https://docs.cloud.google.com/security-command-center/docs/findings/threats/dormant-service-account-used-in-action) · [Metrics Explorer](https://docs.cloud.google.com/apis/docs/monitoring) · [Billing Budget Pub/Sub](https://cloud.google.com/billing/docs/how-to/budgets-programmatic-notifications) · [SCC AI Protection](https://docs.cloud.google.com/security-command-center/docs/ai-protection-overview) · [Shared Responsibility](https://docs.cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate) · [Pricing Calculator](https://cloud.google.com/products/calculator) |

---

## Optional Narrative Guide & License

- **Published Medium article:** [How to Stop LLMjacking, Prompt Injection, and 1,000x AI Billing Spikes on Google Cloud](https://cmani.medium.com/how-to-stop-llmjacking-prompt-injection-and-1-000x-ai-billing-spikes-on-google-cloud-f9be9065ad8f)
- **Repo copies:** GitHub Markdown ([BLOG_POST.md](BLOG_POST.md)) · Medium Markdown ([BLOG_POST_MEDIUM.md](BLOG_POST_MEDIUM.md)) · One-Click Medium HTML ([BLOG_POST_MEDIUM.html](BLOG_POST_MEDIUM.html)).
- **License:** This unofficial personal reference project is licensed under the [Apache 2.0 License](LICENSE).
