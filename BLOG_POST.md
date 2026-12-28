# How to stop LLMjacking, prompt injection, and AI billing spikes on Google Cloud: a Shift-Left and Shift-Right defense guide

**Author:** Mani Chandrasekaran, Principal Architect, Google Cloud

> [!IMPORTANT]
> **Unofficial Personal Advice Disclaimer:** This guide and its companion repository ([cmanikandan/gcp-ai-security-defense](https://github.com/cmanikandan/gcp-ai-security-defense)) represent my **personal advice and views** and should be treated as **unofficial**—they are **not** official Google or Google Cloud guidance or turn-key production code. Always refer to the **[official Google Cloud documentation](https://cloud.google.com/docs)** for authoritative capabilities, quotas, and pricing. **Your mileage will vary** depending on your workloads and compliance posture; for production architectures and rollouts, **engage directly with Google Cloud or an official Google Cloud Partner**.

---

Enterprise AI bills are spiking **1,000x** overnight—and almost every incident I review starts with a forgotten dev key, not an elaborate zero-day hack.

A developer downloads a static Service Account JSON key or unscoped API key in a sandbox project. Weeks later it leaks into Git, CI logs, or a client bundle. Automated bots scrape it in minutes, probe it quietly for weeks, and then unleash gray-market reselling proxies and model distillation scripts against expensive frontier models your team never approved.

The fix is straightforward: **nip flaws and leaked secrets in the bud before code ships (Shift-Left)**, and back that up with **hard runtime guardrails in Google Cloud (Shift-Right)**—plus an **optional multi-cloud Apigee AI Gateway** if you also run AWS/Azure workloads calling Claude or OpenAI.

---

## Why companies are still getting breached in late 2026

Two everyday mental models frame every defense in this guide:

* **Shift-Left vs. Shift-Right:** Think of flying. **Shift-Left** is checking your suitcase at home before leaving (catching hardcoded keys and unsafe agent code in Pull Requests). **Shift-Right** is airport security and the locked cockpit door (live cloud guardrails that stop external attacks and poisoned files in production).
* **LLMjacking:** Think of someone stealing your food delivery password to run a catering business on your credit card. Attackers hunt **dev and sandbox projects**—where shared default service accounts hold `roles/editor`, static JSON keys, and zero spend caps—to resell quota, distill frontier models, or power autonomous offensive frameworks (**ARTEX**, **CyberStrikeAI**, **HexStrike AI**, **PentAGI**).

![Anatomy of an enterprise LLMjacking and model distillation attack](diagrams/01_llmjacking_attack_chain.png)

*Figure 1. Typical enterprise LLMjacking chain: leaked dev key, silent low-and-slow probing, 1,000x billing spike, and automated API restrictions.*

Between mid-2025 and late 2026, real-world breaches hit every link in the AI stack—not just leaked keys:

| Late-2026 Threat | Real-World Incident | What Stopped / Stops It |
| :--- | :--- | :--- |
| **LLMjacking & "LLM Mixers"** | [GTIG Nov 2026 Tracker](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold): **376% surge** in AI credential theft; **Bizarre Bazaar** ($100K+/day bills) & *Fireworks AI* R&D token theft. | **Layers 1–3:** Ban static keys, keyless WIF, `vertexai.allowedModels`, VPC-SC |
| **Dormant & Departed-Employee Keys** | Old POC Service Account / API keys **never expire** when HR disables an employee's login; months later, a dormant key wakes up and drains AI quota. | **Layers 1, 3 & 5:** `iam.serviceAccountKeyExpiryHours`, Activity Analyzer purge, VPC-SC, SCC *Dormant SA Action* |
| **MCP Breaches & Supply-Chain Rug Pulls** | **PostHog Cloud MCP** (`PSA-2026-00003`, Dec 2026: 329 AI keys stolen from plaintext prompts/traces), **`postmark-mcp`**, Cursor **`MCPoison`** (`CVE-2025-54136`), **`mcp-remote`** (`CVE-2025-6514`). | **Shift-Left + Layer 4:** CodeMender PR checks, `GOOGLE_MCP_SERVER` Model Armor Floor, DLP key redaction, `store=False` |
| **Zero-Click Agent & Memory Hijack** | M365 Copilot **`EchoLeak`** (`CVE-2025-32711`), GitHub Copilot RCE (`CVE-2025-53773`), ServiceNow **`PromptJack`** (`CVE-2026-18883` cross-case memory poisoning). | **Layer 4:** Model Armor Floor Settings, `store=False`, deterministic tool checks |
| **Unhardened DIY AI Proxies** | Wiz *"Off Guard: Breaking LiteLLM"* (`CVE-2026-59822` CISA KEV / `59821` / `35029`); 9.6% of public proxies used default key `sk-1234` or no auth, enabling AWS IMDSv2 IAM theft. | **Step 7 (Optional):** Managed **Apigee AI Gateway** (zero DIY proxy RCE) |
| **AI Browser Hijacking** | **`CometJacking`** & **`HashJack`**: prompt injections hidden in URL fragments (`#...`) slipped past traditional WAFs. | **Layer 4 + Step 7:** Model Armor prompt/URL inspection + tenant-isolated caching |

**OWASP alignment:** If your security team tracks the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) (`ASI01`–`ASI10`), this architecture covers all ten risks: **Shift-Left CodeMender** stops supply-chain and code-execution flaws (`ASI04`, `ASI05`, `ASI09`), **Layers 1–3 & 5** lock down identity, inter-agent comms, cascading spikes, and rogue models (`ASI03`, `ASI07`, `ASI08`, `ASI10`), and **Layer 4 + Step 7 Apigee** guard agent goals, MCP tools, and memory (`ASI01`, `ASI02`, `ASI06`).

---

## Architecture overview: adopt one layer or all seven

Never rely on a single lock. Every control below is **modular**—adopt only the layers that match your top risk today, or combine all layers end-to-end.

![5-Layer Defense-in-Depth Architecture for Enterprise AI on Google Cloud](diagrams/02_five_layer_gcp_ai_defense.png)

*Figure 2. End-to-end 5-layer Shift-Right runtime defense on Google Cloud, backed by Shift-Left PR verification and optional multi-cloud Apigee governance.*

> [!TIP]
> **Four terms in 20 seconds:** A **static JSON key** is a master key taped under a doormat; **Workload Identity Federation (WIF)** is a 60-minute hotel keycard that never touches disk. **IAM** controls who can call an API (grant `roles/aiplatform.user`, never `roles/editor`). **Organization Policies** block risky actions even for Project Owners. **VPC Service Controls (VPC-SC)** draw an invisible network fence around your AI APIs.

---

## Step 1 (Shift-Left): Catch flaws and secrets before merge with CodeMender

Traditional static scanners dump noisy false positives that developers ignore. **Google Cloud CodeMender** (built by Google DeepMind; preview on the Gemini Enterprise Agent Platform) runs an automated **Find → Verify → Fix** loop—proving exploitability inside an isolated OS sandbox and proposing a tested fix PR while keeping a human reviewer in control.

It also integrates with **Google AI Threat Defense**, **Security Command Center**, and **Wiz**, looping live production alerts right back to source-code patches.

![Nipping AI Risks in the Bud: Shift-Left CodeMender and Shift-Right Runtime Loop](diagrams/06_shift_left_codemender_cicd.png)

*Figure 3. Closed-loop Shift-Left and Shift-Right AI security: CodeMender verifies and patches PR flaws via keyless WIF, while runtime findings loop back to code.*

Wire CodeMender into GitHub Actions using keyless WIF (`id-token: write`)—zero Service Account JSON keys in GitHub Secrets:

```yaml
# Key snippet — full workflow: .github/workflows/codemender-pr-guard.yml
- uses: google-github-actions/auth@v2
  with:
    workload_identity_provider: ${{ secrets.GCP_WIF_PROVIDER }}
    service_account: ${{ secrets.GCP_CODEMENDER_SA }}

- name: Scan Diff, Verify in Sandbox & Propose Tested Fix
  run: |
    cm health
    cm find . --diff --format sarif --output codemender-results.sarif
    for ID in $(cm report --severity HIGH,CRITICAL --format id); do
      cm verify "$ID" && cm fix "$ID" -y
    done
```

Full GitHub Actions workflow: [`.github/workflows/codemender-pr-guard.yml`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/.github/workflows/codemender-pr-guard.yml). *(Always require human PR approval on auth, IAM, or regulated data changes.)*

---

## Step 2 (Layer 1): Kill static keys and lock down identities ($0)

Eliminating static credentials is the single highest-impact runtime win. Put your AI projects in a dedicated `Enterprise-AI` folder and enforce four baseline **Organization Policy** controls (`hashicorp/google ~> 8.12.0`):

* **Ban static keys:** Enforce `iam.managed.disableServiceAccountKeyCreation`, `disableServiceAccountKeyUpload`, and `disableServiceAccountApiKeyCreation`.
* **Stop over-privileged defaults:** Enforce `iam.automaticIamGrantsForDefaultServiceAccounts` so default SAs stop getting `roles/editor`.
* **Auto-disable leaked keys:** Set `iam.serviceAccountKeyExposureResponse` to `DISABLE_KEY` at the org level.
* **Steer onto IAM-authenticated Vertex AI:** Deny `generativelanguage.googleapis.com` via `gcp.restrictServiceUsage` in core folders (put hackathon sandboxes in a separate budget-capped folder).

```hcl
# Key snippet — full policies: terraform/01_org_policies.tf
resource "google_org_policy_policy" "disable_sa_key_creation" {
  name   = "folders/${var.ai_folder_id}/policies/iam.managed.disableServiceAccountKeyCreation"
  parent = "folders/${var.ai_folder_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}
```

Next, create one dedicated least-privilege Service Account per app (`roles/aiplatform.user` + `roles/modelarmor.user`) and lock CI/CD **Workload Identity Federation** to your exact repo and branch. Enforce **2-Step Verification (2FA)** on every human user, and restrict any legacy sandbox API key by IP and API.

> [!NOTE]
> **Watch out for departed-employee & dormant keys:** Banning *new* keys does not delete *old* ones, and disabling an ex-employee's Workspace login does **not** revoke JSON or API keys they downloaded months ago. Run **Policy Intelligence Activity Analyzer** (`serviceAccountKeyLastAuthentication`, check `[7/7]` in `audit_ai_security.sh`) to purge stale keys, use short-lived impersonation tied to Cloud Identity groups so access dies immediately on offboarding, and enforce `constraints/iam.serviceAccountKeyExpiryHours` (`24h`–`168h`) on any temporary sandbox exception folder.

```hcl
# Key snippet — keyless GitHub WIF: terraform/02_workload_identity_and_vpcsc.tf
resource "google_iam_workload_identity_pool_provider" "github_provider" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github_pool.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  attribute_condition                = "assertion.repository == '${var.github_repo}' && assertion.ref == 'refs/heads/main'"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}
```

Full Terraform: [`terraform/01_org_policies.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/01_org_policies.tf), [`terraform/02_workload_identity_and_vpcsc.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/02_workload_identity_and_vpcsc.tf), and [`terraform/04_optional_restricted_api_key.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/04_optional_restricted_api_key.tf).

---

## Step 3 (Layer 2): Allowlist only the models you actually use ($0)

By default, any identity with `roles/aiplatform.user` can call *every* enabled model in Model Garden. Attackers immediately pivot to expensive frontier models like **Gemini Carbon** (`gemini-4-carbon`) or **Gemini Neon** (`gemini-4-neon`) even when your apps only need **Gemini Helium** (`gemini-helium`, the faster, token-efficient successor to **Gemini Hydrogen**, `gemini-4-hydrogen`).

Think of **`constraints/vertexai.allowedModels`** like a valet key—any call to an unapproved model fails immediately with `403 ORG_POLICY_VIOLATION`:

```hcl
# Key snippet — full file: terraform/01_org_policies.tf
resource "google_org_policy_policy" "vertex_allowed_models" {
  name   = "folders/${var.ai_folder_id}/policies/vertexai.allowedModels"
  parent = "folders/${var.ai_folder_id}"
  spec {
    rules {
      values {
        allowed_values = [
          "publishers/google/models/gemini-helium:predict",
          "publishers/google/models/gemini-4-hydrogen:predict",
        ]
      }
    }
  }
}
```

Pair this with lower per-project Vertex AI online prediction quotas in dev/sandbox projects (`gcloud alpha services quota list --service=aiplatform.googleapis.com --consumer="projects/${PROJECT_ID}"`) so a runaway loop hits a ceiling fast.

Full Terraform: [`terraform/01_org_policies.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/01_org_policies.tf).

---

## Step 4 (Layer 3): Draw a network fence around your AI endpoints ($0 perimeter)

What if an attacker compromises a container and steals a valid 1-hour Workload Identity token? **VPC Service Controls (VPC-SC)** wrap `aiplatform.googleapis.com`, `storage.googleapis.com`, and `bigquery.googleapis.com` in a service perimeter—any token replay from outside your trusted VPC or corporate egress IP hits `403 PERMISSION_DENIED` before a single token is billed.

![Static Keys vs. Keyless Workload Identity Federation and VPC Service Controls](diagrams/03_keyless_identity_and_vpcsc.png)

*Figure 4. Static keys (top, exploitable from any IP even after partial cleanup) vs. keyless Workload Identity + VPC Service Controls (bottom).*

Always start VPC-SC in **dry-run mode** (`use_explicit_dry_run_spec = true`) for 48–72 hours before enforcing:

```hcl
# Key snippet — full file: terraform/02_workload_identity_and_vpcsc.tf
resource "google_access_context_manager_service_perimeter" "ai_prod_perimeter" {
  parent                    = "accessPolicies/${var.access_policy_id}"
  name                      = "accessPolicies/${var.access_policy_id}/servicePerimeters/ai_prod_perimeter"
  title                     = "Enterprise AI Production Perimeter"
  use_explicit_dry_run_spec = true # Dry-run first; promote to status after clean logs
  spec {
    resources           = ["projects/${var.project_number}"]
    restricted_services = ["aiplatform.googleapis.com", "storage.googleapis.com", "bigquery.googleapis.com"]
    access_levels       = [google_access_context_manager_access_level.trusted_corp_network.name]
  }
}
```

For public apps, add **Cloud Armor** rate limiting at the edge. If you self-host Ollama or vLLM on GKE/VMs, never attach public external IPs—keep them private behind Private Service Connect or IAP.

Full Terraform: [`terraform/02_workload_identity_and_vpcsc.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/02_workload_identity_and_vpcsc.tf).

---

## Step 5 (Layer 4): Screen every prompt, reply, and MCP tool call live

Layers 1–3 stop stolen credentials. **Google Cloud Model Armor** stops attacks hiding *inside* legitimate prompts and uploaded PDFs—acting like a bouncer screening for prompt injection, jailbreaks, malicious URLs, Responsible AI violations, and **Sensitive Data Protection (Cloud DLP)** PII patterns.

Enabling **Model Armor Floor Settings** enforces inspection at the **project level** across every Vertex AI call (`aiPlatformFloorSetting`) and Google Cloud MCP Server call (`googleMcpServerFloorSetting`) automatically, even if app code forgets a check.

![Stopping Indirect Prompt Injection, PII Leakage & Agent Tool Hijacking with Model Armor](diagrams/04_model_armor_agent_flow.png)

*Figure 5. Model Armor Floor Settings and Cloud DLP block poisoned PDFs, mask PII, and inspect MCP tool arguments before touching enterprise data.*

> [!NOTE]
> **Know Model Armor's boundaries:** Per [official documentation](https://docs.cloud.google.com/model-armor/overview), Model Armor inspects **single-turn payloads** and does **not** decode Base64/obfuscated text or inspect audio/video. Always pair it with deterministic business-rule checks in your agent tools, `store=False` to block cross-turn memory poisoning, and VPC-SC.

```hcl
# Key snippet — full template & floor: terraform/03_model_armor_and_monitoring.tf
resource "google_model_armor_floorsetting" "project_floor" {
  parent                           = "projects/${var.project_id}"
  location                         = "global"
  enable_floor_setting_enforcement = true
  integrated_services              = ["AI_PLATFORM", "GOOGLE_MCP_SERVER"]

  ai_platform_floor_setting {
    inspect_and_block    = true
    enable_cloud_logging = true
  }

  google_mcp_server_floor_setting {
    inspect_and_block    = true
    enable_cloud_logging = true
  }
}
```

In application code (`google-genai >= 3.8.0`), authenticate keyless (`enterprise=True`), call **Gemini Helium** (`gemini-helium`, successor to `gemini-4-hydrogen`) via the v1 **Interactions API** with `store=False`, and screen inputs and outputs:

```python
# Key snippet — full client: app/secure_gemini_client.py
genai_client = genai.Client(enterprise=True, project=PROJECT_ID, location="global")

def ask_enterprise_assistant(user_prompt: str) -> str:
    if not is_safe_prompt(user_prompt)[0]:
        return "Request denied by Model Armor."
    interaction = genai_client.interactions.create(
        model="gemini-helium", input=user_prompt, store=False
    )
    return is_safe_response(interaction.output_text or "")[1]
```

Full code & Terraform: [`terraform/03_model_armor_and_monitoring.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/03_model_armor_and_monitoring.tf) and [`app/secure_gemini_client.py`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/app/secure_gemini_client.py).

---

## Step 6 (Layer 5): Catch low-and-slow probing and auto-cap sandbox spend

Under Google Cloud's [Shared Responsibility](https://docs.cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate) model, Google notifies you of suspected abuse, **but Data Access Audit Logs are off by default and cannot be turned on retroactively**. Turn them on *before* an incident for both `aiplatform.googleapis.com` and `generativelanguage.googleapis.com`, paired with three safety nets:

* **Per-credential spike alerts:** Alert on `serviceruntime.googleapis.com/api/request_count` grouped by `credential_id` across both AI APIs.
* **Security Command Center (AI Protection & Event Threat Detection):** Available on Standard and Premium tiers, discovers AI models, **Vertex AI Agent Engine / Agent Runtime** workloads, and **MCP servers**, flags **over-privileged agents** and plaintext secrets, fires **`Initial Access: Dormant Service Account Action`** when a service account idle for **>180 days** wakes up, runs **Attack Path Simulation**, and feeds findings to Google SecOps and CodeMender.
* **Sandbox Billing Circuit Breaker:** Route a Cloud Billing Budget (25% / 50% / 100%) via Pub/Sub to a Cloud Run function that disables `aiplatform.googleapis.com` in **dev/sandbox** projects at 100% spend—capping a potential $50,000 leak at $500. *(In production, set `ENVIRONMENT=production` so it only alerts instead of disabling live traffic.)*

![Catching Low-and-Slow Probing and Stopping 1,000x Spikes Automatically](diagrams/05_detection_and_killswitch.png)

*Figure 6. Dual-track detection (dual-API audit logs, per-credential spike alerts, SCC AI Protection) and automated sandbox billing containment.*

```python
# Key snippet — full function & Terraform: app/billing_circuit_breaker.py
@functions_framework.cloud_event
def handle_billing_alert(cloud_event):
    payload = json.loads(base64.b64decode(cloud_event.data["message"]["data"]))
    if ALLOWED_KILLSWITCH_ENV not in {"sandbox", "dev"} or float(payload["costAmount"]) < float(payload["budgetAmount"]):
        return  # Fail-safe allowlist: never auto-disable production!
    service_usage_v1.ServiceUsageClient().disable_service(
        request=service_usage_v1.DisableServiceRequest(name=VERTEX_SERVICE)
    ).result(timeout=120)
```

Full code & Terraform: [`terraform/03_model_armor_and_monitoring.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/03_model_armor_and_monitoring.tf) and [`app/billing_circuit_breaker.py`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/app/billing_circuit_breaker.py).

### 2-minute forensics & 15-minute incident runbook

If a key leaks, **never stop after deleting one key**—attackers switch to leftover keys on the same SA or stray API keys the next day.

1. **Pinpoint the abused key (even if audit logs were off):** In **Metrics Explorer**, chart `Consumed API` → `Request count` filtered to `aiplatform.googleapis.com` or `generativelanguage.googleapis.com`, summed by `credential_id` (reveals exact `keyId` or SA `uniqueId`) and `method`. When Data Access Audit Logs are on, inspect `principalEmail`, `callerIp`, and `callerSuppliedUserAgent` in Logs Explorer.
2. **Contain cleanly:** Run `./scripts/forensic_triage.sh "$PROJECT_ID" 14`, disable the compromised SA, delete **all** user-managed SA keys and abused API keys, strip `roles/editor` from default SAs, run `cm find .` to purge hardcoded keys, confirm traffic hits zero in Metrics Explorer, and notify Google Cloud Support:

```bash
./scripts/forensic_triage.sh "$PROJECT_ID" 14
gcloud iam service-accounts disable "$COMPROMISED_SA" --project="$PROJECT_ID"
gcloud services api-keys list --project="$PROJECT_ID" --format="table(uid,displayName,restrictions)"
```

Full triage script: [`scripts/forensic_triage.sh`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/scripts/forensic_triage.sh).

---

## Step 7 (Optional Multi-Cloud & Direct-API Layer): Govern Direct Claude & OpenAI Calls — Plus AWS & Azure — with Apigee AI Gateway

You do **not** need AWS Bedrock or Azure OpenAI to use this layer. Whether your teams call **Anthropic (`api.anthropic.com`) or OpenAI (`api.openai.com`) directly** from on-prem apps, SaaS backends, or Google Cloud—*or* run **AWS Lambda/ECS** calling **Anthropic Claude Sonnet 5.5** (`claude-sonnet-5-5`, listed at $2 / $10 per million tokens, or Bedrock `us.anthropic.claude-sonnet-5-5`)—routing traffic through **Google Cloud Apigee AI Gateway** keeps a single rotated provider key inside encrypted KVM so apps never hold raw `sk-ant-...` or `sk-...` keys.

Running an unhardened DIY open-source proxy on a public VM is like building a makeshift wooden tollbooth with an unlocked cash box—as Wiz's September 2026 **LiteLLM** disclosure (`CVE-2026-59822`, `CVE-2026-59821`, `CVE-2026-35029`, 9.6% public instances exposed) proved. **Google Cloud Apigee AI Gateway** gives every cloud and direct API caller one managed customs gate—backed by Cloud Armor, Model Armor, token quotas, opt-in semantic caching, and unified Cloud Logging—while egress rules block direct calls to `api.anthropic.com` and `api.openai.com` so workloads cannot bypass Apigee.

![Multi-Cloud & Direct-API AI Governance with Google Cloud Apigee AI Gateway](diagrams/07_apigee_multicloud_ai_gateway.png)

*Figure 7. Governing direct Anthropic/OpenAI API calls alongside AWS, Azure, and Vertex AI workloads via one hardened Google Cloud Apigee AI Gateway.*

*(Optional module: disabled by default via `var.enable_apigee_ai_gateway = false`. Model Armor and Semantic Caching require an Apigee **Comprehensive** environment.)*

| Gateway Stage | Official Apigee Policies (`apigee/ai-gateway-claude-proxy/`) | What It Enforces |
| :--- | :--- | :--- |
| **1. Keyless Auth & Allowlist** | `VerifyJWT` (`VJ-VerifyAwsOidcJwt`), `KVM`, `RF-ModelNotAllowed` | Validates short-lived AWS OIDC JWTs, loads encrypted upstream secrets from KVM, and rejects unapproved frontier Claude models. |
| **2. Tamper-Proof Token Caps** | `PromptTokenLimit` + paired `LLMTokenQuota` (`EnforceOnly` / `CountOnly`) | Binds burst (`20000pm`) and daily caps (`500000/day`) to the **verified JWT subject** (`jwt.VJ-VerifyAwsOidcJwt.claim.sub`, never a spoofable header) with HTTP `429`. |
| **3. Fail-Closed Prompt/Output Shield** | `SanitizeUserPrompt` + `SanitizeModelResponse` (`RF-ModelArmorBlocked`) | Runs Model Armor across the **full `$.messages[*]` array** (stopping multi-turn bypasses) and responses; fails closed (`403`) on any filter match or scanner error. |
| **4. Cache, Routing & Failover** | `SemanticCacheLookup`/`Populate`, `AssignMessage`, `DefaultFaultRule` | Optional Vertex AI Vector Search caching (`>= 0.95`); injects `anthropic-version: 2026-10-21` to Bedrock/Anthropic with automatic failover to **Vertex AI `gemini-helium`**. |
| **5. Audit & MCP Governance** | `MessageLogging` (`PostClientFlow`) + **Apigee MCP** & **API Hub** | Logs token/FinOps metadata to Cloud Logging; tracks Model Armor & Semantic Cache metrics in Apigee API Hub's AI dashboard (Dec 2026); governs MCP traffic natively. |

> [!WARNING]
> **Never cache PII across tenants:** Enable `SemanticCacheLookup`/`Populate` *only* on explicitly non-personalized routes (`X-Cache-Eligible: true`, defaulting to `False` in Python) and scope `<CacheKey>` by tenant and model so User B never receives User A's data.

**Key Apigee XML policies** (full-conversation Model Armor input scan + JWT-bound `LLMTokenQuota`):

```xml
<!-- Key snippet — full 14-policy bundle: apigee/ai-gateway-claude-proxy/apiproxy/policies/ -->
<SanitizeUserPrompt name="SUP-SanitizeUserPrompt" continueOnError="true">
    <ModelArmor><TemplateName>{modelArmorTemplate}</TemplateName></ModelArmor>
    <UserPromptSource>{jsonPath('$.messages[*]',request.content,true)}</UserPromptSource>
</SanitizeUserPrompt>

<LLMTokenQuota name="LTQ-EnforceTokenQuota" type="calendar">
    <Allow count="500000"/><Interval>1</Interval><TimeUnit>day</TimeUnit>
    <Identifier ref="jwt.VJ-VerifyAwsOidcJwt.claim.sub"/>
    <EnforceOnly>true</EnforceOnly><SharedName>claude-tenant-token-quota</SharedName>
</LLMTokenQuota>
```

**Keyless AWS Lambda/ECS client** (`app/aws_claude_via_apigee.py`, rejects static keys & non-JWT strings with `StaticCredentialForbiddenError`, handles `403` Model Armor & `429` Quota):

```python
# Key snippet — run locally for $0 via `python3 app/aws_claude_via_apigee.py --dry-run`
client = AwsClaudeApigeeClient(
    apigee_gateway_url="https://ai-gateway.example.com/v1/ai/claude/messages",
    model="claude-sonnet-5-5",  # or "us.anthropic.claude-sonnet-5-5" for Bedrock; anthropic-version: 2026-10-21
)
res = client.ask_claude(
    "Summarize our multi-cloud FinOps checklist for Q4.",
    telemetry=TelemetryContext(tenant_id="tenant-retail-us", app_id="aws-support-lambda", cost_center="CC-4012"),
    cache_eligible=False,  # Default False: never cache PII
)
```

**Opt-in Terraform** (`terraform/05_apigee_ai_gateway.tf`, disabled by default so single-cloud readers pay $0 extra):

```hcl
# Key snippet — full module: terraform/05_apigee_ai_gateway.tf
resource "google_apigee_target_server" "aws_bedrock_claude" {
  count      = var.enable_apigee_ai_gateway ? 1 : 0
  env_id     = local.apigee_env_path
  name       = "aws-bedrock-claude"
  host       = var.claude_upstream_host
  port       = 443
  protocol   = "HTTP"
  is_enabled = true

  s_sl_info {
    enabled = true
  }
}
```

Full Apigee bundle, AWS Python client & opt-in Terraform: [`apigee/ai-gateway-claude-proxy/`](https://github.com/cmanikandan/gcp-ai-security-defense/tree/main/apigee/ai-gateway-claude-proxy), [`app/aws_claude_via_apigee.py`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/app/aws_claude_via_apigee.py), and [`terraform/05_apigee_ai_gateway.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/05_apigee_ai_gateway.tf).

---

## Test it free ($0), estimate costs, and clean up safely

You do not need paid cloud infrastructure to test every defense or audit an existing project today:

```bash
git clone https://github.com/cmanikandan/gcp-ai-security-defense.git && cd gcp-ai-security-defense
python3 scripts/simulate_ai_attacks.py          # 13 threats + 2 benign controls ($0)
python3 app/aws_claude_via_apigee.py --dry-run  # AWS -> Apigee -> Claude 5.5 offline dry-run ($0)
python3 tests/eval_security_suite.py            # 27-case evals: 21/21 stopped (100%), 0/6 FP (0%)
pytest -v                                       # 19 unit & red-team regression tests
```

* **Audit any live GCP project (read-only, $0):** Run `./scripts/audit_ai_security.sh <PROJECT_ID>` in Cloud Shell to run all 7 checks—flagging static SA keys, default SA `roles/editor`, unrestricted API keys, missing `vertexai.allowedModels`, disabled dual-API audit logs, missing Model Armor floors (`aiPlatformFloorSetting` + `googleMcpServerFloorSetting`), and dormant/departed-employee keys via Policy Intelligence Activity Analyzer.
* **Clean sandbox teardown:** Run `./scripts/uninstall_gcp.sh --dry-run <SANDBOX_PROJECT_ID>` (then `--execute`) to drop sandbox POC charges back to $0 while preserving org-level baseline policies.

### Approximate monthly cost (excluding model inference)

Most preventative controls cost **$0**. Approximate US list-price estimates for a small team (~1M prompts/month):

| Security Layer | Services | 2-Hour POC | Typical Monthly | Pricing Reference |
| :--- | :--- | :--- | :--- | :--- |
| **Local Simulator, Evals & Audit** | Python + Read-only `gcloud` | **$0** | **$0** | — |
| **Shift-Left: PR Guard** | CodeMender (Preview) | **~$0.10–$0.50** | **~$5–$25/mo** | [Vertex AI pricing](https://cloud.google.com/vertex-ai/generative-ai/pricing) |
| **Layers 1–3: Identity, Models & VPC-SC** | Org Policies, WIF, `allowedModels`, VPC-SC *(+opt. Cloud Armor)* | **$0** *(+$0.05)* | **$0** *(+$7/mo Armor)* | [Cloud Armor pricing](https://cloud.google.com/armor/pricing) |
| **Layer 4: Runtime Shield** | Model Armor + Cloud DLP | **<$0.50** | **~$15–$50/mo** | [Model Armor](https://cloud.google.com/security/products/model-armor) / [DLP](https://cloud.google.com/sensitive-data-protection/pricing) |
| **Layer 5: Audit & Kill Switch** | Data Access Logs, Budgets, Pub/Sub, Cloud Run | **$0** | **$0–$10/mo** | [Cloud Logging pricing](https://cloud.google.com/stackdriver/pricing) |
| **Step 7: Multi-Cloud (Optional)** | Apigee AI Gateway (Comprehensive / Pay-as-you-go; off by default) | **$0** *(Eval org)* | Usage-based | [Apigee pricing](https://cloud.google.com/apigee/pricing) |
| **Core GCP Total** | **Shift-Left + Layers 1–5** | **~$0–$2** | **~$20–$85/mo** *(vs. $10k+ spike)* | [Pricing Calculator](https://cloud.google.com/products/calculator) |

---

## Where to start this week

Pick the path matching your top priority—every layer works independently:

* **Fastest $0 win against LLMjacking:** Run `scripts/audit_ai_security.sh`, ban static SA keys (Layer 1), purge dormant/offboarded keys via Activity Analyzer, allowlist `gemini-helium` / `gemini-4-hydrogen` (Layer 2), and turn on dual-API Data Access Audit Logs (Layer 5).
* **Shipping customer-facing agents or MCP tools:** Enable Model Armor Floor Settings (`aiPlatformFloorSetting` + `googleMcpServerFloorSetting`), `store=False`, and CodeMender PR checks (Shift-Left + Layer 4).
* **Governing AWS/Azure + Claude/OpenAI:** Enable the optional **Step 7 Apigee AI Gateway** module (`enable_apigee_ai_gateway = true`) and block direct AWS egress to public LLM endpoints.

### Helpful links and official documentation

* **Companion repo & Gemini models:** [cmanikandan/gcp-ai-security-defense](https://github.com/cmanikandan/gcp-ai-security-defense) · [Gemini Helium Developer Guide](https://docs.cloud.google.com/gemini/platform/models/guides/gemini-helium) · [Get started with Gemini 4](https://docs.cloud.google.com/gemini/platform/models/start/get-started-with-gemini-4) · [Google Cloud Pricing Calculator](https://cloud.google.com/products/calculator)
* **Shift-Left & Runtime Shields:** [CodeMender CI/CD](https://docs.cloud.google.com/gemini-enterprise-agent-platform/agents/codemender/integrate-with-cicd) · [Vuln Management with AI (CodeMender & Wiz)](https://docs.cloud.google.com/docs/security/vuln-management-ai) · [Model Armor Floor Settings](https://docs.cloud.google.com/model-armor/configure-floor-settings) · [SCC AI Protection](https://docs.cloud.google.com/security-command-center/docs/ai-protection-overview)
* **Identity, Models, Network & Audit:** [SA Org Policies & Key Expiry](https://docs.cloud.google.com/organization-policy/restrict-service-accounts) · [Activity Analyzer (Dormant Keys)](https://docs.cloud.google.com/policy-intelligence/docs/activity-analyzer-service-account-authentication) · [SCC Dormant SA Action](https://docs.cloud.google.com/security-command-center/docs/findings/threats/dormant-service-account-used-in-action) · [Model Access (`vertexai.allowedModels`)](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/control-model-access) · [VPC Service Controls](https://docs.cloud.google.com/vpc-service-controls/docs/overview) · [Vertex AI Audit Logs](https://docs.cloud.google.com/vertex-ai/docs/general/audit-logging) · [Metrics Explorer](https://docs.cloud.google.com/apis/docs/monitoring) · [Billing Budget Pub/Sub](https://docs.cloud.google.com/billing/docs/how-to/budgets-programmatic-notifications) · [Shared Responsibility](https://docs.cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate)
* **Apigee Multi-Cloud AI Gateway:** [AI Capabilities](https://docs.cloud.google.com/apigee/docs/api-platform/get-started/ai-capabilities) · [Build an AI Gateway](https://docs.cloud.google.com/apigee/docs/api-platform/fundamentals/build-ai-gateway) · [Model Armor + Apigee](https://docs.cloud.google.com/model-armor/model-armor-apigee-integration) · [LLM Token Policies](https://docs.cloud.google.com/apigee/docs/api-platform/tutorials/using-ai-token-policies) · [Semantic Caching](https://docs.cloud.google.com/apigee/docs/api-platform/tutorials/using-semantic-caching-policies) · [Apigee MCP Overview](https://docs.cloud.google.com/apigee/docs/api-platform/apigee-mcp/apigee-mcp-overview)
* **Threat Intelligence & Standards:** [GTIG AI Threat Tracker (Nov 2026)](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) · [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)

---

*Reminder: This article reflects personal architectural advice and is unofficial. Always verify details against [official Google Cloud documentation](https://cloud.google.com/docs); your mileage will vary—for production deployments, engage with Google Cloud or an official Google Cloud Partner.*
