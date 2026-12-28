# How to Stop LLMjacking, Prompt Injection, and 1,000x AI Billing Spikes on Google Cloud

### A plain-English Shift-Left, Shift-Right, and Multi-Cloud security guide for engineering leaders and developers

**By Mani Chandrasekaran**, Principal Architect, Google Cloud

> **Disclaimer (Unofficial Personal Advice):** This article and its companion repository ([cmanikandan/gcp-ai-security-defense](https://github.com/cmanikandan/gcp-ai-security-defense)) reflect my **personal views and architectural advice** and should be treated as **unofficial** — not official Google or Google Cloud guidance or turn-key production code. Cloud capabilities, models, quotas, and pricing change quickly, and **your mileage will vary**. Always verify against the [official Google Cloud documentation](https://cloud.google.com/docs), and for production architectures or compliance rollouts, **engage directly with Google Cloud or an official Google Cloud Partner**.

---

Enterprise AI bills are spiking **1,000x** overnight — and almost every incident I review starts with a forgotten test key, not a movie-style zero-day hack.

A developer downloads a long-lived key in a sandbox project. Months later — sometimes long after that employee has left the company — the key leaks into Git, a log trace, or a public repo. Automated bots find it within minutes, probe it quietly, and then unleash underground reselling proxies against expensive frontier models your company never approved.

The good news: **most preventative controls in Google Cloud cost $0**, and you do not have to rebuild everything at once.

> **30-Second Executive Summary (For CXOs, CISOs & Engineering Leaders)**
>
> **The risk:** Stolen dev keys, dormant ex-employee credentials, exposed AI proxies, and unguarded MCP servers are driving $100K+/day AI billing spikes and silent data leaks.
>
> **The cost:** Core identity, model allowlist, and network perimeter controls are **$0**. A full Shift-Left + 5-layer runtime stack runs **~$20–$85/month** for a small team (~1M prompts), excluding model inference itself.
>
> **The rollout:** Every layer below is **modular**. Start with one $0 quick win this week, or combine all seven layers across **Google Cloud, AWS, and Azure**.

---

## Why Companies Are Still Getting Breached in Late 2026

Two everyday ideas explain the entire architecture:

- **Shift-Left vs. Shift-Right:** Think of flying. **Shift-Left** is checking your suitcase at home before you leave (catching hardcoded keys and unsafe AI code before it merges). **Shift-Right** is airport security and the locked cockpit door (live cloud guardrails that stop external attackers and poisoned files in production).
- **LLMjacking:** Think of someone stealing your food-delivery password to run a catering business on your credit card. Attackers hunt **dev and sandbox projects** — where default accounts often have full `Editor` access, permanent keys, and no spend limits — to resell your AI quota, copy frontier models, or power automated hacking agents.

*[Upload image: `diagrams/01_llmjacking_attack_chain.png` — Caption: Figure 1. Typical enterprise LLMjacking chain: leaked dev key, quiet probing, 1,000x billing spike, and automated API restrictions.]*

Across 2025 and 2026, real-world breaches hit every layer of the AI stack — not just leaked keys:

- **LLMjacking & "LLM Mixers" (2026):** Google Threat Intelligence Group's November 2026 tracker reported a **376% surge** in AI-targeted credential theft, with campaigns like *Bizarre Bazaar* hitting **$100K+/day** victim bills and breaches like *Fireworks AI* targeting R&D/dev machines to harvest inference tokens. **Stopped by Layers 1–3** (banning static keys, model allowlists, network perimeter).
- **Dormant & Departed-Employee Keys (Hoarded & Resold):** Old proof-of-concept keys **never expire** when HR disables a departing employee's corporate login. Threat actors increasingly **hoard stolen or dormant keys quietly for months** and resell them to other bad actors who need cheap AI quota. **Stopped by Layers 1, 3 & 5** (key expiry, dormant-key audits, network perimeter, and Security Command Center dormant-account alerts).
- **MCP Server Breaches & Supply-Chain Rug Pulls (Dec 2026):** In December 2026, an attacker entered *PostHog Cloud* (`PSA-2026-00003`) via its MCP server and stole **329 third-party AI keys** that users had pasted into plaintext prompts and traces. Earlier incidents — `postmark-mcp` silently BCC'ing emails, Cursor `MCPoison` (`CVE-2025-54136`), and `mcp-remote` (`CVE-2025-6514`) — showed how easily poisoned tools turn into breaches. **Stopped by Shift-Left + Layer 4** (CodeMender PR checks, MCP Floor Settings, DLP secret redaction, and `store=False`).
- **Zero-Click Prompt Injection & Memory Poisoning:** Hidden text inside everyday emails or PDFs hijacked enterprise agents in Microsoft 365 Copilot (`EchoLeak`, `CVE-2025-32711`), GitHub Copilot (`CVE-2025-53773`), and ServiceNow (`PromptJack`, `CVE-2026-18883`), while `CometJacking` and `HashJack` hid injections in URL fragments (`#...`) past traditional firewalls. **Stopped by Layer 4** (Model Armor prompt/URL/output scanning + stateless turns).
- **Unhardened DIY AI Proxies:** Wiz's September 2026 *LiteLLM* research (`CVE-2026-59822`, `59821`, `35029`) found **9.6% of public self-hosted AI proxies** exposed with default keys (`sk-1234`) or no authentication — even allowing AWS cloud IAM credential theft. **Stopped by Step 7 (Optional)** — replacing DIY proxies with a managed **Google Cloud Apigee AI Gateway**.

*(Security teams tracking the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) will find all ten categories `ASI01`–`ASI10` mapped across these seven layers.)*

---

## The Big Picture: Adopt One Layer or All Seven

Never rely on a single lock. Adopt only the controls that address your highest risk today, or layer all seven together for end-to-end protection.

*[Upload image: `diagrams/02_five_layer_gcp_ai_defense.png` — Caption: Figure 2. End-to-end 5-layer Shift-Right runtime defense on Google Cloud, backed by Shift-Left PR checks and optional multi-cloud Apigee governance.]*

> **Plain-English Glossary (20 Seconds):** A **static key** is a master key taped under a doormat; **Workload Identity Federation (WIF)** is a 60-minute hotel keycard that expires automatically and never touches disk. **IAM** controls who can call an API (grant narrow AI access, never broad `Editor`). **Organization Policies** enforce company-wide rules even Project Owners cannot bypass. **VPC Service Controls** draw an invisible network fence around your AI endpoints.

---

## Step 1 (Shift-Left): Catch Flaws & Leaked Keys Before Code Merges

**Why leaders care:** Fixing a hardcoded key or vulnerable agent tool before code merges costs pennies. Cleaning up a leaked key in production costs tens of thousands of dollars and days of incident response.

Traditional security scanners flood developers with noisy false alarms they quickly ignore. **Google Cloud CodeMender** (built by Google DeepMind; preview on Gemini Enterprise Agent Platform, with Google's **Gemini Titanium** cybersecurity model rolling out for deeper exploit verification) flips that script. It runs a **Find → Verify → Fix** loop — proving a flaw is genuinely exploitable inside an isolated sandbox and proposing a tested patch for a human engineer to approve. It also connects with **Security Command Center** and **Wiz** so live cloud findings loop straight back into code fixes.

*[Upload image: `diagrams/06_shift_left_codemender_cicd.png` — Caption: Figure 3. Closed-loop Shift-Left and Shift-Right AI security: CodeMender verifies and patches PR flaws keylessly, while live findings loop back to source code.]*

**For developers:** Wire CodeMender into GitHub Actions using keyless Workload Identity (`id-token: write`) — zero JSON keys stored in GitHub Secrets:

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

Full workflow on GitHub: [`.github/workflows/codemender-pr-guard.yml`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/.github/workflows/codemender-pr-guard.yml). *(Always require human sign-off on auth, IAM, or regulated data changes.)*

---

## Step 2 (Layer 1): Eliminate Permanent Keys & Lock Down Identities ($0)

**Why leaders care:** Removing permanent downloadable keys eliminates the #1 root cause of overnight AI billing breaches — at zero extra cloud cost.

Place your AI projects in a dedicated `Enterprise-AI` folder and enforce four $0 **Organization Policy** guardrails:

- **Ban new permanent keys:** Block creation and upload of static Service Account JSON keys and SA-bound API keys.
- **Remove automatic over-privileging:** Stop default service accounts from automatically receiving broad `Editor` permissions.
- **Auto-disable leaked keys:** Tell Google Cloud to automatically disable any key detected publicly on GitHub or paste sites (`DISABLE_KEY`).
- **Standardize on enterprise Vertex AI:** Block raw developer API keys (`generativelanguage.googleapis.com`) in core folders, keeping hackathon sandboxes in a separate budget-capped folder.

> **Don't forget dormant & departed-employee keys:** Banning *new* keys does not delete *old* ones, and disabling an ex-employee's corporate login does **not** revoke JSON or API keys they downloaded months ago. Run **Policy Intelligence Activity Analyzer** (`serviceAccountKeyLastAuthentication` — automated in our read-only audit script) to find and purge stale keys, tie developer access to Cloud Identity groups + 2FA, and enforce automatic key expiration (`iam.serviceAccountKeyExpiryHours`, e.g. 24h–168h) on any temporary sandbox exception folder.

**For developers:** Grant each application its own least-privilege Service Account (`roles/aiplatform.user` + `roles/modelarmor.user`) and bind GitHub CI/CD to your exact repository and branch via Workload Identity Federation:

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

Full Terraform modules (`hashicorp/google ~> 8.12.0`): [`terraform/01_org_policies.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/01_org_policies.tf), [`terraform/02_workload_identity_and_vpcsc.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/02_workload_identity_and_vpcsc.tf), and [`terraform/04_optional_restricted_api_key.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/04_optional_restricted_api_key.tf).

---

## Step 3 (Layer 2): Allowlist Only the AI Models You Approved ($0)

**Why leaders care:** Even if an attacker compromises a legitimate workload, a strict model allowlist prevents them from pivoting to expensive frontier models your finance team never budgeted for.

By default, an identity with Vertex AI access can call *every* enabled model. Attackers immediately switch to costly frontier models like **Gemini Carbon** (`gemini-4-carbon`) or **Gemini Neon** (`gemini-4-neon`) even when your apps only need **Gemini Helium** (`gemini-helium`, the faster, more token-efficient successor to **Gemini Hydrogen**, `gemini-4-hydrogen`).

Think of **`constraints/vertexai.allowedModels`** as a valet key — any call to an unapproved model fails immediately with `403 ORG_POLICY_VIOLATION`:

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

Pair this with tighter per-project Vertex AI request quotas in dev/sandbox projects so a buggy infinite loop hits a ceiling fast.

---

## Step 4 (Layer 3): Wrap Your AI Endpoints in a Network Fence ($0)

**Why leaders care:** Even if an attacker breaks into a container and steals a valid 1-hour cloud token, a network perimeter makes that stolen token useless from outside your corporate network.

**VPC Service Controls (VPC-SC)** wrap Vertex AI, Cloud Storage, and BigQuery inside a service perimeter. Any API call replayed from an external attacker IP gets an instant `403 PERMISSION_DENIED` before a single token is billed.

*[Upload image: `diagrams/03_keyless_identity_and_vpcsc.png` — Caption: Figure 4. Permanent static keys (top, exploitable from anywhere) vs. keyless Workload Identity + VPC Service Controls (bottom).]*

**For developers:** Always roll out VPC-SC in **dry-run mode** first (`use_explicit_dry_run_spec = true`) for 48–72 hours to verify zero legitimate traffic breaks before flipping enforcement on:

```hcl
# Key snippet — full file: terraform/02_workload_identity_and_vpcsc.tf
resource "google_access_context_manager_service_perimeter" "ai_prod_perimeter" {
  parent                    = "accessPolicies/${var.access_policy_id}"
  name                      = "accessPolicies/${var.access_policy_id}/servicePerimeters/ai_prod_perimeter"
  title                     = "Enterprise AI Production Perimeter"
  use_explicit_dry_run_spec = true # Dry-run first; promote after clean logs
  spec {
    resources           = ["projects/${var.project_number}"]
    restricted_services = ["aiplatform.googleapis.com", "storage.googleapis.com", "bigquery.googleapis.com"]
    access_levels       = [google_access_context_manager_access_level.trusted_corp_network.name]
  }
}
```

For public-facing apps, add **Cloud Armor** rate limiting at the edge. If you self-host open models (Ollama or vLLM), never expose public external IPs — keep them private behind Private Service Connect or IAP.

---

## Step 5 (Layer 4): Screen Every Prompt, Reply, and MCP Tool Call Live

**Why leaders care:** Identity and network controls stop outsiders; runtime AI firewalls stop attacks hidden *inside* customer uploads, emails, and tool calls — and stop employees from accidentally leaking credit cards or API keys into prompts (exactly how 329 keys were exposed in December 2026's PostHog MCP breach).

**Google Cloud Model Armor** acts like a security bouncer in front of your models, screening for prompt injection, jailbreaks, malicious URLs, Responsible AI violations, and **Sensitive Data Protection (Cloud DLP)** PII/secret patterns. Turning on **Model Armor Floor Settings** enforces inspection at the **project level** across every Vertex AI and Google Cloud MCP Server call automatically — even if an engineer forgets to add checks in code. *(Note: Model Armor retired legacy v1/v2 filters on Dec 17, 2026; keep templates on the `Stable` alias / v3, and use Custom Org Policies to enforce baseline filters org-wide.)*

*[Upload image: `diagrams/04_model_armor_agent_flow.png` — Caption: Figure 5. Model Armor Floor Settings and Cloud DLP block poisoned PDFs, mask PII/secrets, and inspect MCP tool arguments before touching enterprise data.]*

> **Know Model Armor's boundaries:** Per official documentation, Model Armor evaluates **single-turn payloads** and does **not** decode Base64/obfuscated text or inspect audio/video. Always pair it with deterministic business-rule checks inside your agent tools, `store=False` to stop cross-turn memory poisoning, and VPC-SC.

**For developers:** In Python (`google-genai >= 3.8.0`), authenticate keylessly (`enterprise=True`), call **Gemini Helium** (`gemini-helium`) via the v1 **Interactions API** with `store=False`, and screen inputs and outputs:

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

## Step 6 (Layer 5): Detect Silent Probing & Auto-Cap Sandbox Spend

**Why leaders care:** Under Google Cloud's [Shared Responsibility](https://docs.cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate) model, Google notifies you of suspected abuse, **but detailed Data Access Audit Logs are off by default and cannot be turned on retroactively**. Turning them on upfront — paired with an automated sandbox spend kill switch — turns a potential $50,000 overnight shock into a $500 contained event.

Combine four operational safety nets:

- **Dual-API Data Access Audit Logs:** Enable `ADMIN_READ`, `DATA_READ`, and `DATA_WRITE` on **both** `aiplatform.googleapis.com` and `generativelanguage.googleapis.com` *before* an incident happens.
- **Per-Credential Spike Alerts:** Alert on `Consumed API` request spikes grouped by `credential_id` across both AI APIs to catch runaway keys immediately.
- **Security Command Center (AI Protection & Event Threat Detection):** Available on Standard and Premium tiers, discovers AI models, **Vertex AI Agent Engine** workloads, and **MCP servers**, flags over-privileged agents and plaintext secrets, and fires **`Initial Access: Dormant Service Account Action`** whenever a service account idle for **>180 days** wakes up.
- **Sandbox Billing Circuit Breaker:** Route a Cloud Billing Budget (25% / 50% / 100%) via Pub/Sub to a Cloud Run function that disables Vertex AI in **dev/sandbox** projects at 100% spend. *(In production, set `ENVIRONMENT=production` so it only alerts instead of cutting off live customers.)*

*[Upload image: `diagrams/05_detection_and_killswitch.png` — Caption: Figure 6. Dual-track detection (dual-API audit logs, per-credential spike alerts, SCC AI Protection) and automated sandbox billing containment.]*

**If a key leaks (2-minute triage):** Never stop after deleting one key — attackers immediately pivot to leftover keys on the same account the next day. Even if Data Access Audit Logs were off, open **Cloud Monitoring → Metrics Explorer**, chart `Consumed API → Request count` filtered to both AI APIs, and sum by `credential_id` to find the exact abused key or account. Then run our read-only triage script to map IDs, disable the account, purge all static keys, and confirm traffic drops to zero:

```bash
./scripts/forensic_triage.sh "$PROJECT_ID" 14
gcloud iam service-accounts disable "$COMPROMISED_SA" --project="$PROJECT_ID"
gcloud services api-keys list --project="$PROJECT_ID" --format="table(uid,displayName,restrictions)"
```

Full code & Terraform: [`app/billing_circuit_breaker.py`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/app/billing_circuit_breaker.py), [`scripts/forensic_triage.sh`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/scripts/forensic_triage.sh), and [`terraform/03_model_armor_and_monitoring.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/03_model_armor_and_monitoring.tf).

---

## Step 7 (Optional Multi-Cloud & Direct-API Layer): Govern Direct Claude & OpenAI Calls — Plus AWS & Azure — with Apigee AI Gateway

**Why leaders care:** You do **not** need AWS Bedrock or Azure OpenAI to benefit from this layer. Whether your developers call **Anthropic (`api.anthropic.com`) or OpenAI (`api.openai.com`) directly** from on-prem apps, SaaS backends, or Google Cloud — *or* run **AWS Lambda/ECS** calling **Anthropic Claude Sonnet 5.5** (`claude-sonnet-5-5` / Bedrock `us.anthropic.claude-sonnet-5-5`) — routing all traffic through **Google Cloud Apigee AI Gateway** gives CISOs and FinOps teams one governed front door.

Instead of handing raw `sk-ant-...` or `sk-...` API keys to dozens of apps (where they leak into Git or traces), **Apigee holds a single centrally rotated key inside encrypted KVM**, while corporate firewalls block direct outbound calls to `api.anthropic.com` and `api.openai.com`. Running an unhardened open-source AI proxy on a public VM is like building a wooden tollbooth with an unlocked cash box — as Wiz's September 2026 *LiteLLM* breach proved. Managed Apigee replaces that fragile tollbooth with enterprise-grade Cloud Armor, Model Armor, token quotas, and unified audit logs.

*[Upload image: `diagrams/07_apigee_multicloud_ai_gateway.png` — Caption: Figure 7. Governing direct Anthropic/OpenAI API calls alongside AWS, Azure, and Vertex AI workloads through one hardened Google Cloud Apigee AI Gateway.]*

*(Optional module: disabled by default via `enable_apigee_ai_gateway = false`. Model Armor and Semantic Caching require an Apigee **Comprehensive** environment.)*

Here is what each request passes through inside Apigee:

- **1. Keyless Auth & Model Allowlist (`VerifyJWT` + `RF-ModelNotAllowed`):** Validates short-lived AWS OIDC tokens, loads encrypted upstream secrets from KVM, and rejects unapproved frontier Claude models before tokens are spent.
- **2. Tamper-Proof Token Caps (`PromptTokenLimit` + `LLMTokenQuota`):** Binds rate limits and daily budgets to the **cryptographically verified JWT subject** (`jwt.VJ-VerifyAwsOidcJwt.claim.sub` — never a spoofable client header) with HTTP `429`.
- **3. Fail-Closed Prompt & Response Shield (`SanitizeUserPrompt` + `SanitizeModelResponse`):** Screens the **entire `$.messages[*]` array** (preventing multi-turn injection bypasses) and Claude outputs through **Model Armor** — failing closed (`403`) on any match or scanner error.
- **4. Opt-In Caching & Failover (`SemanticCache` + `AssignMessage`):** Optional Vertex AI Vector Search caching cuts repeat token spend, forwards `anthropic-version: 2026-10-21` to Bedrock/Anthropic, and fails over cleanly to **Vertex AI `gemini-helium`**.
- **5. Unified Audit & MCP Governance (`MessageLogging` + Apigee API Hub):** Streams FinOps metadata (never raw PII) to Cloud Logging, tracks **Model Armor & Semantic Cache metrics** in Apigee API Hub's AI performance dashboard (released Dec 2026), and governs MCP traffic natively.

> **Privacy warning — never cache PII across tenants:** Enable Semantic Caching *only* on explicitly non-personalized routes (`X-Cache-Eligible: true`, defaulting to `False` in our sample code) and scope `<CacheKey>` by tenant and model so User B never receives User A's data.

**For developers:** Our keyless AWS Lambda/ECS client rejects static keys and non-JWT tokens outright (`StaticCredentialForbiddenError`), handles Model Armor `403` and Quota `429` responses cleanly, and runs offline for `$0` via `--dry-run`:

```python
# Key snippet — run locally for $0: python3 app/aws_claude_via_apigee.py --dry-run
client = AwsClaudeApigeeClient(
    apigee_gateway_url="https://ai-gateway.example.com/v1/ai/claude/messages",
    model="claude-sonnet-5-5",  # or "us.anthropic.claude-sonnet-5-5" for Bedrock
)
res = client.ask_claude(
    "Summarize our multi-cloud FinOps checklist for Q4.",
    telemetry=TelemetryContext(tenant_id="tenant-retail-us", app_id="aws-support-lambda", cost_center="CC-4012"),
    cache_eligible=False,  # Default False: never cache PII
)
```

Full 14-policy Apigee bundle, AWS Python client & opt-in Terraform: [`apigee/ai-gateway-claude-proxy/`](https://github.com/cmanikandan/gcp-ai-security-defense/tree/main/apigee/ai-gateway-claude-proxy), [`app/aws_claude_via_apigee.py`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/app/aws_claude_via_apigee.py), and [`terraform/05_apigee_ai_gateway.tf`](https://github.com/cmanikandan/gcp-ai-security-defense/blob/main/terraform/05_apigee_ai_gateway.tf).

---

## Test Everything Free ($0), Check Costs & Clean Up Safely

You do not need paid cloud infrastructure to test every defense locally or audit an existing project today:

```bash
git clone https://github.com/cmanikandan/gcp-ai-security-defense.git && cd gcp-ai-security-defense
python3 scripts/simulate_ai_attacks.py          # 13 threats + 2 benign controls ($0)
python3 app/aws_claude_via_apigee.py --dry-run  # AWS -> Apigee -> Claude 5.5 dry-run ($0)
python3 tests/eval_security_suite.py            # 27-case evals: 21/21 stopped (100%), 0/6 FP
pytest -v                                       # 19 automated unit & red-team regression tests
```

- **Read-only live GCP audit ($0):** Run `./scripts/audit_ai_security.sh <PROJECT_ID>` in Cloud Shell to run all 7 checks — flagging static keys, default `Editor` roles, unrestricted API keys, missing model allowlists, disabled audit logs, missing Model Armor floors, and dormant/departed-employee keys.
- **Safe sandbox teardown:** Run `./scripts/uninstall_gcp.sh --dry-run <SANDBOX_PROJECT_ID>` (then `--execute`) to drop POC spend back to `$0` while keeping org-level baseline policies intact.

### Approximate Monthly Cost (Small Team, ~1M Prompts, Excluding Model Inference)

- **Local simulator, 27-case evals & 7-point GCP audit:** **$0**
- **Layers 1–3 (Org Policies, WIF, Model Allowlist, VPC-SC):** **$0** *(optional Cloud Armor: ~$7/mo)*
- **Shift-Left (CodeMender Preview diff scans):** **~$5–$25/mo** *(~$0.10–$0.50 for a 2-hour POC)*
- **Layer 4 (Model Armor + Cloud DLP):** **~$15–$50/mo** *(<$0.50 for a 2-hour POC)*
- **Layer 5 (Data Access Audit Logs, Budgets, Pub/Sub, Cloud Run):** **$0–$10/mo** *(50 GiB/mo free logs)*
- **Step 7 Multi-Cloud Apigee AI Gateway (Optional, off by default):** **$0** in 60-day Eval org; Pay-as-you-go usage pricing in production
- **Core GCP Total (Shift-Left + Layers 1–5):** **~$20–$85/month** — versus **$10,000–$100,000+** for a single overnight LLMjacking incident. Always verify with the [Google Cloud Pricing Calculator](https://cloud.google.com/products/calculator).

---

## Where to Start This Week

Pick the path that matches your top priority — every layer stands on its own:

- **Fastest $0 win against LLMjacking:** Run `scripts/audit_ai_security.sh`, ban static keys (Layer 1), purge dormant/offboarded keys via Activity Analyzer, allowlist `gemini-helium` / `gemini-4-hydrogen` (Layer 2), and turn on dual-API Data Access Audit Logs (Layer 5).
- **Shipping customer-facing agents or MCP tools:** Turn on Model Armor Floor Settings (`AI_PLATFORM` + `GOOGLE_MCP_SERVER`), set `store=False`, and add CodeMender PR checks (Shift-Left + Layer 4).
- **Governing AWS/Azure + Claude/OpenAI:** Enable the optional **Apigee AI Gateway** module (`enable_apigee_ai_gateway = true`) and lock down AWS egress so direct calls to public LLM endpoints are blocked.

### Official Documentation & Companion Links

- **Companion Repo & Gemini Models:** [GitHub Repo](https://github.com/cmanikandan/gcp-ai-security-defense) · [Gemini Helium Guide](https://docs.cloud.google.com/gemini/platform/models/guides/gemini-helium) · [Get Started with Gemini 4](https://docs.cloud.google.com/gemini/platform/models/start/get-started-with-gemini-4) · [Pricing Calculator](https://cloud.google.com/products/calculator)
- **Shift-Left & Runtime Shields:** [CodeMender CI/CD](https://docs.cloud.google.com/gemini-enterprise-agent-platform/agents/codemender/integrate-with-cicd) · [Model Armor Floor Settings](https://docs.cloud.google.com/model-armor/configure-floor-settings) · [Model Armor Release Notes](https://docs.cloud.google.com/model-armor/release-notes) · [SCC AI Protection](https://docs.cloud.google.com/security-command-center/docs/ai-protection-overview)
- **Identity, Dormant Keys, Network & Forensics:** [SA Org Policies & Key Expiry](https://docs.cloud.google.com/organization-policy/restrict-service-accounts) · [Activity Analyzer (Dormant Keys)](https://docs.cloud.google.com/policy-intelligence/docs/activity-analyzer-service-account-authentication) · [SCC Dormant SA Action](https://docs.cloud.google.com/security-command-center/docs/findings/threats/dormant-service-account-used-in-action) · [`vertexai.allowedModels`](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/control-model-access) · [VPC Service Controls](https://docs.cloud.google.com/vpc-service-controls/docs/overview) · [Vertex AI Audit Logs](https://docs.cloud.google.com/vertex-ai/docs/general/audit-logging) · [Shared Responsibility](https://docs.cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate)
- **Apigee Multi-Cloud AI Gateway:** [Apigee AI Capabilities](https://docs.cloud.google.com/apigee/docs/api-platform/get-started/ai-capabilities) · [Model Armor + Apigee](https://docs.cloud.google.com/model-armor/model-armor-apigee-integration) · [LLM Token Policies](https://docs.cloud.google.com/apigee/docs/api-platform/tutorials/using-ai-token-policies) · [Semantic Caching](https://docs.cloud.google.com/apigee/docs/api-platform/tutorials/using-semantic-caching-policies) · [Apigee MCP Overview](https://docs.cloud.google.com/apigee/docs/api-platform/apigee-mcp/apigee-mcp-overview)
- **Threat Intelligence & Standards:** [GTIG AI Threat Tracker (Nov 2026)](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) · [OWASP Agentic Top 10 (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)

---

*Reminder: This article reflects personal architectural advice and is unofficial. Always verify against [official Google Cloud documentation](https://cloud.google.com/docs); your mileage will vary — for production deployments, engage directly with Google Cloud or an official Google Cloud Partner.*
