# SentinelAI — Usage Declaration

**Declaration Date:** `2026-12-29`  
**Project Root:** `sentinelai` (Python `3.10.8`)

---

## 1. Runtime Mode & Model Provider Usage

| Item | Value |
|---|---|
| Live Gemini API Used During Testing/Demo? | **No** (`GEMINI_API_KEY` is not configured in this environment) |
| Configured Live Provider (ready when key supplied) | `gemini` via official SDK `google-genai==2.33.0` |
| Configured Default Model ID | `gemini-helium` (configurable via `SENTINEL_GEMINI_MODEL`; **live availability unverified without API key**) |
| Verified SDK Surfaces (`google-genai 2.33.0`) | `client.interactions.create` (`store=False`, `response_format`) and `client.models.generate_content` (`GenerateContentConfig.response_json_schema`) |
| Active Test/Demo Provider | `deterministic_test` (`DeterministicTestLLMProvider`, `runtime_mode="deterministic_test_mode"`) |
| Active Test/Demo Model Identifier & Version | `deterministic-rule-engine` / `1.0.0` |

> **Transparency Statement:** SentinelAI never claims deterministic test-mode outputs are genuine live LLM inference. Every API response, approval package, Markdown report, and dashboard badge surfaces the exact `runtime_mode`.

---

## 2. Prompt Versions & Configuration

- **Prompt Versions:**
  - `detection`: `detection-v1.0.0`
  - `investigation`: `investigation-v1.0.0`
  - `diagnosis`: `diagnosis-v1.0.0`
  - `remediation`: `remediation-v1.0.0`
- **Configuration Defaults:**
  - `temperature`: `0.0`
  - `seed`: `42` (passed on `generate_content` surface when supported by provider; not applicable in `deterministic_test_mode`)
  - `max_investigation_steps`: `12`
  - `max_tool_calls_per_investigation`: `25`
  - `max_evidence_records_per_investigation`: `100`
  - `max_investigation_runtime_seconds`: `60.0`
  - `max_model_calls_per_investigation`: `12`
  - `agent_max_retries`: `2`

---

## 3. Measured Call Totals & Token Accounting

| Execution Run | Runtime Mode | LLM Calls | Connector/Tool Calls | Input Tokens | Output Tokens | Total Tokens |
|---|---|---:|---:|---|---|---|
| Level 1 Evaluation Suite (18 scenarios) | `deterministic_test_mode` | `50` | `46` | Unavailable (`None`) | Unavailable (`None`) | Unavailable (`None`) |
| Unseen & Modified Evaluation (10 scenarios) | `deterministic_test_mode` | Not separately aggregated | `20` | Unavailable (`None`) | Unavailable (`None`) | Unavailable (`None`) |
| Sample Submission Demo (`INC-DEMO-SCHEMA-DRIFT`) | `deterministic_test_mode` | `4` | `5` | Unavailable (`None`) | Unavailable (`None`) | Unavailable (`None`) |

**Token Policy:** No live LLM requests were sent, so token counts are explicitly marked **Unavailable (`None`)**. SentinelAI never estimates or fabricates token counts.

---

## 4. External Services & APIs

| Service / Integration | Live Connectivity Status | Notes |
|---|---|---|
| Google Gemini API | **Not called live** | Unit-tested with mocked `google-genai 2.33.0` client only. |
| GitHub REST API | **Not called live** | `GITHUB_TOKEN` unset; connector returns honest `UNAVAILABLE`. Local `.git` inspection uses pure Python (zero shell calls). |
| Google Cloud Platform (Logging/Monitoring/IAM) | **Not called live** | `GCP_PROJECT_ID`, `GOOGLE_APPLICATION_CREDENTIALS`, and `google-cloud-logging` absent; connector returns honest `UNAVAILABLE`. |
| External REST APIs | **Not called live** | Verified offline with `httpx.MockTransport` and injected DNS resolvers. |

---

## 5. Installed Open-Source Dependencies (`.venv`)

- `pydantic==2.14.4`
- `pydantic-settings==2.15.0`
- `fastapi==0.162.5`
- `uvicorn==0.54.0`
- `streamlit==1.65.0`
- `httpx==0.29.0`
- `python-dotenv==1.2.5`
- `python-multipart==0.0.32`
- `google-genai==2.33.0` (pinned `<3.0.0` because `3.x` requires Python `>=3.11`)
- `pytest==8.4.2`
- `pandas==2.3.3`

---

## 6. AI Development Tools Attribution

- **Google Antigravity** (agentic AI coding assistant) was used during development to assist with architecture implementation, test authoring, security auditing, and documentation.
- **Strict separation:** Development-time AI model access inside Antigravity is **NOT** available to or used by the running SentinelAI application. All runtime execution uses either the user-configured `GEMINI_API_KEY` (`live_llm`) or the explicitly labelled `deterministic_test_mode`.
