# SentinelAI — Usage Declaration

**Declaration Date:** `2026-12-29`  
**Project Root:** `sentinelai` (Python `3.10.8`)

- **Live Gemini API Used During Testing/Demo?** **No** (`GEMINI_API_KEY` is not configured in this environment).
- **Configured Live Provider:** `gemini` via official `google-genai==2.33.0` (`gemini-helium` configurable via `SENTINEL_GEMINI_MODEL`; live availability unverified without key).
- **Active Test/Demo Provider:** `deterministic_test` / `deterministic-rule-engine` v`1.0.0` (`runtime_mode="deterministic_test_mode"`).
- **Prompt Versions:** `detection-v1.0.0`, `investigation-v1.0.0`, `diagnosis-v1.0.0`, `remediation-v1.0.0`.
- **Configuration & Seed:** `temperature=0.0`, `seed=42`, `max_steps=12`, `max_tool_calls=25`, `max_evidence_records=100`, `max_runtime_seconds=60.0`, `max_model_calls=12`, `max_retries=2`.
- **Measured Totals (`deterministic_test_mode`):**
  - Level 1 Evaluation (18 scenarios): `50` LLM calls, `46` connector/tool calls, `3.8366s` runtime.
  - Unseen & Modified Evaluation (10 scenarios): `20` connector/tool calls, `2.2947s` runtime.
  - Sample Demo (`INC-DEMO-SCHEMA-DRIFT`): `4` LLM calls, `5` connector/tool calls.
- **Input / Output / Total Tokens:** **Unavailable (`None`)** — no live LLM requests were invoked and token counts are never estimated.
- **External Services Called Live:** None (Gemini, GitHub REST API, GCP, and external REST endpoints were not called live).
- **Key Dependencies:** `pydantic==2.14.4`, `pydantic-settings==2.15.0`, `fastapi==0.162.5`, `uvicorn==0.54.0`, `streamlit==1.65.0`, `httpx==0.29.0`, `python-dotenv==1.2.5`, `python-multipart==0.0.32`, `google-genai==2.33.0`, `pytest==8.4.2`, `pandas==2.3.3`.
- **Development AI Tool Attribution:** Built with assistance from Google Antigravity during development. Antigravity's development model access is completely separate from the running SentinelAI application.
