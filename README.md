# SentinelAI — AI Agentic Incident Intelligence Platform

> **ADVISORY ONLY — NEVER AN OPERATOR.**  
> SentinelAI investigates abnormal data-platform signals using strictly read-only tools, verifies every factual claim independently against retrieved evidence, and generates a remediation approval package gated behind mandatory authenticated human approval. It **never** executes remediation, deploys code, restarts services, or modifies investigated systems.

Built for the **IITM FedEx SMART Center Self-Healing Platform Hackathon** (Levels 1 & 2).

---

## Key Capabilities

### Level 1 — Detection, Investigation, Diagnosis & Independent Evidence Audit
- **Unified Ingestion:** Manual entry, file uploads (`.json`, `.jsonl`, `.ndjson`, `.log`, `.txt`, `.yaml`, `.yml`, `.csv`), and webhook/API payloads normalized to `IncidentSignal` with secret/PII masking (including JSON-quoted keys and CSV secret columns) *before* storage.
- **Triage & Classification:** Separates `genuine_incident`, `false_alarm`, and `inconclusive` signals across all 12 failure domains (`data_pipeline_failure`, `schema_data_contract_change`, `sql_transformation_error`, `gcp_degradation_misconfig`, `auth_permission_failure`, `connectivity_problem`, `infra_config_change`, `api_failure_rate_limit`, `dependency_issue`, `data_quality_problem`, `application_code_defect`, `unknown`) with explicit severity criteria (`SEV1`–`INFO`).
- **Hypothesis-Driven Investigation:** Generates competing hypotheses, queries allowlisted read-only connectors through `ConnectorRegistry` under hard step/tool/evidence/runtime/model-call limits and deduplication, builds a sorted timeline, populates `EvidenceGraph`, preserves contradicting evidence, and records unavailable sources honestly.
- **Evidence-Grounded Diagnosis:** Wraps evidence in nonce-delimited `<UNTRUSTED_EVIDENCE_DATA>` tags, strips hallucinated evidence IDs, calibrates confidence downward on contradictions/missing sources, and returns `inconclusive` when evidence is insufficient.
- **Independent `EvidenceAuditor`:** Deterministic claim-level verifier (`VERIFIED`, `PARTIALLY_SUPPORTED`, `UNSUPPORTED`, `CONTRADICTED`, `INCONCLUSIVE`) checking SHA-256 integrity, existence, staleness, future clock skew, prompt-injection-stripped relevance, contradictions, provenance (`actual_retrieved` vs `synthetic_test_fixture`), and causal-chain ordering. Never promotes `probable`/`inconclusive` to `confirmed` and downgrades `UNKNOWN` domains or prompt-injection-tainted evidence.

### Level 2 — Advisory Remediation & Mandatory Human Approval Gate
- **Advisory `RemediationAgent`:** Produces rationale-backed steps tied to evidence IDs, affected services, expected impact/side effects, operational & security risks + mitigations, pre/post-change validation, and rollback plans. Neutralizes destructive/auto-executable command patterns and forces `further_investigation_required` on uncertain/inconclusive diagnoses.
- **Approval Package Exports:** Generates Pydantic-validated JSON (`package_sha256` canonical hash), structured human-readable Markdown report, and observable-only reasoning trace JSON.
- **Authenticated Human Approval Gate:** Supports `APPROVE`, `REJECT`, and `REQUEST_FURTHER_INVESTIGATION` with optional reviewer comment via `X-Approval-Token` (constant-time comparison, fail-closed `403` when unconfigured, reviewer role/ID allowlists, duplicate consecutive decision blocking, package hash verification, and blocking `APPROVE` on `UNSUPPORTED`/`CONTRADICTED` audit outcomes). `execution_authorized` is permanently `False` at Pydantic, service, and SQLite (`CHECK(execution_authorized = 0)`) layers.
- **Thin Streamlit SRE Dashboard:** 7 operational views communicating strictly through FastAPI (`SentinelApiClient`) with zero duplicated backend logic.

---

## Architecture & Agent Responsibilities

See [docs/architecture_diagram.md](docs/architecture_diagram.md) for the full Mermaid + ASCII diagram and [docs/design_document.md](docs/design_document.md) for the 4-page design document.

| Component | Responsibility |
|---|---|
| `DetectionAgent` | False-alarm filtering, 12-domain classification, severity criteria, uncertainty notes |
| `InvestigationAgent` | Competing hypotheses, bounded read-only connector execution, timeline, `EvidenceGraph` |
| `DiagnosisAgent` | Untrusted-data framing, causal chain, evidence-ID grounding, calibrated confidence |
| `EvidenceAuditor` | Independent deterministic claim verification, integrity/staleness/relevance/contradiction checks |
| `RemediationAgent` | Advisory-only remediation, command neutralization, uncertainty gating |
| `InvestigationOrchestrator` | Deterministic state machine, budgets, retries, observable traces, hash-chained audit |
| `HumanApprovalService` | Fail-closed auth, package hash verification, append-only decision recording |
| `SentinelApiClient` / `dashboard.py` | Thin 7-view Streamlit SRE interface backed exclusively by FastAPI |

---

## Read-Only Connectors & Live Integration Status

| Connector | Status | Live Integration Note |
|---|---|---|
| `UploadedFileConnector` | Implemented & Verified | Local sandboxed `data/uploads/` (symlink/reparse/size guarded) |
| `ApplicationLogConnector` | Implemented & Verified | Local allowlisted roots with filtering & ISO timestamp extraction |
| `ConfigInfraConnector` | Implemented & Verified | Local allowlisted roots with text + parsed JSON masking |
| `SQLReadOnlyConnector` | Implemented & Verified | `SQLReadOnlyValidator` + SQLite `?mode=ro` & `PRAGMA query_only=ON` |
| `GitGitHubConnector` | Implemented & Verified (local) | Pure-Python `.git` loose commit reader (zero shell calls). Live GitHub API requires `GITHUB_TOKEN` (honest `UNAVAILABLE` otherwise). |
| `RestApiConnector` | Implemented & Verified (offline mock) | `GET`/`HEAD` only, DNS-to-IP SSRF defense, `follow_redirects=False` with manual hop re-validation |
| `GCPReadOnlyConnector` | Implemented (honest `UNAVAILABLE`) | Live GCP requires `GCP_PROJECT_ID`, `GOOGLE_APPLICATION_CREDENTIALS`, and `google-cloud-logging`; exported JSON mode supported |

---

## Prerequisites

- **OS:** Windows 10/11 (PowerShell 5.1+)
- **Python:** `3.10+` (verified on **Python `3.10.8`**)
- **Git:** optional (not invoked at runtime by SentinelAI connectors)

---

## Quick Start (Windows One-Command Setup & Run)

From the project root (`sentinelai`):

```powershell
# Setup .venv, install deps (if needed), initialize .env safely, start FastAPI + Streamlit:
.\setup_and_run.ps1

# Check environment/config only (no servers started):
.\setup_and_run.ps1 -CheckOnly

# Start without opening default browser:
.\setup_and_run.ps1 -NoBrowser

# Stop both services cleanly:
.\setup_and_run.ps1 -Stop
```

**Service URLs:**
- **Streamlit SRE Dashboard:** `http://127.0.0.1:8501`
- **FastAPI Backend:** `http://127.0.0.1:8000`
- **FastAPI Interactive Docs:** `http://127.0.0.1:8000/docs`
- **Health Check:** `http://127.0.0.1:8000/health`

**Default Local Runtime Mode:**  
With no `GEMINI_API_KEY` set in `.env`, SentinelAI automatically runs in explicitly labelled **`deterministic_test_mode`** (never pretends to be live LLM inference; token counts reported as `None`). To enable live Gemini inference, set `GEMINI_API_KEY` and a verified model ID in `SENTINEL_GEMINI_MODEL` inside `.env`.

**Default Placeholder Approval Token:**  
`.env.example` provides `SENTINEL_APPROVAL_AUTH_TOKEN=change-me-local-reviewer-token` for local evaluation. **Replace it with a strong local secret in `.env` before shared use.**

---

## Running Tests & Evaluations

```powershell
# Full Phase 1-7 automated regression suite (109 tests):
.\.venv\Scripts\python.exe -m pytest -v

# Run isolated Level 1 evaluation (18 scenarios + 4 adversarial auditor checks):
.\.venv\Scripts\python.exe -c "import json; from tests.evaluation import Level1EvaluationRunner; print(json.dumps(Level1EvaluationRunner().run().model_dump(mode='json'), indent=2))"

# Run isolated Unfamiliar & Modified Level 2 evaluation (10 scenarios):
.\.venv\Scripts\python.exe -c "import json; from tests.evaluation.unseen_eval import UnseenEvaluationRunner; print(json.dumps(UnseenEvaluationRunner().run().model_dump(mode='json'), indent=2))"
```

---

## Repository Structure

```text
sentinelai/
├── sentinelai/
│   ├── config.py              # Pydantic Settings & runtime mode resolution
│   ├── schemas/               # Typed contracts (incident, evidence, investigation, approval, audit)
│   ├── security/              # SecretMasker, ReadOnlyGuard (SQL/HTTP/FS/SSRF/symlink), PromptInjectionGuard
│   ├── storage/               # SQLite persistence (append-only triggers + SHA-256 hash chain)
│   ├── ingestion/             # Unified manual, file upload (incl. CSV row masking), webhook ingestion
│   ├── connectors/            # 7 modular read-only connectors + ConnectorRegistry
│   ├── graph/                 # Lightweight EvidenceGraph (provenance, hashes, contradictions, deps)
│   ├── llm/                   # BaseLLMProvider, GeminiLLMProvider (2.33.0), DeterministicTestLLMProvider
│   ├── agents/                # Detection, Investigation, Diagnosis, EvidenceAuditor, Remediation
│   ├── orchestrator/          # Deterministic state-machine orchestrator
│   ├── reporting/             # ApprovalPackage JSON + Markdown report + trace exporter
│   ├── approval/              # Fail-closed HumanApprovalService (execution_authorized=False)
│   ├── api/                   # FastAPI server (strictly zero remediation execution endpoints)
│   └── ui/                    # SentinelApiClient + 7-view Streamlit SRE dashboard
├── tests/                     # Phase 1-7 pytest suites + isolated tests/evaluation/ harness
├── docs/                      # architecture.md, architecture_diagram.md, design_document.md,
│                              # security_assessment.md, usage_declaration.md
├── submission/                # Real generated JSON/MD/trace artifacts, eval results, demo outline
├── setup_and_run.ps1          # Windows one-command setup, launcher & stop script
├── .env.example               # Placeholder-only environment template
├── requirements.txt           # Python 3.10.8 compatible pinned dependency bounds
├── decisions.md               # ADRs 001-018
└── progress.md                # Phase 0-8 build log
```

---

## Known Limitations

- **Live external services unverified here:** Gemini API, GitHub REST API, and GCP Cloud Logging/Monitoring/IAM have no credentials configured in this environment.
- **Deterministic test mode heuristics:** `EVAL-16` negation wording and `EVAL-08` competing hypothesis ranking remain honestly documented in [submission/evaluation_results.md](submission/evaluation_results.md).
- **Pure-Python Git packfiles:** Reads loose commit objects and `packed-refs` only (zero shell calls); packed-only `.pack`/`.idx` objects are reported honestly as unavailable/partial.
- **DNS rebinding window:** Pre-request DNS-to-IP validation is enforced; strict socket-IP pinning inside `httpx` is not yet implemented.
- **SQLite triggers:** Provide one defense layer against application/SQL mutations; out-of-band file tampering is detectable via `verify_audit_chain()`.

---

## AI Tools & Third-Party Attribution

See [docs/usage_declaration.md](docs/usage_declaration.md) for the complete model, SDK, prompt-version, dependency, and development-tool declaration. Development was assisted by **Google Antigravity** (completely separate from runtime application inference). Built on FastAPI, Streamlit, Pydantic, SQLite, httpx, pytest, pandas, and the official `google-genai` SDK.
