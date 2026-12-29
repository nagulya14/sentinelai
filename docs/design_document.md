# SentinelAI — Design Document

**Project:** IITM FedEx SMART Center Self-Healing Platform Hackathon  
**Mode:** Strictly Advisory-Only (Human-in-the-Loop, Zero Automated Execution)  
**Target Length:** ≤ 4 pages

---

## 1. Problem and Solution

Modern data platforms generate high volumes of noisy alerts spanning ETL pipelines, schema contracts, SQL transformations, cloud services, permissions, networks, APIs, and application code. First-error-message troubleshooting frequently misidentifies downstream symptoms as root causes, while unverified AI chatbots risk hallucinating evidence IDs, timestamps, or unsafe remediation steps.

**SentinelAI** solves this by implementing an **evidence-backed, strictly advisory AI Agentic Incident Intelligence Platform**. Given an abnormal signal through manual entry, file upload, or webhook API, SentinelAI independently triages false alarms, plans competing hypotheses, gathers read-only evidence across modular connectors, constructs an evidence & dependency graph, diagnoses probable or confirmed root causes with explicit uncertainty, audits every factual claim *independently* of the diagnosis model, and outputs a Pydantic-validated remediation approval package (JSON + Markdown + observable trace) gated behind mandatory authenticated human review. **SentinelAI is an advisor, never an operator.**

---

## 2. System Architecture

SentinelAI uses a **hybrid deterministic-orchestrator + specialist-agent architecture** without heavy orchestration frameworks:

- **Ingestion Layer (`sentinelai/ingestion/`, `sentinelai/api/`):** Normalizes manual forms, file uploads (`.json`, `.jsonl`, `.ndjson`, `.log`, `.txt`, `.yaml`, `.yml`, `.csv`), and webhook payloads into a single `IncidentSignal` Pydantic contract. Secret/PII masking (including CSV row-level masking) runs *before* persistence.
- **Deterministic Central Orchestrator (`sentinelai/orchestrator/engine.py`):** Owns the explicit state machine, retry policies, step/tool/evidence/runtime/model-call budgets, query deduplication, and hash-chained audit logging. The LLM can never bypass the orchestrator or invoke tools directly.
- **Specialist Modules (`sentinelai/agents/`):** `DetectionAgent`, `InvestigationAgent`, `DiagnosisAgent`, standalone deterministic `EvidenceAuditor`, and advisory-only `RemediationAgent`.
- **LLM Provider Abstraction (`sentinelai/llm/`):** Supports `GeminiLLMProvider` (verified against installed `google-genai 2.33.0`) and an explicitly labelled `DeterministicTestLLMProvider` (`deterministic_test_mode`) when no API key is configured.
- **Read-Only Connector Registry (`sentinelai/connectors/`):** Seven modular connectors (`uploaded_files`, `logs`, `config_files`, `sql_readonly`, `git_github`, `rest_api`, `gcp`) guarded by `ReadOnlyToolPolicy`.
- **Evidence Graph & Persistence (`sentinelai/graph/`, `sentinelai/storage/`):** Lightweight `EvidenceGraph` plus SQLite database with WAL mode, foreign keys, append-only triggers, and SHA-256 audit-event hash chaining.
- **Thin SRE Frontend (`sentinelai/ui/`):** Seven-view Streamlit dashboard communicating exclusively via `SentinelApiClient` to FastAPI. An automated AST test verifies zero direct backend/DB imports inside `sentinelai/ui/`.

---

## 3. Agent Workflow

```text
INGESTED -> DETECTING -> [FALSE_POSITIVE]
                      -> INVESTIGATING -> DIAGNOSING -> AUDITING
                      -> REMEDIATING -> AWAITING_APPROVAL
                      -> [APPROVED | REJECTED | FURTHER_INVESTIGATION_REQUESTED]
```

1. **Detection Agent:** Classifies signals as `genuine_incident`, `false_alarm`, or `inconclusive` across all 12 hackathon failure domains (`data_pipeline_failure`, `schema_data_contract_change`, `sql_transformation_error`, `gcp_degradation_misconfig`, `auth_permission_failure`, `connectivity_problem`, `infra_config_change`, `api_failure_rate_limit`, `dependency_issue`, `data_quality_problem`, `application_code_defect`, `unknown`). Assigns severity (`SEV1`–`INFO`) with explicit criteria.
2. **Investigation Agent:** Generates 2–4 competing hypotheses with support/contradiction criteria, executes bounded read-only connector queries via `ConnectorRegistry` (deduplicated to prevent loops), builds a sorted timeline, populates `EvidenceGraph`, and records unavailable sources honestly.
3. **Diagnosis Agent:** Evaluates hypotheses strictly from nonce-framed `<UNTRUSTED_EVIDENCE_DATA>` blocks, strips any ungrounded/hallucinated evidence IDs, separates `confirmed_findings`, `probable_explanations`, and `unresolved_possibilities`, and downgrades certainty when contradictions or missing sources exist.
4. **Evidence Auditor (Independent):** Deterministic verifier that never trusts the diagnosis model or asks another LLM to agree with it. Checks SHA-256 integrity, existence, staleness, future clock skew, prompt-injection-stripped content relevance, contradictions, provenance (`actual_retrieved` vs `synthetic_test_fixture`), and causal-chain chronological consistency.
5. **Remediation Agent (Advisory Only):** Generates human-reviewable remediation steps with rationale, affected services, expected impact, operational & security risks, mitigations, pre/post validation, and rollback plans. Neutralizes destructive/auto-executable commands and forces `further_investigation_required` when diagnoses are inconclusive, unsupported, or contradicted.

---

## 4. Evidence and Diagnosis Methodology

Every retrieved `EvidenceItem` carries a unique `evidence_id`, `source`, `source_identifier`, `retrieval_timestamp`, optional `original_timestamp`, `masked_content`, `source_reliability`, `content_sha256`, `prompt_injection_flagged`, `redactions_applied`, and `metadata["evidence_provenance"]`.

- **No silent overwrites:** `EvidenceGraph.add_evidence()` raises `ValueError` if an existing `evidence_id` is submitted with a different SHA-256 hash; SQLite `evidence_items` enforces append-only triggers.
- **Contradictions preserved:** Both `SUPPORTS` and `CONTRADICTS` edges coexist in `EvidenceGraph` and remain visible in diagnosis, audit reports, and the UI.
- **Confidence separation:** Model-reported confidence is explicitly stored separately from `audit_evidence_strength` and `overall_outcome` (`VERIFIED`, `PARTIALLY_SUPPORTED`, `UNSUPPORTED`, `CONTRADICTED`, `INCONCLUSIVE`), with a mandatory disclaimer that model confidence is *not* a statistically calibrated probability.
- **Non-promotion:** `EvidenceAuditor` never promotes `probable` or `inconclusive` diagnoses to `confirmed`, never allows `UNKNOWN` failure domains to be `confirmed`, and downgrades `confirmed` diagnoses citing prompt-injection-tainted evidence.

---

## 5. Read-Only Security Architecture

Security is enforced through **technical defense-in-depth**, never prompts alone:

- **Tool Allowlist (`ReadOnlyToolPolicy`):** Rejects unregistered tools, non-`READ_ONLY` access modes, unexpected argument keys, and mutating verbs (`execute`, `remediate`, `deploy`, `restart`, `delete`, `drop`, `write`, `update`, `insert`, `patch`, `put`, `post`, `alter`, `mutate`, `apply`, `kill`, `terminate`, `modify`, `rollback`).
- **SQL Read-Only:** Dual-layered — `SQLReadOnlyValidator` (strips comments and quoted literals, rejects multi-statements, non-allowlisted starters, and mutation/DDL keywords) paired with engine-level `open_sqlite_readonly` (`file:...?mode=ro` URI + `PRAGMA query_only = ON`).
- **HTTP / SSRF Defense:** `HTTPReadOnlyValidator` allows only `GET`/`HEAD`, blocks embedded credentials, metadata endpoints (`169.254.169.254`, `metadata.google.internal`), internal hostnames, and private/loopback/link-local/IPv4-mapped-IPv6 IPs. DNS-to-IP resolution fails closed, automatic redirects are disabled, and every redirect hop is re-validated up to `max_http_redirects`.
- **Filesystem / Symlink Defense:** `FilesystemReadOnlyValidator` enforces canonical root containment, rejects symlinks and Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`), rejects non-regular files, and enforces byte caps.
- **Zero-Shell Local Git:** `GitGitHubConnector` parses `.git/HEAD`, refs/`packed-refs`, and `zlib`-compressed loose commit objects in pure Python with zero subprocess calls.
- **Prompt Injection & Secret Protection:** Untrusted evidence is inspected for injection patterns and wrapped in nonce-delimited `<UNTRUSTED_EVIDENCE_DATA>` tags. `SecretMasker` redacts API keys, tokens, JWTs, PEM keys, URI passwords, JSON-quoted keys, CSV secret columns, emails, SSNs, and phone numbers.
- **Layered Append-Only Audit:** SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers on `audit_events`, `approval_decisions`, and `evidence_items` act as one layer alongside SHA-256 hash chaining (`verify_audit_chain()`).

---

## 6. Human Approval Gate

All Level 2 outputs end at `AWAITING_APPROVAL` and generate a Pydantic-validated `ApprovalPackage` carrying a canonical `package_sha256` hash over immutable core fields. The `HumanApprovalService` requires:

- Constant-time `X-Approval-Token` verification (`hmac.compare_digest`), failing closed (`403`) if unconfigured and returning `401` on invalid/missing tokens.
- Reviewer role and optional reviewer ID allowlist enforcement.
- Package integrity verification (`package_sha256` and optional caller `expected_package_sha256`).
- Eligible incident-state verification, consecutive duplicate-decision rejection, and blocking `APPROVE` on `UNSUPPORTED`/`CONTRADICTED` audit outcomes.
- Permanent `execution_authorized = False` enforced by Pydantic (`Literal[False]`), service logic, and SQLite (`CHECK(execution_authorized = 0)`). Zero remediation execution endpoints exist anywhere in FastAPI.

---

## 7. Technology Choices

| Layer | Technology | Rationale |
|---|---|---|
| Runtime | Python `3.10.8` | Matches target Windows host; full compatibility verified (`from __future__ import annotations`, `(str, Enum)`). |
| API | FastAPI `0.162.5` + Uvicorn `0.54.0` | Typed Pydantic contracts, OpenAPI docs, clean auth headers, redacted global exception handler. |
| Frontend | Streamlit `1.65.0` | Rapid, readable SRE operational dashboard with zero duplicated backend logic. |
| Schemas & Config | Pydantic `2.14.4` + `pydantic-settings 2.15.0` | Strict validation and `SecretStr` handling. |
| Persistence | SQLite `3.37.2` (stdlib) | Zero-infrastructure ACID persistence with WAL, triggers, and hash chaining. |
| LLM SDK | `google-genai 2.33.0` | Latest Python 3.10-compatible Gemini SDK (`3.x` requires Python ≥ 3.11); verified `interactions.create` and `models.generate_content`. |
| Testing | pytest `8.4.2` + `httpx 0.29.0` | Isolated unit, integration, adversarial security, evaluation, and Streamlit `AppTest` verification. |

---

## 8. Limitations

1. **No Live External Credentials in Test Environment:** Live Gemini API, GitHub REST API, and GCP Cloud Logging/Monitoring integrations are implemented cleanly but remain unverified live because API keys/credentials are unset. End-to-end runs execute in explicitly labelled `deterministic_test_mode` with token counts reported as `None` (unavailable).
2. **Heuristic Nuances in `deterministic_test_mode`:** Level 1 evaluation measured `94.44%` verdict accuracy (`EVAL-16` negation wording `"without concrete failure markers"` triggered keyword triage, though final output stayed `inconclusive` with confidence `0.15`) and `94.44%` root-cause accuracy (`EVAL-08` competing `infra_config_change` hypothesis ranked ahead when reading `service_config.json`).
3. **Pure-Python Git Packfiles:** Loose commit objects and `packed-refs` are parsed without invoking `git`; packed-only `.pack`/`.idx` objects are reported honestly as unavailable/partial.
4. **DNS Rebinding Window:** `validate_with_dns()` mitigates static/rebind-to-private DNS records pre-request, though strict socket-IP pinning inside `httpx` is not yet implemented.
5. **SQLite Immutability Scope:** Triggers protect against application/SQL mutations; out-of-band filesystem tampering is *detectable* via `verify_audit_chain()`, not prevented against an attacker with OS write access to the `.db` file.
