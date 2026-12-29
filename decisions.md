# SentinelAI — Architectural Decision Records (ADRs)

## ADR-001: Python 3.10.8 Compatibility
- **Status:** Accepted
- **Context:** The local environment runs Python `3.10.8`.
- **Decision:** All modules start with `from __future__ import annotations`, use `class Name(str, Enum):` instead of `StrEnum` (3.11+), and use `datetime.now(timezone.utc)` instead of `datetime.UTC` (3.11+).
- **Consequence:** Full compatibility across Python `3.10.8` and newer Python 3.11+ runtimes.

## ADR-002: Verified `google-genai` SDK Version & API Surface
- **Status:** Accepted (verified via `.venv` introspection on 2026-12-29)
- **Context:** `requirements.txt` initially requested `google-genai>=3.8.0`. During installation on Python `3.10.8`, PyPI rejected `3.0.0+` through `3.12.0` because those releases declare `Requires-Python >=3.11`.
- **Decision:** Pin `google-genai>=2.0.0,<3.0.0` in `requirements.txt` for Python `3.10.8` compatibility. Installed version: **`google-genai 2.33.0`**.
- **Verified SDK Capabilities (`google-genai 2.33.0`):**
  - `genai.Client` exposes both `client.interactions` and `client.models` (plus `agents`, `aio`, `auth_tokens`, `batches`, `caches`, `chats`, `files`, etc.).
  - `client.interactions.create(...)` accepts `**body_kwargs` and returns `Interaction` containing direct model field `output_text`, `steps`, and `usage` (`total_input_tokens`, `total_output_tokens`, `total_tokens`, `total_thought_tokens`, `total_cached_tokens`, `total_tool_use_tokens`).
  - `google.genai._gaos.types.interactions.responseformat.TextResponseFormat` exposes `mime_type`, `schema_` (alias `schema`), and `type` for structured JSON output.
  - `client.models.generate_content(...)` accepts `GenerateContentConfig` with `system_instruction`, `temperature`, `seed`, `response_mime_type`, `response_schema`, `response_json_schema`, `tools`, and `tool_config`.
- **Unverified Item:** Live API call execution and free-tier availability for `gemini-helium` cannot be verified until a valid `GEMINI_API_KEY` is provided in `.env`.

## ADR-003: Multi-Layered Technical Read-Only Enforcement
- **Status:** Accepted
- **Decision:** Read-only guarantees do not rely on LLM prompts or SQL regex alone. SentinelAI enforces read-only behavior across:
  1. `ReadOnlyToolPolicy` allowlist (rejects non-`READ_ONLY` specs and mutating tool verbs).
  2. Query/protocol validators (`SQLReadOnlyValidator` strips comments and string literals before statement checks; `HTTPReadOnlyValidator` restricts to `GET`/`HEAD` and blocks cloud metadata IPs; `FilesystemReadOnlyValidator` enforces canonicalized allowed root directories).
  3. Engine-level read-only enforcement (`open_sqlite_readonly` uses SQLite URI `?mode=ro` AND `PRAGMA query_only = ON`; filesystem reads open strictly with `"r"`/`"rb"`).
  4. Zero remediation execution code or endpoints anywhere in the codebase.

## ADR-004: Layered Append-Only Audit & Approval Storage
- **Status:** Accepted
- **Context:** SQLite triggers cannot stop someone with direct write access to the database file from dropping triggers and editing rows.
- **Decision:** Treat SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers as **one layer** within a defense-in-depth design alongside:
  1. No `UPDATE`/`DELETE` methods exposed on `SentinelDatabase` for `audit_events` or `approval_decisions`.
  2. SQLite `CHECK(execution_authorized = 0)` and `CHECK(decision IN (...))` constraints on `approval_decisions`.
  3. SHA-256 hash chaining (`prev_event_hash` -> `event_hash`) across `audit_events` with `verify_audit_chain()` to detect out-of-band tampering.
  4. Secret masking applied automatically before persisting incidents, evidence, rationales, and audit details.

## ADR-005: Explicit Separation of Live LLM vs Deterministic Test Mode
- **Status:** Accepted
- **Decision:** When `GEMINI_API_KEY` is absent in `auto` mode, `Settings.resolved_runtime_mode()` explicitly resolves to `deterministic_test_mode`. If `live_llm` is explicitly requested without credentials, it raises `ValueError` rather than falling back silently. All downstream outputs, reports, and usage metadata must carry the exact `runtime_mode`.

## ADR-006: Advisory-Only Governance
- **Status:** Accepted
- **Decision:** `HumanApprovalDecision.execution_authorized` is typed as `Literal[False] = False`, enforced by Pydantic validation and SQLite `CHECK(execution_authorized = 0)`. Approving an approval package records a human decision only and never triggers automated changes.

## ADR-007: Pure-Python Local `.git` Read-Only Inspection
- **Status:** Accepted (Phase 2)
- **Decision:** `GitGitHubConnector` local mode reads `.git/HEAD`, refs/`packed-refs`, and `zlib`-compressed loose commit objects strictly through `FilesystemReadOnlyValidator` with **zero shell commands and zero subprocess invocations**.
- **Limitation:** Packed-only Git packfiles (`.pack`/`.idx`) are not parsed and are honestly reported as unavailable/partial rather than spawning external `git` processes.

## ADR-008: Hardened SSRF & Symlink/Reparse-Point Protection
- **Status:** Accepted (Phase 2)
- **Decision:**
  - `HTTPReadOnlyValidator` blocks embedded URL credentials, cloud metadata hosts, internal/local hostnames, private/loopback/link-local/reserved/multicast/unspecified IPs (including IPv4-mapped IPv6 addresses), and performs fail-closed DNS-to-IP resolution checks (`validate_with_dns`).
  - `RestApiConnector` and `GitGitHubConnector` disable automatic redirects (`follow_redirects=False`) and re-validate every redirect hop manually up to `max_http_redirects`.
  - `FilesystemReadOnlyValidator` detects symbolic links and Windows reparse points along the path and target, rejects non-regular files, and enforces `max_bytes` read limits.

## ADR-009: Evidence Immutability & Provenance Separation
- **Status:** Accepted (Phase 2)
- **Decision:** `evidence_items` enforces append-only SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers as one defense layer alongside SHA-256 hashes and `EvidenceGraph` overwrite rejection. Every `EvidenceItem` explicitly records `metadata["evidence_provenance"]` as either `actual_retrieved` or `synthetic_test_fixture`.

## ADR-010: Verified `google-genai 2.33.0` Structured-Output Contract
- **Status:** Accepted (Phase 3)
- **Decision:** `GeminiLLMProvider` supports both verified `google-genai 2.33.0` surfaces (`client.interactions.create` with `store=False` and `response_format={"type": "text", "mime_type": "application/json", "schema": ...}` as default, and `client.models.generate_content` with `GenerateContentConfig.response_json_schema`). Model identifier stays strictly configurable via `SENTINEL_GEMINI_MODEL` without assuming `gemini-helium` availability. Token usage is extracted only when exposed by the SDK response (`None` otherwise). Private model `thought` steps are never read or stored.

## ADR-011: Explicit Separation of `DeterministicTestLLMProvider`
- **Status:** Accepted (Phase 3)
- **Decision:** `DeterministicTestLLMProvider` uses general feature-based SRE heuristics (never hardcoded incident IDs) with `runtime_mode="deterministic_test_mode"` and `input_tokens=output_tokens=total_tokens=None`. Live Gemini mode is never fabricated when credentials are absent.

## ADR-012: Deterministic Orchestrator State Machine & Observable Traces
- **Status:** Accepted (Phase 3)
- **Decision:** `InvestigationOrchestrator` owns all control flow (`INGESTED/RECEIVED -> DETECTING -> INVESTIGATING -> DIAGNOSING -> AUDITING -> COMPLETED / INCONCLUSIVE / FALSE_POSITIVE / FAILED`), enforces hard budgets (`max_steps`, `max_connector_calls`, `max_evidence_records`, `max_runtime_seconds`, `max_model_calls`, `max_retries`), deduplicates connector queries, routes every tool invocation through `ConnectorRegistry`, strips ungrounded/hallucinated evidence IDs in `DiagnosisAgent`, and records only observable `ObservableTraceStep` actions (never private model chain-of-thought).

## ADR-013: Independent Deterministic `EvidenceAuditor` & Non-Calibrated Confidence
- **Status:** Accepted (Phase 4)
- **Decision:** `EvidenceAuditor` verifies claims independently of `DiagnosisAgent` without asking an LLM to agree with itself. It validates SHA-256 content integrity, existence, staleness, future clock skew, prompt-injection-stripped content relevance, contradictions, provenance (`actual_retrieved` vs `synthetic_test_fixture`), and causal-chain chronological consistency. Model-reported confidence is explicitly separated from `audit_evidence_strength` and `overall_outcome`, with a mandatory disclaimer that it is not a statistically calibrated probability. Diagnoses are never promoted from `probable`/`inconclusive` to `confirmed`.

## ADR-014: Isolated Ground-Truth Level 1 Evaluation Harness
- **Status:** Accepted (Phase 4)
- **Decision:** Ground-truth labels live strictly inside `tests/evaluation/ground_truth.py`, never imported by `sentinelai/`. Automated AST/text checks verify isolation. Evaluation reports compute metrics strictly from executed scenario outputs (`deterministic_test_mode` labelled explicitly; token counts marked unavailable).

## ADR-015: Advisory-Only `RemediationAgent` & Command Neutralization
- **Status:** Accepted (Phase 5)
- **Decision:** `RemediationAgent` never executes actions, strips ungrounded evidence IDs, neutralizes potentially auto-executable destructive command patterns (`rm -rf`, `kubectl delete`, `DROP/ALTER TABLE`, `terraform apply`, `curl | sh`, encoded PowerShell, `chmod 777`, `sudo`), and strictly gates uncertain/inconclusive diagnoses with `recommendation_basis='further_investigation_required'` or `'uncertain_or_probable_finding'` plus an explicit `uncertainty_banner`.

## ADR-016: Fail-Closed Local Authentication on Mandatory Human Approval API
- **Status:** Accepted (Phase 5)
- **Decision:** `HumanApprovalService` uses constant-time comparison (`hmac.compare_digest`) against `SENTINEL_APPROVAL_AUTH_TOKEN` and fails closed (`403` when server token unconfigured, `401` when header missing/invalid). Supported actions are `APPROVE`, `REJECT`, and `REQUEST_FURTHER_INVESTIGATION` with optional masked reviewer comment. Decisions are append-only with `execution_authorized = False` enforced at Pydantic, service, and SQLite levels. Zero remediation execution endpoints exist.

## ADR-017: Thin Streamlit SRE Frontend Backed Strictly by FastAPI
- **Status:** Accepted (Phase 6)
- **Decision:** `sentinelai/ui/dashboard.py` communicates exclusively with FastAPI through `SentinelApiClient` (`GET /api/v1/overview`, `GET /api/v1/incidents/{id}/investigation`, ingestion, Level 2 investigation, reports, and authenticated approval endpoints). Direct imports of `SentinelDatabase`, `InvestigationOrchestrator`, or `HumanApprovalService` inside `sentinelai/ui/` are forbidden and enforced by an automated AST test.

## ADR-018: Approval Package Integrity Hashing, Reviewer AuthZ & Redacted Error Handling
- **Status:** Accepted (Phase 7)
- **Decision:** `ApprovalPackage` carries a canonical SHA-256 hash (`package_sha256`) over immutable core fields (excluding mutable approval status/history). `HumanApprovalService` enforces reviewer role/ID allowlists, rejects duplicate consecutive decisions by the same reviewer, rejects approvals on ineligible incident states, blocks `APPROVE` on `UNSUPPORTED`/`CONTRADICTED` audit outcomes, and verifies package hash integrity before recording decisions. FastAPI installs a global exception handler returning redacted `500` responses without stack traces or secret leakage. CSV uploads are row-masked via `csv.DictReader`, and `EvidenceAuditor` downgrades `confirmed` diagnoses citing prompt-injection-tainted evidence.
