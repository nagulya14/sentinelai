# SentinelAI — Architecture Overview

## Mission & Core Constraint

SentinelAI is an **advisory-only** AI Agentic Incident Intelligence and Root Cause Analysis Platform designed for the IITM FedEx SMART Center Self-Healing Platform Hackathon.

- It **never** modifies investigated systems, executes remediation, deploys code, restarts services, or writes to external databases.
- Human approval endpoints record governance decisions only (`execution_authorized = False` enforced in both Pydantic and SQLite).

## High-Level Data Flow

```text
  [ Manual UI ]   [ JSON / Log File Upload ]   [ FastAPI Webhook ]
         \                    |                        /
          v                   v                       v
                  Normalized IncidentSignal
                              |
                              v
          Deterministic Central Orchestrator (Phase 3)
     (state machine, retries, timeouts, step limits, audit trail)
       |            |             |              |            |
       v            v             v              v            v
   Detection   Investigation   Diagnosis    Evidence     Remediation
     Agent         Agent         Agent       Auditor        Agent
  (FP/class/   (hypotheses &   (causal      (citation    (advisory-only
   severity)   read-only tools) chain &     integrity &   risks/impact/
                                confidence) conflicts)   validate/rollback)
                     |
                     v
   Multi-Layer Read-Only Guard + Secret/PII Masker + Prompt Defense
                     |
                     v
      Modular Read-Only Evidence Connectors (Phase 2)
   (Logs | Git/GitHub | GCP | SQL RO | REST GET | Config | Upload)
                     |
                     v
   SQLite Persistence (append-only triggers + SHA-256 hash chain)
```

## Phase 1 Implemented Layers

| Module | Responsibility |
|---|---|
| `sentinelai/config.py` | Pydantic `Settings` with `SecretStr` secret handling, explicit `live_llm` vs `deterministic_test_mode` resolution, and non-secret `safe_summary()`. |
| `sentinelai/schemas/` | Strictly typed Pydantic contracts for all 12 failure domains, unified `IncidentSignal`, normalized `EvidenceItem`, `UnavailableSourceRecord`, investigation/audit/remediation models, `AuditEvent`, and the 21-field `ApprovalPackage`. |
| `sentinelai/security/masking.py` | Regex + recursive key-based redaction for API keys, tokens, JWTs, PEM keys, URI passwords, emails, SSNs, and phone numbers. |
| `sentinelai/security/readonly_guard.py` | Technical read-only enforcement across tool allowlisting, SQL comment/literal-stripping validation, SQLite URI `mode=ro` + `PRAGMA query_only=ON`, HTTP `GET`/`HEAD`-only + SSRF protection, and canonicalized filesystem read-only access. |
| `sentinelai/security/prompt_defense.py` | Prompt-injection pattern detection and nonce-delimited `<UNTRUSTED_EVIDENCE_DATA>` framing. |
| `sentinelai/storage/database.py` | SQLite storage (`WAL`, `foreign_keys=ON`), `CHECK(execution_authorized=0)`, `BEFORE UPDATE`/`BEFORE DELETE` append-only triggers (one defense layer), and SHA-256 hash-chain tamper detection across `audit_events`. |

## Security & Immutability Note

SQLite triggers prevent accidental or application-level `UPDATE`/`DELETE` on `audit_events` and `approval_decisions`. They are explicitly treated as **one defense layer**, not absolute immutability against direct filesystem modification. Out-of-band tampering of `audit_events` is detectable via `SentinelDatabase.verify_audit_chain()`.
