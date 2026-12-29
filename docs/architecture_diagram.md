# SentinelAI — Architecture Diagram

This diagram accurately reflects the implemented SentinelAI codebase (`sentinelai/`).

## Mermaid Architecture Diagram

```mermaid
flowchart TD
    subgraph Sources["Incident Sources"]
        S1["Manual Entry"]
        S2["JSON / JSONL / Log / YAML / CSV Upload"]
        S3["API / Webhook Payload"]
    end

    subgraph Presentation["Presentation Layer (Thin Client)"]
        UI["Streamlit SRE Dashboard (7 Views)\nsentinelai/ui/dashboard.py"]
        CLIENT["SentinelApiClient\nsentinelai/ui/api_client.py"]
        UI --> CLIENT
    end

    subgraph APILayer["FastAPI Backend (No Execution Endpoints)"]
        INGEST["Ingestion Endpoints & Service\n/manual | /upload | /webhook"]
        RO_API["Read-Only Endpoints\n/overview | /investigation | /report | /trace"]
        GATE["Mandatory Human Approval API\nPOST /approval (X-Approval-Token)"]
    end

    subgraph Security["Security & Trust Boundaries"]
        MASK["SecretMasker\n(Regex + JSON + CSV row masking)"]
        PI["PromptInjectionGuard\n(Nonce-bounded untrusted framing)"]
        ROGUARD["ReadOnlyToolPolicy + SQL/HTTP/FS Guards\n(SQLite mode=ro, SSRF/DNS/Redirect, Symlink)"]
    end

    subgraph Orchestrator["Deterministic Central Orchestrator"]
        ORCH["State Machine\nINGESTED -> DETECTING -> INVESTIGATING\n-> DIAGNOSING -> AUDITING -> REMEDIATING\n-> AWAITING_APPROVAL"]
        DET["Detection Agent"]
        INV["Investigation Agent"]
        DIAG["Diagnosis Agent"]
        AUD["Independent Evidence Auditor\n(No LLM self-agreement)"]
        REM["Remediation Agent\n(Advisory Only + Command Neutralizer)"]
    end

    subgraph LLM["LLM Provider Abstraction"]
        PROV["BaseLLMProvider"]
        GEM["GeminiLLMProvider\n(google-genai 2.33.0, live_llm)"]
        TEST["DeterministicTestLLMProvider\n(deterministic_test_mode)"]
        PROV --> GEM
        PROV --> TEST
    end

    subgraph Connectors["Connector Registry & Read-Only Connectors"]
        REG["ConnectorRegistry"]
        C1["UploadedFileConnector"]
        C2["ApplicationLogConnector"]
        C3["ConfigInfraConnector"]
        C4["SQLReadOnlyConnector"]
        C5["GitGitHubConnector (Pure-Python .git)"]
        C6["RestApiConnector (GET/HEAD only)"]
        C7["GCPReadOnlyConnector (Honest UNAVAILABLE)"]
        REG --> C1
        REG --> C2
        REG --> C3
        REG --> C4
        REG --> C5
        REG --> C6
        REG --> C7
    end

    subgraph Data["Evidence Graph & Persistence"]
        GRAPH["EvidenceGraph\n(Provenance, SHA-256, Contradictions, Deps)"]
        DB["SQLite Persistence\n(Append-only triggers + SHA-256 Audit Chain)"]
        PKG["ApprovalPackageBuilder\n(JSON + Markdown + Trace + package_sha256)"]
    end

    HUMAN["Authenticated Human Engineer\nAPPROVE | REJECT | REQUEST_FURTHER_INVESTIGATION\n(execution_authorized = False)"]

    S1 --> INGEST
    S2 --> INGEST
    S3 --> INGEST
    CLIENT --> INGEST
    CLIENT --> RO_API
    CLIENT --> GATE

    INGEST --> MASK --> DB
    INGEST --> ORCH

    ORCH --> DET
    ORCH --> INV
    ORCH --> DIAG
    ORCH --> AUD
    ORCH --> REM

    DET -.-> PROV
    INV -.-> PROV
    DIAG -.-> PROV
    REM -.-> PROV

    INV --> REG
    REG --> ROGUARD
    REG --> PI
    REG --> GRAPH
    REG --> DB

    DIAG --> PI
    AUD --> GRAPH
    REM --> PKG
    PKG --> DB
    PKG --> HUMAN
    GATE --> DB
    GATE --> HUMAN
    RO_API --> DB
```

## Linear Execution Flow (ASCII)

```text
Incident Sources (Manual / File Upload / Webhook)
   -> FastAPI Ingestion (+ SecretMasker, extension/size/JSON/CSV checks)
   -> Central Deterministic Orchestrator (state machine, budgets, retries, audit)
   -> Detection Agent (verdict, 12 failure domains, severity criteria)
   -> Investigation Agent -> ConnectorRegistry -> ReadOnlyGuard -> 7 Read-Only Connectors
      (populates EvidenceGraph, preserves contradictions & unavailable sources)
   -> Diagnosis Agent (untrusted-data framing, strips fabricated IDs, calibrates confidence)
   -> Independent Evidence Auditor (SHA-256 integrity, staleness, relevance, non-promotion)
   -> Remediation Agent (advisory only, command neutralization, uncertainty gating)
   -> Approval Package (Pydantic JSON + Markdown Report + Observable Trace + package_sha256)
   -> Mandatory Authenticated Human Approval Gate (execution_authorized = False FOREVER)
```
