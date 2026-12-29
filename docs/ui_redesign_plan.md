# SentinelAI — Dark Enterprise SRE UI/UX Redesign Plan

## 1. Existing UI Architecture Assessment

Before this redesign, the Streamlit frontend under `sentinelai/ui/` consisted of:
- `sentinelai/ui/dashboard.py` (698 LOC) — monolithic presentation file containing all 7 views, inline layout, default Streamlit light theme, default blue bar charts, and standard expanders/tables.
- `sentinelai/ui/api_client.py` (167 LOC) — clean typed HTTP client (`SentinelApiClient`) wrapping the FastAPI backend over `httpx`.
- `sentinelai/ui/__init__.py` — exports `SentinelApiClient` and `ApiClientError`.
- No `.streamlit/config.toml` theme configuration existed.
- No reusable component library, CSS stylesheet, or page modules existed.

### Current Backend API Endpoints Consumed (Unchanged)
| Endpoint | Purpose |
|---|---|
| `GET /health` | Backend liveness, `advisory_only`, `audit_chain_valid`, non-secret `config` summary |
| `GET /api/v1/overview` | Incident counts, severity/status/domain distributions, pending approvals, recent activity |
| `GET /api/v1/incidents?limit=200` | Incident list for search/filtering/selectors |
| `GET /api/v1/incidents/{id}/investigation` | Full bundle: incident, investigation state, evidence, unavailable sources, approvals, audit events |
| `POST /api/v1/incidents/manual` | Manual incident submission |
| `POST /api/v1/incidents/upload` | Multipart file upload (`.json`, `.jsonl`, `.ndjson`, `.log`, `.txt`, `.yaml`, `.yml`, `.csv`) |
| `POST /api/v1/incidents/webhook` | Webhook / unseen JSON payload submission |
| `POST /api/v1/incidents/{id}/investigate` | Trigger read-only Level 2 investigation |
| `GET /api/v1/incidents/{id}/approval-package` | Structured JSON approval package |
| `GET /api/v1/incidents/{id}/approval-report` | Human-readable Markdown approval report |
| `GET /api/v1/incidents/{id}/reasoning-trace` | Observable reasoning trace |
| `POST /api/v1/incidents/{id}/approval` | Authenticated human governance decision (`X-Approval-Token`, optional `expected_package_sha256`) |
| `GET /api/v1/incidents/{id}/approvals` | Append-only human approval decisions |

### Current Functionality Inventory (100% Preserved)
1. **Overview** → **Command Center** (metrics, severity/status charts, pending queue, recent activity, system posture)
2. **Incident Intake** → **Incident Explorer** (browse/filter + manual form + file upload + webhook JSON + run Level 2 investigation)
3. **Investigation Center** → **Investigation Workspace** (verdict, domain, severity, components, hypotheses, timeline, evidence, unavailable sources, dependencies, observable trace)
4. *(New)* **Evidence Graph** (layered dark SVG graph + textual/table fallback using existing `EvidenceGraph` data)
5. **Evidence Auditor** → **Evidence Intelligence** (outcome, claim-level verification, model confidence vs audit strength separation, non-calibrated disclaimer, provenance, timestamp anomalies, findings)
6. **Remediation Recommendations** → **Remediation Review** (advisory steps, rationale, risks, mitigations, pre/post validation, rollback, further investigation, permanent advisory-only warning)
7. **Human Approval Center** → **Approval Center** (pending queue, SHA-256 package hash, executive summary, Markdown/JSON preview + downloads, authenticated decision form with confirmation, append-only history)
8. **History & Audit Trail** → **Investigation History** (search/filter, status/diagnosis/approval columns, audit events, downloadable artifacts)
9. *(New)* **Evaluation & Usage** (active investigation `usage_metadata` + read-only `submission/evaluation_results.json` metrics; honest `Unavailable (None)` token labeling)
10. *(New)* **Configuration** (safe non-secret summary from `GET /health` only; zero secret values or mutation controls)

## 2. Files Planned for Creation & Modification

### Modified (Presentation Layer Only)
- `sentinelai/ui/api_client.py` — additive backwards-compatible `expected_package_sha256: Optional[str] = None` parameter on `submit_approval()`.
- `sentinelai/ui/dashboard.py` — clean thin shell orchestrating theme injection, sidebar, offline guard, and dispatch across the 10 page modules (exports `NAV_SECTIONS` and `render_dashboard(api_client=None)`).

### Created
- `.streamlit/config.toml` — dark enterprise Streamlit theme.
- `sentinelai/ui/styles/__init__.py`, `styles.css`, `theme.py`
- `sentinelai/ui/components/__init__.py`, `sidebar.py`, `header.py`, `metric_card.py`, `status_badge.py`, `incident_card.py`, `evidence_card.py`, `timeline.py`, `hypothesis_table.py`, `approval_panel.py`, `empty_state.py`, `loading_state.py`, `error_state.py`
- `sentinelai/ui/pages/__init__.py`, `overview.py`, `incident_explorer.py`, `investigation.py`, `evidence_graph.py`, `evidence_auditor.py`, `remediation.py`, `approval_center.py`, `history.py`, `evaluation.py`, `configuration.py`
- `tests/test_phase9_ui_redesign.py` — comprehensive UI redesign & security regression tests.

### Explicitly Untouched
All backend packages (`sentinelai/agents/`, `orchestrator/`, `connectors/`, `security/`, `approval/`, `storage/`, `api/`, `schemas/`, `graph/`, `ingestion/`, `llm/`, `reporting/`, `config.py`) and all 109 existing tests remain completely untouched.

## 3. Navigation Compatibility Architecture

`tests/test_phase6_dashboard_and_api.py::test_streamlit_dashboard_renders_all_7_views_without_exception` asserts that `at.sidebar.radio[0]` accepts the 7 legacy keys (`"Overview"`, `"Incident Intake"`, `"Investigation Center"`, `"Evidence Auditor"`, `"Remediation Recommendations"`, `"Human Approval Center"`, `"History & Audit Trail"`).

To deliver the **exact 10-view grouped enterprise sidebar** (`WORKSPACE`, `GOVERNANCE`, `INSIGHTS`, `SYSTEM`) while preserving **100% backward compatibility** without modifying any existing test:
- Keep a single `st.sidebar.radio` widget with `options=NAV_SECTIONS` (the 7 legacy keys + `"Evidence Graph"`, `"Evaluation & Usage"`, `"Configuration"`, ordered in their sidebar groups).
- Use `format_func` to display the redesigned enterprise names with icons (and live pending approval count on Approval Center).
- Style the radio list via `styles.css` to hide radio circles, highlight active rows with `#1B293B` background and `#34D399` left accent bar, and inject uppercase group headers (`WORKSPACE`, `GOVERNANCE`, `INSIGHTS`, `SYSTEM`) using CSS `::before` pseudo-elements.

## 4. Risk Assessment & Mitigations

| Risk | Mitigation |
|---|---|
| Breaking Phase 6 `AppTest` navigation test | Keep `at.sidebar.radio[0]` with legacy option keys via `format_func`; run full pytest after Stage 6. |
| Violating AST UI isolation rule | Zero imports from `sentinelai.storage/orchestrator/approval/connectors/agents/llm`; extend AST test across all new subdirectories. |
| Approval token leakage in UI / session state / downloads | Password input inside `st.form(..., clear_on_submit=True)`; never store token in custom `st.session_state`, logs, URLs, or exports. |
| Horizontal overflow or clipped tables at 1280px–1440px | Responsive flex/grid cards, bounded widths, dark-styled SVG graph with `overflow-x: auto`, tabbed deep-dives, live browser inspection. |
| Low contrast in charts on dark theme | Altair charts styled via `theme.py` with transparent background, `#94A3B8` labels, `#29364B` gridlines, and semantic colors. |
| Fabricated metrics or live-model claims | Every KPI/metric comes directly from FastAPI or read-only `submission/evaluation_results.json`; missing token counts render explicitly as `Unavailable (None)`. |

## 5. Testing & Verification Strategy
1. Run all 109 existing tests untouched alongside new `tests/test_phase9_ui_redesign.py` (AppTest across all 10 views on populated & empty states, API error states, inconclusive/missing evidence, SVG graph & textual fallback, token non-persistence & auth failures, package hash display, download buttons, non-secret config, full AST isolation).
2. Launch real FastAPI + Streamlit servers and visually verify every sidebar view in the visible Antigravity Browser panel at laptop width, checking layout, contrast, console errors, live approval workflow, and capturing genuine screenshots.
