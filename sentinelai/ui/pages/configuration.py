"""System Configuration page — Stage 6 readable cards, humanized limits & zero secret exposure."""

from __future__ import annotations

import html
from typing import Any, Optional

import streamlit as st

from sentinelai.ui.api_client import SentinelApiClient
from sentinelai.ui.components import (
    detect_data_origin,
    format_bytes,
    format_duration,
    format_sync_freshness,
    humanize_runtime_mode,
    render_empty_state,
    render_kpi_row,
    render_page_header,
    render_section_title,
    status_badge_html,
    summarize_connector_health,
)


def _humanize_provider(val: Any) -> str:
    key = str(val or "unknown").strip().lower()
    mapping = {
        "deterministic_test": "Deterministic Test",
        "gemini": "Google Gemini",
    }
    return mapping.get(key, key.replace("_", " ").title())


def _humanize_api_surface(val: Any) -> str:
    key = str(val or "n/a").strip().lower()
    mapping = {
        "interactions": "Gemini Interactions API",
        "generate_content": "Gemini GenerateContent API",
        "n/a": "Not Applicable",
    }
    return mapping.get(key, key.replace("_", " ").title())


def _fmt_seconds(val: Any) -> str:
    if val is None:
        return "Unavailable"
    try:
        sec = float(val)
        return f"{int(sec)}s" if sec.is_integer() else format_duration(sec)
    except (TypeError, ValueError):
        return str(val)


def render_configuration(
    client: SentinelApiClient,
    health: Optional[dict[str, Any]],
) -> None:
    """Display safe, non-secret configuration organized into 5 clear scannable sections."""
    render_page_header(
        "System Status & Setup",
        "Read-only system status — check what is turned on, which safety limits apply, and which integrations are connected.",
        badges=[status_badge_html("No Secrets Exposed", "neutral", "lock")],
        why_it_matters="Reference view confirming read-only safety limits and external source readiness.",
        show_glossary=True,
    )

    if not health:
        render_empty_state(
            "Backend Health Unavailable",
            "Connect to the FastAPI backend to inspect non-secret configuration status.",
            icon="zap",
        )
        return

    cfg = health.get("config") or {}
    chain_ok = bool(health.get("audit_chain_valid"))
    advisory_only = bool(health.get("advisory_only", True))
    runtime_mode = str(cfg.get("resolved_runtime_mode", "unknown"))
    origin_label, _origin_var = detect_data_origin(runtime_mode)
    sync_info = client.get_sync_status()
    sync_label, is_stale = format_sync_freshness(
        sync_info.get("last_sync_at"),
        age_seconds=sync_info.get("age_seconds"),
    )
    last_err = sync_info.get("last_error")
    ready_src, total_src, unavail_src = summarize_connector_health(cfg)

    missing_cfg_notes: list[str] = []
    if not cfg.get("gemini_api_key_configured"):
        missing_cfg_notes.append("Gemini API Key not set (app safely uses offline Deterministic Test Mode).")
    if not cfg.get("github_token_configured"):
        missing_cfg_notes.append("GitHub Token not set (local Git works; remote GitHub API unavailable).")
    if not cfg.get("gcp_project_configured"):
        missing_cfg_notes.append("GCP Project ID not set (live Google Cloud logs/metrics unavailable).")
    if not cfg.get("approval_auth_token_configured"):
        missing_cfg_notes.append("Approval Auth Token not set (human approval submission will be rejected until configured in .env).")
    missing_cfg_html = (
        "".join(f"<div style='margin-top:0.14rem;'>• {html.escape(n)}</div>" for n in missing_cfg_notes)
        if missing_cfg_notes
        else "All optional integrations are configured."
    )
    api_ready = health.get("status") == "ok"
    readiness_txt = "Ready to investigate locally (read-only)" if api_ready else "Backend check needed before investigating"
    mode_explain = (
        "Demo / Sample Mode (Deterministic Test Mode) — runs offline test logic with zero AI billing."
        if origin_label.startswith("Demo")
        else f"Operational Mode ({humanize_runtime_mode(runtime_mode)}) — live configured AI inference."
    )
    conn_err_row = (
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Connection Error</div>'
        f'<div class="sentinel-qa-a" style="color:#F87171; font-size:0.87rem;">{html.escape(str(last_err))}</div>'
        f'</div>'
        if last_err
        else ""
    )

    # Flat plain-English Readiness Panel right at top
    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-focus-eyebrow">Is SentinelAI Ready to Investigate?</div>'
        f'<div class="sentinel-focus-title">{html.escape(readiness_txt)}</div>'
        f'<div class="sentinel-qa-list">'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Backend Connection</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.89rem;">{"Connected — FastAPI backend responding normally." if api_ready else "Check needed — backend did not report OK."}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Operating Mode</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.89rem;">{html.escape(mode_explain)}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Data Sync Method</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.89rem;">REST polling (15s cache — not live push streaming) · Last sync: <strong>{html.escape(sync_label)}</strong>{" (Stale — click Refresh Status)" if is_stale else ""}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Data Source Availability</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.89rem;"><strong>{ready_src} of {total_src} sources ready.</strong> Local file, log, config, and SQLite connectors work immediately without cloud keys.</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Configuration Health</div>'
        f'<div style="font-size:0.86rem; color:#CBD5E1; line-height:1.42;">{missing_cfg_html}</div>'
        f'</div>'
        f'{conn_err_row}'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )
    if st.button("Refresh Status", key="cfg_refresh_status", type="secondary"):
        client.invalidate_cache()
        st.rerun()

    st.info(
        "Read-only system status — everything here is pre-configured safely, so beginners do not need to edit anything. "
        "Security-sensitive settings and credentials are managed solely through server environment "
        "variables / `.env` and are never revealed or editable from this dashboard."
    )
    if unavail_src:
        st.caption(
            f"Data Source Readiness: **{ready_src} of {total_src} sources ready**. "
            f"Not configured (unavailable): {', '.join(unavail_src)}."
        )
    else:
        st.caption(f"Data Source Readiness: **All {total_src} read-only sources ready**.")

    # 1. Runtime & AI Provider
    render_section_title("Runtime & AI Provider")
    render_kpi_row(
        [
            {
                "label": "API Health",
                "value": "Online" if health.get("status") == "ok" else "Check Needed",
                "subtext": "FastAPI backend connectivity",
                "accent": "green" if health.get("status") == "ok" else "red",
                "icon": "activity",
            },
            {
                "label": "Runtime Mode",
                "value": humanize_runtime_mode(runtime_mode),
                "subtext": f"Configured: {humanize_runtime_mode(cfg.get('configured_runtime_mode', 'auto'))}",
                "accent": "amber" if "deterministic" in runtime_mode.lower() else "blue",
                "icon": "cpu",
            },
        ]
    )
    st.markdown('<div style="height:0.5rem;"></div>', unsafe_allow_html=True)
    render_kpi_row(
        [
            {
                "label": "AI Provider",
                "value": _humanize_provider(cfg.get("llm_provider")),
                "subtext": f"Temperature {cfg.get('llm_temperature', 'n/a')} · Seed {cfg.get('llm_seed', 'n/a')}",
                "accent": "blue",
                "icon": "layers",
            },
            {
                "label": "Model & API Surface",
                "value": str(cfg.get("gemini_model", "Not Set")),
                "subtext": _humanize_api_surface(cfg.get("gemini_api_surface")),
                "accent": "neutral",
                "icon": "zap",
            },
        ]
    )

    # 2. Integration Availability (boolean YES / NO only — ZERO secret values or paths)
    render_section_title("Integration Availability")
    integrations = [
        ("Gemini API Key", bool(cfg.get("gemini_api_key_configured")), "Required only for live Gemini inference; otherwise Deterministic Test Mode runs."),
        ("GitHub Token", bool(cfg.get("github_token_configured")), "Optional read-only GitHub REST API access. Local Git repos work without a token."),
        ("GCP Project ID", bool(cfg.get("gcp_project_configured")), "Live Cloud Logging/Monitoring queries require a configured project and credentials."),
        ("Google Credentials Path", bool(cfg.get("google_credentials_path_configured")), "Credential file path is intentionally omitted from the UI."),
        ("Approval Auth Token", bool(cfg.get("approval_auth_token_configured")), "Required for human approval API authentication. Value is never exposed."),
    ]
    int_html = ['<div class="sentinel-config-grid">']
    for name, configured, desc in integrations:
        badge = (
            status_badge_html("YES · Configured", "green", "check_circle")
            if configured
            else status_badge_html("NO · Not Set", "neutral", "x_circle")
        )
        int_html.append(
            f'<div class="sentinel-config-card">'
            f'<div class="sentinel-config-head"><span class="sentinel-config-name">{html.escape(name)}</span>{badge}</div>'
            f'<div class="sentinel-config-desc">{html.escape(desc)}</div>'
            f'</div>'
        )
    int_html.append("</div>")
    st.markdown("".join(int_html), unsafe_allow_html=True)

    # 3. Read-Only Safety Controls
    render_section_title("Read-Only Safety Controls")
    connectors = [
        ("Uploaded File Reader (UploadedFileConnector)", "Available", "green", "Reads uploaded JSON, JSONL, YAML, CSV, and log files from uploads directory."),
        ("App Log Reader (ApplicationLogConnector)", "Available", "green", "Reads application logs strictly inside allowlisted local roots."),
        ("Config & Infra Reader (ConfigInfraConnector)", "Available", "green", "Inspects config and IaC snapshots inside allowlisted local roots."),
        ("Database Reader (SQLReadOnlyConnector)", "Available", "green", "Executes read-only SELECT / PRAGMA queries on allowlisted SQLite databases."),
        ("Code History Reader (GitGitHubConnector)", "Local + API" if cfg.get("github_token_configured") else "Local Only", "blue" if cfg.get("github_token_configured") else "neutral", "Reads Git commit history locally; optional GitHub API when token is set."),
        ("Web API Reader (RestApiConnector)", "Allowlisted", "blue", "HTTP GET only with strict SSRF, DNS, and redirect validation."),
        ("Google Cloud Reader (GCPReadOnlyConnector)", "Live Configured" if cfg.get("gcp_project_configured") else "Local Exports", "green" if cfg.get("gcp_project_configured") else "amber", "Queries read-only GCP APIs if configured; otherwise records unavailable source."),
    ]
    conn_html = ['<div class="sentinel-config-grid">']
    for name, status_lbl, variant, scope in connectors:
        conn_html.append(
            f'<div class="sentinel-config-card">'
            f'<div class="sentinel-config-head">'
            f'<span class="sentinel-config-name">{html.escape(name)}</span>'
            f'<div style="display:flex; gap:0.3rem; flex-wrap:wrap;">'
            f'{status_badge_html("Read-Only", "amber", "lock")}'
            f'{status_badge_html(status_lbl, variant, "check_circle" if variant == "green" else "info")}'
            f'</div></div>'
            f'<div class="sentinel-config-desc">{html.escape(scope)}</div>'
            f'</div>'
        )
    conn_html.append("</div>")
    st.markdown("".join(conn_html), unsafe_allow_html=True)

    # 4. Upload & Investigation Limits (humanized bytes & durations)
    render_section_title("Upload & Investigation Limits")
    limits = [
        ("Max Upload Size", format_bytes(cfg.get("max_upload_bytes")), "Maximum accepted upload file size"),
        ("Max Connector Read", format_bytes(cfg.get("max_connector_read_bytes")), "Per-source read byte cap"),
        ("Max Investigation Runtime", _fmt_seconds(cfg.get("max_investigation_runtime_seconds")), "Wall-clock safety timeout"),
        ("Tool Timeout", _fmt_seconds(cfg.get("tool_timeout_seconds")), "Per-connector request timeout"),
        ("LLM Timeout", _fmt_seconds(cfg.get("llm_timeout_seconds")), "Per-model call timeout"),
        ("Max Investigation Steps", str(cfg.get("max_investigation_steps", "n/a")), "Orchestrator step ceiling"),
        ("Max Tool Calls", str(cfg.get("max_tool_calls_per_investigation", "n/a")), "Per-investigation connector cap"),
        ("Max Evidence Records", str(cfg.get("max_evidence_records_per_investigation", "n/a")), "Stored normalized evidence cap"),
        ("Max Model Calls", str(cfg.get("max_model_calls_per_investigation", "n/a")), "Per-investigation LLM call cap"),
        ("Max SQL Rows", str(cfg.get("max_sql_rows", "n/a")), "Read-only query row limit"),
        ("Max HTTP Redirects", str(cfg.get("max_http_redirects", "n/a")), "Strict redirect validation cap"),
        ("Agent Max Retries", str(cfg.get("agent_max_retries", "n/a")), "Bounded retry attempts"),
    ]
    lim_html = ['<div class="sentinel-config-grid">']
    for label, val, desc in limits:
        lim_html.append(
            f'<div class="sentinel-config-card">'
            f'<div class="sentinel-config-head"><span class="sentinel-config-name">{html.escape(label)}</span>'
            f'<span class="sentinel-config-val">{html.escape(val)}</span></div>'
            f'<div class="sentinel-config-desc">{html.escape(desc)}</div>'
            f'</div>'
        )
    lim_html.append("</div>")
    st.markdown("".join(lim_html), unsafe_allow_html=True)

    # 5. Application Information
    render_section_title("Application Information")
    with st.container(border=True):
        info_items = [
            ("Application", str(cfg.get("app_name", "SentinelAI"))),
            ("Environment", str(cfg.get("environment", "development")).title()),
            ("Execution Posture", "Disabled (Advisory Only)" if advisory_only else "Check Required"),
            ("Audit Hash Chain", "Verified" if chain_ok else "Integrity Check Needed"),
            ("Backend Endpoint", client.base_url),
            ("Reviewer Allowlist Count", str(cfg.get("allowed_approval_reviewer_count", 0))),
            ("Allowed Role Count", str(cfg.get("allowed_approval_role_count", 0))),
            ("Database Paths", "Omitted from UI for security"),
        ]
        info_html = ['<div class="sentinel-config-grid" style="margin:0;">']
        for lbl, val in info_items:
            info_html.append(
                f'<div style="padding:0.22rem 0.1rem; font-size:0.82rem; display:flex; justify-content:space-between; gap:0.5rem; border-bottom:1px solid rgba(148,163,184,0.08);">'
                f'<span style="color:#94A3B8;">{html.escape(lbl)}</span>'
                f'<strong style="color:#F8FAFC; text-align:right;">{html.escape(val)}</strong>'
                f'</div>'
            )
        info_html.append("</div>")
        st.markdown("".join(info_html), unsafe_allow_html=True)
