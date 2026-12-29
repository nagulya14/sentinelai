"""Phase 5 UX Redesign tests: Step 8 History, Test Accuracy & Usage, Setup & Phase 4 polish."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr
from streamlit.testing.v1 import AppTest

from sentinelai.api import create_app
from sentinelai.config import Settings
from sentinelai.connectors import (
    ApplicationLogConnector,
    ConfigInfraConnector,
    ConnectorRegistry,
    GCPReadOnlyConnector,
    SQLReadOnlyConnector,
)
from sentinelai.storage import SentinelDatabase
from sentinelai.ui import SentinelApiClient

_SECRET_TOKEN = "phase5-never-expose-token-919"
_SECRET_GEMINI = "AIzaSyPhase5FakeKeyNeverLeak"


def _make_seeded_client(tmp_path: Path, *, inconclusive: bool = False) -> tuple[SentinelApiClient, str]:
    src = tmp_path / "sources"
    src.mkdir(parents=True, exist_ok=True)
    if not inconclusive:
        (src / "etl.log").write_text(
            "2026-12-29T00:05:00Z ERROR schema mismatch: missing column order_total\n",
            encoding="utf-8",
        )
        db_file = src / "wh.db"
        conn = sqlite3.connect(str(db_file))
        conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, total_amount REAL)")
        conn.commit()
        conn.close()

    cfg = Settings(
        _env_file=None,
        runtime_mode="deterministic_test_mode",
        llm_provider="deterministic_test",
        gemini_api_key=SecretStr(_SECRET_GEMINI),
        db_path=tmp_path / "sentinel.db",
        uploads_dir=tmp_path / "uploads",
        outputs_dir=tmp_path / "outputs",
        approval_auth_token=SecretStr(_SECRET_TOKEN),
        allowed_readonly_file_roots=[str(src)],
        allowed_readonly_sql_databases=[str(src)],
    )
    db = SentinelDatabase(cfg.db_path)
    reg = ConnectorRegistry(db=db)
    reg.register(ApplicationLogConnector([src]))
    reg.register(ConfigInfraConnector([src]))
    reg.register(SQLReadOnlyConnector([src]))
    reg.register(GCPReadOnlyConnector(allowed_export_roots=[src]))
    app = create_app(settings=cfg, db=db, connector_registry=reg)
    test_client = TestClient(app)

    def _bridge(request: httpx.Request) -> httpx.Response:
        resp = test_client.request(
            method=request.method,
            url=str(request.url.path) + (f"?{request.url.query.decode()}" if request.url.query else ""),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
        )

    client = SentinelApiClient(base_url="http://testserver", transport=httpx.MockTransport(_bridge))
    payload = (
        {
            "title": "Ambiguous unknown signal",
            "description": "Strange intermittent spike with no matching logs.",
            "affected_service_hints": ["mystery-svc"],
        }
        if inconclusive
        else {
            "title": "Orders ETL schema mismatch",
            "description": "Missing column order_total in ETL job",
            "affected_service_hints": ["orders-etl", "warehouse-db"],
        }
    )
    sig = client.submit_manual(payload)["signal"]
    client.run_investigation(sig["incident_id"])
    return client, str(sig["incident_id"])


def _run_app(client: SentinelApiClient) -> AppTest:
    import sentinelai.ui.dashboard as dash_mod

    def _entry() -> None:
        from sentinelai.ui.dashboard import render_dashboard
        import sentinelai.ui.dashboard as dm

        render_dashboard(api_client=dm._TEST_CLIENT)  # type: ignore[attr-defined]

    dash_mod._TEST_CLIENT = client  # type: ignore[attr-defined]
    at = AppTest.from_function(_entry, default_timeout=20)
    at.run()
    return at


def test_phase4_polish_inconclusive_causal_consistency_badge(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path, inconclusive=True)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Evidence Auditor")
        at.run()
        assert not at.exception
        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "No Causal Conflicts Found (Unconfirmed)" in md_blob
        assert "Evidence Supports the Possible Cause" not in md_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_step8_past_activity_summary_strip_and_selected_panel(tmp_path: Path) -> None:
    client, inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("History & Audit Trail")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Step 8 of 8" in md_blob
        assert 'class="sentinel-glance-bar"' in md_blob
        assert 'class="sentinel-focus-panel"' in md_blob
        assert "Selected Incident Summary" in md_blob
        assert "Problem Description" in md_blob
        assert "Investigation Result" in md_blob
        assert "Suggested Fix (Advisory)" in md_blob
        assert "Human Decision" in md_blob
        assert inc_id in md_blob
        assert _SECRET_TOKEN not in md_blob
        assert _SECRET_GEMINI not in md_blob
        assert "Filter by status, source, or decision" in [str(e.label) for e in at.expander]
        assert "Need help with terms? (Plain-English Glossary)" in [str(e.label) for e in at.expander]
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_evaluation_page_plain_english_guide_and_honesty(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Evaluation & Usage")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Plain-English Guide to These Results" in md_blob
        assert "What SentinelAI is evaluating" in md_blob
        assert "How many investigations were evaluated" in md_blob
        assert "What each key metric means" in md_blob
        assert "What the available results indicate" in md_blob
        assert "Important limitations" in md_blob
        assert "What usage information represents" in md_blob
        assert "Unavailable (None)" in md_blob
        assert "Need help with terms? (Plain-English Glossary)" in [str(e.label) for e in at.expander]
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_configuration_readiness_panel_and_secret_masking(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Configuration")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Is SentinelAI Ready to Investigate?" in md_blob
        assert "Ready to investigate locally (read-only)" in md_blob
        assert "REST polling (15s cache — not live push streaming)" in md_blob
        assert "Configuration Health" in md_blob
        assert "Refresh Status" in [str(b.label) for b in at.button]
        assert "Need help with terms? (Plain-English Glossary)" in [str(e.label) for e in at.expander]
        assert _SECRET_TOKEN not in md_blob
        assert _SECRET_GEMINI not in md_blob
        assert str(tmp_path) not in md_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
