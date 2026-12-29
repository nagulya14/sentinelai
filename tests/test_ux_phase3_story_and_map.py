"""Phase 3 UX Redesign tests: Investigation Story (Step 3) & Clue Map (Step 4)."""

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
from sentinelai.ui.components import clean_source_references


def _make_seeded_client(tmp_path: Path) -> SentinelApiClient:
    src = tmp_path / "sources"
    src.mkdir(parents=True, exist_ok=True)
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
        db_path=tmp_path / "sentinel.db",
        uploads_dir=tmp_path / "uploads",
        outputs_dir=tmp_path / "outputs",
        approval_auth_token=SecretStr("phase3-test-token-333"),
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
    sig = client.submit_manual(
        {
            "title": "Orders ETL schema mismatch",
            "description": "Missing column order_total in ETL job",
            "affected_service_hints": ["orders-etl", "warehouse-db"],
        }
    )["signal"]
    client.run_investigation(sig["incident_id"])
    return client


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


def test_clean_source_references_humanizes_prose() -> None:
    raw = "Unavailable source 'gcp:cloud_logging': GCP_PROJECT_ID is not configured."
    assert clean_source_references(raw) == (
        "Unavailable source 'Google Cloud logs': GCP_PROJECT_ID is not configured."
    )
    assert "SQLite database" in clean_source_references("Check sql:readonly")
    assert clean_source_references("UNAVAILABLE: gcp:cloud_logging") == "UNAVAILABLE: Google Cloud logs"


def test_investigation_story_calm_layout_and_navigation(tmp_path: Path) -> None:
    client = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Investigation Center")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Step 3 of 8" in md_blob
        assert 'class="sentinel-focus-panel"' in md_blob
        assert 'class="sentinel-glance-bar"' in md_blob
        assert "Confirmed Facts" in md_blob
        assert "Possible Causes (AI Hypotheses — Not Confirmed)" in md_blob
        assert "Information Still Needed" in md_blob

        exps = [str(e.label) for e in at.expander]
        assert "Need help with terms? (Plain-English Glossary)" in exps
        assert "Technical Details (Affected Services, Detection Rationale & Metadata)" in exps

        btns = [str(b.label) for b in at.button]
        assert "Next: See Clue Map →" in btns
        assert "Check Fact-Check Results →" in btns
        assert "Review Suggested Fix →" in btns

        # Clicking prominent guided button routes cleanly to Clue Map (Step 4)
        next(b for b in at.button if b.label == "Next: See Clue Map →").click()
        at.run()
        assert not at.exception
        assert at.session_state["nav_section"] == "Evidence Graph"
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_clue_map_flat_simple_view_and_technical_view(tmp_path: Path) -> None:
    client = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Evidence Graph")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Step 4 of 8" in md_blob
        assert 'class="sentinel-focus-panel"' in md_blob
        assert "Plain-English Clue Map" in md_blob
        assert "1. The Problem" in md_blob
        assert "5. Affected Systems" in md_blob
        assert "Next: Check Fact-Check Results →" in [str(b.label) for b in at.button]
        assert "Simple View" in [str(t.label) for t in at.tabs]
        assert "Technical View" in [str(t.label) for t in at.tabs]
        assert any(s.label == "Highlight & Inspect Node" for s in at.selectbox)
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
