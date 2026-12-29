"""Phase 2 UX Redesign tests: calm Home & Status + streamlined Report/Pick a Problem."""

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
from sentinelai.ui.components import plain_source_name


def _make_client(tmp_path: Path, *, seed: bool = True) -> SentinelApiClient:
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
        approval_auth_token=SecretStr("phase2-test-token-777"),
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
    if seed:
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


def test_plain_source_name_humanizes_connectors() -> None:
    assert plain_source_name("gcp:cloud_logging") == "Google Cloud logs"
    assert plain_source_name("gcp:cloud_monitoring") == "Google Cloud metrics"
    assert plain_source_name("github:api") == "GitHub API"
    assert plain_source_name("sql:readonly") == "SQLite database"
    assert plain_source_name("") == "Unavailable source"


def test_home_populated_uses_calm_flat_layout_and_preserves_phase1(tmp_path: Path) -> None:
    client = _make_client(tmp_path, seed=True)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        assert not at.exception
        md_blob = "\n".join(str(m.value) for m in at.markdown)
        # New Phase 2 flat classes rendered
        assert 'class="sentinel-home-status"' in md_blob
        assert 'class="sentinel-focus-panel"' in md_blob
        assert 'class="sentinel-glance-bar"' in md_blob
        # Old noisy Phase 1/2 strips removed from rendered markup
        assert 'class="sentinel-sync-bar"' not in md_blob
        assert 'class="sentinel-brief-grid"' not in md_blob
        # All 5 questions present
        for q in (
            "1. What happened?",
            "2. How serious is it?",
            "3. What has SentinelAI discovered?",
            "4. What information is still missing?",
            "5. What should happen next?",
        ):
            assert q in md_blob
        # Clean 2-button top row + approvals + refresh
        btns = [str(b.label) for b in at.button]
        assert "Investigate New Incident" in btns
        assert "View Existing Incidents" in btns
        assert "Review Pending Approvals (1)" in btns
        assert "Refresh Data" in btns
        # Phase 1 features intact
        assert "Step 1 of 8" in md_blob
        assert "REST poll" in md_blob
        exps = [str(e.label) for e in at.expander]
        assert "Need help with terms? (Plain-English Glossary)" in exps
        assert "Technical Details (Incident ID, Sources & Audit Log)" in exps
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_home_empty_state_shows_guidance_without_invented_data(tmp_path: Path) -> None:
    client = _make_client(tmp_path, seed=False)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        assert not at.exception
        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "No Incidents Reported Yet" in md_blob
        assert "never invent fake incidents" in md_blob
        assert 'class="sentinel-focus-panel"' not in md_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_incident_explorer_four_methods_and_validation(tmp_path: Path) -> None:
    client = _make_client(tmp_path, seed=True)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Incident Intake")
        at.run()
        assert not at.exception

        assert [str(t.label) for t in at.tabs] == [
            "All Incidents",
            "Manual Entry",
            "Upload File",
            "Webhook JSON",
        ]
        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert 'class="sentinel-intake-flow"' in md_blob
        assert "Incident received safely" in md_blob

        # Validation: empty Manual Entry triggers helpful error (no DB write)
        manual_submit = next(b for b in at.button if b.label == "Submit Manual Incident")
        manual_submit.click()
        at.run()
        assert not at.exception
        assert any("Short summary of the problem" in str(e.value) for e in at.error)
        assert len(client.list_incidents()["incidents"]) == 1

        # Validation: Upload File without a file triggers helpful error
        upload_btn = next(b for b in at.button if b.label == "Upload Incident File")
        upload_btn.click()
        at.run()
        assert not at.exception
        assert any("select a supported file" in str(e.value).lower() for e in at.error)

        # Validation: Malformed Webhook JSON triggers clear error
        json_area = next(t for t in at.text_area if "Webhook JSON" in str(t.label))
        json_area.set_value("{bad json")
        next(b for b in at.button if b.label == "Submit Webhook Payload").click()
        at.run()
        assert not at.exception
        assert "Invalid JSON Format" in "\n".join(str(m.value) for m in at.markdown)

        # Valid Manual Entry submission creates real backend record
        next(t for t in at.text_input if "Short summary" in str(t.label)).set_value("Slow checkout page")
        next(t for t in at.text_area if "What happened?" in str(t.label)).set_value("Timeouts during payment step")
        next(b for b in at.button if b.label == "Submit Manual Incident").click()
        at.run()
        assert not at.exception
        assert len(client.list_incidents()["incidents"]) == 2
        assert any("Saved safely!" in str(s.value) for s in at.success)
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
