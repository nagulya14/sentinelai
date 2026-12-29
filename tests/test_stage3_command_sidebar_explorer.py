"""Stage 3 tests: Command Center CTAs, Sidebar layout & Incident Explorer inline actions."""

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


def _make_seeded_client(tmp_path: Path) -> tuple[SentinelApiClient, str]:
    src = tmp_path / "sources"
    src.mkdir(parents=True, exist_ok=True)
    log_file = src / "etl.log"
    log_file.write_text(
        "2026-12-29T00:05:00Z ERROR schema mismatch: missing column order_total\n",
        encoding="utf-8",
    )
    db_file = src / "wh.db"
    c = sqlite3.connect(str(db_file))
    c.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, total_amount REAL)")
    c.commit()
    c.close()

    cfg = Settings(
        _env_file=None,
        runtime_mode="deterministic_test_mode",
        llm_provider="deterministic_test",
        db_path=tmp_path / "sentinel.db",
        uploads_dir=tmp_path / "uploads",
        outputs_dir=tmp_path / "outputs",
        approval_auth_token=SecretStr("stage3-test-token"),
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


def test_sidebar_has_top_active_incident_and_collapsible_connection_settings(tmp_path: Path) -> None:
    client, inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        assert not at.exception
        assert len(at.sidebar.radio) == 1
        assert len(at.sidebar.selectbox) == 1
        assert at.sidebar.selectbox[0].value == inc_id
        assert len(at.sidebar.expander) == 1
        assert at.sidebar.expander[0].label == "Connection Settings"
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_command_center_ctas_navigate_and_have_no_empty_card_wrappers(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        assert not at.exception
        # Zero split empty card wrappers
        md_values = [str(m.value).strip() for m in at.markdown]
        assert '<div class="sentinel-card">' not in md_values
        assert "</div>" not in md_values

        # Primary CTA exists and navigates cleanly to Incident Explorer
        btn_labels = [str(b.label) for b in at.button]
        assert "Investigate New Incident" in btn_labels
        assert "Review Pending Approvals (1)" in btn_labels

        next(b for b in at.button if b.label == "Investigate New Incident").click()
        at.run()
        assert not at.exception
        assert at.session_state["nav_section"] == "Incident Intake"

        # Return to Command Center and verify Review Pending Approvals button navigates
        at.sidebar.radio[0].set_value("Overview")
        at.run()
        assert not at.exception
        next(b for b in at.button if b.label == "Review Pending Approvals (1)").click()
        at.run()
        assert not at.exception
        assert at.session_state["nav_section"] == "Human Approval Center"
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_incident_explorer_concise_tabs_and_inline_actions(tmp_path: Path) -> None:
    client, inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Incident Intake")
        at.run()
        assert not at.exception

        tab_labels = [str(t.label) for t in at.tabs]
        assert tab_labels == ["All Incidents", "Manual Entry", "Upload File", "Webhook JSON"]

        # Inline card actions exist directly on incident card
        btn_labels = [str(b.label) for b in at.button]
        assert "Open Workspace" in btn_labels
        assert "Run Investigation" in btn_labels
        assert "Review Approval" in btn_labels

        # Clicking Open Workspace navigates cleanly to Investigation Center
        next(b for b in at.button if b.label == "Open Workspace").click()
        at.run()
        assert not at.exception
        assert at.session_state["nav_section"] == "Investigation Center"
        assert at.session_state["active_incident_id"] == inc_id
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
