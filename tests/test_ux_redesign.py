"""Regression tests for the complete SentinelAI UX redesign (plain English, briefing, views & auth)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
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
from sentinelai.ui.components.plain_language import (
    dedupe_counted_items,
    detect_data_origin,
    format_sync_freshness,
    plain_audit_outcome,
    plain_diagnosis_status,
    plain_domain,
    plain_next_action,
    plain_severity,
    plain_verdict,
    summarize_connector_health,
)

_TEST_TOKEN = "ux-redesign-secret-token-42"


def _make_seeded_client(tmp_path: Path) -> tuple[SentinelApiClient, str]:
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
        approval_auth_token=SecretStr(_TEST_TOKEN),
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


def test_plain_language_helpers_and_freshness() -> None:
    assert plain_verdict("genuine_incident") == "Real Problem Detected"
    assert plain_verdict("false_alarm") == "False Alarm"
    assert plain_severity("SEV1") == "Critical (SEV1)"
    assert plain_severity("SEV2") == "High (SEV2)"
    assert plain_diagnosis_status("inconclusive") == "Cause Not Confirmed"
    assert plain_diagnosis_status("confirmed") == "Confirmed Cause"
    assert plain_domain("unknown") == "Problem Category Unknown"
    assert plain_audit_outcome("VERIFIED") == "Verified by Evidence"
    assert "investigation" in plain_next_action("received").lower()

    label_demo, var_demo = detect_data_origin("deterministic_test_mode")
    assert label_demo == "Demo / Sample Data" and var_demo == "amber"
    label_real, var_real = detect_data_origin("live_llm", title="Checkout latency spike")
    assert label_real == "Operational Data" and var_real == "green"

    now = datetime.now(timezone.utc)
    fresh_lbl, fresh_stale = format_sync_freshness(now, age_seconds=1.0)
    assert fresh_stale is False and "Just now" in fresh_lbl
    stale_lbl, is_stale = format_sync_freshness(now - timedelta(minutes=3), age_seconds=180.0)
    assert is_stale is True and "Stale" in stale_lbl

    ready, total, unavail = summarize_connector_health({"github_token_configured": False, "gcp_project_configured": False})
    assert total == 7 and ready == 5
    assert "GitHub API" in unavail and "Google Cloud Live" in unavail

    assert dedupe_counted_items(["gcp:cloud_logging", "gcp:cloud_logging", "api:orders", "gcp:cloud_logging", ""]) == [
        "gcp:cloud_logging (×3)",
        "api:orders",
    ]


def test_command_center_five_questions_and_live_sync(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        assert not at.exception
        blob = "\n".join(str(m.value) for m in at.markdown)
        for q in (
            "1. What happened?",
            "2. How serious is it?",
            "3. What has SentinelAI discovered?",
            "4. What information is still missing?",
            "5. What should happen next?",
        ):
            assert q in blob
        assert "Demo / Sample Data" in blob
        assert "Refresh Data" in [str(b.label) for b in at.button]
        assert client.get_sync_status()["last_sync_at"] is not None
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_investigation_graph_verification_and_approval_ux(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)

        # Investigation Workspace: Facts vs Hypotheses vs Missing Info
        at.sidebar.radio[0].set_value("Investigation Center")
        at.run()
        assert not at.exception
        inv_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Confirmed Facts" in inv_blob
        assert "Possible Causes (AI Hypotheses — Not Confirmed)" in inv_blob
        assert "Information Still Needed" in inv_blob

        # Evidence Graph: Simple View + Technical View tabs
        at.sidebar.radio[0].set_value("Evidence Graph")
        at.run()
        assert not at.exception
        eg_tabs = [str(t.label) for t in at.tabs]
        assert "Simple View" in eg_tabs and "Technical View" in eg_tabs
        eg_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "1. The Problem" in eg_blob
        assert "5. Affected Systems" in eg_blob

        # Evidence Verification: clear headings & separation
        at.sidebar.radio[0].set_value("Evidence Auditor")
        at.run()
        assert not at.exception
        ev_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Evidence Verification" in ev_blob
        assert "AI Estimated Confidence" in ev_blob
        assert "Independent Verification Outcome" in ev_blob
        assert "Verified Evidence" in ev_blob
        assert "Missing Evidence" in ev_blob
        assert "Contradictory Evidence" in ev_blob

        # Approval Center: Decision Brief & non-authorization boundary
        at.sidebar.radio[0].set_value("Human Approval Center")
        at.run()
        assert not at.exception
        ap_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Decision Brief — What You Are Reviewing" in ap_blob
        assert "What Approval Authorizes" in ap_blob
        assert "What Approval Does NOT Authorize" in ap_blob
        assert _TEST_TOKEN not in ap_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
