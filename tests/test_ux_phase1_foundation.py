"""Phase 1 UX Foundation tests: 8-step journey, glossary, headers, SRE Mode & route integrity."""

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
from sentinelai.ui.components import (
    JOURNEY_STEPS,
    NAV_LABELS,
    NAV_SECTIONS,
    PLAIN_GLOSSARY,
)

_SECRET_TOKEN = "phase1-ux-never-expose-token-555"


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


def test_glossary_and_8_step_journey_definitions() -> None:
    terms = {term for term, _def in PLAIN_GLOSSARY}
    for required in (
        "Incident",
        "Severity (Critical / High / Medium / Low)",
        "Hypothesis (Possible Cause)",
        "Evidence (Clues)",
        "Clue Map (Evidence Graph)",
        "Suggested Fix (Remediation)",
        "Human Approval",
        "REST Polling vs. Live Streaming",
    ):
        assert required in terms
    assert len(JOURNEY_STEPS) == 8
    assert len(NAV_SECTIONS) == 10
    for step_num, _short, route in JOURNEY_STEPS:
        assert route in NAV_SECTIONS
        assert NAV_LABELS[route].startswith(f"{step_num}.")


def test_home_journey_glossary_technical_drawer_and_sre_mode(tmp_path: Path) -> None:
    client = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "sentinel-journey-rail" in md_blob
        assert "Step 1 of 8" in md_blob
        assert "Home &amp; Status" in md_blob or "Home & Status" in md_blob
        assert "REST poll" in md_blob
        assert "sentinel-sidebar-compact-footer" in md_blob
        # Repetitive full-width yellow strip removed from Home & Status
        assert 'class="sentinel-gov-strip"' not in md_blob
        assert _SECRET_TOKEN not in md_blob

        exp_labels = [str(e.label) for e in at.expander]
        assert "Need help with terms? (Plain-English Glossary)" in exp_labels
        assert "Technical Details (Incident ID, Sources & Audit Log)" in exp_labels

        # Toggle SRE Mode inside sidebar Connection Settings & confirm clean rerun
        sre_box = next(c for c in at.sidebar.checkbox if "SRE Mode" in str(c.label))
        assert sre_box.value is False
        sre_box.set_value(True)
        at.run()
        assert not at.exception
        assert at.session_state["sre_mode_enabled"] is True
        # Ensure REST polling vs streaming note exists in sidebar
        cap_blob = "\n".join(str(c.value) for c in at.sidebar.caption)
        assert "REST polling" in cap_blob
        assert "not live push streaming" in cap_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_all_10_routes_render_with_phase1_headers_and_no_secret_leak(tmp_path: Path) -> None:
    client = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        for section in NAV_SECTIONS:
            at.sidebar.radio[0].set_value(section)
            at.run()
            assert not at.exception, f"Route '{section}' threw exception: {at.exception}"
            md_blob = "\n".join(str(m.value) for m in at.markdown)
            assert _SECRET_TOKEN not in md_blob
            # Governance strip should only appear on Remediation Review (Step 6)
            if section == "Remediation Recommendations":
                assert 'class="sentinel-gov-strip"' in md_blob
            else:
                assert 'class="sentinel-gov-strip"' not in md_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
