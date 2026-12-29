"""Stage 6 tests: Evaluation & Usage charts, Configuration humanization & Governance Gate CSS."""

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

_SECRET_TOKEN = "stage6-super-secret-token-777"
_SECRET_GEMINI = "AIzaSyStage6FakeKeyDoNotLeak"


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


def test_evaluation_and_usage_analytics_charts_and_honesty(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Evaluation & Usage")
        at.run()
        assert not at.exception

        blob = "\n".join(
            [str(m.value) for m in at.markdown]
            + [str(i.value) for i in at.info]
            + [str(c.value) for c in at.caption]
        )
        assert "Unavailable (None)" in blob
        assert "Deterministic Test Mode" in blob
        assert "Synthetic Benchmark Results" in blob
        assert "0 / 0" in blob  # FP / FN real values
        assert "Evaluation Performance Comparison" in blob
        assert "Scenario Outcome Distribution" in blob
        assert "Runtime & Tool-Call Analysis" in blob

        tab_labels = [str(t.label) for t in at.tabs]
        assert any(lbl.startswith("Level 1 Suite") for lbl in tab_labels)
        assert any(lbl.startswith("Unseen & Modified") for lbl in tab_labels)
        assert any(lbl.startswith("Security Checks") for lbl in tab_labels)
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_configuration_humanized_sections_and_zero_secret_leakage(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Configuration")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        # All 5 requested sections present
        for section_title in (
            "Runtime &amp; AI Provider",
            "Integration Availability",
            "Read-Only Safety Controls",
            "Upload &amp; Investigation Limits",
            "Application Information",
        ):
            assert section_title in md_blob or section_title.replace("&amp;", "&") in md_blob

        # Humanized labels & units (no raw byte/second integers or snake_case modes)
        assert "Deterministic Test Mode" in md_blob
        assert "Gemini Interactions API" in md_blob
        assert "MB" in md_blob
        assert "60s" in md_blob
        assert "YES · Configured" in md_blob
        assert "Omitted from UI for security" in md_blob

        # Strict secret omission
        assert _SECRET_TOKEN not in md_blob
        assert _SECRET_GEMINI not in md_blob
        assert str(tmp_path) not in md_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_governance_gate_uses_crimson_border_class(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    css = (Path(__file__).resolve().parent.parent / "sentinelai" / "ui" / "styles" / "styles.css").read_text(encoding="utf-8")
    assert ".sentinel-gate-card" in css
    assert "border-left: 4px solid #F87171" in css

    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Human Approval Center")
        at.run()
        assert not at.exception
        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "sentinel-gate-card" in md_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
