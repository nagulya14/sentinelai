"""Stage 5 tests: Remediation Review, Approval Center & Investigation History."""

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

_SECRET_TOKEN = "stage5-never-expose-token-999"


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


def test_remediation_review_clean_numbered_cards_and_no_duplicates(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Remediation Recommendations")
        at.run()
        assert not at.exception

        # Single compact governance strip (no duplicate st.info notice)
        assert len(at.info) == 0

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert '<div class="sentinel-card">' not in [str(m.value).strip() for m in at.markdown]
        assert "advisory_only=True" not in md_blob
        assert "sentinel-step-num" in md_blob
        assert "sentinel-pill-green" in md_blob
        # Zero execution buttons
        for btn in at.button:
            low = str(btn.label).lower()
            assert not any(w in low for w in ("execute", "deploy", "apply"))
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_approval_center_decision_first_integrity_and_collapsed_json(tmp_path: Path) -> None:
    client, inc_id = _make_seeded_client(tmp_path)
    pkg_hash = client.get_approval_package(inc_id)["package_sha256"]
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Human Approval Center")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "sentinel-integrity-box" in md_blob
        assert "sentinel-decision-guide" in md_blob
        assert pkg_hash in md_blob
        assert "Human approval records a decision only. SentinelAI never executes remediation." in md_blob
        assert _SECRET_TOKEN not in md_blob

        # Raw JSON expander is collapsed by default
        exp_labels = [str(e.label) for e in at.expander]
        assert "Inspect Raw Structured JSON Package" in exp_labels
        assert any(lbl.startswith("Executive Summary") for lbl in exp_labels)

        # Submitting with wrong token displays error and never leaks token
        at.text_input[0].set_value("sre-alice")
        at.text_input[2].set_value("bad-token-attempt")
        at.checkbox[0].set_value(True)
        at.button[1].click()
        at.run()
        assert not at.exception
        err_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Approval Submission Rejected" in err_blob
        assert "bad-token-attempt" not in err_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_investigation_history_cards_audit_timeline_and_artifacts(tmp_path: Path) -> None:
    client, inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("History & Audit Trail")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert inc_id in md_blob
        assert "sentinel-audit-row" in md_blob
        assert "sentinel-artifact-head" in md_blob
        assert "Approval Package" in md_blob
        assert "Approval Report" in md_blob
        assert "Reasoning Trace" in md_blob
        assert _SECRET_TOKEN not in md_blob

        tab_labels = [str(t.label) for t in at.tabs]
        assert any(lbl.startswith("Audit Timeline") for lbl in tab_labels)
        assert any(lbl.startswith("Decisions") for lbl in tab_labels)
        assert "Downloadable Artifacts" in tab_labels
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
