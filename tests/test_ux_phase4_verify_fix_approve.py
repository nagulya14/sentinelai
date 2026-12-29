"""Phase 4 UX Redesign tests: Fact-Check Results (5), Suggested Fix (6) & Human Approval (7)."""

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

_SECRET_TOKEN = "phase4-never-leak-token-888"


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


def test_step5_fact_check_results_reliability_and_navigation(tmp_path: Path) -> None:
    client = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Evidence Auditor")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Step 5 of 8" in md_blob
        assert 'class="sentinel-focus-panel"' in md_blob
        assert "Overall Verification Result" in md_blob
        assert "AI Estimated Confidence" in md_blob
        assert "NOT a guarantee of correctness" in md_blob
        assert "Independent Verification Outcome" in md_blob
        for label in (
            "Verified Evidence",
            "Rejected Evidence",
            "Missing Evidence",
            "Contradictory Evidence",
            "Findings That Remain Uncertain",
        ):
            assert label in md_blob
        assert "Technical Details (Claim-by-Claim Checks, Provenance & Timestamps)" in [
            str(e.label) for e in at.expander
        ]
        next(b for b in at.button if b.label == "Next: Review Suggested Fix →").click()
        at.run()
        assert not at.exception
        assert at.session_state["nav_section"] == "Remediation Recommendations"
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_step6_suggested_fix_answers_seven_questions_and_no_execution(tmp_path: Path) -> None:
    client = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Remediation Recommendations")
        at.run()
        assert not at.exception
        assert len(at.info) == 0

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Step 6 of 8" in md_blob
        assert 'class="sentinel-gov-strip"' in md_blob
        for q in (
            "1. What is being recommended?",
            "2. Why is it recommended?",
            "3. Which evidence supports it?",
            "4. Which systems could be affected?",
            "5. What are the possible risks?",
            "6. How can an engineer verify the result?",
            "7. Is there an available rollback or undo plan?",
        ):
            assert q in md_blob

        for btn in at.button:
            low = str(btn.label).lower()
            assert not any(w in low for w in ("execute", "deploy", "apply"))

        next(b for b in at.button if b.label == "Next: Go to Human Approval →").click()
        at.run()
        assert not at.exception
        assert at.session_state["nav_section"] == "Human Approval Center"
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_step7_human_approval_unified_brief_and_token_secrecy(tmp_path: Path) -> None:
    client = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Human Approval Center")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Step 7 of 8" in md_blob
        assert 'class="sentinel-focus-panel"' in md_blob
        assert "Decision Brief — What You Are Reviewing" in md_blob
        assert "What Approval Authorizes" in md_blob
        assert "What Approval Does NOT Authorize" in md_blob
        assert "Tamper-Proof Package Seal (SHA-256)" in md_blob
        assert "Human approval records a decision only. SentinelAI never executes remediation." in md_blob
        assert _SECRET_TOKEN not in md_blob
        assert "Executive Summary (Diagnosis, Risks & Rollback Highlights)" in [
            str(e.label) for e in at.expander
        ]
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
