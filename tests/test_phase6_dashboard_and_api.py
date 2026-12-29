"""Phase 6 tests: Overview/investigation APIs, SentinelApiClient, UI isolation & AppTest."""

from __future__ import annotations

import ast
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest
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
from sentinelai.ui import ApiClientError, SentinelApiClient


def _make_app_and_client(tmp_path: Path) -> tuple[Any, SentinelApiClient, Path]:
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
        approval_auth_token=SecretStr("phase6-reviewer-token"),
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

    api_client = SentinelApiClient(
        base_url="http://testserver",
        transport=httpx.MockTransport(_bridge),
    )
    return app, api_client, src


def test_dashboard_does_not_import_backend_internals() -> None:
    ui_dir = Path(__file__).resolve().parent.parent / "sentinelai" / "ui"
    forbidden = ("storage", "orchestrator", "approval", "connectors", "agents", "llm")
    for py_file in ui_dir.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for mod in forbidden:
                    assert not node.module.startswith(f"sentinelai.{mod}"), (
                        f"{py_file.name} must not import sentinelai.{mod}"
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    for mod in forbidden:
                        assert not alias.name.startswith(f"sentinelai.{mod}"), (
                            f"{py_file.name} must not import sentinelai.{mod}"
                        )


def test_overview_bundle_and_api_client_roundtrip(tmp_path: Path) -> None:
    _app, client, _src = _make_app_and_client(tmp_path)

    # Empty overview
    ov_empty = client.get_overview()
    assert ov_empty["total_incidents"] == 0
    assert ov_empty["pending_approvals"] == 0
    assert ov_empty["audit_chain_valid"] is True
    assert ov_empty["advisory_only"] is True

    # Unknown incident -> clean ApiClientError(404)
    with pytest.raises(ApiClientError) as exc_404:
        client.get_incident_bundle("INC-DOES-NOT-EXIST")
    assert exc_404.value.status_code == 404

    # Submit genuine incident & run Level 2
    inc_gen = client.submit_manual(
        {
            "title": "Schema mismatch outage",
            "description": "Missing column order_total in ETL job",
            "affected_service_hints": ["orders-etl"],
        }
    )["signal"]
    inv_gen = client.run_investigation(inc_gen["incident_id"])
    assert inv_gen["final_status"] == "awaiting_approval"

    # Submit false alarm & run Level 2
    inc_fp = client.submit_webhook(
        {
            "title": "Scheduled synthetic drill alert",
            "description": "No user impact drill during scheduled maintenance.",
        }
    )["signal"]
    inv_fp = client.run_investigation(inc_fp["incident_id"])
    assert inv_fp["final_status"] == "false_positive"

    # Upload log file
    inc_up = client.submit_file_upload(
        "sample.log",
        b"2026-12-29T00:08:00Z ERROR timeout connecting to api",
    )["signal"]
    assert inc_up["input_channel"] == "file_upload"

    # Check populated overview
    ov = client.get_overview()
    assert ov["total_incidents"] == 3
    assert ov["genuine_incidents"] == 1
    assert ov["false_alarms"] == 1
    assert ov["pending_approvals"] == 1
    assert len(ov["pending_approval_items"]) == 1
    assert ov["audit_chain_valid"] is True

    # Full bundle check
    bundle = client.get_incident_bundle(inc_gen["incident_id"])
    assert bundle["incident"]["incident_id"] == inc_gen["incident_id"]
    assert bundle["investigation"]["approval_package"] is not None
    assert bundle["investigation"]["audit_report"] is not None
    assert bundle["investigation"]["remediation"] is not None
    assert len(bundle["audit_events"]) >= 5

    # Report, package, trace & approvals via client
    md = client.get_approval_report(inc_gen["incident_id"])
    assert "ADVISORY-ONLY" in md
    pkg = client.get_approval_package(inc_gen["incident_id"])
    assert pkg["advisory_only"] is True
    trace = client.get_reasoning_trace(inc_gen["incident_id"])
    assert trace["count"] >= 3

    # Wrong token -> 401
    with pytest.raises(ApiClientError) as exc_401:
        client.submit_approval(
            inc_gen["incident_id"],
            decision="APPROVE",
            reviewer_id="alice",
            reviewer_role="human_engineer",
            comment="",
            approval_token="wrong",
        )
    assert exc_401.value.status_code == 401

    # Valid approval -> pending_approvals drops to 0
    dec = client.submit_approval(
        inc_gen["incident_id"],
        decision="APPROVE",
        reviewer_id="alice",
        reviewer_role="human_engineer",
        comment="Reviewed evidence and rollback plan.",
        approval_token="phase6-reviewer-token",
    )
    assert dec["execution_authorized"] is False
    ov_after = client.get_overview()
    assert ov_after["pending_approvals"] == 0
    assert ov_after["audit_chain_valid"] is True


def test_streamlit_dashboard_renders_all_7_views_without_exception(tmp_path: Path) -> None:
    _app, client, _src = _make_app_and_client(tmp_path)
    sig = client.submit_manual(
        {
            "title": "Orders ETL schema mismatch",
            "description": "Missing column order_total in ETL job",
            "affected_service_hints": ["orders-etl"],
        }
    )["signal"]
    client.run_investigation(sig["incident_id"])

    def _run_app() -> None:
        from sentinelai.ui.dashboard import render_dashboard
        import sentinelai.ui.dashboard as dash_mod

        render_dashboard(api_client=dash_mod._TEST_CLIENT)  # type: ignore[attr-defined]

    import sentinelai.ui.dashboard as dash_mod
    dash_mod._TEST_CLIENT = client  # type: ignore[attr-defined]
    try:
        at = AppTest.from_function(_run_app, default_timeout=15)
        at.run()
        assert not at.exception

        nav_radio = at.sidebar.radio[0]
        for section in [
            "Overview",
            "Incident Intake",
            "Investigation Center",
            "Evidence Auditor",
            "Remediation Recommendations",
            "Human Approval Center",
            "History & Audit Trail",
        ]:
            nav_radio.set_value(section)
            at.run()
            assert not at.exception, f"Exception rendering section '{section}': {at.exception}"
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
