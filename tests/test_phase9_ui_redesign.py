"""Phase 9 UI/UX Redesign tests: all 10 views, components, security, SVG graph & error states."""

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
from sentinelai.ui import SentinelApiClient
from sentinelai.ui.components.sidebar import NAV_LABELS, NAV_SECTIONS
from sentinelai.ui.pages.evidence_graph import build_evidence_graph_svg

_TEST_APPROVAL_TOKEN = "phase9-super-secret-token-xyz"


def _make_client(tmp_path: Path) -> SentinelApiClient:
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
        approval_auth_token=SecretStr(_TEST_APPROVAL_TOKEN),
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

    return SentinelApiClient(base_url="http://testserver", transport=httpx.MockTransport(_bridge))


def _make_offline_client() -> SentinelApiClient:
    def _fail(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused")

    return SentinelApiClient(base_url="http://127.0.0.1:9999", transport=httpx.MockTransport(_fail))


def _run_with_client(client: SentinelApiClient) -> AppTest:
    import sentinelai.ui.dashboard as dash_mod

    def _entry() -> None:
        from sentinelai.ui.dashboard import render_dashboard
        import sentinelai.ui.dashboard as dm

        render_dashboard(api_client=dm._TEST_CLIENT)  # type: ignore[attr-defined]

    dash_mod._TEST_CLIENT = client  # type: ignore[attr-defined]
    at = AppTest.from_function(_entry, default_timeout=20)
    at.run()
    return at


def test_theme_config_and_stylesheet_exist() -> None:
    root = Path(__file__).resolve().parent.parent
    config_toml = root / ".streamlit" / "config.toml"
    styles_css = root / "sentinelai" / "ui" / "styles" / "styles.css"
    assert config_toml.is_file()
    assert styles_css.is_file()
    cfg_text = config_toml.read_text(encoding="utf-8")
    assert "#0B1120" in cfg_text
    assert "#101827" in cfg_text
    assert "#34D399" in cfg_text
    css_text = styles_css.read_text(encoding="utf-8")
    for token in ("#0B1120", "#101827", "#151F30", "#1B293B", "#29364B", "#F8FAFC", "#94A3B8", "#34D399", "#60A5FA", "#FBBF24", "#F87171"):
        assert token in css_text
    assert "WORKSPACE" in css_text
    assert "GOVERNANCE" in css_text
    assert "INSIGHTS" in css_text
    assert "SYSTEM" in css_text


def test_ui_directory_strict_ast_isolation() -> None:
    ui_dir = Path(__file__).resolve().parent.parent / "sentinelai" / "ui"
    forbidden = ("storage", "orchestrator", "approval", "connectors", "agents", "llm")
    py_files = list(ui_dir.rglob("*.py"))
    assert len(py_files) >= 20
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for mod in forbidden:
                    assert not node.module.startswith(f"sentinelai.{mod}"), (
                        f"{py_file} must not import sentinelai.{mod}"
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    for mod in forbidden:
                        assert not alias.name.startswith(f"sentinelai.{mod}"), (
                            f"{py_file} must not import sentinelai.{mod}"
                        )


def test_all_10_views_render_empty_database(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_with_client(client)
        assert not at.exception
        assert len(NAV_SECTIONS) == 10
        assert len(at.sidebar.radio) == 1
        nav = at.sidebar.radio[0]
        assert list(nav.options) == [NAV_LABELS[k] for k in NAV_SECTIONS]
        for section in NAV_SECTIONS:
            at.sidebar.radio[0].set_value(section)
            at.run()
            assert not at.exception, f"Empty state exception on '{section}': {at.exception}"
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_all_10_views_render_populated_and_never_leak_token(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    sig = client.submit_manual(
        {
            "title": "Orders ETL schema drift",
            "description": "Missing column order_total in ETL job",
            "affected_service_hints": ["orders-etl", "warehouse-db"],
        }
    )["signal"]
    client.run_investigation(sig["incident_id"])
    pkg = client.get_approval_package(sig["incident_id"])
    pkg_hash = pkg["package_sha256"]

    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_with_client(client)
        assert not at.exception
        for section in NAV_SECTIONS:
            at.sidebar.radio[0].set_value(section)
            at.run()
            assert not at.exception, f"Populated state exception on '{section}': {at.exception}"
            # Verify approval token never appears in any rendered markdown/info/caption/text
            rendered_blob = "\n".join(
                [str(m.value) for m in at.markdown]
                + [str(t.value) for t in at.text]
                + [str(c.value) for c in at.caption]
                + [str(i.value) for i in at.info]
            )
            assert _TEST_APPROVAL_TOKEN not in rendered_blob, f"Token leaked on '{section}'"
            if section == "Human Approval Center":
                assert pkg_hash in rendered_blob
                assert "Human approval records a decision only. SentinelAI never executes remediation." in rendered_blob
            if section == "Evaluation & Usage":
                assert "Unavailable (None)" in rendered_blob
            if section == "Evidence Auditor":
                assert "not a statistically calibrated probability" in rendered_blob.lower()
            if section == "Remediation Recommendations":
                # Zero execution buttons allowed on Remediation Review page
                btn_labels = [str(b.label).lower() for b in at.button]
                assert not any("execute" in lbl or "deploy" in lbl or "apply" in lbl for lbl in btn_labels)
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_offline_api_renders_clean_error_state() -> None:
    client = _make_offline_client()
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_with_client(client)
        assert not at.exception
        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "Backend API Unreachable" in md_blob
        assert "OFFLINE" in md_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_approval_center_auth_and_token_non_persistence(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    sig = client.submit_manual(
        {
            "title": "Schema contract error",
            "description": "Missing column order_total in ETL job",
            "affected_service_hints": ["orders-etl"],
        }
    )["signal"]
    inc_id = sig["incident_id"]
    client.run_investigation(inc_id)
    pkg = client.get_approval_package(inc_id)

    # Confirm client passes expected_package_sha256 cleanly and rejects wrong hash
    with pytest.raises(Exception):
        client.submit_approval(
            inc_id,
            decision="APPROVE",
            reviewer_id="alice",
            reviewer_role="human_engineer",
            comment="mismatch test",
            approval_token=_TEST_APPROVAL_TOKEN,
            expected_package_sha256="0" * 64,
        )

    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_with_client(client)
        at.sidebar.radio[0].set_value("Human Approval Center")
        at.run()
        assert not at.exception

        # Populate form widgets and submit with valid token + confirmation
        at.text_input[0].set_value("sre-alice")
        at.text_input[2].set_value(_TEST_APPROVAL_TOKEN)
        at.checkbox[0].set_value(True)
        at.button[1].click()
        at.run()
        assert not at.exception

        # Confirm approval was persisted via API with execution_authorized=False
        approvals = client.list_approvals(inc_id)["approvals"]
        assert len(approvals) == 1
        assert approvals[0]["decision"] == "approved"
        assert approvals[0]["reviewer_id"] == "sre-alice"

        # Verify token is NOT persisted in any session_state key/value
        for k, v in at.session_state.to_dict().items():
            assert _TEST_APPROVAL_TOKEN not in str(k)
            assert _TEST_APPROVAL_TOKEN not in str(v)

        # Verify package hash & non-execution notice remained intact
        assert len(pkg["package_sha256"]) == 64
        success_blob = "\n".join(str(s.value) for s in at.success)
        assert "execution_authorized=False" in success_blob
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_evidence_graph_svg_renders_and_escapes_html() -> None:
    nodes = {
        "incident:INC-1": {"node_type": "incident", "label": "<script>alert(1)</script> outage", "attributes": {}},
        "hypothesis:HYP-1": {"node_type": "hypothesis", "label": "Schema drift", "attributes": {"status": "supported"}},
        "evidence:EVD-1": {"node_type": "evidence", "label": "etl.log", "attributes": {}},
        "unavailable:gcp": {"node_type": "unavailable_source", "label": "gcp:logging", "attributes": {}},
        "component:etl": {"node_type": "component", "label": "orders-etl", "attributes": {}},
    }
    edges = [
        {"source_id": "evidence:EVD-1", "target_id": "hypothesis:HYP-1", "edge_type": "supports"},
        {"source_id": "incident:INC-1", "target_id": "unavailable:gcp", "edge_type": "missing_source"},
        {"source_id": "incident:INC-1", "target_id": "component:etl", "edge_type": "affects"},
    ]
    svg = build_evidence_graph_svg(nodes, edges)
    assert "<svg" in svg
    assert "<script>" not in svg
    assert "&lt;script&gt;" in svg
    assert "#34D399" in svg
    assert "#FBBF24" in svg


def test_uninvestigated_and_inconclusive_views(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    inc = client.submit_manual(
        {
            "title": "Novel ambiguous blip",
            "description": "Strange signal with no clear matching sources.",
        }
    )["signal"]
    assert inc["incident_id"]

    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_with_client(client)
        for section in [
            "Investigation Center",
            "Evidence Graph",
            "Evidence Auditor",
            "Remediation Recommendations",
            "Human Approval Center",
        ]:
            at.sidebar.radio[0].set_value(section)
            at.run()
            assert not at.exception, f"Uninvestigated incident crashed '{section}'"
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
