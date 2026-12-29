"""Stage 4 tests: Investigation Workspace, Evidence Graph Inspector & Evidence Intelligence."""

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
from sentinelai.ui.components.timeline import summarize_event_text
from sentinelai.ui.pages.evidence_graph import build_evidence_graph_svg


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
        approval_auth_token=SecretStr("stage4-test-token"),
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


def test_timeline_summarizes_raw_json_snippets() -> None:
    msg, is_raw = summarize_event_text('{"sha": "abcdef123456", "branch": "refs/heads/main", "message": "rename column"}')
    assert is_raw is True
    assert "abcdef1234" in msg
    assert "rename column" in msg

    msg_sql, is_raw_sql = summarize_event_text('{"tables": [{"table": "orders", "columns": []}]}')
    assert is_raw_sql is True
    assert "orders" in msg_sql

    plain, is_raw_plain = summarize_event_text("2026-12-29T00:05:00Z ERROR timeout")
    assert is_raw_plain is False
    assert "timeout" in plain


def test_evidence_graph_svg_wraps_labels_and_focuses_selected_node() -> None:
    nodes = {
        "incident:INC-1": {"node_type": "incident", "label": "Very Long Orders ETL Schema Contract Drift Incident Title", "attributes": {}},
        "hypothesis:HYP-1": {"node_type": "hypothesis", "label": "Schema contract mismatch hypothesis", "attributes": {"status": "supported"}},
        "evidence:EVD-1": {"node_type": "evidence", "label": "orders_etl.log", "attributes": {}},
        "component:other": {"node_type": "component", "label": "unrelated-svc", "attributes": {}},
    }
    edges = [
        {"source_id": "evidence:EVD-1", "target_id": "hypothesis:HYP-1", "edge_type": "supports"},
    ]
    svg_default = build_evidence_graph_svg(nodes, edges)
    assert "<svg" in svg_default
    assert svg_default.count("<text ") >= 8  # wrapped multi-line text rendered

    svg_focused = build_evidence_graph_svg(nodes, edges, selected_node_id="evidence:EVD-1")
    assert 'stroke-width="2.8"' in svg_focused  # selected node highlighted
    assert 'opacity="0.3"' in svg_focused  # unrelated node dimmed


def test_investigation_workspace_stepper_domain_and_causal_chain(tmp_path: Path) -> None:
    client, _inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Investigation Center")
        at.run()
        assert not at.exception

        md_blob = "\n".join(str(m.value) for m in at.markdown)
        assert "sentinel-stepper" in md_blob
        assert "Schema &amp; Data Contract" in md_blob or "Schema & Data Contract" in md_blob
        assert "sentinel-causal-card" in md_blob
        assert "sentinel-hyp-track" in md_blob

        tab_labels = [str(t.label) for t in at.tabs]
        assert any(lbl.startswith("Timeline") for lbl in tab_labels)
        assert any(lbl.startswith("Gaps & Deps") for lbl in tab_labels)
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")


def test_evidence_graph_node_inspector_and_evidence_intelligence_comparison(tmp_path: Path) -> None:
    client, inc_id = _make_seeded_client(tmp_path)
    import sentinelai.ui.dashboard as dash_mod

    try:
        at = _run_app(client)
        at.sidebar.radio[0].set_value("Evidence Graph")
        at.run()
        assert not at.exception

        # Select an actual graph node in the Node Inspector selectbox
        insp_box = next(s for s in at.selectbox if s.label == "Highlight & Inspect Node")
        actual_nodes = [opt for opt in insp_box.options if opt != "(None)"]
        assert actual_nodes
        # AppTest sets selectbox value using the raw key from the bundle graph
        bundle = client.get_incident_bundle(inc_id)
        graph_node_keys = list((bundle["investigation"]["evidence_graph"]["nodes"]).keys())
        insp_box.set_value(graph_node_keys[0])
        at.run()
        assert not at.exception
        md_graph = "\n".join(str(m.value) for m in at.markdown)
        assert "sentinel-inspector-card" in md_graph
        assert "sentinel-stat-bar" in md_graph

        # Switch to Evidence Intelligence
        at.sidebar.radio[0].set_value("Evidence Auditor")
        at.run()
        assert not at.exception
        md_intel = "\n".join(str(m.value) for m in at.markdown)
        info_intel = "\n".join(str(i.value) for i in at.info)
        assert "sentinel-compare-grid" in md_intel
        assert "sentinel-seg-bar" in md_intel
        assert "sentinel-stat-bar" in md_intel
        assert "not a statistically calibrated probability" in (md_intel + info_intel).lower()
    finally:
        if hasattr(dash_mod, "_TEST_CLIENT"):
            delattr(dash_mod, "_TEST_CLIENT")
