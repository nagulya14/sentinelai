"""Evidence Graph page — Stage 4 readable wrapped SVG + Interactive Node Inspector."""

from __future__ import annotations

import html
import textwrap
from typing import Any, Optional

import pandas as pd
import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components import (
    clean_source_references,
    dedupe_counted_items,
    format_timestamp,
    humanize_domain,
    humanize_status,
    plain_source_name,
    render_empty_state,
    render_error_state,
    render_page_header,
    render_section_title,
    render_technical_details,
    status_badge_html,
)

_NODE_STYLE: dict[str, tuple[str, str, str]] = {
    "incident": ("#1B293B", "#60A5FA", "#F8FAFC"),
    "hypothesis": ("#151F30", "#34D399", "#F8FAFC"),
    "evidence": ("#151F30", "#34D399", "#E2E8F0"),
    "unavailable_source": ("#261E0F", "#FBBF24", "#FDE68A"),
    "component": ("#151F30", "#60A5FA", "#F8FAFC"),
    "dependency": ("#1B1F3A", "#A78BFA", "#E2E8F0"),
}

_EDGE_STYLE: dict[str, tuple[str, str]] = {
    "supports": ("#34D399", ""),
    "contradicts": ("#F87171", ""),
    "depends_on": ("#60A5FA", ""),
    "affects": ("#60A5FA", "4,3"),
    "missing_source": ("#FBBF24", "6,4"),
    "has_evidence": ("#475569", ""),
    "observed_in": ("#475569", "3,3"),
}


def _wrap_label(text: str, width: int = 28, max_lines: int = 2) -> list[str]:
    clean = str(text or "").replace("\n", " ").replace("SYNTHETIC DEMO — ", "").strip()
    if not clean:
        return ["(unnamed)"]
    lines = textwrap.wrap(clean, width=width, break_long_words=True)
    if len(lines) <= max_lines:
        return lines
    clipped = lines[:max_lines]
    if len(clipped[-1]) >= width:
        clipped[-1] = clipped[-1][: width - 1].rstrip() + "…"
    else:
        clipped[-1] = clipped[-1].rstrip() + "…"
    return clipped


def build_evidence_graph_svg(
    nodes: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    selected_node_id: Optional[str] = None,
) -> str:
    """Render a responsive layered dark SVG graph with two-line wrapped labels & selection focus."""
    if not nodes:
        return ""

    columns: list[tuple[str, list[tuple[str, dict[str, Any]]]]] = [
        ("INCIDENT", []),
        ("HYPOTHESES", []),
        ("EVIDENCE & GAPS", []),
        ("COMPONENTS & DEPS", []),
    ]
    for nid, node in nodes.items():
        ntype = str(node.get("node_type", "")).lower()
        if ntype == "incident":
            columns[0][1].append((nid, node))
        elif ntype == "hypothesis":
            columns[1][1].append((nid, node))
        elif ntype in {"evidence", "unavailable_source"}:
            columns[2][1].append((nid, node))
        else:
            columns[3][1].append((nid, node))

    node_w = 236
    node_h = 64
    gap_y = 20
    col_x = [24, 304, 584, 864]
    header_y = 28
    top_y = 54

    max_rows = max((len(items) for _title, items in columns), default=1)
    svg_w = 1124
    svg_h = max(340, top_y + max_rows * (node_h + gap_y) + 34)

    positions: dict[str, tuple[float, float]] = {}
    for ci, (_title, items) in enumerate(columns):
        total_h = len(items) * node_h + max(0, len(items) - 1) * gap_y
        start_y = top_y + max(0, (svg_h - top_y - 24 - total_h) / 2.0)
        for ri, (nid, _node) in enumerate(items):
            positions[nid] = (col_x[ci], start_y + ri * (node_h + gap_y))

    connected_nodes: set[str] = set()
    if selected_node_id and selected_node_id in nodes:
        connected_nodes.add(selected_node_id)
        for e in edges:
            src = str(e.get("source_id", ""))
            dst = str(e.get("target_id", ""))
            if src == selected_node_id:
                connected_nodes.add(dst)
            elif dst == selected_node_id:
                connected_nodes.add(src)

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {svg_h}" '
        f'width="100%" style="height:auto; display:block; background:#0B1221; border-radius:6px;">',
        "<defs>",
        '<marker id="arrow-green" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">'
        '<polygon points="0 0, 7 3.5, 0 7" fill="#34D399"/></marker>',
        '<marker id="arrow-red" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">'
        '<polygon points="0 0, 7 3.5, 0 7" fill="#F87171"/></marker>',
        '<marker id="arrow-blue" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">'
        '<polygon points="0 0, 7 3.5, 0 7" fill="#60A5FA"/></marker>',
        '<marker id="arrow-amber" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">'
        '<polygon points="0 0, 7 3.5, 0 7" fill="#FBBF24"/></marker>',
        '<marker id="arrow-slate" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">'
        '<polygon points="0 0, 7 3.5, 0 7" fill="#64748B"/></marker>',
        "</defs>",
    ]

    for ci, (col_title, _items) in enumerate(columns):
        cx = col_x[ci] + node_w / 2
        parts.append(
            f'<text x="{cx:.1f}" y="{header_y}" text-anchor="middle" '
            f'fill="#64748B" font-size="10.5" font-weight="700" letter-spacing="1.2" '
            f'font-family="Inter, Segoe UI, sans-serif">{html.escape(col_title)}</text>'
        )

    marker_map = {
        "#34D399": "arrow-green",
        "#F87171": "arrow-red",
        "#60A5FA": "arrow-blue",
        "#FBBF24": "arrow-amber",
    }
    for edge in edges:
        src = str(edge.get("source_id", ""))
        dst = str(edge.get("target_id", ""))
        if src not in positions or dst not in positions:
            continue
        sx, sy = positions[src]
        dx, dy = positions[dst]
        etype = str(edge.get("edge_type", "")).lower()
        color, dash = _EDGE_STYLE.get(etype, ("#64748B", ""))
        marker = marker_map.get(color, "arrow-slate")

        is_focused = bool(selected_node_id) and (src == selected_node_id or dst == selected_node_id)
        opacity = "0.95" if (not selected_node_id or is_focused) else "0.18"
        stroke_w = "2.2" if is_focused else "1.5"

        if sx < dx:
            x1, y1 = sx + node_w, sy + node_h / 2
            x2, y2 = dx, dy + node_h / 2
        elif sx > dx:
            x1, y1 = sx, sy + node_h / 2
            x2, y2 = dx + node_w, dy + node_h / 2
        else:
            x1, y1 = sx + node_w, sy + node_h / 2
            x2, y2 = dx + node_w, dy + node_h / 2

        mx = (x1 + x2) / 2
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        parts.append(
            f'<path d="M {x1:.1f} {y1:.1f} C {mx:.1f} {y1:.1f}, {mx:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}" '
            f'fill="none" stroke="{color}" stroke-width="{stroke_w}" stroke-opacity="{opacity}"{dash_attr} '
            f'marker-end="url(#{marker})">'
            f"<title>{html.escape(humanize_status(etype))}: {html.escape(src)} → {html.escape(dst)}</title></path>"
        )

    for nid, node in nodes.items():
        x, y = positions[nid]
        ntype = str(node.get("node_type", "component")).lower()
        fill, stroke, text_color = _NODE_STYLE.get(ntype, ("#151F30", "#64748B", "#F8FAFC"))
        attrs = node.get("attributes") or {}
        if ntype == "hypothesis":
            hs = str(attrs.get("status", "")).lower()
            if hs == "contradicted":
                stroke = "#F87171"
            elif hs == "weakly_supported":
                stroke = "#FBBF24"
            elif hs == "open":
                stroke = "#64748B"

        is_selected = selected_node_id == nid
        is_dimmed = bool(selected_node_id) and nid not in connected_nodes
        g_opacity = "0.3" if is_dimmed else "1"
        stroke_w = "2.8" if is_selected else "1.5"
        dash_attr = ' stroke-dasharray="5,3"' if ntype == "unavailable_source" else ""
        short_type = ntype.replace("_", " ").upper()
        lines = _wrap_label(str(node.get("label", nid)), width=29, max_lines=2)

        text_svg = ""
        if len(lines) == 1:
            text_svg = (
                f'<text x="{x + 12:.1f}" y="{y + 40:.1f}" fill="{text_color}" font-size="11.5" '
                f'font-weight="500" font-family="Inter, Segoe UI, sans-serif">{html.escape(lines[0])}</text>'
            )
        else:
            text_svg = (
                f'<text x="{x + 12:.1f}" y="{y + 34:.1f}" fill="{text_color}" font-size="11" '
                f'font-weight="500" font-family="Inter, Segoe UI, sans-serif">{html.escape(lines[0])}</text>'
                f'<text x="{x + 12:.1f}" y="{y + 49:.1f}" fill="{text_color}" font-size="11" '
                f'font-weight="500" font-family="Inter, Segoe UI, sans-serif">{html.escape(lines[1])}</text>'
            )

        parts.append(
            f'<g opacity="{g_opacity}"><title>{html.escape(nid)} — {html.escape(str(node.get("label", "")))}</title>'
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{node_w}" height="{node_h}" rx="8" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{stroke_w}"{dash_attr}/>'
            f'<text x="{x + 12:.1f}" y="{y + 17:.1f}" fill="{stroke}" font-size="9" '
            f'font-weight="700" letter-spacing="0.6" font-family="Inter, Segoe UI, sans-serif">'
            f"{html.escape(short_type)}</text>"
            f"{text_svg}</g>"
        )

    parts.append("</svg>")
    return "".join(parts)


def _format_attr_value(key: str, val: Any) -> str:
    if val is None or val == "":
        return "—"
    if "at" in key.lower() or "timestamp" in key.lower():
        return format_timestamp(val)
    if key == "failure_domain":
        return humanize_domain(val)
    if key in {"status", "input_channel", "source"}:
        return humanize_status(val)
    return str(val)


def _go_to(section: str, incident_id: Optional[str] = None) -> None:
    if incident_id:
        st.session_state["active_incident_id"] = incident_id
    st.session_state["_pending_nav_section"] = section
    st.rerun()


def render_evidence_graph(
    client: SentinelApiClient,
    active_incident_id: Optional[str],
) -> None:
    """Render Clue Map with calm flat Simple View & full Technical View SVG + Inspector."""
    render_page_header(
        "Clue Map",
        "A visual map showing how the problem, possible causes, clues, affected systems, and missing sources connect.",
        step_number=4,
        why_it_matters="Start with Simple View for a plain summary, or switch to Technical View for the interactive graph.",
        show_glossary=True,
    )

    if not active_incident_id:
        render_empty_state(
            "No Incident Selected",
            "Select an incident in the sidebar to inspect its evidence and dependency graph.",
            icon="layers",
        )
        return

    try:
        bundle = client.get_incident_bundle(active_incident_id)
    except ApiClientError as exc:
        render_error_state(f"Failed to Load Evidence Graph for {active_incident_id}", exc.detail)
        return

    inv = bundle.get("investigation") or {}
    graph = inv.get("evidence_graph") or {}
    nodes: dict[str, dict[str, Any]] = graph.get("nodes") or {}
    edges: list[dict[str, Any]] = graph.get("edges") or []
    evidence_items: list[dict[str, Any]] = bundle.get("evidence_items") or []
    ev_by_id = {str(e.get("evidence_id", "")): e for e in evidence_items}

    if not nodes and not edges:
        render_empty_state(
            "No Evidence Graph Available",
            "Run an investigation for this incident to populate the evidence traceability graph.",
            icon="layers",
        )
        return

    support_cnt = sum(1 for e in edges if e.get("edge_type") == "supports")
    contra_cnt = sum(1 for e in edges if e.get("edge_type") == "contradicts")
    missing_cnt = sum(1 for n in nodes.values() if n.get("node_type") == "unavailable_source")

    # Balanced 5-stat summary bar (plain-English labels, zero orphan slots)
    st.markdown(
        f'<div class="sentinel-stat-bar">'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-blue"><div class="sentinel-stat-cell-label">Items</div><div class="sentinel-stat-cell-val">{len(nodes)}</div></div>'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-neutral"><div class="sentinel-stat-cell-label">Connections</div><div class="sentinel-stat-cell-val">{len(edges)}</div></div>'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-green"><div class="sentinel-stat-cell-label">Supporting Clues</div><div class="sentinel-stat-cell-val">{support_cnt}</div></div>'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-{"red" if contra_cnt else "neutral"}"><div class="sentinel-stat-cell-label">Contradicting</div><div class="sentinel-stat-cell-val">{contra_cnt}</div></div>'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-{"amber" if missing_cnt else "green"}"><div class="sentinel-stat-cell-label">Info Still Needed</div><div class="sentinel-stat-cell-val">{missing_cnt}</div></div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    tab_simple, tab_tech = st.tabs(["Simple View", "Technical View"])

    with tab_simple:
        st.caption(
            "Plain-English summary built from real investigation data — showing the problem, "
            "possible causes, supporting or contradicting clues, missing information, and affected systems."
        )
        inc_nodes = [(nid, n) for nid, n in nodes.items() if str(n.get("node_type", "")).lower() == "incident"]
        hyp_nodes = [(nid, n) for nid, n in nodes.items() if str(n.get("node_type", "")).lower() == "hypothesis"]
        ev_nodes = [(nid, n) for nid, n in nodes.items() if str(n.get("node_type", "")).lower() == "evidence"]
        miss_nodes = [(nid, n) for nid, n in nodes.items() if str(n.get("node_type", "")).lower() == "unavailable_source"]
        comp_nodes = [(nid, n) for nid, n in nodes.items() if str(n.get("node_type", "")).lower() in {"component", "dependency"}]

        def _render_simple_lines(items: list[tuple[str, dict[str, Any]]], empty_msg: str, extra_fn: Any = None) -> str:
            if not items:
                return f'<div class="sentinel-qa-sub">{html.escape(empty_msg)}</div>'
            raw_lines: list[str] = []
            for nid, n in items:
                lbl_raw = str(n.get("label", nid)).replace("SYNTHETIC DEMO — ", "")
                lbl = clean_source_references(lbl_raw)
                if str(n.get("node_type", "")).lower() == "unavailable_source" and lbl == lbl_raw:
                    lbl = plain_source_name(lbl_raw)
                extra = extra_fn(nid, n) if extra_fn else ""
                raw_lines.append(f"{lbl}{extra}")
            return "".join(
                f'<div class="sentinel-qa-a" style="font-size:0.89rem; margin-bottom:0.2rem;">• {html.escape(line)}</div>'
                for line in dedupe_counted_items(raw_lines)
            )

        def _hyp_extra(_nid: str, n: dict[str, Any]) -> str:
            hs = str((n.get("attributes") or {}).get("status", "open"))
            return f" — {humanize_status(hs)}"

        def _ev_extra(nid: str, _n: dict[str, Any]) -> str:
            sup_n = sum(1 for e in edges if str(e.get("source_id")) == nid and e.get("edge_type") == "supports")
            con_n = sum(1 for e in edges if str(e.get("source_id")) == nid and e.get("edge_type") == "contradicts")
            bits: list[str] = []
            if sup_n:
                bits.append(f"supports {sup_n} idea(s)")
            if con_n:
                bits.append(f"argues against {con_n} idea(s)")
            return (f" — {', '.join(bits)}") if bits else ""

        def _miss_extra(_nid: str, n: dict[str, Any]) -> str:
            impact = str((n.get("attributes") or {}).get("diagnostic_impact") or (n.get("attributes") or {}).get("reason") or "")
            return f" ({clean_source_references(impact)})" if impact else ""

        st.markdown(
            f'<div class="sentinel-focus-panel">'
            f'<div class="sentinel-focus-eyebrow">Plain-English Clue Map</div>'
            f'<div class="sentinel-focus-meta" style="margin-bottom:0.45rem;">Read top to bottom to see how real data connects to this problem. Switch to <strong>Technical View</strong> for the interactive diagram and IDs.</div>'
            f'<div class="sentinel-qa-list">'
            f'<div class="sentinel-qa-row">'
            f'<div class="sentinel-qa-q">1. The Problem</div>'
            f'<div>{_render_simple_lines(inc_nodes, "No incident node recorded.")}</div>'
            f'</div>'
            f'<div class="sentinel-qa-row">'
            f'<div class="sentinel-qa-q">2. Possible Causes (Unconfirmed)</div>'
            f'<div>{_render_simple_lines(hyp_nodes, "No possible causes generated.", _hyp_extra)}</div>'
            f'</div>'
            f'<div class="sentinel-qa-row">'
            f'<div class="sentinel-qa-q">3. Supporting &amp; Contradicting Evidence</div>'
            f'<div>{_render_simple_lines(ev_nodes, "No evidence clues retrieved yet.", _ev_extra)}</div>'
            f'</div>'
            f'<div class="sentinel-qa-row">'
            f'<div class="sentinel-qa-q">4. Information Still Needed</div>'
            f'<div>{_render_simple_lines(miss_nodes, "No missing data sources reported.", _miss_extra)}</div>'
            f'</div>'
            f'<div class="sentinel-qa-row">'
            f'<div class="sentinel-qa-q">5. Affected Systems &amp; Dependencies</div>'
            f'<div>{_render_simple_lines(comp_nodes, "No affected systems linked yet.")}</div>'
            f'</div>'
            f'</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

        if st.button("Next: Check Fact-Check Results →", key=f"eg_next_aud_{active_incident_id}", type="primary"):
            _go_to("Evidence Auditor", active_incident_id)

    with tab_tech:
        # Controls: Edge Filter + Node Inspector Selection
        c_filt, c_insp = st.columns([1.4, 1.0])
        with c_filt:
            all_edge_types = sorted({str(e.get("edge_type", "")) for e in edges if e.get("edge_type")})
            selected_edges = st.multiselect(
                "Visible relationship types",
                options=all_edge_types,
                default=all_edge_types,
                format_func=humanize_status,
                key=f"eg_edges_{active_incident_id}",
            )
        filtered_edges = [e for e in edges if str(e.get("edge_type", "")) in selected_edges]

        node_ids = list(nodes.keys())
        with c_insp:
            selected_choice = st.selectbox(
                "Highlight & Inspect Node",
                options=["(None)"] + node_ids,
                format_func=lambda nid: "All nodes (none focused)"
                if nid == "(None)"
                else f"[{str(nodes[nid].get('node_type', '')).replace('_', ' ').upper()}] {str(nodes[nid].get('label', nid))[:44]}",
                key=f"eg_inspect_{active_incident_id}",
            )
            st.caption("Pick any item to dim unrelated lines and inspect its details below.")
        selected_node_id = None if selected_choice == "(None)" else str(selected_choice)

        render_section_title("Relationship Graph")
        st.caption(
            "How to read this diagram: read left to right from the reported problem → possible causes → "
            "clues & missing sources → affected systems. Green lines support an idea; red lines argue against it."
        )
        svg_html = build_evidence_graph_svg(nodes, filtered_edges, selected_node_id=selected_node_id)
        if svg_html:
            st.markdown(
                f'<div class="sentinel-graph-container">{svg_html}</div>'
                f'<div class="sentinel-graph-legend">'
                f'<span><strong style="color:#34D399;">━━</strong> Supports</span>'
                f'<span><strong style="color:#F87171;">━━</strong> Contradicts</span>'
                f'<span><strong style="color:#60A5FA;">━━</strong> Depends On / Affects</span>'
                f'<span><strong style="color:#FBBF24;">╌╌</strong> Missing Source</span>'
                f'<span><strong style="color:#64748B;">━━</strong> Observed / Has Evidence</span>'
                f'</div>',
                unsafe_allow_html=True,
            )

        # Interactive Node Inspector Panel
        render_section_title("Node Inspector")
        if selected_node_id and selected_node_id in nodes:
            sel = nodes[selected_node_id]
            ntype = str(sel.get("node_type", "component"))
            nattrs = sel.get("attributes") or {}
            type_variant = (
                "green" if ntype in {"evidence", "hypothesis"}
                else ("amber" if ntype == "unavailable_source" else "blue")
            )
            tech_keys = {"sha", "hash", "integrity", "redaction", "security", "provenance", "digest", "signature", "source_id"}
            readable_attrs: dict[str, Any] = {}
            tech_attrs: dict[str, Any] = {}
            for k, v in nattrs.items():
                if v is None or v == "" or k in {"content", "raw"}:
                    continue
                if any(tk in k.lower() for tk in tech_keys):
                    tech_attrs[k] = v
                else:
                    readable_attrs[k] = v

            attr_rows_html = "".join(
                f'<span><strong>{html.escape(k.replace("_", " ").title())}:</strong> {html.escape(_format_attr_value(k, v))}</span>'
                for k, v in readable_attrs.items()
            )

            st.markdown(
                f'<div class="sentinel-inspector-card">'
                f'<div class="sentinel-triage-head">'
                f'<div><div class="sentinel-triage-id">{html.escape(selected_node_id)}</div>'
                f'<div style="font-size:1rem; color:#F8FAFC; font-weight:700; margin-top:0.12rem;">{html.escape(str(sel.get("label", selected_node_id)))}</div></div>'
                f'{status_badge_html(ntype.replace("_", " ").title(), type_variant, "layers")}'
                f'</div>'
                f'<div class="sentinel-triage-meta" style="margin-top:0.5rem;">{attr_rows_html or "<span>No extra summary details recorded.</span>"}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )

            if tech_attrs:
                with render_technical_details("Technical Verification Details"):
                    for k, v in tech_attrs.items():
                        st.write(f"**{k.replace('_', ' ').title()}:** `{_format_attr_value(k, v)}`")

            def _dedup_edges(edge_list: list[dict[str, Any]], peer_key: str) -> list[tuple[str, str, int]]:
                counts: dict[tuple[str, str], int] = {}
                for e in edge_list:
                    pair = (str(e.get(peer_key, "")), str(e.get("edge_type", "")))
                    counts[pair] = counts.get(pair, 0) + 1
                return [(peer, et, cnt) for (peer, et), cnt in counts.items()]

            incoming = _dedup_edges(
                [e for e in edges if str(e.get("target_id", "")) == selected_node_id],
                "source_id",
            )
            outgoing = _dedup_edges(
                [e for e in edges if str(e.get("source_id", "")) == selected_node_id],
                "target_id",
            )

            c_in, c_out = st.columns(2)
            with c_in:
                st.markdown(f"**Incoming Links ({len(incoming)})**")
                if incoming:
                    for src, et, cnt in incoming:
                        rel = humanize_status(et) + (f" ×{cnt}" if cnt > 1 else "")
                        lbl = str(nodes.get(src, {}).get("label", src))
                        st.markdown(
                            f'<div class="sentinel-rel-row">{status_badge_html(rel, "blue", "git_branch")} '
                            f'<span>← <strong>{html.escape(lbl[:52])}</strong></span></div>',
                            unsafe_allow_html=True,
                        )
                else:
                    st.caption("No incoming relationships.")
            with c_out:
                st.markdown(f"**Outgoing Links ({len(outgoing)})**")
                if outgoing:
                    for dst, et, cnt in outgoing:
                        rel = humanize_status(et) + (f" ×{cnt}" if cnt > 1 else "")
                        lbl = str(nodes.get(dst, {}).get("label", dst))
                        st.markdown(
                            f'<div class="sentinel-rel-row">{status_badge_html(rel, "green", "git_branch")} '
                            f'<span>→ <strong>{html.escape(lbl[:52])}</strong></span></div>',
                            unsafe_allow_html=True,
                        )
                else:
                    st.caption("No outgoing relationships.")

            ev_id_candidate = str(nattrs.get("evidence_id") or selected_node_id.replace("evidence:", ""))
            if ev_id_candidate in ev_by_id:
                ev_obj = ev_by_id[ev_id_candidate]
                with st.expander(f"Connected Evidence Preview — {ev_id_candidate}", expanded=True):
                    st.caption(
                        f"Source: {humanize_status(ev_obj.get('source'))} · "
                        f"Retrieved: {format_timestamp(ev_obj.get('retrieval_timestamp'))}"
                    )
                    st.code(str(ev_obj.get("masked_content", "")), language="text")
        else:
            render_empty_state(
                "Select a Node Above",
                "Use 'Highlight & Inspect Node' to spotlight a node's relationships, attributes, and linked evidence.",
                icon="search",
            )

        render_section_title("Tabular Alternative")
        t_nodes, t_edges, t_missing = st.tabs(["Nodes", "Edges", f"Missing Sources ({missing_cnt})"])

        with t_nodes:
            node_rows = [
                {
                    "Node ID": nid,
                    "Type": humanize_status(n.get("node_type")),
                    "Label": n.get("label"),
                }
                for nid, n in nodes.items()
            ]
            st.dataframe(pd.DataFrame(node_rows), use_container_width=True, hide_index=True)

        with t_edges:
            if filtered_edges:
                edge_rows = [
                    {
                        "Source": e.get("source_id"),
                        "Relationship": humanize_status(e.get("edge_type")),
                        "Target": e.get("target_id"),
                    }
                    for e in filtered_edges
                ]
                st.dataframe(pd.DataFrame(edge_rows), use_container_width=True, hide_index=True)
            else:
                st.caption("No edges match the current filter selection.")

        with t_missing:
            missing_nodes = [
                {
                    "Source": n.get("label"),
                    "Reason": (n.get("attributes") or {}).get("reason", ""),
                    "Diagnostic Impact": (n.get("attributes") or {}).get("diagnostic_impact", ""),
                }
                for n in nodes.values()
                if n.get("node_type") == "unavailable_source"
            ]
            if missing_nodes:
                st.dataframe(pd.DataFrame(missing_nodes), use_container_width=True, hide_index=True)
            else:
                st.caption("No unavailable or missing evidence sources recorded in this graph.")
