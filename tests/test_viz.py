"""Graph viewer payload: typed styling, labels and a self-contained page."""

import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from agent.core.graph import AssetGraph, ScanStatus
from agent.core.viz import (
    _GraphHandler,
    build_payload,
    render_html,
)


def seed(tmp_path: Path) -> AssetGraph:
    g = AssetGraph(storage_path=tmp_path / "graph.json")
    g.add_port("192.168.87.20", 22, service="ssh", product="OpenSSH", version="9.6")
    g.add_webapp("192.168.87.20", 8080, scheme="http", vhost="portal.internal")
    ep = g.add_endpoint("http://portal.internal:8080", "/admin", status_code=403)
    g.add_finding(ep, title="Exposed admin", severity="HIGH")
    g.mark_status(ep, ScanStatus.SCANNED)
    g.record_action("nmap", "192.168.87.20", {"flags": "-sV"}, exit_status=0)
    g.save()
    return g


def test_payload_labels_colors_and_explored_state(tmp_path):
    payload = build_payload(seed(tmp_path))
    assert payload["counts"] == {"nodes": 8, "edges": 6}

    nodes = {node["data"]["id"]: node["data"] for node in payload["elements"]["nodes"]}
    assert nodes["host:192.168.87.20"]["label"] == "host: 192.168.87.20"
    assert nodes["port:192.168.87.20:22:tcp"]["label"] == "port: 22/tcp"
    assert "OpenSSH" in nodes["service:192.168.87.20:22:tcp"]["label"]
    assert nodes["endpoint:http://portal.internal:8080/admin"]["label"] == "/admin  [403]"

    finding = next(node for node in nodes.values() if node["type"] == "Finding")
    assert finding["label"].startswith("high:")
    assert finding["color"] == "#f97316"  # HIGH severity override
    assert nodes["host:192.168.87.20"]["explored"] is False  # never scanned
    assert nodes["endpoint:http://portal.internal:8080/admin"]["explored"] is True

    labels = {edge["data"]["label"] for edge in payload["elements"]["edges"]}
    assert {"has_port", "has_service", "exposes", "has_finding"} <= labels


def test_render_html_is_self_contained(tmp_path):
    payload = build_payload(seed(tmp_path))
    html = render_html(payload, live=False)
    assert "cytoscape" in html
    assert "Cytoscape Consortium" in html  # vendored licence header
    assert "LIVE = false" in html
    assert "portal.internal" in html
    assert len(html) > 100_000  # vendored library inlined


def test_render_html_live_mode_polls(tmp_path):
    html = render_html(build_payload(seed(tmp_path)), live=True, poll_ms=1500)
    assert "LIVE = true" in html
    assert "POLL_MS = 1500" in html
    assert "graph.json" in html


def test_static_export_via_cli(tmp_path, capsys):
    from agent.core import viz

    g = seed(tmp_path)
    out = tmp_path / "view.html"
    import sys

    argv = sys.argv
    try:
        sys.argv = ["viz", "--graph", str(g.storage_path), "--out", str(out)]
        assert viz.main() == 0
    finally:
        sys.argv = argv
    assert out.exists() and "cytoscape" in out.read_text(encoding="utf-8")


def test_http_handler_serves_page_and_json(tmp_path):
    graph = seed(tmp_path)
    handler = type("H", (_GraphHandler,), {"graph_path": graph.storage_path})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as response:
            assert response.status == 200
            assert b"GraphHound TRACE" in response.read()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/graph.json", timeout=5) as response:
            payload = json.loads(response.read())
            assert payload["counts"]["nodes"] == 8
    finally:
        server.shutdown()
        server.server_close()


def test_relations_panel_and_navigation_are_present(tmp_path):
    html = render_html(build_payload(seed(tmp_path)), live=False)
    # bottom-right card
    assert 'id="relations"' in html
    assert "rel-list" in html
    # navigation wiring
    assert "function showRelations" in html
    assert "function focusNode" in html
    assert "data" in html and "target" in html  # rows carry dataset.target
    assert "cy.animate" in html
    # selection drives the panel and survives a live re-render
    assert "cy.on('select', 'node'" in html
    assert "const keep = selectedId" in html
    # direction markers for incoming/outgoing edges
    assert "→" in html and "←" in html


def test_relations_are_grouped_collapsible_and_history_navigable(tmp_path):
    html = render_html(build_payload(seed(tmp_path)), live=True)
    html = html.replace("__GRAPH__", "")
    app = html.split("<script>")[-1]

    # grouped, collapsible rendering
    assert "relationGroup" in app
    assert "details.dataset.relation" in app
    assert "summary" in app
    assert "GROUP_ROW_LIMIT" in app and "more — click to load" in app
    # big groups start collapsed, user toggles are remembered
    assert "rows.length <= 8" in app
    assert "collapsedGroups" in app
    # history navigation
    assert "historyStack" in app
    assert "rel-back" in app and "rel-fold" in app
    assert "event.altKey" in app
    # selection survives a live refresh
    assert "const keep = selectedId" in app


def test_status_pill_reflects_mode(tmp_path):
    payload = build_payload(seed(tmp_path))

    static_html = render_html(payload, live=False)
    assert 'id="status"' in static_html
    assert "loading" not in static_html.split('id="status"')[1][:40]  # no stale placeholder
    assert "'static · '" in static_html or "static · " in static_html
    assert "fetching…" in static_html  # live branch exists but is inert
    assert "EMBEDDED.generated_at" in static_html

    live_html = render_html(payload, live=True, poll_ms=2000)
    assert "fetching…" in live_html
    assert "live · " in live_html
    assert "stale (graph not reachable)" in live_html
    assert "refresh();" in live_html  # first fetch is immediate
    assert "POLL_MS = 2000" in live_html


def test_type_filters_default_to_hiding_executions(tmp_path):
    html = render_html(build_payload(seed(tmp_path)), live=False)

    # legend is interactive and Execution starts hidden (audit trail, not surface)
    assert 'id="types-all"' in html and 'id="types-surface"' in html
    assert "DEFAULT_HIDDEN = ['Execution']" in html
    assert "localStorage" in html and "graphhound.hiddenTypes" in html
    assert "function toggleType" in html
    assert "function applyFilters" in html and "function layoutAll" in html
    # edges follow node visibility; counters show visible/total
    assert "edge.source().visible() && edge.target().visible()" in html
    assert "`${shown}/${total}`" in html
    # navigating to a hidden node unhides its type first
    assert "never navigate into a hidden node" in html
    # search and type filters share one code path
    assert "searchTerm = event.target.value" in html and "applyFilters();" in html


def test_source_metadata_marks_log_vs_current(tmp_path):
    from agent.core.viz import payload_from_path

    log = tmp_path / "asset_graph.json"
    seed_graph = seed(tmp_path)
    log.write_text(seed_graph.storage_path.read_text())  # v2 file is valid for both

    current = tmp_path / "current_graph.json"
    current.write_text(seed_graph.storage_path.read_text())

    log_payload = payload_from_path(log, {"kind": "log", "path": str(log)})
    current_payload = payload_from_path(current, {"kind": "current", "path": str(current)})
    assert log_payload["source"]["kind"] == "log"
    assert current_payload["source"]["kind"] == "current"
    # the pill is driven from the payload, not hardcoded
    html = render_html(current_payload)
    assert 'id="source-pill"' in html
    assert "EMBEDDED.source.kind" in html


def test_cli_source_selects_the_right_file(tmp_path, monkeypatch, capsys):
    from agent.core import config, viz

    # log: v3 store with one engagement; current: a plain graph
    from agent.core.scope import ScopeStore

    log = tmp_path / "asset_graph.json"
    store = ScopeStore(log)
    store.graph_for(f"{config.TARGET_VM_IP}:40565").add_port(config.TARGET_VM_IP, 80)
    store.save()

    current = tmp_path / "current_graph.json"
    single = AssetGraph(storage_path=current)
    single.add_port(config.TARGET_VM_IP, 8080)
    single.save()

    monkeypatch.setattr(config, "ASSET_GRAPH_PATH", log)
    monkeypatch.setattr(config, "CURRENT_GRAPH_PATH", current)

    import sys

    argv = sys.argv
    try:
        out_log = tmp_path / "log.html"
        sys.argv = ["viz", "--out", str(out_log)]
        assert viz.main() == 0
        assert '"kind": "log"' in out_log.read_text() or "kind: log" in out_log.read_text()

        out_current = tmp_path / "current.html"
        sys.argv = ["viz", "--source", "current", "--out", str(out_current)]
        assert viz.main() == 0
        body = out_current.read_text()
        assert '"kind": "current"' in body

        out_alias = tmp_path / "alias.html"
        sys.argv = ["viz", "--current", "--out", str(out_alias)]
        assert viz.main() == 0
        assert '"kind": "current"' in out_alias.read_text()

        out_custom = tmp_path / "custom.html"
        sys.argv = ["viz", "--graph", str(current), "--out", str(out_custom)]
        assert viz.main() == 0
        assert '"kind": "custom"' in out_custom.read_text()
    finally:
        sys.argv = argv


def test_http_handler_switches_source_via_query(tmp_path):
    from agent.core import config
    from agent.core.scope import ScopeStore

    log = tmp_path / "asset_graph.json"
    store = ScopeStore(log)
    store.graph_for(f"{config.TARGET_VM_IP}:40565").add_port(config.TARGET_VM_IP, 80)
    store.save()

    current = tmp_path / "current_graph.json"
    single = AssetGraph(storage_path=current)
    single.add_port(config.TARGET_VM_IP, 8080)
    single.save()

    handler = type(
        "H",
        (_GraphHandler,),
        {
            "graph_path": log,
            "log_path": log,
            "current_path": current,
            "source": {"kind": "log", "path": str(log)},
        },
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/graph.json?source=log", timeout=5) as response:
            log_payload = json.loads(response.read())
        assert log_payload["source"]["kind"] == "log"
        assert len(log_payload.get("scopes", [])) == 1

        with urllib.request.urlopen(f"{base}/graph.json?source=current", timeout=5) as response:
            current_payload = json.loads(response.read())
        assert current_payload["source"]["kind"] == "current"
        assert "scopes" not in current_payload  # single graph, no selector

        with urllib.request.urlopen(f"{base}/", timeout=5) as response:
            page = response.read()
        assert b'id="source-tabs"' in page
        assert b"graph.json?source=" in page
    finally:
        server.shutdown()
        server.server_close()


def test_static_export_hides_the_source_tabs(tmp_path):
    payload = build_payload(seed(tmp_path))
    html = render_html(payload, live=False)
    # markup exists but the JS only reveals tabs when LIVE
    assert 'id="source-tabs"' in html
    assert "LIVE && tabButtons.length" in html


def test_live_view_has_pause_and_relayout_controls(tmp_path):
    html = render_html(build_payload(seed(tmp_path)), live=True)
    assert 'id="live-toggle"' in html
    assert 'id="relayout"' in html
    assert "liveActions.hidden = false" in html          # only shown when live
    assert "if (!LIVE || paused) return" in html         # refresh is suspendable
    assert "paused ? 'resume' : 'pause'" in html
    assert "paused (view frozen)" in html


def test_refresh_preserves_positions_and_viewport(tmp_path):
    html = render_html(build_payload(seed(tmp_path)), live=True)
    # incremental diff rather than a full wipe
    assert "cy.elements().remove()" not in html
    assert "const preserve" in html
    assert "function placeNewNode" in html
    assert "cy.zoom(viewport.zoom)" in html and "cy.pan(viewport.pan)" in html
    # a deliberate re-layout is still available
    assert "function layoutAll" in html
    # filters no longer re-layout implicitly
    assert "function toggleType" in html
    assert "relayout();" not in html


def test_static_export_keeps_controls_hidden(tmp_path):
    html = render_html(build_payload(seed(tmp_path)), live=False)
    assert 'id="live-toggle"' in html          # markup present
    assert 'class="live-actions" id="live-actions" hidden' in html
    assert "liveActions.hidden = false" in html  # but only revealed when LIVE
