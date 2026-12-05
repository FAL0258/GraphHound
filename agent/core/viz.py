"""Interactive visualisation of the asset graph.

Renders ``data/asset_graph.json`` as a single self-contained HTML page (Cytoscape is
vendored under ``agent/core/viewer/vendor``, so it works air-gapped):

    python -m agent.core.viz --out graph.html          # static snapshot
    python -m agent.core.viz --serve 5002              # live, auto-refreshing
    ssh -L 5002:127.0.0.1:5002 kali@<agent>            # then open on the host

Visual language (mirrors the "TRACE" style): hosts cyan, ports/services olive,
endpoints purple, findings red/amber by severity, executions grey; unexplored or
unconfirmed nodes are dashed and dimmed, edges carry their relation as a label.
"""

from __future__ import annotations

import argparse
import json
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from agent.core import config
from agent.core.graph import AssetGraph, NodeType, ScanStatus

VENDOR_DIR = Path(__file__).resolve().parent / "viewer" / "vendor"
CYTOSCAPE_FILE = VENDOR_DIR / "cytoscape.min.js"

NODE_COLORS = {
    "Host": "#22d3ee",
    "Port": "#a3e635",
    "Service": "#facc15",
    "Endpoint": "#c084fc",
    "Finding": "#f87171",
    "Execution": "#64748b",
}
SEVERITY_COLORS = {
    "CRITICAL": "#fb7185",
    "HIGH": "#f97316",
    "MEDIUM": "#facc15",
    "LOW": "#94a3b8",
    "INFO": "#64748b",
}
EDGE_LABELS = {
    "HAS_PORT": "has_port",
    "RUNS_SERVICE": "has_service",
    "EXPOSES_ENDPOINT": "exposes",
    "HAS_FINDING": "has_finding",
    "REDIRECTS_TO": "redirects_to",
}


def _node_label(node_id: str, data: Dict[str, Any]) -> str:
    node_type = data.get("node_type", "?")
    if node_type == NodeType.HOST.value:
        return f"host: {data.get('ip')}"
    if node_type == NodeType.PORT.value:
        return f"port: {data.get('port')}/{data.get('proto', 'tcp')}"
    if node_type == NodeType.SERVICE.value:
        bits = [str(data.get("name") or data.get("kind") or "service")]
        if data.get("product"):
            bits.append(str(data["product"]))
        if data.get("version"):
            bits.append(str(data["version"]))
        return "service: " + ", ".join(bits)
    if node_type == NodeType.ENDPOINT.value:
        status = data.get("status_code")
        path = data.get("path") or data.get("url", "")
        return f"{path}" + (f"  [{status}]" if status is not None else "")
    if node_type == NodeType.FINDING.value:
        severity = str(data.get("severity") or "INFO")
        return f"{severity.lower()}: {data.get('title', 'finding')}"
    if node_type == NodeType.EXECUTION.value:
        return f"exec: {data.get('tool')}"
    return node_id


def payload_from_path(path: str | Path, source: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Build a payload from either a v2 graph file or a v3 engagement store."""
    target = Path(path)
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        raw = {}
    if isinstance(raw, dict) and "engagements" in raw:
        from agent.core.scope import ScopeStore

        payload = build_store_payload(ScopeStore.load(target))
    else:
        payload = build_payload(AssetGraph.load(target))
    if source:
        payload["source"] = dict(source)
    return payload


def build_store_payload(store) -> Dict[str, Any]:
    """Merge every engagement into one payload; ids are namespaced per scope."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    scopes: List[Dict[str, Any]] = []

    for engagement_id, engagement in store.engagements.items():
        single = build_payload(engagement.graph)
        prefix = f"{engagement_id}::"
        for node in single["elements"]["nodes"]:
            node["data"]["id"] = prefix + node["data"]["id"]
            node["data"]["scope"] = engagement_id
            nodes.append(node)
        for edge in single["elements"]["edges"]:
            edge["data"]["id"] = prefix + edge["data"]["id"]
            edge["data"]["source"] = prefix + edge["data"]["source"]
            edge["data"]["target"] = prefix + edge["data"]["target"]
            edge["data"]["scope"] = engagement_id
            edges.append(edge)
        scopes.append(
            {
                "id": engagement_id,
                "label": engagement.label or engagement_id,
                "kind": engagement.kind,
                "nodes": len(single["elements"]["nodes"]),
                "active": engagement_id == store.active,
            }
        )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": {"nodes": len(nodes), "edges": len(edges)},
        "elements": {"nodes": nodes, "edges": edges},
        "legend": NODE_COLORS,
        "scopes": scopes,
    }


def build_payload(graph: AssetGraph, scope: str | None = None) -> Dict[str, Any]:
    """Turn the graph into Cytoscape elements, with type/state driven styling."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    for node_id, data in graph.graph.nodes(data=True):
        node_type = str(data.get("node_type", "Unknown"))
        status = data.get("status")
        explored = status == ScanStatus.SCANNED.value
        color = NODE_COLORS.get(node_type, "#94a3b8")
        if node_type == NodeType.FINDING.value:
            color = SEVERITY_COLORS.get(str(data.get("severity", "INFO")).upper(), color)

        nodes.append(
            {
                "data": {
                    "id": node_id,
                    "label": _node_label(node_id, data),
                    "type": node_type,
                    "status": status or "unknown",
                    "explored": explored,
                    "color": color,
                    "priority": data.get("priority", 0),
                    "scope": scope,
                    "details": {
                        key: value
                        for key, value in data.items()
                        if key in ("url", "ip", "port", "proto", "product", "version",
                                   "status_code", "severity", "evidence", "cve", "cwe",
                                   "tool", "target", "exit_status", "command",
                                   "created_at", "updated_at")
                    },
                }
            }
        )

    for source, target, key, data in graph.graph.edges(keys=True, data=True):
        relation = str(data.get("relation") or key)
        edges.append(
            {
                "data": {
                    "id": f"{source}->{target}:{relation}",
                    "source": source,
                    "target": target,
                    "relation": relation,
                    "label": EDGE_LABELS.get(relation, relation.lower()),
                }
            }
        )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": {"nodes": len(nodes), "edges": len(edges)},
        "elements": {"nodes": nodes, "edges": edges},
        "legend": NODE_COLORS,
    }


HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>GraphHound · asset graph</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin:0; background:#0b0f14; color:#e5e7eb;
         font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace; }
  header { display:flex; align-items:center; gap:14px; padding:10px 16px;
           border-bottom:1px solid #1f2937; background:#0d1117; }
  header h1 { font-size:13px; font-weight:600; letter-spacing:.08em; margin:0;
              color:#22d3ee; text-transform:uppercase; }
  .pill { border:1px solid #1f2937; border-radius:999px; padding:2px 10px; color:#9ca3af; }
  .pill b { color:#e5e7eb; font-weight:600; }
  #status { color:#9ca3af; }
  #status.static { color:#9ca3af; }
  #status.live { color:#34d399; }
  #status.stale { color:#fbbf24; }
  .live-actions { display:flex; gap:4px; }
  .live-actions button { background:#111827; border:1px solid #1f2937; color:#9ca3af;
                         border-radius:6px; font:inherit; font-size:11px; padding:3px 8px;
                         cursor:pointer; }
  .live-actions button:hover { color:#22d3ee; border-color:#22d3ee; }
  .live-actions button.active { background:#0e7490; color:#e5e7eb; border-color:#0e7490; }
  #source-tabs { display:flex; gap:2px; border:1px solid #1f2937; border-radius:6px;
                 padding:2px; }
  #source-tabs button { background:transparent; border:0; color:#9ca3af; cursor:pointer;
                        font:inherit; padding:2px 9px; border-radius:4px; }
  #source-tabs button.active { background:#0e7490; color:#e5e7eb; }
  #source-tabs button:hover { color:#22d3ee; }
  #scope-picker { background:#111827; border:1px solid #1f2937; color:#e5e7eb;
                  border-radius:6px; padding:4px 6px; margin-left:auto; max-width:240px; }
  #search { background:#111827; border:1px solid #1f2937;
            color:#e5e7eb; border-radius:6px; padding:5px 9px; width:220px; }
  #cy { position:absolute; inset:52px 260px 0 0; }
  #side { position:absolute; top:52px; right:0; bottom:0; width:260px;
          border-left:1px solid #1f2937; background:#0d1117; padding:12px;
          overflow:auto; }
  #side h2 { font-size:11px; letter-spacing:.1em; text-transform:uppercase;
             color:#6b7280; margin:0 0 6px; }
  #side pre { white-space:pre-wrap; word-break:break-word; color:#cbd5e1; margin:0 0 14px; }
  #legend div.legend-row { display:flex; align-items:center; gap:8px; margin:3px 0;
                           color:#9ca3af; cursor:pointer; padding:2px 4px; border-radius:4px; }
  #legend div.legend-row:hover { background:#111827; }
  #legend div.legend-row.off { opacity:.42; }
  #legend div.legend-row.off .name { text-decoration:line-through; }
  #legend .legend-count { margin-left:auto; color:#4b5563; }
  .legend-actions { display:flex; gap:4px; margin:0 0 6px; }
  .legend-actions button { background:#111827; border:1px solid #1f2937; color:#9ca3af;
                           border-radius:4px; font-size:10px; padding:2px 6px; cursor:pointer; }
  .legend-actions button:hover { color:#22d3ee; border-color:#22d3ee; }
  .dot { width:9px; height:9px; border-radius:50%; display:inline-block; }
  .hint { color:#4b5563; }
  #relations { position:absolute; right:276px; bottom:12px; width:330px; max-height:44%;
               background:rgba(13,17,23,.96); border:1px solid #1f2937; border-radius:8px;
               display:flex; flex-direction:column; overflow:hidden;
               box-shadow:0 8px 24px rgba(0,0,0,.45); }
  #relations header { padding:6px 10px; border-bottom:1px solid #1f2937; color:#6b7280;
                      font-size:10px; letter-spacing:.1em; text-transform:uppercase;
                      display:flex; justify-content:space-between; }
  #rel-list { overflow:auto; padding:3px 0; }
  .rel { display:flex; gap:7px; align-items:baseline; padding:4px 10px; cursor:pointer;
         color:#cbd5e1; border-left:2px solid transparent; }
  .rel:hover { background:#111827; border-left-color:#22d3ee; }
  .rel .dir { color:#22d3ee; width:12px; flex:none; }
  .rel .kind { color:#6b7280; min-width:84px; flex:none; font-size:11px; }
  .rel .target { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .rel.empty { color:#4b5563; cursor:default; border-left-color:transparent; }
  .rel.empty:hover { background:transparent; }
  #relations details { border-top:1px solid #111827; }
  #relations summary { list-style:none; display:flex; gap:7px; align-items:baseline;
                       padding:4px 10px; cursor:pointer; color:#9ca3af; }
  #relations summary::-webkit-details-marker { display:none; }
  #relations summary .caret { width:10px; color:#4b5563; flex:none; }
  #relations details[open] summary .caret { color:#22d3ee; }
  #relations summary .total { margin-left:auto; color:#4b5563; }
  #relations summary:hover { background:#111827; }
  .rel-actions { display:flex; gap:4px; }
  .rel-actions button { background:#111827; border:1px solid #1f2937; color:#9ca3af;
                        border-radius:4px; min-width:20px; height:18px; cursor:pointer;
                        font-size:11px; line-height:1; padding:0 4px; }
  .rel-actions button:hover { color:#22d3ee; border-color:#22d3ee; }
  .rel-actions button:disabled { opacity:.35; cursor:default; }
</style>
</head>
<body>
<header>
  <h1>GraphHound TRACE</h1>
  <span class="pill">nodes <b id="n-count">0</b></span>
  <span class="pill">edges <b id="e-count">0</b></span>
  <span class="pill" id="source-pill" title=""></span>
  <span class="pill" id="status"></span>
  <div class="live-actions" id="live-actions" hidden>
    <button type="button" id="live-toggle" title="pause / resume auto-refresh">pause</button>
    <button type="button" id="relayout" title="re-run the automatic layout">re-layout</button>
  </div>
  <div id="source-tabs" hidden>
    <button type="button" data-source="log">log</button>
    <button type="button" data-source="current">current</button>
  </div>
  <select id="scope-picker" hidden></select>
  <input id="search" placeholder="filter nodes…"/>
</header>
<div id="cy"></div>
<aside id="side">
  <h2>selection</h2>
  <pre id="details" class="hint">click a node</pre>
  <h2>legend · filters</h2>
  <div class="legend-actions">
    <button id="types-all" title="show every node type">all</button>
    <button id="types-surface" title="hide audit/execution nodes">surface only</button>
  </div>
  <div id="legend"></div>
  <h2>controls</h2>
  <pre class="hint">scroll = zoom · drag = pan · drag node = move · click = details · double-click = fit</pre>
</aside>
<div id="relations">
  <header>
    <span>relationships <span id="rel-count"></span></span>
    <span class="rel-actions">
      <button id="rel-fold" title="collapse / expand all groups">⇕</button>
      <button id="rel-back" title="back to previous node (Alt+←)" disabled>←</button>
    </span>
  </header>
  <div id="rel-list"><div class="rel empty">click a node</div></div>
</div>
<script>__CYTOSCAPE__</script>
<script>
const LIVE = __LIVE__;
const EMBEDDED = __PAYLOAD__;
const POLL_MS = __POLL_MS__;

const cy = cytoscape({
  container: document.getElementById('cy'),
  elements: [],
  wheelSensitivity: 0.2,
  style: [
    { selector: 'node', style: {
        'background-color': 'data(color)', 'background-opacity': 0.16,
        'border-width': 1.5, 'border-color': 'data(color)',
        'label': 'data(label)', 'color': '#e5e7eb', 'font-size': 10,
        'font-family': 'ui-monospace, monospace', 'text-valign': 'center',
        'text-halign': 'center', 'padding': '8px', 'shape': 'round-rectangle',
        'width': 'label', 'height': 'label', 'text-wrap': 'wrap',
        'text-max-width': '190px'
    }},
    { selector: 'node[explored = false]', style: {
        'border-style': 'dashed', 'background-opacity': 0.07, 'color': '#9ca3af'
    }},
    { selector: 'node:selected', style: {
        'border-width': 3, 'background-opacity': 0.35, 'color': '#ffffff'
    }},
    { selector: 'node.hovered', style: {
        'border-width': 3, 'background-opacity': 0.42
    }},
    { selector: 'edge.hovered', style: {
        'line-color': '#22d3ee', 'target-arrow-color': '#22d3ee', 'width': 2
    }},
    { selector: 'edge', style: {
        'width': 1, 'line-color': '#374151', 'target-arrow-color': '#374151',
        'target-arrow-shape': 'triangle', 'curve-style': 'bezier',
        'label': 'data(label)', 'font-size': 8, 'color': '#6b7280',
        'text-rotation': 'autorotate', 'text-background-color': '#0b0f14',
        'text-background-opacity': 0.85, 'text-background-padding': '1px'
    }},
    { selector: 'edge:selected', style: { 'line-color': '#22d3ee',
        'target-arrow-color': '#22d3ee', 'color': '#22d3ee' }}
  ],
  layout: { name: 'breadthfirst', directed: true, spacingFactor: 1.35, padding: 30 }
});

const legendEl = document.getElementById('legend');
const legendRows = new Map();
const STORAGE_KEY = 'graphhound.hiddenTypes';
const DEFAULT_HIDDEN = ['Execution'];   // audit trail, not attack surface
let hiddenTypes = new Set(DEFAULT_HIDDEN);
try {
  const saved = JSON.parse(localStorage.getItem(STORAGE_KEY));
  if (Array.isArray(saved)) hiddenTypes = new Set(saved);
} catch (error) { /* file:// or privacy mode: keep defaults */ }
let searchTerm = '';
let currentScope = 'all';

function persistHidden() {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify([...hiddenTypes])); }
  catch (error) { /* ignore */ }
}

function syncLegend() {
  legendRows.forEach((row, type) => {
    row.classList.toggle('off', hiddenTypes.has(type));
  });
}

function buildLegend(counts, legend) {
  legendEl.textContent = '';
  legendRows.clear();
  for (const [type, color] of Object.entries(legend || EMBEDDED.legend || {})) {
    const row = document.createElement('div');
    row.className = 'legend-row';
    row.dataset.type = type;
    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.style.background = color;
    const name = document.createElement('span');
    name.className = 'name';
    name.textContent = type;
    const count = document.createElement('span');
    count.className = 'legend-count';
    count.textContent = counts[type] || 0;
    row.append(dot, name, count);
    row.addEventListener('click', () => toggleType(type));
    legendEl.appendChild(row);
    legendRows.set(type, row);
  }
  syncLegend();
}

const LAYOUT = { name: 'breadthfirst', directed: true, spacingFactor: 1.35, padding: 30 };

function applyFilters() {
  const term = searchTerm.trim().toLowerCase();
  cy.nodes().forEach((node) => {
    const matches = !term
      || node.id().toLowerCase().includes(term)
      || String(node.data('label')).toLowerCase().includes(term);
    const nodeScope = node.data('scope');
    const scopeOk = currentScope === 'all' || !nodeScope || nodeScope === currentScope;
    const visible = !hiddenTypes.has(node.data('type')) && matches && scopeOk;
    node.style('display', visible ? 'element' : 'none');
  });
  cy.edges().forEach((edge) => {
    const visible = edge.source().visible() && edge.target().visible();
    edge.style('display', visible ? 'element' : 'none');
  });
  const total = cy.nodes().length;
  const shown = cy.nodes(':visible').length;
  document.getElementById('n-count').textContent =
    shown === total ? String(total) : `${shown}/${total}`;
}

const scopePicker = document.getElementById('scope-picker');

function populateScopes(payload) {
  const scopes = payload.scopes || [];
  if (scopes.length <= 1) {
    scopePicker.hidden = true;
    scopePicker.textContent = '';
    currentScope = 'all';
    return;
  }
  const previous = currentScope;
  scopePicker.textContent = '';
  const all = document.createElement('option');
  all.value = 'all';
  all.textContent = `all scopes (${scopes.length})`;
  scopePicker.appendChild(all);
  scopes.forEach((scope) => {
    const option = document.createElement('option');
    option.value = scope.id;
    option.textContent = `${scope.label} · ${scope.nodes}`;
    scopePicker.appendChild(option);
  });
  scopePicker.hidden = false;
  const keep = scopes.some((scope) => scope.id === previous) ? previous : 'all';
  scopePicker.value = keep;
  currentScope = keep;
}

scopePicker.addEventListener('change', () => {
  currentScope = scopePicker.value;
  applyFilters();
});

function toggleType(type) {
  if (hiddenTypes.has(type)) hiddenTypes.delete(type);
  else hiddenTypes.add(type);
  persistHidden();
  syncLegend();
  applyFilters();
}

const relList = document.getElementById('rel-list');
const relCount = document.getElementById('rel-count');
const backBtn = document.getElementById('rel-back');
const foldBtn = document.getElementById('rel-fold');
const detailsEl = document.getElementById('details');
let selectedId = null;
const collapsedGroups = new Set();
const historyStack = [];

function updateBack() {
  backBtn.disabled = historyStack.length === 0;
}

function pushHistory(id) {
  if (!id || historyStack[historyStack.length - 1] === id) return;
  historyStack.push(id);
  if (historyStack.length > 50) historyStack.shift();
  updateBack();
}

function showDetails(node) {
  if (!node) { detailsEl.textContent = 'click a node'; return; }
  const d = node.data();
  detailsEl.textContent = JSON.stringify(
    { id: d.id, type: d.type, status: d.status, ...d.details }, null, 2);
}

function relationRow(direction, other) {
  const row = document.createElement('div');
  row.className = 'rel';
  row.dataset.target = other.id();
  const dir = document.createElement('span'); dir.className = 'dir'; dir.textContent = direction;
  const target = document.createElement('span'); target.className = 'target';
  target.textContent = String(other.data('label') || other.id());
  target.title = other.id();
  row.append(dir, target);
  row.addEventListener('click', () => focusNode(other.id(), true));
  row.addEventListener('mouseenter', () => { other.addClass('hovered'); });
  row.addEventListener('mouseleave', () => { other.removeClass('hovered'); });
  return row;
}

const GROUP_ROW_LIMIT = 60;

function fillGroupRows(details, rows, expanded) {
  [...details.querySelectorAll('.rel, .rel-more')].forEach((element) => element.remove());
  const visible = expanded ? rows : rows.slice(0, GROUP_ROW_LIMIT);
  visible.forEach((entry) => details.appendChild(
    relationRow(entry.outgoing ? '→' : '←', entry.other)));
  if (!expanded && rows.length > GROUP_ROW_LIMIT) {
    const more = document.createElement('div');
    more.className = 'rel rel-more empty';
    more.textContent = `… ${rows.length - GROUP_ROW_LIMIT} more — click to load`;
    more.addEventListener('click', () => fillGroupRows(details, rows, true));
    details.appendChild(more);
  }
}

function relationGroup(relation, rows) {
  const details = document.createElement('details');
  details.dataset.relation = relation;
  const remember = collapsedGroups.has(relation);
  details.open = !remember && rows.length <= 8;  // big groups start collapsed
  details.addEventListener('toggle', () => {
    if (details.open) collapsedGroups.delete(relation);
    else collapsedGroups.add(relation);
  });

  const summary = document.createElement('summary');
  const caret = document.createElement('span'); caret.className = 'caret'; caret.textContent = '▾';
  const name = document.createElement('span'); name.textContent = relation;
  const total = document.createElement('span'); total.className = 'total'; total.textContent = rows.length;
  summary.append(caret, name, total);
  details.appendChild(summary);

  rows.sort((a, b) => (a.outgoing === b.outgoing ? 0 : a.outgoing ? -1 : 1));
  fillGroupRows(details, rows, details.open);
  details.addEventListener('toggle', () => {
    if (details.open && !details.querySelector('.rel')) fillGroupRows(details, rows, false);
  });
  return details;
}

function showRelations(node) {
  relList.textContent = '';
  if (!node) {
    relList.innerHTML = '<div class="rel empty">click a node</div>';
    relCount.textContent = '';
    return;
  }

  const groups = new Map();
  node.connectedEdges().forEach((edge) => {
    const outgoing = edge.source().id() === node.id();
    const other = outgoing ? edge.target() : edge.source();
    if (other.id() === node.id()) return;
    const relation = String(edge.data('relation') || edge.data('label') || 'related');
    if (!groups.has(relation)) groups.set(relation, []);
    groups.get(relation).push({ outgoing, other });
  });

  const total = [...groups.values()].reduce((sum, rows) => sum + rows.length, 0);
  relCount.textContent = total ? `(${total})` : '';
  if (!total) {
    relList.innerHTML = '<div class="rel empty">no relationships</div>';
    return;
  }

  [...groups.entries()]
    .sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
    .forEach(([relation, rows]) => relList.appendChild(relationGroup(relation, rows)));
}

function focusNode(id, record) {
  const node = cy.$id(id);
  if (!node || node.empty()) return;
  if (hiddenTypes.has(node.data('type'))) {   // never navigate into a hidden node
    hiddenTypes.delete(node.data('type'));
    persistHidden();
    syncLegend();
    applyFilters();
  }
  if (record && selectedId && selectedId !== id) pushHistory(selectedId);
  cy.elements().unselect();
  node.select();
  cy.animate({ center: { eles: node }, zoom: Math.max(cy.zoom(), 0.85) }, { duration: 250 });
}

backBtn.addEventListener('click', () => {
  const previous = historyStack.pop();
  updateBack();
  if (previous) focusNode(previous, false);
});

foldBtn.addEventListener('click', () => {
  const groups = [...relList.querySelectorAll('details')];
  if (!groups.length) return;
  const anyOpen = groups.some((group) => group.open);
  groups.forEach((group) => {
    group.open = !anyOpen;
    if (group.open) collapsedGroups.delete(group.dataset.relation);
    else collapsedGroups.add(group.dataset.relation);
  });
});

document.addEventListener('keydown', (event) => {
  const typing = ['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName);
  if ((event.altKey && event.key === 'ArrowLeft') || (event.key === 'Backspace' && !typing)) {
    event.preventDefault();
    backBtn.click();
  }
});

function layoutAll(fit) {
  cy.elements(':visible').layout({ ...LAYOUT, fit }).run();
}

function placeNewNode(node) {
  const neighbours = node.neighborhood('node');
  if (neighbours.length) {
    const anchor = neighbours[0].position();
    node.position({ x: anchor.x + 40, y: anchor.y + 45 });
  } else {
    node.position({ x: cy.width() / 2, y: cy.height() / 2 });
  }
}

function render(payload, options) {
  const opts = options || {};
  const firstRender = cy.nodes().length === 0;
  const preserve = !firstRender && opts.preserve !== false;

  const viewport = preserve ? { zoom: cy.zoom(), pan: { ...cy.pan() } } : null;
  const positions = preserve
    ? new Map(cy.nodes().map((node) => [node.id(), { ...node.position() }]))
    : null;

  // Incremental diff: remove gone elements, add new ones, update the rest in place.
  const incomingNodes = new Map(payload.elements.nodes.map((n) => [n.data.id, n]));
  const incomingEdges = new Map(payload.elements.edges.map((e) => [e.data.id, e]));
  cy.nodes().forEach((node) => { if (!incomingNodes.has(node.id())) node.remove(); });
  cy.edges().forEach((edge) => { if (!incomingEdges.has(edge.id)) edge.remove(); });

  const addedNodes = [];
  incomingNodes.forEach((element, id) => {
    const existing = cy.getElementById(id);
    if (existing.length) existing.data(element.data);
    else addedNodes.push(cy.add(element));
  });
  incomingEdges.forEach((element, id) => {
    const existing = cy.getElementById(id);
    if (existing.length) existing.data(element.data);
    else cy.add(element);
  });

  const counts = {};
  payload.elements.nodes.forEach((node) => {
    counts[node.data.type] = (counts[node.data.type] || 0) + 1;
  });
  populateScopes(payload);
  buildLegend(counts, payload.legend);
  applyFilters();
  document.getElementById('e-count').textContent = payload.counts.edges;

  if (!preserve) {
    layoutAll(true);
  } else {
    positions.forEach((position, id) => {
      const element = cy.getElementById(id);
      if (element.length) element.position(position);
    });
    addedNodes.forEach(placeNewNode);
    if (viewport) {
      cy.zoom(viewport.zoom);
      cy.pan(viewport.pan);
    }
  }

  const keep = selectedId;
  const restored = keep ? cy.$id(keep) : null;
  if (restored && restored.length) {
    restored.select();
    showDetails(restored);
    showRelations(restored);
  } else {
    showDetails(null);
    showRelations(null);
  }
}

cy.on('tap', 'node', (event) => {
  if (selectedId && selectedId !== event.target.id()) pushHistory(selectedId);
});
cy.on('select', 'node', (event) => {
  selectedId = event.target.id();
  showDetails(event.target);
  showRelations(event.target);
});
cy.on('unselect', 'node', () => {
  if (cy.$('node:selected').length === 0) selectedId = null;
});
cy.on('dbltap', () => cy.fit(undefined, 40));

document.getElementById('search').addEventListener('input', (event) => {
  searchTerm = event.target.value;
  applyFilters();
});

document.getElementById('types-all').addEventListener('click', () => {
  hiddenTypes.clear();
  persistHidden();
  syncLegend();
  applyFilters();
});

document.getElementById('types-surface').addEventListener('click', () => {
  hiddenTypes = new Set(DEFAULT_HIDDEN);
  persistHidden();
  syncLegend();
  applyFilters();
});

render(EMBEDDED);

const sourcePill = document.getElementById('source-pill');
if (EMBEDDED.source) {
  sourcePill.textContent = `source: ${EMBEDDED.source.kind}`;
  sourcePill.title = EMBEDDED.source.path || '';
}

const statusEl = document.getElementById('status');
const stamp = (iso) => {
  const when = new Date(iso);
  return Number.isNaN(when.getTime()) ? String(iso || 'unknown') : when.toLocaleString();
};

const tabsEl = document.getElementById('source-tabs');
const tabButtons = tabsEl ? [...tabsEl.querySelectorAll('button')] : [];
let currentSource = (EMBEDDED.source && EMBEDDED.source.kind) || 'log';

function markTabs() {
  tabButtons.forEach((button) => {
    button.classList.toggle('active', button.dataset.source === currentSource);
  });
}

let paused = false;
const liveActions = document.getElementById('live-actions');
const liveToggle = document.getElementById('live-toggle');
const relayoutBtn = document.getElementById('relayout');

async function refresh() {
  if (!LIVE || paused) return;
  try {
    const response = await fetch('graph.json?source=' + encodeURIComponent(currentSource),
                                 { cache: 'no-store' });
    const payload = await response.json();
    render(payload);
    if (payload.source) {
      currentSource = payload.source.kind;
      sourcePill.textContent = `source: ${payload.source.kind}`;
      sourcePill.title = payload.source.path || '';
      markTabs();
    }
    statusEl.textContent = 'live · ' + new Date().toLocaleTimeString();
    statusEl.className = 'live';
  } catch (error) {
    statusEl.textContent = 'stale (graph not reachable)';
    statusEl.className = 'stale';
  }
}

if (LIVE && tabButtons.length) {
  tabsEl.hidden = false;
  markTabs();
  tabButtons.forEach((button) => {
    button.addEventListener('click', () => {
      if (button.dataset.source === currentSource) return;
      currentSource = button.dataset.source;
      markTabs();
      refresh();
    });
  });
}

if (LIVE) {
  if (liveActions) liveActions.hidden = false;
  if (liveToggle) {
    liveToggle.addEventListener('click', () => {
      paused = !paused;
      liveToggle.textContent = paused ? 'resume' : 'pause';
      liveToggle.classList.toggle('active', paused);
      statusEl.textContent = paused ? 'paused (view frozen)' : 'fetching…';
      statusEl.className = paused ? 'stale' : '';
      if (!paused) refresh();
    });
  }
  if (relayoutBtn) relayoutBtn.addEventListener('click', () => layoutAll(true));
  statusEl.textContent = 'fetching…';
  statusEl.className = '';
  refresh();                 // don't wait POLL_MS for the first fetch
  setInterval(refresh, POLL_MS);
} else {
  statusEl.textContent = 'static · ' + stamp(EMBEDDED.generated_at);
  statusEl.className = 'static';
}
</script>
</body>
</html>
"""


def render_html(payload: Dict[str, Any], live: bool = False, poll_ms: int = 3000) -> str:
    """Return a self-contained HTML page (Cytoscape inlined, payload embedded)."""
    cytoscape_js = CYTOSCAPE_FILE.read_text(encoding="utf-8") if CYTOSCAPE_FILE.exists() else ""
    if not cytoscape_js:
        cytoscape_js = "console.error('cytoscape.min.js missing from viewer/vendor');"

    return (
        HTML_TEMPLATE.replace("__CYTOSCAPE__", cytoscape_js)
        .replace("__PAYLOAD__", json.dumps(payload).replace("</", "<\\/"))
        .replace("__LIVE__", "true" if live else "false")
        .replace("__POLL_MS__", str(int(poll_ms)))
    )


class _GraphHandler(BaseHTTPRequestHandler):
    graph_path: Path = config.ASSET_GRAPH_PATH
    log_path: Path = config.ASSET_GRAPH_PATH
    current_path: Path = config.CURRENT_GRAPH_PATH
    source: Dict[str, Any] = {}

    def _resolve(self, kind: Optional[str]) -> Tuple[Path, Dict[str, Any]]:
        """Map ``?source=log|current`` to a file and its payload metadata."""
        kind = (kind or "").strip().lower()
        if kind == "current":
            path = Path(self.current_path)
            return path, {"kind": "current", "path": str(path), "label": f"current · {path.name}"}
        if kind == "log":
            path = Path(self.log_path)
            return path, {"kind": "log", "path": str(path), "label": f"log · {path.name}"}
        path = Path(self.graph_path)
        return path, dict(self.source or {"kind": "custom", "path": str(path)})

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        parts = urlsplit(self.path)
        requested = (parse_qs(parts.query).get("source") or [None])[0]
        path, source = self._resolve(requested)

        if parts.path in ("/", "/index.html"):
            body = render_html(payload_from_path(path, source), live=True).encode()
            content_type = "text/html; charset=utf-8"
        elif parts.path == "/graph.json":
            body = json.dumps(payload_from_path(path, source)).encode()
            content_type = "application/json"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: Any) -> None:  # silence per-request noise
        return


def serve(
    graph_path: Path,
    port: int,
    open_browser: bool = False,
    source: Dict[str, Any] | None = None,
) -> None:
    source = source or {"kind": "custom", "path": str(graph_path)}
    handler = type(
        "BoundGraphHandler",
        (_GraphHandler,),
        {
            "graph_path": Path(graph_path),
            "log_path": Path(config.ASSET_GRAPH_PATH),
            "current_path": Path(config.CURRENT_GRAPH_PATH),
            "source": dict(source),
        },
    )
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"graph viewer: {url}  (source: {source.get('kind')} -> {graph_path})")
    print(f"from the host: ssh -L {port}:127.0.0.1:{port} kali@<agent-vm>  then open {url}")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Visualise the asset graph (log or current state)"
    )
    parser.add_argument(
        "--graph",
        default=None,
        help="explicit graph file (overrides --source)",
    )
    parser.add_argument(
        "--source",
        choices=["log", "current"],
        default=None,
        help="log (default): every engagement from data/asset_graph.json; "
        "current: the active state from data/current_graph.json",
    )
    parser.add_argument(
        "--current",
        action="store_true",
        help="alias for --source current",
    )
    parser.add_argument("--out", help="write a static HTML snapshot here")
    parser.add_argument("--serve", type=int, metavar="PORT", help="serve a live view")
    parser.add_argument("--open", action="store_true", help="open a browser (with --serve)")
    args = parser.parse_args()

    if args.graph:
        graph_path, kind = Path(args.graph), "custom"
    elif args.current or args.source == "current":
        graph_path, kind = Path(config.CURRENT_GRAPH_PATH), "current"
    else:
        graph_path, kind = Path(config.ASSET_GRAPH_PATH), "log"
    source = {"kind": kind, "path": str(graph_path), "label": f"{kind} · {graph_path.name}"}

    if args.serve:
        serve(graph_path, args.serve, open_browser=args.open, source=source)
        return 0

    payload = payload_from_path(graph_path, source)
    if args.out:
        out = Path(args.out)
        out.write_text(render_html(payload), encoding="utf-8")
        print(
            f"wrote {out} ({payload['counts']['nodes']} nodes, "
            f"{payload['counts']['edges']} edges, source: {kind})"
        )
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
