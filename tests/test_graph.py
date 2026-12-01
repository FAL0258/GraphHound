"""Tests for the NetworkX asset graph: schema, persistence, deltas and frontier."""

import json
import os
from pathlib import Path

import pytest

from agent.core import config
from agent.core.graph import AssetGraph, EdgeRelation, NodeType, ScanStatus
from agent.core.safety import LoopbackTargetError, ManagementTargetError, OutOfScopeTargetError


def make_graph(tmp_path: Path) -> AssetGraph:
    return AssetGraph(storage_path=tmp_path / "asset_graph.json")


# ---------------------------------------------------------------------------
# 1. Schema: Host -> Port -> Service -> Endpoint / Finding / Execution
# ---------------------------------------------------------------------------


def test_hierarchy_and_idempotent_upserts(tmp_path: Path):
    g = make_graph(tmp_path)

    h1 = g.add_host("172.20.0.10", hostnames=["portal.internal"])
    h2 = g.add_host("172.20.0.10", hostnames=["admin.internal"], os_hint="Linux")
    assert h1 == h2 == "host:172.20.0.10"
    assert g.graph.nodes[h1]["hostnames"] == ["admin.internal", "portal.internal"]
    assert g.graph.nodes[h1]["node_type"] == NodeType.HOST.value

    p1 = g.add_port(
        "172.20.0.10", 8080, service="http", product="nginx", version="1.24"
    )
    assert p1 == "port:172.20.0.10:8080:tcp"
    network_service = "service:172.20.0.10:8080:tcp"
    assert g.graph.has_node(network_service)
    assert g.graph.nodes[network_service]["product"] == "nginx"
    assert g.graph.has_edge(h1, p1, key=EdgeRelation.HAS_PORT.value)
    assert g.graph.has_edge(p1, network_service, key=EdgeRelation.RUNS_SERVICE.value)

    web = g.add_webapp("172.20.0.10", 8080, scheme="http", vhost="admin.internal")
    assert web == "service:http://admin.internal:8080"
    assert g.graph.nodes[web]["node_type"] == NodeType.SERVICE.value
    assert g.graph.has_edge(p1, web, key=EdgeRelation.RUNS_SERVICE.value)

    ep = g.add_endpoint("http://admin.internal:8080", "/.git/HEAD", status_code=200)
    assert g.graph.has_edge(web, ep, key=EdgeRelation.EXPOSES_ENDPOINT.value)

    finding = g.add_finding(
        ep,
        title="Exposed Git Repository",
        severity="high",
        evidence="ref: refs/heads/main",
        cve="CVE-2024-0001",
        cwe="CWE-538",
    )
    assert g.graph.has_edge(ep, finding, key=EdgeRelation.HAS_FINDING.value)
    assert g.graph.nodes[finding]["severity"] == "HIGH"
    assert g.graph.nodes[finding]["cve"] == "CVE-2024-0001"


def test_redirect_edges(tmp_path: Path):
    g = make_graph(tmp_path)
    src = g.add_endpoint("http://172.20.0.10", "/old", status_code=301)
    dst = g.add_redirect(src, "http://172.20.0.10/new")
    assert dst == "endpoint:http://172.20.0.10/new"
    assert g.graph.has_edge(src, dst, key=EdgeRelation.REDIRECTS_TO.value)


def test_loopback_and_management_targets_never_enter_the_graph(tmp_path: Path):
    g = make_graph(tmp_path)
    with pytest.raises(LoopbackTargetError):
        g.add_host("127.0.0.1")
    with pytest.raises(LoopbackTargetError):
        g.add_host("localhost")
    with pytest.raises(ManagementTargetError):
        g.add_endpoint("http://192.168.87.10:8080", "/")
    with pytest.raises(OutOfScopeTargetError):
        g.add_port("1.1.1.1", 80)
    assert g.graph.number_of_nodes() == 0


# ---------------------------------------------------------------------------
# 2. Frontier ranking stays bounded
# ---------------------------------------------------------------------------


def test_frontier_is_bounded_and_prioritised(tmp_path: Path):
    g = make_graph(tmp_path)
    g.add_host("172.20.0.10")
    g.add_port("172.20.0.10", 80, service="http")
    g.add_webapp("172.20.0.10", 80, vhost="dev.internal")

    for idx in range(15):
        g.add_endpoint("http://dev.internal", f"/page-{idx}", status_code=200)
    env_id = g.add_endpoint("http://dev.internal", "/.env", status_code=200)

    frontier = g.get_frontier(top_k=5)
    assert len(frontier) == 5  # bounded regardless of graph size
    assert frontier[0]["id"] == env_id  # high-value path + 200 wins

    # A 404 is noise and must rank below a live dynamic endpoint.
    noise = g.add_endpoint("http://dev.internal", "/missing", status_code=404)
    dynamic = g.add_endpoint("http://dev.internal", "/report.php?id=1", status_code=200)
    ids = [item["id"] for item in g.get_frontier(top_k=50)]
    assert ids.index(dynamic) < ids.index(noise)

    g.mark_status(env_id, ScanStatus.SCANNED)
    assert all(item["id"] != env_id for item in g.get_frontier(top_k=5))


def test_prompt_snapshot_is_compact(tmp_path: Path):
    g = make_graph(tmp_path)
    g.add_host("172.20.0.10")
    g.add_port("172.20.0.10", 22, service="ssh", product="OpenSSH", version="9.6")
    snap = g.get_prompt_snapshot(top_k=3)
    assert snap["graph_totals"]["nodes"] == 3
    assert snap["graph_totals"]["by_type"][NodeType.HOST.value] == 1
    assert len(snap["frontier_top_k"]) <= 3


# ---------------------------------------------------------------------------
# 3. Action deduplication + Execution nodes
# ---------------------------------------------------------------------------


def test_action_deduplication_is_canonical(tmp_path: Path):
    g = make_graph(tmp_path)
    is_new_1, h1 = g.record_action("nmap_scan", "172.20.0.10", {"ports": "80,443", "flags": "-sV"})
    is_new_2, h2 = g.record_action("NMAP_SCAN", "172.20.0.10/", {"flags": "-sV", "ports": "80,443"})

    assert is_new_1 is True
    assert is_new_2 is False
    assert h1 == h2
    assert g.has_executed("nmap_scan", "172.20.0.10", {"ports": "80,443", "flags": "-sV"})[0]

    execution = f"execution:{h1}"
    assert g.graph.has_node(execution)
    assert g.graph.nodes[execution]["node_type"] == NodeType.EXECUTION.value
    assert g.graph.nodes[execution]["command_hash"] == h1

    g.complete_execution(h1, 0)
    assert g.graph.nodes[execution]["exit_status"] == 0


# ---------------------------------------------------------------------------
# 4. Atomic persistence
# ---------------------------------------------------------------------------


def test_atomic_save_and_load_roundtrip(tmp_path: Path):
    db = tmp_path / "asset_graph.json"
    g = AssetGraph(storage_path=db)
    ep = g.add_endpoint("http://172.20.0.15:8080", "/swagger.json", status_code=200)
    g.add_finding(ep, title="OpenAPI spec", severity="medium")
    g.record_action("ffuf_scan", "http://172.20.0.15:8080", {"wordlist": "common.txt"}, turn=1)
    g.save()

    restored = AssetGraph.load(db)
    assert restored.graph.number_of_nodes() == g.graph.number_of_nodes()
    assert restored.graph.has_node(ep)
    assert restored.has_executed(
        "ffuf_scan", "http://172.20.0.15:8080", {"wordlist": "common.txt"}
    )[0]
    snap = restored.get_prompt_snapshot(top_k=3)
    assert snap["graph_totals"]["executed_actions"] == 1
    assert len(snap["frontier_top_k"]) <= 3


def test_save_leaves_no_temp_files(tmp_path: Path):
    db = tmp_path / "asset_graph.json"
    g = AssetGraph(storage_path=db)
    g.add_host("172.20.0.10")
    g.save()
    g.save()  # overwrite must stay atomic
    leftovers = [p.name for p in tmp_path.iterdir() if p.name != db.name]
    assert leftovers == []
    json.loads(db.read_text(encoding="utf-8"))  # always valid JSON


def test_failed_replace_keeps_previous_state(tmp_path: Path, monkeypatch):
    db = tmp_path / "asset_graph.json"
    g = AssetGraph(storage_path=db)
    g.add_host("172.20.0.10")
    g.save()
    before = db.read_text(encoding="utf-8")

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    g.add_host("172.20.0.11")
    with pytest.raises(OSError):
        g.save()
    monkeypatch.undo()

    assert db.read_text(encoding="utf-8") == before
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".asset_graph.")] == []


def test_corrupt_state_file_does_not_crash_load(tmp_path: Path):
    db = tmp_path / "asset_graph.json"
    db.write_text('{"version": "2.0", "graph": ', encoding="utf-8")
    g = AssetGraph.load(db)
    assert g.graph.number_of_nodes() == 0


# ---------------------------------------------------------------------------
# 5. Observation ingestion
# ---------------------------------------------------------------------------


def test_ingest_observation_all_kinds(tmp_path: Path):
    g = make_graph(tmp_path)
    touched = g.ingest_observation(
        [
            {"kind": "host", "ip": "172.20.0.30", "hostnames": ["lab.internal"], "status": "up"},
            {
                "kind": "port",
                "ip": "172.20.0.30",
                "port": 8080,
                "proto": "tcp",
                "service": "http",
                "product": "nginx",
                "version": "1.24.0",
                "state": "open",
            },
            {
                "kind": "service",
                "ip": "172.20.0.30",
                "port": 8080,
                "name": "http",
                "url": "http://172.20.0.30:8080",
                "product": "nginx",
                "version": "1.24.0",
            },
            {
                "kind": "endpoint",
                "url": "http://172.20.0.30:8080/admin",
                "status_code": 403,
                "content_type": "text/html",
                "redirect_to": "http://172.20.0.30:8080/login",
            },
            {
                "kind": "finding",
                "parent": "endpoint:http://172.20.0.30:8080/admin",
                "title": "Admin panel exposed",
                "severity": "medium",
                "evidence": "<h1>Admin</h1>",
                "confidence": "high",
            },
            {
                "kind": "execution",
                "tool": "nmap",
                "target": "172.20.0.30",
                "params": {"flags": "-sV"},
                "exit_status": 0,
            },
        ]
    )
    assert "host:172.20.0.30" in touched
    assert "endpoint:http://172.20.0.30:8080/admin" in touched
    assert g.graph.has_node("endpoint:http://172.20.0.30:8080/login")
    assert g.graph.has_edge(
        "endpoint:http://172.20.0.30:8080/admin",
        "endpoint:http://172.20.0.30:8080/login",
        key=EdgeRelation.REDIRECTS_TO.value,
    )
    findings = [
        n for n, d in g.graph.nodes(data=True) if d["node_type"] == NodeType.FINDING.value
    ]
    assert len(findings) == 1
    assert g.graph.nodes[findings[0]]["confidence"] == "high"


def test_ingest_observation_rejects_loopback(tmp_path: Path):
    g = make_graph(tmp_path)
    with pytest.raises(LoopbackTargetError):
        g.ingest_observation({"kind": "endpoint", "url": "http://localhost:32768/flag"})
    with pytest.raises(ValueError, match="Unknown observation kind"):
        g.ingest_observation({"kind": "mystery"})


# ---------------------------------------------------------------------------
# 6. Top-K delta
# ---------------------------------------------------------------------------


def test_top_k_delta_reports_new_nodes_and_edges(tmp_path: Path):
    g = make_graph(tmp_path)
    g.add_host("172.20.0.40")
    before = g.snapshot()

    g.add_port("172.20.0.40", 8080, service="http", product="nginx", version="1.24.0")
    web = g.add_webapp("172.20.0.40", 8080, scheme="http", vhost="app.internal")
    g.add_endpoint("http://app.internal:8080", "/.git/HEAD", status_code=200)
    delta = g.compute_top_k_delta(before, k=10)

    assert delta["counts"]["new_nodes"] >= 3
    assert delta["counts"]["new_edges"] >= 3
    assert delta["empty_delta"] is False
    assert any(n["id"] == web for n in delta["new_nodes"])
    assert "**Graph Δ**" in delta["markdown"]
    assert "Frontier Top-K" in delta["markdown"]


def test_top_k_delta_detects_changes(tmp_path: Path):
    g = make_graph(tmp_path)
    ep = g.add_endpoint("http://172.20.0.50", "/login", status_code=200)
    before = g.snapshot()
    g.mark_status(ep, ScanStatus.SCANNED)
    delta = g.compute_top_k_delta(before, k=5)
    assert delta["empty_delta"] is False
    changed = {node["id"]: node for node in delta["changed_nodes"]}
    assert ep in changed
    assert changed[ep]["changes"]["status"] == ["unscanned", "scanned"]


def test_top_k_delta_flags_redundant_repeat(tmp_path: Path):
    g = make_graph(tmp_path)
    g.add_host("172.20.0.60")
    before = g.snapshot()
    duplicate, digest = g.record_action("nmap", "172.20.0.60", {"flags": "-sV"})
    assert duplicate is True

    # A duplicate still records an Execution node, but nothing target-relevant.
    delta = g.compute_top_k_delta(before, k=5, duplicate=True, tool="nmap", target="172.20.0.60")
    assert delta["redundant_repeat"] is True
    assert "Zero-delta repeat" not in delta["markdown"] or delta["empty_delta"] is True
    assert delta["markdown"]


def test_delta_truncates_to_k(tmp_path: Path):
    g = make_graph(tmp_path)
    before = g.snapshot()
    for idx in range(30):
        g.add_endpoint("http://172.20.0.70", f"/p{idx}", status_code=200)
    delta = g.compute_top_k_delta(before, k=4)
    assert len(delta["new_nodes"]) == 4
    assert delta["counts"]["new_nodes"] >= 30
    assert delta["counts"]["truncated"] is True
    assert len(delta["markdown"]) <= config.MAX_DELTA_MARKDOWN_CHARS
