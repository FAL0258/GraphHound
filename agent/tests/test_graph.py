from pathlib import Path
from agent.core.graph import AssetGraph, ScanStatus


def test_hierarchy_and_idempotent_upserts():
    g = AssetGraph()
    h1 = g.add_host("172.20.0.10", hostnames=["portal.internal"])
    h2 = g.add_host("172.20.0.10", hostnames=["admin.internal"], os_hint="Linux")
    assert h1 == h2 == "host:172.20.0.10"
    assert g.graph.nodes[h1]["hostnames"] == ["admin.internal", "portal.internal"]

    p1 = g.add_port("172.20.0.10", 8080, service="http", product="nginx", version="1.24")
    w1 = g.add_webapp("172.20.0.10", 8080, scheme="http", vhost="admin.internal")
    e1 = g.add_endpoint("http://admin.internal:8080", "/.git/HEAD", status_code=200)
    f1 = g.add_finding(e1, title="Exposed Git Repository", severity="high", evidence="ref: refs/heads/main")

    assert g.graph.has_edge(h1, p1)
    assert g.graph.has_edge(p1, w1)
    assert g.graph.has_edge(w1, e1)
    assert g.graph.has_edge(e1, f1)


def test_o1_frontier_priority_and_bounding():
    g = AssetGraph()
    g.add_host("172.20.0.10")
    g.add_port("172.20.0.10", 80, service="http")
    g.add_webapp("172.20.0.10", 80, vhost="dev.internal")

    # Populate 15 endpoints, one of which is a high-value .env leak
    for idx in range(15):
        g.add_endpoint("http://dev.internal", f"/page-{idx}", status_code=200)
    env_id = g.add_endpoint("http://dev.internal", "/.env", status_code=200)

    frontier = g.get_frontier(top_k=5)
    assert len(frontier) == 5  # Strictly bounded regardless of total graph size
    assert frontier[0]["id"] == env_id  # Highest priority (95.0) surfaces first

    # Once marked scanned, it drops out of the frontier
    g.mark_status(env_id, ScanStatus.SCANNED)
    updated_frontier = g.get_frontier(top_k=5)
    assert all(item["id"] != env_id for item in updated_frontier)


def test_md5_action_deduplication():
    g = AssetGraph()
    is_new_1, h1 = g.record_action("nmap_scan", "172.20.0.10", {"ports": "80,443", "flags": "-sV"})
    # Reordered dict keys + trailing slash must produce identical MD5 hash
    is_new_2, h2 = g.record_action("NMAP_SCAN", "172.20.0.10/", {"flags": "-sV", "ports": "80,443"})

    assert is_new_1 is True
    assert is_new_2 is False
    assert h1 == h2


def test_atomic_save_and_load_roundtrip(tmp_path: Path):
    db_file = tmp_path / "asset_graph.json"
    g = AssetGraph(storage_path=db_file)
    ep = g.add_endpoint("http://172.20.0.15:8080", "/swagger.json", status_code=200)
    g.record_action("ffuf_scan", "http://172.20.0.15:8080", {"wordlist": "common.txt"}, turn=1)
    g.save()

    restored = AssetGraph.load(db_file)
    assert restored.graph.number_of_nodes() == g.graph.number_of_nodes()
    assert restored.graph.has_node(ep)
    already_ran, _ = restored.has_executed("ffuf_scan", "http://172.20.0.15:8080", {"wordlist": "common.txt"})
    assert already_ran is True

    snap = restored.get_prompt_snapshot(top_k=3)
    assert snap["graph_totals"]["executed_actions"] == 1
    assert len(snap["frontier_top_k"]) <= 3