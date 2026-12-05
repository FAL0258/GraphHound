"""Engagement scoping: instance isolation, host correlation, migration, CLI."""

import asyncio
import json
from pathlib import Path

import httpx

from agent.core import config
from agent.core.graph import AssetGraph
from agent.core.scope import ScopeStore
from agent.core.roe_proxy import create_app

HOST = config.TARGET_VM_IP


def nmap_payload(target: str) -> dict:
    return {"target": target, "ports": "80"}


class Upstream:
    def __init__(self, stdout: str = "Nmap scan report for 192.168.87.20\n80/tcp open http\n"):
        self.stdout = stdout
        self.calls = []

    def transport(self):
        def handler(request: httpx.Request) -> httpx.Response:
            self.calls.append(request)
            return httpx.Response(200, json={"success": True, "stdout": self.stdout, "return_code": 0})

        return httpx.MockTransport(handler)


def post(app, path: str, payload: dict) -> dict:
    async def _run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as client:
            return await client.post(path, json=payload)

    return asyncio.run(_run()).json()


# ---------------------------------------------------------------------------
# store semantics
# ---------------------------------------------------------------------------


def test_instances_on_the_shared_host_are_isolated(tmp_path):
    store = ScopeStore(tmp_path / "g.json")
    first = store.graph_for(f"{HOST}:40565")
    second = store.graph_for(f"{HOST}:46411")

    assert first is not second
    assert sorted(store.engagements) == [f"{HOST}:40565", f"{HOST}:46411"]
    assert store.engagements[f"{HOST}:40565"].kind == "instance"
    assert store.active == f"{HOST}:46411"          # most recent target wins
    # One challenge is worked at a time: opening the second closes the first, so
    # returning to the reused port starts a new generation instead of merging.
    assert store.engagements[f"{HOST}:40565"].closed_at
    store.graph_for(f"{HOST}:40565")
    assert store.active == f"{HOST}:40565#2"


def test_host_mode_correlates_ports_of_one_box(tmp_path):
    store = ScopeStore(tmp_path / "g.json", mode="host")
    web = store.graph_for(f"{HOST}:80")
    ssh = store.graph_for(f"{HOST}:22")
    assert web is ssh
    assert list(store.engagements) == [HOST]
    assert store.engagements[HOST].kind == "host"


def test_targetless_calls_stick_to_the_active_engagement(tmp_path):
    store = ScopeStore(tmp_path / "g.json")
    first = store.graph_for(f"{HOST}:40565")
    assert store.graph_for("python3") is first
    other = store.graph_for(f"{HOST}:46411")
    assert store.graph_for("python3") is other


def test_explicit_scope_overrides_detection(tmp_path):
    store = ScopeStore(tmp_path / "g.json")
    engagement = store.resolve(f"{HOST}:40565", explicit="ch_084")
    assert engagement.id == "ch_084" and engagement.kind == "manual"


def test_save_load_roundtrip_keeps_every_engagement(tmp_path):
    path = tmp_path / "g.json"
    store = ScopeStore(path)
    store.graph_for(f"{HOST}:40565").add_port(HOST, 80)
    store.graph_for(f"{HOST}:46411").add_port(HOST, 8080)
    store.save()

    reloaded = ScopeStore.load(path)
    assert sorted(reloaded.engagements) == [f"{HOST}:40565", f"{HOST}:46411"]
    assert reloaded.engagements[f"{HOST}:40565"].graph.graph.number_of_nodes() == 2
    assert reloaded.active in reloaded.engagements


def test_legacy_single_graph_is_migrated(tmp_path):
    path = tmp_path / "g.json"
    legacy = AssetGraph(storage_path=path)
    legacy.add_port(HOST, 80)
    legacy.save()

    store = ScopeStore.load(path)
    assert store.active == "legacy"
    assert store.engagements["legacy"].kind == "legacy"
    assert store.engagements["legacy"].graph.graph.number_of_nodes() == 2
    # a real target creates a fresh engagement and does not touch history
    fresh = store.graph_for(f"{HOST}:40565")
    assert fresh is not store.engagements["legacy"].graph
    assert fresh.graph.number_of_nodes() == 0


def test_target_vm_without_port_stays_put(tmp_path):
    store = ScopeStore(tmp_path / "g.json")
    first = store.graph_for(f"{HOST}:40565")
    assert store.graph_for(HOST) is first  # ambiguous shared host -> sticky


# ---------------------------------------------------------------------------
# proxy integration (scoping enabled)
# ---------------------------------------------------------------------------


def scoped_app(tmp_path, mode="auto", upstream=None):
    upstream = upstream or Upstream()
    app = create_app(
        upstream_transport=upstream.transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
    )
    app.state.scoping = True
    app.state.scope_mode = mode
    return app, upstream


def test_proxy_isolates_challenges_and_allows_repeat_scan(tmp_path):
    app, upstream = scoped_app(tmp_path)
    first = post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40565"))
    second = post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:46411"))

    assert "Graph Δ" in first["stdout"]
    assert "Graph Δ" in second["stdout"]
    assert second.get("duplicate_action") is not True
    assert len(upstream.calls) == 2

    store = ScopeStore.load(tmp_path / "graph.json")
    assert sorted(store.engagements) == [f"{HOST}:40565", f"{HOST}:46411"]
    # the second engagement's frontier knows nothing about the first challenge
    second_graph = store.engagements[f"{HOST}:46411"].graph
    assert all(not node.startswith(f"endpoint:http://{HOST}:40565") for node in second_graph.graph.nodes)


def test_proxy_host_mode_correlates_one_box(tmp_path):
    app, upstream = scoped_app(tmp_path, mode="host")
    post(app, "/api/tools/nmap", {"target": f"{HOST}:80", "ports": "80"})
    post(app, "/api/tools/nmap", {"target": f"{HOST}:22", "ports": "22"})

    store = ScopeStore.load(tmp_path / "graph.json")
    assert list(store.engagements) == [HOST]
    assert len(upstream.calls) == 2


def test_healthz_reports_scoping(tmp_path):
    app, _ = scoped_app(tmp_path)
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40565"))

    async def _run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as client:
            return await client.get("/healthz")

    body = asyncio.run(_run()).json()
    assert body["scoping"]["enabled"] is True
    assert body["scoping"]["active"] == f"{HOST}:40565"
    assert body["scoping"]["count"] == 1


# ---------------------------------------------------------------------------
# CLI + viewer
# ---------------------------------------------------------------------------


def test_cli_scopes_and_lookup(tmp_path, capsys):
    from agent.core import graph_cli

    app, _ = scoped_app(tmp_path)
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40565"))

    db = str(tmp_path / "graph.json")
    import sys

    argv = sys.argv
    try:
        sys.argv = ["graph_cli", "--log", db, "scopes"]
        graph_cli.main()
        out = capsys.readouterr().out
        assert f"{HOST}:40565" in out and '"scoped": true' in out

        sys.argv = ["graph_cli", "--db", str(tmp_path / "current_graph.json"), "lookup", "--host", HOST]
        graph_cli.main()
        out = capsys.readouterr().out
        assert '"open_ports"' in out
    finally:
        sys.argv = argv


def test_viewer_merges_scopes_and_exposes_a_selector(tmp_path):
    from agent.core.viz import payload_from_path, render_html

    app, _ = scoped_app(tmp_path)
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40565"))
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:46411"))

    payload = payload_from_path(tmp_path / "graph.json")
    assert {scope["id"] for scope in payload["scopes"]} == {f"{HOST}:40565", f"{HOST}:46411"}
    assert all(node["data"]["scope"] for node in payload["elements"]["nodes"])
    ids = [node["data"]["id"] for node in payload["elements"]["nodes"]]
    assert all("::" in node_id for node_id in ids)  # namespaced, no cross-scope collisions

    html = render_html(payload)
    assert 'id="scope-picker"' in html
    assert "populateScopes" in html
    assert "currentScope" in html


# ---------------------------------------------------------------------------
# proxy --mode semantics
# ---------------------------------------------------------------------------


def test_mode_engagement_is_a_single_accumulating_file(tmp_path):
    app = create_app(
        upstream_transport=Upstream().transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
        proxy_mode="engagement",
    )
    assert app.state.mode == "engagement" and app.state.scoping is False

    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40565"))
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:46411"))

    raw = json.loads((tmp_path / "graph.json").read_text())
    assert "engagements" not in raw          # one graph == the log
    ports = {node["port"] for node in raw["graph"]["nodes"] if node.get("port")}
    assert {40565, 46411} <= ports             # both challenges accumulated in one graph
    assert raw["action_ledger"]              # history kept in one place


def test_mode_challenge_isolates_and_projects_the_active_graph(tmp_path, monkeypatch):
    current = tmp_path / "current_graph.json"
    monkeypatch.setattr(config, "CURRENT_GRAPH_PATH", current)

    app = create_app(
        upstream_transport=Upstream().transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
        proxy_mode="challenge",
    )
    assert app.state.mode == "challenge" and app.state.scoping is True

    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40565"))
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:46411"))

    log = json.loads((tmp_path / "graph.json").read_text())
    assert sorted(log["engagements"]) == [f"{HOST}:40565", f"{HOST}:46411"]

    assert current.exists()
    projection = json.loads(current.read_text())
    assert projection["version"] == "2.0"       # plain graph, easy to inspect/reset
    assert projection["graph"]["nodes"]


def test_engagement_mode_also_writes_the_current_state_file(tmp_path, monkeypatch):
    current = tmp_path / "current_graph.json"
    monkeypatch.setattr(config, "CURRENT_GRAPH_PATH", current)

    app = create_app(
        upstream_transport=Upstream().transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
        proxy_mode="engagement",
    )
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40565"))

    assert current.exists()
    projection = json.loads(current.read_text())
    assert projection["graph"]["nodes"]
    # engagement mode keeps log and state in sync (same content, two roles)
    log = json.loads((tmp_path / "graph.json").read_text())
    assert len(log["graph"]["nodes"]) == len(projection["graph"]["nodes"])


def test_challenge_window_is_deprecated_but_accepted():
    from agent.core.roe_proxy import strategy_deprecation_notice

    assert strategy_deprecation_notice(None) is None
    notice = strategy_deprecation_notice(600)
    assert notice and "deprecated" in notice and "ignored" in notice
    assert "--mode engagement" in notice


def test_challenge_mode_is_strict_per_port(tmp_path, monkeypatch):
    """No window: two published ports are two challenges, by design."""
    monkeypatch.setattr(config, "CURRENT_GRAPH_PATH", tmp_path / "current.json")
    app = create_app(
        upstream_transport=Upstream().transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
        proxy_mode="challenge",
    )
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40565"))
    post(app, "/api/tools/nmap", nmap_payload(f"{HOST}:40580"))

    log = json.loads((tmp_path / "graph.json").read_text())
    assert sorted(log["engagements"]) == [f"{HOST}:40565", f"{HOST}:40580"]


def test_reused_published_port_starts_a_new_generation(tmp_path):
    """HunXiang recycles ports; two challenges must never share one engagement."""
    store = ScopeStore(tmp_path / "g.json")

    first = store.graph_for(f"{HOST}:40565")
    first.add_port(HOST, 80)
    endpoint = first.add_endpoint(f"http://{HOST}:40565", "/flag", status_code=200)
    first.add_finding(endpoint, "flag A", "CRITICAL", "flag{AAAA}", "flag")

    store.graph_for(f"{HOST}:46411")          # the next challenge, different port
    third = store.graph_for(f"{HOST}:40565")  # a later challenge reuses the port
    assert third is not first
    assert store.active == f"{HOST}:40565#2"
    assert store.engagements[f"{HOST}:40565"].closed_at

    endpoint2 = third.add_endpoint(f"http://{HOST}:40565", "/flag", status_code=200)
    third.add_finding(endpoint2, "flag B", "CRITICAL", "flag{BBBB}", "flag")

    def flags(engagement):
        return [
            data["evidence"]
            for _, data in engagement.graph.graph.nodes(data=True)
            if data.get("artifact_type") == "flag"
        ]

    assert flags(store.engagements[f"{HOST}:40565"]) == ["flag{AAAA}"]
    assert flags(store.engagements[f"{HOST}:40565#2"]) == ["flag{BBBB}"]


def test_closed_engagements_are_never_reused(tmp_path):
    store = ScopeStore(tmp_path / "g.json")
    first = store.graph_for(f"{HOST}:40565")
    store.close(store.active)

    again = store.graph_for(f"{HOST}:40565")
    assert store.active == f"{HOST}:40565#2"
    assert again is not first


def test_flags_remember_the_command_that_found_them(tmp_path):
    from agent.core.graph import AssetGraph

    graph = AssetGraph(storage_path=tmp_path / "g.json")
    endpoint = graph.add_endpoint(f"http://{HOST}:40565", "/flag", status_code=200)
    finding = graph.add_finding(
        endpoint, "Flag artefact captured", "CRITICAL", "flag{AAAA}", "flag",
        source_command="python3 /home/kali/ch_flag.py",
    )
    assert graph.graph.nodes[finding]["command"] == "python3 /home/kali/ch_flag.py"
    assert graph.graph.nodes[finding]["created_at"]


def test_challenge_hint_splits_a_reused_port(tmp_path):
    """Two challenges on the same port, identified by script name, must not merge."""
    store = ScopeStore(tmp_path / "g.json")

    first = store.graph_for(f"{HOST}:35601", hint="ch_apex-002-25")
    endpoint = first.add_endpoint(f"http://{HOST}:35601", "/flag", status_code=200)
    first.add_finding(endpoint, "f", "CRITICAL", "flag{AAAA}", "flag")

    second = store.graph_for(f"{HOST}:35601", hint="ch_apex-004-25")
    endpoint2 = second.add_endpoint(f"http://{HOST}:35601", "/flag", status_code=200)
    second.add_finding(endpoint2, "f", "CRITICAL", "flag{BBBB}", "flag")

    assert first is not second
    assert store.active == f"{HOST}:35601#2"
    assert store.engagements[f"{HOST}:35601"].challenge_hint == "ch_apex-002-25"
    assert store.engagements[f"{HOST}:35601#2"].challenge_hint == "ch_apex-004-25"


def test_same_hint_keeps_one_engagement(tmp_path):
    store = ScopeStore(tmp_path / "g.json")
    first = store.graph_for(f"{HOST}:35601", hint="ch_apex-002-25")
    again = store.graph_for(f"{HOST}:35601", hint="ch_apex-002-25")
    assert first is again


def test_proxy_scopes_script_driven_calls_by_discovered_port(tmp_path, monkeypatch):
    """`python3 ch_x.py` has no target on argv; the script's URL decides the engagement."""
    monkeypatch.setattr(config, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))
    (tmp_path / "ch_APEX-002-25_x4.py").write_text("BASE='http://192.168.87.20:35601'\n")
    (tmp_path / "ch_APEX-004-25_x2.py").write_text("BASE='http://192.168.87.20:35602'\n")
    monkeypatch.setattr(config, "CURRENT_GRAPH_PATH", tmp_path / "current.json")

    app = create_app(
        upstream_transport=Upstream(stdout="flag{AAAA}\n").transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
        proxy_mode="challenge",
    )
    for script in ("ch_APEX-002-25_x4.py", "ch_APEX-004-25_x2.py"):
        post(app, "/api/command", {"command": f"timeout 90 python3 {tmp_path / script}"})

    store = ScopeStore.load(tmp_path / "graph.json")
    assert sorted(store.engagements) == [f"{HOST}:35601", f"{HOST}:35602"], store.engagements


def test_proxy_splits_same_port_when_the_script_names_another_challenge(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))
    (tmp_path / "ch_APEX-002-25_a.py").write_text("BASE='http://192.168.87.20:35601'\n")
    (tmp_path / "ch_APEX-004-25_b.py").write_text("BASE='http://192.168.87.20:35601'\n")
    monkeypatch.setattr(config, "CURRENT_GRAPH_PATH", tmp_path / "current.json")

    app = create_app(
        upstream_transport=Upstream(stdout="flag{AAAA}\n").transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
        proxy_mode="challenge",
    )
    for script in ("ch_APEX-002-25_a.py", "ch_APEX-004-25_b.py"):
        post(app, "/api/command", {"command": f"timeout 90 python3 {tmp_path / script}"})

    store = ScopeStore.load(tmp_path / "graph.json")
    assert sorted(store.engagements) == [f"{HOST}:35601", f"{HOST}:35601#2"], store.engagements


def test_hint_only_calls_get_their_own_engagement(tmp_path):
    """Scripts whose target is an f-string still carry the challenge id in their name."""
    store = ScopeStore(tmp_path / "g.json")
    engagement = store.resolve("192.168.87.20", hint="ch_apex-008-25")
    assert engagement.id == "ch_apex-008-25"
    assert engagement.kind == "hint"

    joined = store.resolve("192.168.87.20:45211", hint="ch_apex-008-25")
    assert joined is engagement
    assert "192.168.87.20:45211" in joined.targets

    other = store.resolve("192.168.87.20", hint="ch_apex-009-25")
    assert other.id == "ch_apex-009-25"
    assert store.engagements["ch_apex-008-25"].closed_at  # previous instance retired


def test_proxy_learns_ports_from_a_python_port_walk(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))
    monkeypatch.setattr(config, "CURRENT_GRAPH_PATH", tmp_path / "current.json")
    script = tmp_path / "ch_APEX-008-25_x.py"
    script.write_text(
        "import requests\n"
        "for port in [45211, 37141]:\n"
        "    BASE = f'http://192.168.87.20:{port}'\n"
        "    print(f'=== {port}: 200')\n"
    )
    stdout = "=== 45211: 200\n=== 37141: 403\n"
    app = create_app(
        upstream_transport=Upstream(stdout=stdout).transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
        proxy_mode="challenge",
    )
    post(app, "/api/command", {"command": f"timeout 60 python3 {script}"})

    store = ScopeStore.load(tmp_path / "graph.json")
    assert list(store.engagements) == ["ch_apex-008-25"], store.engagements
    graph = store.engagements["ch_apex-008-25"].graph
    ports = {
        data.get("port")
        for _, data in graph.graph.nodes(data=True)
        if data.get("node_type") == "Port"
    }
    assert {45211, 37141} <= ports
    statuses = {
        data.get("url"): data.get("status_code")
        for _, data in graph.graph.nodes(data=True)
        if data.get("node_type") == "Endpoint" and data.get("path") == "/"
    }
    assert statuses.get("http://192.168.87.20:45211/") == 200
