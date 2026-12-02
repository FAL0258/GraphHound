"""REST interception tests for the Flask kali-server-mcp topology.

Real path in the lab:

    hermes --stdio--> ~/mcp-kali-server/client.py (FastMCP)
        --REST--> roe_proxy :5001 --> Flask API :5000 (/api/tools/<tool>, /api/command)

These tests drive the :5001 REST catch-all with a mock Flask upstream.
"""

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List

import httpx

from agent.core.graph import AssetGraph
from agent.core.roe_proxy import create_app

NMAP_STDOUT = "Nmap scan report for 172.20.0.10\n8080/tcp open http nginx 1.24.0\n"


class FlaskUpstream:
    """Records requests and mimics the Flask API's JSON envelopes."""

    def __init__(self, output: str = NMAP_STDOUT) -> None:
        self.output = output
        self.calls: List[httpx.Request] = []

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            self.calls.append(request)
            path = request.url.path
            if path.startswith("/mcp/tools/kali_tools/"):
                return httpx.Response(
                    200,
                    json={"success": True, "stdout": self.output, "return_code": 0},
                )
            if path == "/health":
                return httpx.Response(200, json={"status": "healthy", "tools_available": True})
            if path == "/api/tools/nmap":
                return httpx.Response(
                    200,
                    json={"success": True, "stdout": self.output, "stderr": "", "return_code": 0},
                )
            if path == "/api/command":
                body = json.loads(request.content or b"{}")
                return httpx.Response(
                    200,
                    json={
                        "success": True,
                        "stdout": self.output or f"ran: {body.get('command')}",
                        "return_code": 0,
                    },
                )
            return httpx.Response(404, json={"error": "not found", "path": path})

        return httpx.MockTransport(handler)


def call(app, method: str, path: str, payload: Any = None) -> httpx.Response:
    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as client:
            return await client.request(method, path, json=payload)

    return asyncio.run(_run())


def make_app(tmp_path: Path, upstream: FlaskUpstream):
    return create_app(
        upstream_transport=upstream.transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "run_events.jsonl"),
    )


def test_health_is_transparent(tmp_path: Path):
    upstream = FlaskUpstream()
    response = call(make_app(tmp_path, upstream), "GET", "/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy", "tools_available": True}


def test_tool_call_is_ingested_and_annotated(tmp_path: Path):
    upstream = FlaskUpstream()
    graph_path = tmp_path / "graph.json"
    app = create_app(upstream_transport=upstream.transport(), graph_path=graph_path)

    response = call(app, "POST", "/api/tools/nmap", {"target": "172.20.0.10", "ports": "8080"})

    assert response.status_code == 200
    body = response.json()
    assert body["success"] is True
    assert body["stdout"].startswith("Nmap scan report")
    assert "Graph Δ" in body["stdout"]
    assert "Graph Δ" in body["graph_delta"]
    assert "8080/tcp open http nginx" in body["stdout"]  # upstream text preserved

    graph = AssetGraph.load(graph_path)
    assert graph.graph.has_node("host:172.20.0.10")
    assert graph.graph.has_node("port:172.20.0.10:8080:tcp")
    assert graph.action_ledger


def test_loopback_command_is_rejected_without_upstream_io(tmp_path: Path):
    upstream = FlaskUpstream()
    response = call(
        make_app(tmp_path, upstream), "POST", "/api/tools/nmap", {"command": "nmap -sV 127.0.0.1"}
    )
    assert response.status_code == 403
    body = response.json()
    assert body["roe_violation"] is True
    assert "192.168.87.20" in body["error"]
    assert upstream.calls == []


def test_destructive_command_is_rejected(tmp_path: Path):
    upstream = FlaskUpstream()
    response = call(
        make_app(tmp_path, upstream), "POST", "/api/command", {"command": "rm -rf /"}
    )
    assert response.status_code == 403
    assert "RoE rejection" in response.json()["error"]
    assert upstream.calls == []


def test_targetless_command_is_allowed_but_annotated(tmp_path: Path):
    """`cat /flag` has no target but is harmless: allow, and still graph-annotate."""
    upstream = FlaskUpstream(output="FLAG{rest_proxy_capture}")
    response = call(
        make_app(tmp_path, upstream), "POST", "/api/command", {"command": "cat /flag"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["success"] is True
    assert "ALERT" in body["stdout"] and "FLAG{rest_proxy_capture}" in body["stdout"]
    assert len(upstream.calls) == 1


def test_duplicate_scanner_call_is_blocked(tmp_path: Path):
    upstream = FlaskUpstream()
    app = make_app(tmp_path, upstream)
    payload = {"target": "172.20.0.10", "ports": "8080"}

    first = call(app, "POST", "/api/tools/nmap", payload)
    assert first.json()["success"] is True

    second = call(app, "POST", "/api/tools/nmap", payload)
    body = second.json()
    assert body["duplicate_action"] is True
    assert "zero graph delta" in body["error"]
    assert len(upstream.calls) == 1


def test_generic_commands_are_not_deduplicated(tmp_path: Path):
    upstream = FlaskUpstream(output="ok")
    app = make_app(tmp_path, upstream)
    payload = {"command": "cat /etc/hostname"}
    assert call(app, "POST", "/api/command", payload).status_code == 200
    assert call(app, "POST", "/api/command", payload).status_code == 200
    assert len(upstream.calls) == 2


def test_mcp_tool_facade_is_also_intercepted_and_deduped(tmp_path: Path):
    """server.py also exposes /mcp/tools/kali_tools/<tool> - cover both shapes."""
    upstream = FlaskUpstream()
    app = make_app(tmp_path, upstream)
    payload = {"target": "172.20.0.10", "ports": "8080"}

    first = call(app, "POST", "/mcp/tools/kali_tools/nmap", payload)
    assert first.status_code == 200
    assert "Graph Δ" in first.json()["stdout"]

    second = call(app, "POST", "/mcp/tools/kali_tools/nmap", payload)
    assert second.json()["duplicate_action"] is True
    assert len(upstream.calls) == 1


def test_upstream_unreachable_returns_502(tmp_path: Path):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    app = create_app(upstream_transport=httpx.MockTransport(handler), graph_path=tmp_path / "g.json")
    response = call(app, "POST", "/api/tools/nmap", {"target": "172.20.0.10"})
    assert response.status_code == 502
    assert "unreachable" in response.json()["error"]


def test_shell_payload_allows_interpreters_and_pipes(tmp_path: Path):
    upstream = FlaskUpstream(output="uid=0(root)")
    app = make_app(tmp_path, upstream)
    for command in ("bash -c 'id; whoami'", "python3 -c \"print(1)\"", "cat /etc/passwd | head -5"):
        response = call(app, "POST", "/api/command", {"command": command})
        assert response.status_code == 200, (command, response.text)
    assert len(upstream.calls) == 3


def test_shell_payload_blocks_loopback_and_floods(tmp_path: Path):
    upstream = FlaskUpstream()
    app = make_app(tmp_path, upstream)
    for command in (
        "curl -s http://127.0.0.1:8080/admin",
        "nmap -T5 -sV 172.16.0.5",
        "bash -c 'rm -rf /tmp/x'",
        "iptables -F",
    ):
        response = call(app, "POST", "/api/command", {"command": command})
        assert response.status_code == 403, command
        assert response.json()["roe_violation"] is True
    assert upstream.calls == []


def test_unknown_envelope_keeps_payload_and_stores_summary(tmp_path: Path):
    """A reply with no recognised text field must not be dropped or corrupted."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"success": True, "ports": [{"port": 8080, "state": "open"}]},
        )

    app = create_app(upstream_transport=httpx.MockTransport(handler), graph_path=tmp_path / "g.json")
    response = call(app, "POST", "/api/tools/nmap", {"target": "172.20.0.10"})
    body = response.json()
    assert body["ports"] == [{"port": 8080, "state": "open"}]  # untouched
    assert "Graph Δ" in body["graph_summary"]


def read_events(tmp_path: Path):
    path = tmp_path / "run_events.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_ingest_is_recorded_in_the_run_ledger(tmp_path: Path):
    upstream = FlaskUpstream()
    app = make_app(tmp_path, upstream)

    call(app, "POST", "/api/tools/nmap", {"target": "192.168.87.20", "ports": "8080"})

    events = read_events(tmp_path)
    assert len(events) == 1
    event = events[0]
    assert event["event"] == "ingest"
    assert event["tool"] == "nmap"
    assert event["source"] == "rest"
    assert event["parser"] == "nmap_text"
    assert event["ok"] is True
    assert event["new_nodes"] >= 1
    assert event["delta_chars"] > 0
    assert event["ts"]


def test_duplicate_and_block_events_are_recorded(tmp_path: Path):
    upstream = FlaskUpstream()
    app = make_app(tmp_path, upstream)
    payload = {"target": "172.20.0.10", "ports": "8080"}

    call(app, "POST", "/api/tools/nmap", payload)
    call(app, "POST", "/api/tools/nmap", payload)  # duplicate
    call(app, "POST", "/api/command", {"command": "curl http://127.0.0.1:8080/"})  # blocked

    events = read_events(tmp_path)
    kinds = [event["event"] for event in events]
    assert kinds == ["ingest", "duplicate", "blocked"]
    assert events[1]["action_md5"]
    assert "RoE rejection" in events[2]["reason"]
    assert "loopback" in events[2]["reason"]


def test_wrapper_commands_are_attributed_to_the_real_binary(tmp_path: Path):
    from agent.core.roe_proxy import _tool_from_rest_path

    cases = {
        "timeout 380 python3 /home/kali/cgi_sweep3.py": "python3",
        "sudo -u kali python3 /home/kali/x.py": "python3",
        "env FOO=1 bash /tmp/run.sh": "bash",
        "timeout 60 curl -s http://192.168.87.20:1/": "curl",
        "curl -H 'Host: x' http://192.168.87.20:1/": "curl",
    }
    for command, expected in cases.items():
        assert _tool_from_rest_path("/api/command", {"command": command}) == expected


def test_upstream_timeout_returns_504_and_records_event(tmp_path: Path):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("upstream too slow", request=request)

    events_path = tmp_path / "run_events.jsonl"
    app = create_app(
        upstream_transport=httpx.MockTransport(handler),
        graph_path=tmp_path / "g.json",
        run_events_path=str(events_path),
    )
    response = call(app, "POST", "/api/command", {"command": "nmap -sV 172.20.0.10"})
    assert response.status_code == 504
    body = response.json()
    assert body["timeout"] is True
    assert "under ~180s" in body["error"]
    assert body["command"] == "nmap -sV 172.20.0.10"

    events = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
    assert events and events[0]["event"] == "timeout"
    assert events[0]["proxy_ceiling_s"] == 270
    assert events[0]["command"].startswith("nmap -sV")


def test_ingest_event_records_elapsed_time(tmp_path: Path):
    upstream = FlaskUpstream()
    app = make_app(tmp_path, upstream)
    call(app, "POST", "/api/tools/nmap", {"target": "172.20.0.10", "ports": "8080"})
    event = read_events(tmp_path)[0]
    assert "elapsed_s" in event and event["elapsed_s"] >= 0


def test_zero_yield_call_warns_about_known_open_ports(tmp_path: Path):
    """A poll to a stale port must be told what the graph already knows."""
    from agent.core.graph import AssetGraph, ScanStatus

    graph_path = tmp_path / "graph.json"
    seeded = AssetGraph(storage_path=graph_path)
    seeded.add_port("192.168.87.20", 38333, service="http")
    seeded.add_webapp("192.168.87.20", 38333, scheme="http")
    seeded.save()

    upstream = FlaskUpstream(output="closed, probe 8\n")
    app = create_app(
        upstream_transport=upstream.transport(),
        graph_path=graph_path,
        run_events_path=str(tmp_path / "events.jsonl"),
    )

    # same port: reminder only
    same = call(app, "POST", "/api/command", {"command": "python3 /home/kali/a15_poll.py --port 38333"})
    text = same.json()["stdout"]
    assert "⚠ SURFACE" in text
    assert "38333" in text

    # different (advertised) port: explicit mismatch warning
    other = call(app, "POST", "/api/command", {"command": "python3 /home/kali/a15_poll.py --port 40123"})
    assert "NOT among them" in other.json()["stdout"]
