"""Tests for the MCP RoE proxy (:5001 -> :5000) using an in-memory upstream."""

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
import pytest

from agent.core import config
from agent.core.graph import AssetGraph
from agent.core.roe_proxy import (
    DUPLICATE_ACTION_CODE,
    ROE_VIOLATION_CODE,
    UPSTREAM_ERROR_CODE,
    create_app,
)

ACCEPT = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


def tool_call(tool: str, arguments: Dict[str, Any], request_id: int = 1) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


class Upstream:
    """Records forwarded requests and replays a canned kali-server-mcp response."""

    def __init__(
        self,
        result_text: str = "",
        content_type: str = "application/json",
        status_code: int = 200,
        raise_error: bool = False,
        raw_body: Optional[bytes] = None,
    ) -> None:
        self.result_text = result_text
        self.content_type = content_type
        self.status_code = status_code
        self.raise_error = raise_error
        self.raw_body = raw_body
        self.requests: List[httpx.Request] = []

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            if self.raise_error:
                raise httpx.ConnectError("connection refused", request=request)
            if self.raw_body is not None:
                return httpx.Response(
                    self.status_code,
                    content=self.raw_body,
                    headers={"content-type": self.content_type},
                )
            body = json.loads(request.content or b"{}")
            payload = {
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "result": {
                    "content": [{"type": "text", "text": self.result_text}],
                    "isError": False,
                },
            }
            return httpx.Response(
                self.status_code,
                json=payload,
                headers={"content-type": self.content_type, "mcp-session-id": "sess-1"},
            )

        return httpx.MockTransport(handler)


def post(app, payload: Dict[str, Any]) -> httpx.Response:
    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as client:
            return await client.post("/mcp", json=payload, headers=ACCEPT)

    return asyncio.run(_run())


def get(app, path: str = "/mcp") -> httpx.Response:
    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as client:
            return await client.get(path, headers={"accept": "text/event-stream"})

    return asyncio.run(_run())


NMAP_OUTPUT = """Nmap scan report for 172.20.0.10
8080/tcp open http nginx 1.24.0
exit_code: 0
"""


# ---------------------------------------------------------------------------
# Pre-flight gate
# ---------------------------------------------------------------------------


def test_localhost_target_is_rejected_before_forwarding(tmp_path: Path):
    upstream = Upstream()
    app = create_app(upstream_transport=upstream.transport(), graph_path=tmp_path / "g.json")

    response = post(app, tool_call("http_probe", {"url": "http://localhost:32768/flag"}))

    assert response.status_code == 200
    body = response.json()
    assert body["error"]["code"] == ROE_VIOLATION_CODE
    assert "192.168.87.20" in body["error"]["message"]
    assert body["error"]["message"].lower().count("roe rejection") == 1
    assert body["error"]["data"]["roe_violation"] is True
    assert upstream.requests == []  # nothing reached kali-server-mcp


def test_management_and_wan_targets_are_rejected(tmp_path: Path):
    upstream = Upstream()
    app = create_app(upstream_transport=upstream.transport(), graph_path=tmp_path / "g.json")

    for target in ("http://192.168.87.10:8080/", "http://1.1.1.1/"):
        response = post(app, tool_call("http_probe", {"url": target}))
        assert response.json()["error"]["code"] == ROE_VIOLATION_CODE
    assert upstream.requests == []


def test_flood_flags_are_rejected(tmp_path: Path):
    upstream = Upstream()
    app = create_app(upstream_transport=upstream.transport(), graph_path=tmp_path / "g.json")

    response = post(
        app, tool_call("nmap_scan", {"command": "nmap -T5 -sV 172.20.0.10", "target": "172.20.0.10"})
    )
    assert response.json()["error"]["code"] == ROE_VIOLATION_CODE
    assert "T5" in response.json()["error"]["message"]
    assert upstream.requests == []


# ---------------------------------------------------------------------------
# Forwarding, ingestion and Top-K delta
# ---------------------------------------------------------------------------


def test_approved_call_is_forwarded_and_ingested(tmp_path: Path):
    upstream = Upstream(result_text=NMAP_OUTPUT)
    graph_path = tmp_path / "graph.json"
    app = create_app(upstream_transport=upstream.transport(), graph_path=graph_path)

    payload = tool_call("nmap_scan", {"command": "nmap -sV -Pn -T4 172.20.0.10", "target": "172.20.0.10"})
    response = post(app, payload)

    assert response.status_code == 200
    assert response.headers.get("mcp-session-id") == "sess-1"
    assert len(upstream.requests) == 1
    assert json.loads(upstream.requests[0].content) == payload

    result_text = "\n".join(item["text"] for item in response.json()["result"]["content"])
    assert "[RoE-PROXY]" in result_text
    assert "Graph Δ" in result_text
    assert "Frontier Top-K" in result_text
    assert "8080/tcp open http nginx" in result_text  # upstream evidence preserved

    graph = AssetGraph.load(graph_path)
    assert graph.graph.has_node("host:172.20.0.10")
    assert graph.graph.has_node("port:172.20.0.10:8080:tcp")
    assert graph.graph.has_node("service:http://172.20.0.10:8080")
    assert graph.action_ledger  # execution recorded for dedup


def test_flag_in_output_produces_critical_alert(tmp_path: Path):
    upstream = Upstream(result_text="cat /flag\nFLAG{proxy_captured_001}\nexit_code: 0")
    graph_path = tmp_path / "graph.json"
    app = create_app(upstream_transport=upstream.transport(), graph_path=graph_path)

    response = post(
        app,
        tool_call("http_probe", {"url": "http://172.20.0.10:8080/admin", "method": "GET"}),
    )

    text = "\n".join(item["text"] for item in response.json()["result"]["content"])
    assert "ALERT" in text and "FLAG{proxy_captured_001}" in text

    graph = AssetGraph.load(graph_path)
    severities = [
        data["severity"]
        for _, data in graph.graph.nodes(data=True)
        if data.get("node_type") == "Finding"
    ]
    assert "CRITICAL" in severities


def test_initialize_and_tools_list_pass_through_untouched(tmp_path: Path):
    upstream = Upstream()
    app = create_app(upstream_transport=upstream.transport(), graph_path=tmp_path / "g.json")

    init_payload = {"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
    response = post(app, init_payload)
    assert response.status_code == 200
    assert response.json()["result"]["content"][0]["text"] == ""
    assert json.loads(upstream.requests[0].content) == init_payload


# ---------------------------------------------------------------------------
# Deduplication, upstream failures, transports
# ---------------------------------------------------------------------------


def test_duplicate_tool_call_is_blocked_with_frontier(tmp_path: Path):
    upstream = Upstream(result_text=NMAP_OUTPUT)
    graph_path = tmp_path / "graph.json"
    app = create_app(upstream_transport=upstream.transport(), graph_path=graph_path)

    payload = tool_call("nmap_scan", {"command": "nmap -sV 172.20.0.10", "target": "172.20.0.10"})
    first = post(app, payload)
    assert "result" in first.json()

    second = post(app, {**payload, "id": 2})
    body = second.json()
    assert body["error"]["code"] == DUPLICATE_ACTION_CODE
    assert "zero graph delta" in body["error"]["message"]
    assert body["error"]["data"]["frontier_top_k"]
    assert len(upstream.requests) == 1  # repeat never reached the scanner


def test_upstream_unreachable_returns_jsonrpc_error(tmp_path: Path):
    upstream = Upstream(raise_error=True)
    app = create_app(upstream_transport=upstream.transport(), graph_path=tmp_path / "g.json")

    response = post(app, tool_call("nmap_scan", {"target": "172.20.0.10"}))
    body = response.json()
    assert body["error"]["code"] == UPSTREAM_ERROR_CODE
    assert "kali-server-mcp unreachable" in body["error"]["message"]


def test_sse_tool_result_is_rewritten(tmp_path: Path):
    frame = {
        "jsonrpc": "2.0",
        "id": 3,
        "result": {"content": [{"type": "text", "text": NMAP_OUTPUT}], "isError": False},
    }
    sse_body = (
        "event: message\ndata: " + json.dumps(frame) + "\n\n"
    ).encode("utf-8")
    upstream = Upstream(content_type="text/event-stream", raw_body=sse_body)
    graph_path = tmp_path / "graph.json"
    app = create_app(upstream_transport=upstream.transport(), graph_path=graph_path)

    response = post(app, tool_call("nmap_scan", {"target": "172.20.0.10"}, request_id=3))

    assert response.headers["content-type"].startswith("text/event-stream")
    text = response.text
    assert "Graph Δ" in text
    assert "event: message" in text
    assert AssetGraph.load(graph_path).graph.has_node("host:172.20.0.10")


def test_get_stream_is_passed_through(tmp_path: Path):
    sse_body = b"event: ping\ndata: {}\n\n"
    upstream = Upstream(content_type="text/event-stream", raw_body=sse_body)
    app = create_app(upstream_transport=upstream.transport(), graph_path=tmp_path / "g.json")

    response = get(app)
    assert response.status_code == 200
    assert response.content == sse_body


def test_healthz_exposes_timeout_hierarchy(tmp_path: Path):
    app = create_app(upstream_transport=Upstream().transport(), graph_path=tmp_path / "g.json")
    response = get(app, "/healthz")
    body = response.json()
    assert body["status"] == "ok"
    assert body["timeouts"] == config.TIMEOUT_HIERARCHY
    assert body["upstream"].endswith(":5000")


def test_proxy_timeout_matches_configuration():
    from agent.core import roe_proxy

    assert roe_proxy.UPSTREAM_BASE_URL == "http://127.0.0.1:5000"
    assert config.ROE_PROXY_UPSTREAM_TIMEOUT == 270
    assert config.KALI_SUBPROCESS_TIMEOUT < config.ROE_PROXY_UPSTREAM_TIMEOUT < config.HERMES_MCP_TIMEOUT

class TransportMismatch(Upstream):
    """Upstream that only speaks the legacy MCP-SSE transport (404 on /mcp)."""

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return httpx.Response(
                404,
                json={"error": "Not Found", "path": request.url.path},
                headers={"content-type": "application/json"},
            )

        return httpx.MockTransport(handler)


def test_streamable_404_reports_transport_mismatch(tmp_path: Path):
    upstream = TransportMismatch()
    app = create_app(upstream_transport=upstream.transport(), graph_path=tmp_path / "g.json")

    # initialize (the first call Hermes makes) must not leak a bare 404
    init = post(app, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    body = init.json()
    assert body["error"]["code"] == UPSTREAM_ERROR_CODE
    assert body["error"]["data"]["transport_mismatch"] is True
    assert "not speaking Streamable HTTP" in body["error"]["message"]
    assert "verify_lab.sh" in body["error"]["message"]

    call = post(app, tool_call("nmap_scan", {"target": "172.20.0.10"}))
    assert call.json()["error"]["data"]["upstream_status"] == 404


def test_healthz_exposes_timeout_hierarchy(tmp_path: Path):
    app = create_app(upstream_transport=Upstream().transport(), graph_path=tmp_path / "g.json")
    response = get(app, "/healthz")
    body = response.json()
    assert body["status"] == "ok"
    assert body["timeouts"] == config.TIMEOUT_HIERARCHY
    assert body["upstream"].endswith(":5000")


def test_proxy_timeout_matches_configuration():
    from agent.core import roe_proxy

    assert roe_proxy.UPSTREAM_BASE_URL == "http://127.0.0.1:5000"
    assert config.ROE_PROXY_UPSTREAM_TIMEOUT == 270
    assert config.KALI_SUBPROCESS_TIMEOUT < config.ROE_PROXY_UPSTREAM_TIMEOUT < config.HERMES_MCP_TIMEOUT
