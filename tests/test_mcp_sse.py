"""MCP-SSE transport tests: the Flask `kali-server-mcp` fallback path.

Uses an in-process fake upstream that behaves exactly like an MCP SSE server:
``GET /sse`` announces ``/messages/?session_id=...``, POSTs are acknowledged
with ``202`` and the real JSON-RPC responses arrive on the open stream.
"""

import asyncio
import contextlib
import json
import socket
import threading
import time
from typing import Any, Dict, Iterator, List
from uuid import uuid4

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import Response, StreamingResponse

from agent.core.graph import AssetGraph
from agent.core.mcp_sse import MCPSSEClient
from agent.core.roe_proxy import UPSTREAM_ERROR_CODE, create_app

NMAP_STDOUT = "Nmap scan report for 172.20.0.10\n8080/tcp open http nginx 1.24.0\nexit_code: 0\n"


def _response_for(body: Dict[str, Any]) -> Dict[str, Any]:
    method = body.get("method")
    request_id = body.get("id")
    if method == "initialize":
        result: Dict[str, Any] = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "kali-server-mcp", "version": "flask-sse"},
        }
    elif method == "tools/list":
        result = {"tools": [{"name": "nmap_scan", "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": NMAP_STDOUT}], "isError": False}
    else:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"unknown method {method}"},
        }
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def build_fake_upstream() -> FastAPI:
    """Flask-equivalent MCP-SSE upstream: /sse + /messages/ and 404 elsewhere."""
    app = FastAPI()
    queues: Dict[str, asyncio.Queue] = {}

    @app.get("/sse")
    async def sse() -> StreamingResponse:
        session_id = uuid4().hex
        queue: asyncio.Queue = asyncio.Queue()
        queues[session_id] = queue

        async def frames():
            try:
                yield f"event: endpoint\ndata: /messages/?session_id={session_id}\n\n"
                while True:
                    message = await queue.get()
                    yield f"event: message\ndata: {json.dumps(message)}\n\n"
            finally:
                queues.pop(session_id, None)

        return StreamingResponse(frames(), media_type="text/event-stream")

    @app.post("/messages/")
    async def messages(request: Request, session_id: str = "") -> Response:
        body = await request.json()
        if body.get("id") is not None:
            queue = queues.get(session_id) or next(iter(queues.values()), None)
            assert queue is not None, "no live SSE session"
            queue.put_nowait(_response_for(body))
        return Response(status_code=202)

    @app.post("/mcp")
    async def streamable_missing() -> Response:
        # Exactly what the real Flask build does: 404 on the Streamable endpoint.
        return Response(status_code=404, content=b'{"error":"Not Found"}', media_type="application/json")

    return app


@contextlib.contextmanager
def live_server(app: FastAPI) -> Iterator[str]:
    """Serve ``app`` with uvicorn on an ephemeral port (httpx ASGITransport buffers
    streams, so SSE needs a real socket)."""
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    if not server.started:  # pragma: no cover
        raise RuntimeError("uvicorn test server failed to start")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_sse_client_roundtrip():
    async def _run() -> None:
        with live_server(build_fake_upstream()) as base_url:
            client = MCPSSEClient(base_url, timeout=10)
            await client.open()
            try:
                reply = await asyncio.wait_for(
                    client.request(
                        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
                    ),
                    timeout=10,
                )
            finally:
                await client.close()
        assert reply is not None
        assert reply["result"]["serverInfo"]["name"] == "kali-server-mcp"
        assert reply["id"] == 1

    asyncio.run(_run())


def test_sse_client_reports_missing_sse_endpoint():
    async def _run() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, text="no sse here")

        client = MCPSSEClient("http://upstream", transport=httpx.MockTransport(handler))
        try:
            await client.open()
        except Exception as exc:  # MCPSSEError
            assert "HTTP 404" in str(exc)
        else:  # pragma: no cover
            raise AssertionError("expected MCPSSEError")

    asyncio.run(_run())


def test_proxy_auto_falls_back_to_sse(tmp_path):
    async def _run() -> None:
        graph_path = tmp_path / "asset_graph.json"
        with live_server(build_fake_upstream()) as upstream_url:
            app = create_app(graph_path=graph_path, upstream_url=upstream_url)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://proxy"
            ) as proxy:
                response = await proxy.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "nmap_scan",
                            "arguments": {
                                "target": "172.20.0.10",
                                "command": "nmap -sV 172.20.0.10",
                            },
                        },
                    },
                    headers={"accept": "application/json, text/event-stream"},
                )
            assert app.state.upstream_mode == "sse"  # pinned after the fallback

        assert response.status_code == 200
        body = response.json()
        assert "result" in body, body
        text = "\n".join(item["text"] for item in body["result"]["content"])
        assert "[RoE-PROXY]" in text
        assert "Graph Δ" in text
        assert graph_path.exists()
        assert AssetGraph.load(graph_path).graph.has_node("host:172.20.0.10")

    asyncio.run(_run())


def test_proxy_sse_initialize_and_notifications(tmp_path):
    async def _run() -> None:
        with live_server(build_fake_upstream()) as upstream_url:
            app = create_app(
                graph_path=tmp_path / "graph.json",
                upstream_mode="sse",
                upstream_url=upstream_url,
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://proxy"
            ) as proxy:
                init = await proxy.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-06-18"},
                    },
                    headers={"accept": "application/json, text/event-stream"},
                )
                assert init.status_code == 200
                assert init.json()["result"]["serverInfo"]["name"] == "kali-server-mcp"

                note = await proxy.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    headers={"accept": "application/json, text/event-stream"},
                )
                assert note.status_code == 202

                listing = await proxy.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    headers={"accept": "application/json, text/event-stream"},
                )
                assert listing.json()["result"]["tools"][0]["name"] == "nmap_scan"

    asyncio.run(_run())


def test_proxy_sse_failure_still_reports_roeblock(tmp_path):
    """Pre-flight must win over transport: localhost is refused without upstream I/O."""

    async def _run() -> None:
        calls: List[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request.url.path)
            return httpx.Response(404)

        app = create_app(
            upstream_transport=httpx.MockTransport(handler),
            graph_path=tmp_path / "graph.json",
            upstream_mode="sse",
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as proxy:
            blocked = await proxy.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "http_probe", "arguments": {"url": "http://localhost:1/"}},
                },
                headers={"accept": "application/json, text/event-stream"},
            )
        assert blocked.json()["error"]["code"] == -32001
        assert calls == []

    asyncio.run(_run())
