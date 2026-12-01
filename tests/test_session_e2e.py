"""Offline end-to-end session test: one HunXiang-style challenge lifecycle.

Simulates the exact proxy traffic Hermes would generate against a live
``cve-2014-6271-web`` instance (nmap -> ffuf -> curl -> flag), verifying:

* ``asset_graph.json`` populates Host/Port/Service/Endpoint/Finding/Execution,
* ``localhost`` probes and duplicate scans are refused before reaching :5000,
* every injected Top-K block stays inside the prompt budget (240/270/300 intact).
"""

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List

import httpx

from agent.core import config
from agent.core.graph import AssetGraph
from agent.core.roe_proxy import DUPLICATE_ACTION_CODE, ROE_VIOLATION_CODE, create_app

ACCEPT = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
TARGET_IP = "172.16.0.7"
TARGET_PORT = 8080
BASE_URL = f"http://{TARGET_IP}:{TARGET_PORT}"

NMAP_STDOUT = f"""Nmap scan report for {TARGET_IP}
8080/tcp open http nginx 1.24.0
exit_code: 0
"""

FFUF_STDOUT = json.dumps(
    {
        "results": [
            {"input": {"FUZZ": ".env"}, "status": 200, "length": 142, "content-type": "text/plain", "url": f"{BASE_URL}/.env"},
            {"input": {"FUZZ": "admin"}, "status": 403, "length": 199, "url": f"{BASE_URL}/admin"},
            {"input": {"FUZZ": "cgi-bin/test.cgi"}, "status": 500, "length": 32, "url": f"{BASE_URL}/cgi-bin/test.cgi"},
        ]
    }
)

CURL_STDOUT = f"""HTTP/1.1 200 OK
Server: nginx/1.24.0
Content-Type: text/plain

DB_PASSWORD=sup3rs3cret
FLAG{{e2e_session_flag_001}}
"""


class FakeKaliMCP:
    """Minimal kali-server-mcp stand-in that answers by tool name."""

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []

    def route(self, tool: str, arguments: Dict[str, Any]) -> str:
        if tool in ("nmap_scan", "nmap"):
            return NMAP_STDOUT
        if tool in ("ffuf_scan", "ffuf"):
            return FFUF_STDOUT
        if tool in ("http_probe", "curl"):
            return CURL_STDOUT
        return "unsupported tool"

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content or b"{}")
            params = body.get("params") or {}
            tool = str(params.get("name") or "")
            arguments = params.get("arguments") or {}
            self.calls.append({"tool": tool, "arguments": arguments})
            payload = {
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "result": {
                    "content": [{"type": "text", "text": self.route(tool, arguments)}],
                    "isError": False,
                },
            }
            return httpx.Response(
                200,
                json=payload,
                headers={"content-type": "application/json", "mcp-session-id": "sess-e2e"},
            )

        return httpx.MockTransport(handler)


def call(app, tool: str, arguments: Dict[str, Any], request_id: int) -> Dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }

    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as client:
            return await client.post("/mcp", json=payload, headers=ACCEPT)

    return asyncio.run(_run()).json()


def summary_text(response: Dict[str, Any]) -> str:
    return "\n".join(item["text"] for item in response["result"]["content"])


def test_full_challenge_session(tmp_path: Path):
    upstream = FakeKaliMCP()
    graph_path = tmp_path / "asset_graph.json"
    app = create_app(upstream_transport=upstream.transport(), graph_path=graph_path)

    # 1. Port scan ---------------------------------------------------------
    nmap = call(app, "nmap_scan", {"target": TARGET_IP, "command": f"nmap -sV -Pn -T4 {TARGET_IP}"}, 1)
    nmap_summary = summary_text(nmap)
    assert "[RoE-PROXY] tool=nmap_scan" in nmap_summary
    assert "Graph Δ" in nmap_summary
    assert BASE_URL in nmap_summary  # seeded web service shows up in the delta

    # 2. Content discovery -------------------------------------------------
    ffuf = call(
        app,
        "ffuf_scan",
        {"command": f"ffuf -s -w /usr/share/wordlists/dirb/common.txt -u {BASE_URL}/FUZZ"},
        2,
    )
    ffuf_summary = summary_text(ffuf)
    assert "Graph Δ" in ffuf_summary
    assert "/.env" in ffuf_summary
    assert "Frontier Top-K" in ffuf_summary

    # 3. Vulnerability probe + flag ---------------------------------------
    curl = call(app, "http_probe", {"url": f"{BASE_URL}/.env", "method": "GET"}, 3)
    curl_summary = summary_text(curl)
    assert "ALERT" in curl_summary and "FLAG{e2e_session_flag_001}" in curl_summary
    assert "diagnostic" not in curl_summary  # parsed cleanly, no excerpt needed

    # 4. Duplicate scan is refused ----------------------------------------
    duplicate = call(app, "nmap_scan", {"target": TARGET_IP, "command": f"nmap -sV -Pn -T4 {TARGET_IP}"}, 4)
    assert duplicate["error"]["code"] == DUPLICATE_ACTION_CODE
    assert duplicate["error"]["data"]["action_md5"]
    assert len(upstream.calls) == 3  # only the three real scans reached :5000

    # 5. The localhost trap is refused ------------------------------------
    trap = call(app, "http_probe", {"url": "http://localhost:32768/flag", "method": "GET"}, 5)
    assert trap["error"]["code"] == ROE_VIOLATION_CODE
    assert "192.168.87.20" in trap["error"]["message"]
    assert len(upstream.calls) == 3

    # ---- Graph accuracy --------------------------------------------------
    graph = AssetGraph.load(graph_path)
    nodes = graph.graph.nodes

    assert nodes[f"host:{TARGET_IP}"]["node_type"] == "Host"
    assert nodes[f"port:{TARGET_IP}:{TARGET_PORT}:tcp"]["state"] == "open"
    assert nodes[f"service:{BASE_URL}"]["kind"] == "webapp"
    assert nodes[f"endpoint:{BASE_URL}/.env"]["status_code"] == 200
    assert nodes[f"endpoint:{BASE_URL}/admin"]["status_code"] == 403

    kinds = [data["node_type"] for _, data in graph.graph.nodes(data=True)]
    for expected in ("Host", "Port", "Service", "Endpoint", "Finding", "Execution"):
        assert expected in kinds, f"missing {expected} node"

    flags = [
        data
        for _, data in graph.graph.nodes(data=True)
        if data.get("node_type") == "Finding" and data.get("artifact_type") == "flag"
    ]
    assert flags and flags[0]["severity"] == "CRITICAL"
    assert len(graph.action_ledger) == 3

    # Delta edges stay coherent: service -> endpoint, endpoint -> finding.
    assert graph.graph.has_edge(f"service:{BASE_URL}", f"endpoint:{BASE_URL}/.env", key="EXPOSES_ENDPOINT")
    assert any(
        data.get("relation") == "HAS_FINDING"
        for _, _, _, data in graph.graph.edges(keys=True, data=True)
    )

    # ---- Prompt budget ---------------------------------------------------
    for response in (nmap, ffuf, curl):
        text = summary_text(response)
        assert len(text) <= config.MAX_DELTA_MARKDOWN_CHARS + config.MAX_DIAGNOSTIC_CHARS + 200
    snapshot = graph.get_prompt_snapshot(top_k=config.FRONTIER_TOP_K)
    assert len(snapshot["frontier_top_k"]) <= config.FRONTIER_TOP_K
    assert len(json.dumps(snapshot)) < 4000
