"""MCP RoE + graph interception proxy (:5001 -> kali-server-mcp :5000).

Wire protocol
-------------
Hermes talks **Streamable HTTP** to ``http://127.0.0.1:5001/mcp``. This module
speaks the exact same JSON-RPC dialect upstream to
``http://127.0.0.1:5000/mcp`` and forwards everything transparently
(``initialize``, ``tools/list``, notifications, GET SSE streams) with one
exception: ``tools/call``.

Pipeline for ``tools/call``
---------------------------
1. **Pre-flight** - ``safety.py`` validates every target-bearing argument. An
   out-of-scope call is answered immediately with a JSON-RPC error (code
   ``-32001``) carrying the actionable remediation text; nothing is forwarded.
2. **Dedup** - an already-executed ``(tool, target, args)`` tuple is refused
   (code ``-32002``) and the agent is handed the current frontier instead.
3. **Upstream** - approved calls are forwarded with a ``270s`` timeout
   (``240s`` Kali subprocess < ``270s`` proxy < ``300s`` Hermes MCP).
4. **Ingest + delta** - raw stdout is parsed into ``data/asset_graph.json`` and
   the tool result gains a compact block: exit status, any ``FLAG{...}`` alert,
   the Top-K graph delta and a bounded diagnostic excerpt.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import shlex
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from agent.core import config
from agent.core.budget import audit_command
from agent.core.graph import AssetGraph
from agent.core.mcp_sse import MCPSSEClient, MCPSSEError
from agent.core.scope import ScopeStore
from agent.core.urls import looks_like_template, safe_port
from agent.core.safety import DEFAULT_VALIDATOR, ScopeViolationError
from tools.parsers import (
    challenge_hint,
    discover_targets,
    parse_tool_output,
    summarize_fallback,
)

logger = logging.getLogger("graphhound.roe_proxy")

UPSTREAM_BASE_URL = f"http://{config.KALI_MCP_HOST}:{config.KALI_MCP_PORT}"
MCP_PATH = config.ROE_PROXY_MCP_PATH  # "/mcp"

#: JSON-RPC / MCP error codes used by the guard.
ROE_VIOLATION_CODE = -32001
DUPLICATE_ACTION_CODE = -32002
UPSTREAM_ERROR_CODE = -32003

#: Headers we must not copy when proxying (hop-by-hop / recomputed by httpx).
_SKIP_REQUEST_HEADERS = {
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}
_SKIP_RESPONSE_HEADERS = {
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
}
_FORWARD_RESPONSE_HEADERS = {"content-type", "mcp-session-id", "cache-control"}

_REST_TEXT_KEYS = (
    "output",
    "stdout",
    "result",
    "results",
    "message",
    "data",
    "details",
    "command_output",
    "out",
)
#: Fields kali-server-mcp builds use for the process exit status.
_REST_EXIT_KEYS = ("exit_code", "return_code", "returncode", "exit_status", "status_code")
_SCANNER_TOOL_SEGMENTS = frozenset(
    {
        "nmap",
        "gobuster",
        "dirb",
        "nikto",
        "sqlmap",
        "metasploit",
        "hydra",
        "john",
        "wpscan",
        "enum4linux",
    }
)


def _rest_text(data: Any) -> str:
    """Pull the human-readable stdout out of a kali-server-mcp JSON reply."""
    if isinstance(data, str):
        return data
    if not isinstance(data, dict):
        return ""
    for key in _REST_TEXT_KEYS:
        value = data.get(key)
        if isinstance(value, str):
            return value
        if isinstance(value, dict):
            nested = _rest_text(value)
            if nested:
                return nested
    return ""


def _rest_exit_code(data: Any) -> Optional[int]:
    """Pull the subprocess exit status out of a Flask tool reply."""
    if not isinstance(data, dict):
        return None
    for key in _REST_EXIT_KEYS:
        value = data.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return int(value)
        if isinstance(value, str) and value.strip().lstrip("-").isdigit():
            return int(value.strip())
    return None


def _append_rest_summary(data: Any, summary: str) -> Any:
    """Append the RoE/graph block inside the field client.py forwards to Hermes."""
    if not isinstance(data, dict):
        return {"output": f"{data}\n\n{summary}"}
    out = dict(data)
    for key in _REST_TEXT_KEYS:
        value = out.get(key)
        if isinstance(value, str):
            out[key] = f"{value.rstrip()}\n\n{summary}" if value.strip() else summary
            break
    else:
        out["graph_summary"] = summary
    out["graph_delta"] = summary
    return out


#: Wrappers that prefix the real binary in ``execute_command`` payloads.
_WRAPPER_BINARIES = frozenset(
    {"timeout", "sudo", "env", "nice", "ionice", "nohup", "stdbuf", "time", "command", "exec"}
)
_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")
#: Wrapper flags that consume the following token (sudo -u kali, env -u FOO).
_WRAPPER_VALUE_FLAGS = frozenset({"-u", "-g", "-p", "-C", "-h", "-r", "-t", "-U", "-n", "-c", "-s", "-o", "-e", "-i"})


def _command_binary(command: str) -> Optional[str]:
    """Return the real binary of a shell command, skipping wrappers/flags.

    ``timeout 380 python3 /home/kali/x.py`` -> ``python3``; without this the call
    is attributed to ``timeout`` and never reaches a parser or script inspection.
    """
    try:
        tokens = shlex.split(command or "")
    except ValueError:
        return None
    index = 0
    while index < len(tokens):
        name = tokens[index].rsplit("/", 1)[-1].lower()
        if name not in _WRAPPER_BINARIES:
            return name  # first non-wrapper token is the real binary
        index += 1
        while index < len(tokens):
            token = tokens[index]
            if token in _WRAPPER_VALUE_FLAGS:
                index += 2
                continue
            if (
                token.startswith("-")
                or _DURATION_RE.match(token)
                or ("=" in token and not token.startswith("-"))
            ):
                index += 1
                continue
            break
    return None


def _tool_from_rest_path(path: str, payload: Optional[Mapping[str, Any]]) -> str:
    """Derive a parser-compatible tool name from a REST route."""
    segment = path.rstrip("/").rsplit("/", 1)[-1].lower()
    if segment in _SCANNER_TOOL_SEGMENTS:
        return segment
    if segment == "command":
        binary = _command_binary(str((payload or {}).get("command") or ""))
        if binary:
            return binary
    return segment or "command"


_EXIT_CODE_RE = re.compile(r"exit[_\s-]?code\s*[:=]\s*(?P<code>-?\d{1,3})", re.IGNORECASE)
_NUMERIC_EXIT_RE = re.compile(r"\"exit_code\"\s*:\s*(?P<code>-?\d{1,3})")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _jsonrpc_error(request_id: Any, code: int, message: str, data: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    error: Dict[str, Any] = {"code": code, "message": message}
    if data:
        error["data"] = dict(data)
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _first_target(arguments: Optional[Mapping[str, Any]]) -> Optional[str]:
    """Best-effort extraction of the primary target from tool arguments."""
    if not arguments:
        return None
    for key in ("url", "target", "host", "ip", "hostname", "address", "command", "cmd"):
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            if key in ("command", "cmd"):
                match = re.search(r"https?://\S+", value)
                if match:
                    return match.group(0)
                match = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", value)
                if match:
                    return match.group(0)
                continue
            return value.strip()
    return None


def _extract_exit_code(text: str) -> Optional[int]:
    match = _EXIT_CODE_RE.search(text) or _NUMERIC_EXIT_RE.search(text)
    if not match:
        return None
    try:
        return int(match.group("code"))
    except ValueError:
        return None


def _result_text(result: Any) -> str:
    """Flatten an MCP ``tools/call`` result into plain text."""
    if not isinstance(result, dict):
        return json.dumps(result, ensure_ascii=False)
    chunks: List[str] = []
    for item in result.get("content") or []:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            chunks.append(item["text"])
        elif isinstance(item, str):
            chunks.append(item)
    if not chunks and "structuredContent" in result:
        return json.dumps(result["structuredContent"], ensure_ascii=False)
    return "\n".join(chunks)


def _scope_target(target: Optional[str], command: str = "") -> Optional[str]:
    """Target used to pick the engagement.

    Script-driven calls (``python3 ch_x.py``) carry no target on the command line, so
    fall back to whatever the command/script actually addresses; otherwise the call
    would land in the shared fallback engagement and merge challenges.
    """
    if target and _resolve_target_ip(target):
        return target
    for candidate in discover_targets(command or ""):
        if _resolve_target_ip(candidate):
            return candidate
    return target


def _resolve_target_ip(target: Optional[str]) -> Optional[str]:
    """Extract an in-scope IP from a URL / host:port / bare IP target."""
    text = str(target or "").strip()
    if not text:
        return None
    if looks_like_template(text):
        return None
    parsed = urlparse(text if "://" in text else f"//{text}")
    host = parsed.hostname
    if not host:
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if any(address in net for net in config.ALLOWED_NETWORKS):
        return str(address)
    return None


_PORT_HINT_RE = re.compile(r"(?:--port[=\s]+|-p[=\s]+|:)(?P<port>\d{4,5})\b")


def _surface_note(graph: AssetGraph, target: Optional[str], command: str = "") -> str:
    """Warn when a zero-yield call touched a host whose ports are already known."""
    host = _resolve_target_ip(target)
    if not host:
        # No target in argv (e.g. a poll script): use the graph's only host.
        hosts = [
            str(data.get("ip"))
            for _, data in graph.graph.nodes(data=True)
            if data.get("node_type") == "Host"
        ]
        host = hosts[0] if len(hosts) == 1 else None
    if not host:
        return ""
    state = graph.host_state(host)
    open_ports = [int(port["port"]) for port in state["open_ports"] if port.get("port")]
    if not open_ports:
        return ""
    services = [str(item["url"]) for item in state["services"] if item.get("url")]
    note = f"{host} already has open port(s) {', '.join(str(p) for p in open_ports)}"
    if services:
        note += f" ({', '.join(services[:3])})"
    parsed = urlparse(str(target) if "://" in str(target) else f"//{target}")
    target_port = safe_port(parsed)
    if target_port is None and command:
        hint = _PORT_HINT_RE.search(command)
        if hint:
            target_port = int(hint.group("port"))
    if target_port and target_port not in open_ports:
        note += (
            f"; this call targeted :{target_port}, which is NOT among them - use the port "
            "start_challenge advertised, or re-scan the host"
        )
    else:
        note += (
            "; if start_challenge advertised a different port, target that one instead of "
            "re-polling"
        )
    return note


def _build_summary_block(
    parsed: Mapping[str, Any],
    delta: Mapping[str, Any],
    include_excerpt: bool = True,
    budget_note: str = "",
    repeat_note: str = "",
    surface_note: str = "",
) -> str:
    """Compact, budget-bounded block appended to the MCP tool result."""
    status = "ok" if parsed.get("ok") else "error"
    lines = [
        f"[RoE-PROXY] tool={parsed.get('tool')} parser={parsed.get('parser')} "
        f"exit={parsed.get('exit_code')} status={status}"
    ]
    if parsed.get("flags"):
        lines.append(f"ALERT: flag captured -> {parsed['flags'][0]}")
    elif parsed.get("alert"):
        lines.append(f"ALERT: {str(parsed['alert'])[:300]}")

    lines.append(str(delta.get("markdown", "")))

    notes = {
        "BUDGET": budget_note,
        "REPEAT": repeat_note,
        "SURFACE": surface_note,
    }
    for tag in config.ADVISORY_TAGS:
        if notes.get(tag):
            lines.append(f"{config.ADVISORY_PREFIX} {tag}: {notes[tag]}")

    if include_excerpt and parsed.get("excerpt"):
        excerpt = str(parsed["excerpt"]).strip()
        if excerpt:
            lines.append("--- diagnostic excerpt ---")
            lines.append(excerpt)

    text = "\n".join(part for part in lines if part)
    budget = config.MAX_DELTA_MARKDOWN_CHARS + config.MAX_DIAGNOSTIC_CHARS
    if len(text) > budget:
        text = text[: budget - 20].rstrip() + "\n…(truncated)"
    return text


def _augment_tool_result(result: Any, summary: str) -> Any:
    """Append the RoE/graph summary to an MCP ``tools/call`` result."""
    if not isinstance(result, dict):
        return {"content": [{"type": "text", "text": summary}, {"type": "text", "text": str(result)}]}
    content = result.get("content")
    if isinstance(content, list):
        result = dict(result)
        result["content"] = list(content) + [{"type": "text", "text": summary}]
        return result
    result = dict(result)
    result["content"] = [{"type": "text", "text": summary}]
    return result


def _postprocess_message(payload: Dict[str, Any], tool_name: str, arguments: Mapping[str, Any], graph: AssetGraph, before) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """Ingest the tool result and attach the Top-K delta.

    Returns ``(payload, parsed, delta)``.
    """
    result = payload.get("result")
    raw_text = _result_text(result)
    exit_code = _extract_exit_code(raw_text)
    target = _first_target(arguments)

    parsed = parse_tool_output(
        tool_name=tool_name,
        command=str(arguments.get("command") or arguments.get("cmd") or ""),
        stdout=raw_text,
        stderr="",
        exit_code=exit_code,
        graph=graph,
        target=target,
    )
    delta = graph.compute_top_k_delta(
        before,
        k=config.TOP_K_DELTA,
        duplicate=False,
        tool=tool_name,
        target=target,
    )
    summary = _build_summary_block(parsed, delta)
    payload = dict(payload)
    payload["result"] = _augment_tool_result(result, summary)
    return payload, parsed, delta


def _postprocess_sse(raw_body: bytes, tool_name: str, arguments: Mapping[str, Any], graph: AssetGraph, before) -> Tuple[bytes, int]:
    """Rewrite SSE frames of a tools/call response (best effort)."""
    try:
        text = raw_body.decode("utf-8", errors="replace")
    except Exception:  # pragma: no cover - decode with errors never raises
        return raw_body, 0

    out_frames: List[str] = []
    processed = 0
    for frame in text.split("\n\n"):
        if not frame.strip():
            continue
        lines = frame.split("\n")
        rebuilt: List[str] = []
        for line in lines:
            if not line.startswith("data:"):
                rebuilt.append(line)
                continue
            data = line[len("data:") :].strip()
            if not data or data == "[DONE]":
                rebuilt.append(line)
                continue
            try:
                message = json.loads(data)
            except json.JSONDecodeError:
                rebuilt.append(line)
                continue
            if isinstance(message, dict) and isinstance(message.get("result"), dict):
                message, _, _ = _postprocess_message(message, tool_name, arguments, graph, before)
                processed += 1
                rebuilt.append("data: " + json.dumps(message, ensure_ascii=False))
            else:
                rebuilt.append(line)
        out_frames.append("\n".join(rebuilt))
    return ("\n\n".join(out_frames) + "\n\n").encode("utf-8"), processed


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------


def create_app(
    upstream_transport: Optional[httpx.AsyncBaseTransport] = None,
    graph_path: Optional[str] = None,
    upstream_mode: Optional[str] = None,
    upstream_url: Optional[str] = None,
    run_events_path: Optional[str] = None,
    proxy_mode: Optional[str] = None,
) -> FastAPI:
    """Build the proxy app.

    ``upstream_transport``/``graph_path``/``upstream_mode`` exist so tests and
    deployments can inject a mock kali-server-mcp, a throw-away graph file or an
    explicit transport.
    """
    upstream_base = (upstream_url or UPSTREAM_BASE_URL).rstrip("/")
    app = FastAPI(title="GraphHound RoE Proxy", version=config.PROJECT_VERSION)
    app.state.upstream_transport = upstream_transport
    app.state.upstream_url = upstream_base
    app.state.graph_path = str(graph_path or config.ASSET_GRAPH_PATH)
    app.state.graph_lock = asyncio.Lock()

    mode = (upstream_mode or config.UPSTREAM_MODE or "auto").strip().lower()
    if mode not in ("auto", "streamable", "sse"):
        mode = "auto"
    app.state.upstream_mode = mode
    app.state.sse_client = None
    app.state.sse_lock = asyncio.Lock()
    app.state.run_events_path = str(run_events_path or config.RUN_EVENTS_PATH)
    mode_value = (proxy_mode or config.PROXY_MODE or "").strip().lower()
    if mode_value not in ("engagement", "challenge"):
        mode_value = "challenge" if config.SCOPING_ENABLED else "engagement"
    app.state.mode = mode_value
    app.state.scoping = mode_value == "challenge"
    app.state.scope_mode = config.SCOPE_MODE

    def _open_graph(
        target: Optional[str] = None,
        explicit: Optional[str] = None,
        hint: Optional[str] = None,
    ):
        """Return ``(store|None, AssetGraph)`` for the engagement this call targets."""
        if not app.state.scoping:
            return None, AssetGraph.load(app.state.graph_path)
        store = ScopeStore.load(
            app.state.graph_path,
            mode=app.state.scope_mode,
        )
        return store, store.graph_for(target, explicit, hint)

    def _commit_graph(store, graph: AssetGraph) -> None:
        if store is None:
            graph.save(app.state.graph_path)   # engagement mode: file == log
        else:
            store.save()                       # challenge mode: v3 log of all challenges
        # Active state, same path in both modes: challenge = active subgraph,
        # engagement = the whole graph. This is what tooling reads for "now".
        graph.save(config.CURRENT_GRAPH_PATH)
    # Identical impossible commands should not be retried blindly.
    app.state.budget_refusals: Dict[str, int] = {}

    def _log_event(kind: str, tool: str, target: str, **fields: Any) -> None:
        """Append one JSON line per guarded call (RSI evidence, not a log sink)."""
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": kind,
            "tool": tool,
            "target": target,
            **fields,
        }
        path = app.state.run_events_path
        try:
            from pathlib import Path as _Path

            _Path(path).parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True, default=str) + "\n")
        except OSError as exc:  # pragma: no cover - telemetry must never break a call
            logger.warning("cannot append run event to %s: %s", path, exc)

    def _client() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=upstream_base,
            timeout=float(config.ROE_PROXY_UPSTREAM_TIMEOUT),
            transport=app.state.upstream_transport,
        )

    def _forward_headers(request: Request) -> Dict[str, str]:
        return {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in _SKIP_REQUEST_HEADERS
        }

    async def _forward_path(request: Request, path: str, body: bytes) -> httpx.Response:
        async with _client() as client:
            return await client.request(
                method=request.method,
                url=upstream_base + path,
                content=body,
                headers=_forward_headers(request),
            )

    async def _forward(request: Request, body: bytes) -> httpx.Response:
        return await _forward_path(request, MCP_PATH, body)

    async def _forward_stream(request: Request) -> Response:
        """Pass a GET SSE stream through without buffering (MCP keep-alive)."""
        client = _client()
        try:
            upstream_request = client.build_request(
                method=request.method,
                url=upstream_base + MCP_PATH,
                headers=_forward_headers(request),
            )
            upstream = await client.send(upstream_request, stream=True)
        except httpx.HTTPError as exc:
            await client.aclose()
            logger.error("upstream MCP stream unreachable: %s", exc)
            return JSONResponse(
                status_code=502,
                content={"error": f"kali-server-mcp unreachable: {exc}"},
            )

        async def _cleanup() -> None:
            await upstream.aclose()
            await client.aclose()

        headers = {
            key: value
            for key, value in upstream.headers.items()
            if key.lower() in _FORWARD_RESPONSE_HEADERS
            and key.lower() not in _SKIP_RESPONSE_HEADERS
        }

        async def _body():
            # Mock/one-shot responses are already consumed; replay their bytes.
            if upstream.is_stream_consumed:
                yield upstream.content
                return
            async for chunk in upstream.aiter_raw():
                yield chunk

        return StreamingResponse(
            _body(),
            status_code=upstream.status_code,
            headers=headers,
            background=BackgroundTask(_cleanup),
        )

    def _response_from_upstream(upstream: httpx.Response, content: Optional[bytes] = None) -> Response:
        payload = upstream.content if content is None else content
        headers = {
            key: value
            for key, value in upstream.headers.items()
            if key.lower() in _FORWARD_RESPONSE_HEADERS
            and key.lower() not in _SKIP_RESPONSE_HEADERS
        }
        return Response(
            content=payload,
            status_code=upstream.status_code,
            headers=headers,
        )

    # -- MCP-SSE transport (legacy Flask kali-server-mcp) ----------------

    async def _sse_request(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        async with app.state.sse_lock:
            client: Optional[MCPSSEClient] = app.state.sse_client
            if client is None:
                client = await MCPSSEClient(
                    upstream_base,
                    sse_path=config.UPSTREAM_SSE_PATH,
                    timeout=float(config.ROE_PROXY_UPSTREAM_TIMEOUT),
                    transport=app.state.upstream_transport,
                ).open()
                app.state.sse_client = client
            try:
                return await client.request(payload)
            except MCPSSEError:
                await client.close()
                app.state.sse_client = None
                raise

    async def _handle_via_sse(
        payload: Dict[str, Any],
        request_id: Any,
        is_tool_call: bool,
        tool_name: str,
        arguments: Mapping[str, Any],
        target: str,
        params_for_hash: Mapping[str, Any],
    ) -> Response:
        try:
            message = await _sse_request(payload)
        except MCPSSEError as exc:
            logger.error("MCP-SSE upstream failure: %s", exc)
            return JSONResponse(
                status_code=200,
                content=_jsonrpc_error(
                    request_id,
                    UPSTREAM_ERROR_CODE,
                    f"kali-server-mcp speaks MCP-SSE at {config.UPSTREAM_SSE_PATH} but the "
                    f"session failed: {exc}. Check the endpoint announcement and that "
                    "GET /sse is reachable.",
                    {"upstream": upstream_base, "sse_path": config.UPSTREAM_SSE_PATH},
                ),
            )
        if message is None:  # notification
            return Response(status_code=202)
        if not is_tool_call:
            return JSONResponse(status_code=200, content=message)
        return await _finalize_tool_call(
            message, tool_name, arguments, target, params_for_hash
        )

    # -- post-processing -------------------------------------------------

    async def _finalize_tool_call(
        message: Any,
        tool_name: str,
        arguments: Mapping[str, Any],
        target: str,
        params_for_hash: Mapping[str, Any],
    ) -> Response:
        if not isinstance(message, dict):
            return JSONResponse(
                status_code=502,
                content={
                    "error": "invalid JSON-RPC response from upstream",
                    "raw": str(message)[:300],
                },
            )
        if message.get("result") is None:  # upstream JSON-RPC error: pass through
            return JSONResponse(status_code=200, content=message)

        finalize_hint = challenge_hint(
            str(arguments.get("command") or arguments.get("cmd") or "")
        )
        async with app.state.graph_lock:
            scope_store, graph = _open_graph(
                target, (arguments or {}).get("scope"), finalize_hint
            )
            before = graph.snapshot()
            try:
                processed, parsed, delta = _postprocess_message(
                    message, tool_name, arguments, graph, before
                )
                if delta.get("counts", {}).get("new_nodes", 0) == 0:
                    note = _surface_note(graph, target)
                    if note:
                        processed["result"] = _augment_tool_result(
                            processed.get("result"),
                            f"{config.ADVISORY_PREFIX} SURFACE: {note}",
                        )
                if parsed.get("ok"):
                    graph.record_action(tool_name, target, dict(params_for_hash))
                _commit_graph(scope_store, graph)
                counts = delta.get("counts", {})
                zero_yield = counts.get("new_nodes", 0) == 0
                _log_event(
                    "ingest",
                    tool_name,
                    str(target),
                    source="mcp",
                    command=str(arguments.get("command") or arguments.get("cmd") or "")[:160],
                    excerpt=(
                        str(parsed.get("excerpt") or "")[:200]
                        if zero_yield or not parsed.get("ok")
                        else ""
                    ),
                    parser=parsed.get("parser"),
                    ok=parsed.get("ok"),
                    exit_code=parsed.get("exit_code"),
                    flags=parsed.get("flags") or [],
                    new_nodes=counts.get("new_nodes", 0),
                    changed_nodes=counts.get("changed_nodes", 0),
                    new_edges=counts.get("new_edges", 0),
                    hint_nodes=parsed.get("hint_nodes", 0),
                    script_files=parsed.get("script_files", 0),
                    targets=(parsed.get("entities") or [])[:6],
                    delta_chars=len(str(delta.get("markdown", ""))),
                )
            except Exception as exc:  # noqa: BLE001 - never lose a real tool result
                logger.exception("post-processing failed for %s: %s", tool_name, exc)
                return JSONResponse(status_code=200, content=message)
        return JSONResponse(status_code=200, content=processed)

    # -- REST interception (Flask kali-server-mcp behind client.py) ------

    async def _handle_rest(request: Request, rest_path: str) -> Response:
        body = await request.body()
        payload: Optional[Dict[str, Any]] = None
        if body:
            try:
                candidate = json.loads(body)
                if isinstance(candidate, dict):
                    payload = candidate
            except json.JSONDecodeError:
                payload = None

        path = "/" + rest_path.lstrip("/")
        is_write = request.method in ("POST", "PUT", "PATCH")
        tool_name = _tool_from_rest_path(path, payload)
        # /api/command is the generic shell executor (execute_command): denylist
        # mode so pipes/interpreters work, while destructive binaries, loopback
        # and control-plane targets stay blocked. Scanner endpoints keep argv
        # validation with a mandatory in-scope target.
        is_generic_command = path.rstrip("/").endswith("/api/command")
        dedupe = path.startswith(("/api/tools/", "/mcp/tools/"))
        command_text = str((payload or {}).get("command") or (payload or {}).get("cmd") or "")
        target = _scope_target(_first_target(payload or {}), command_text) or tool_name
        scope_hint = challenge_hint(command_text)

        budget_note = ""
        repeat_note = ""
        surface_note = ""
        if is_write and payload is not None:
            command_value = payload.get("command") or payload.get("cmd")
            if isinstance(command_value, str):
                budget = audit_command(command_value)
                if budget.violations and config.BUDGET_ENFORCE:
                    message = "RoE rejection (budget): " + budget.violation_text()
                    key = hashlib.md5(command_value.encode("utf-8")).hexdigest()[:12]
                    retries = app.state.budget_refusals.get(key, 0) + 1
                    app.state.budget_refusals[key] = retries
                    if retries > 1:
                        message += (
                            f" This identical command has now been refused {retries} "
                            "times and cannot succeed — change the command (e.g. "
                            f"`timeout {config.MAX_SHELL_TIMEOUT - 60}`) instead of "
                            "retrying it."
                        )
                    logger.warning("budget blocked %s (x%s): %s", path, retries, message)
                    _log_event(
                        "budget_repeat" if retries > 1 else "budget",
                        tool_name,
                        str(target),
                        source="rest",
                        path=path,
                        command=command_value[:160],
                        retry_count=retries,
                        reason=message[:300],
                    )
                    _, graph = _open_graph(target, (payload or {}).get("scope"), scope_hint)
                    frontier = graph.get_frontier(top_k=3)
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": message,
                            config.REFUSAL_BUDGET: True,
                            "retry_count": retries,
                            "tool": tool_name,
                            "max_shell_timeout": config.MAX_SHELL_TIMEOUT,
                            "frontier_top_k": frontier,
                        },
                    )
                budget_note = budget.warning_text()

                # Warn (do not block) when the exact same command already ran:
                # polls look identical but should vary their interval.
                _, graph = _open_graph(target, (payload or {}).get("scope"), scope_hint)
                already_ran, digest = graph.has_executed(
                    tool_name, target, {"command": command_value}
                )
                if already_ran:
                    repeat_note = (
                        f"identical command already executed (md5={digest[:10]}); if this "
                        "was a poll, vary the interval or arguments so the result differs."
                    )
            try:
                if is_generic_command and isinstance(command_value, str):
                    DEFAULT_VALIDATOR.validate_shell_payload(command_value)
                else:
                    DEFAULT_VALIDATOR.validate_tool_arguments(tool_name, payload)
            except ScopeViolationError as exc:
                message = str(exc)
                if not message.lower().startswith("roe rejection"):
                    message = f"RoE rejection: {message}"
                logger.warning("RoE blocked %s %s: %s", request.method, path, message)
                _log_event(
                    "blocked",
                    tool_name,
                    str(_first_target(payload or {}) or path),
                    source="rest",
                    path=path,
                    reason=message[:300],
                )
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": message,
                        config.REFUSAL_ROE: True,
                        "tool": tool_name,
                        "allowed_targets": list(config.ALLOWED_TARGET_CIDRS),
                        "scope_source": config.SCOPE.source,
                        "target_vm": config.TARGET_VM_IP,
                    },
                )

            if dedupe:
                _, graph = _open_graph(target, (payload or {}).get("scope"), scope_hint)
                already_ran, digest = graph.has_executed(tool_name, target, payload)
                if already_ran:
                    frontier = graph.get_frontier(top_k=config.FRONTIER_TOP_K)
                    next_best = frontier[0]["id"] if frontier else None
                    _log_event(
                        "duplicate",
                        tool_name,
                        str(target),
                        source="rest",
                        path=path,
                        action_md5=digest,
                        next_best=next_best,
                    )
                    return JSONResponse(
                        status_code=200,
                        content={
                            "success": False,
                            config.REFUSAL_DUPLICATE: True,
                            "action_md5": digest,
                            "error": (
                                f"Duplicate action blocked (md5={digest}): this exact "
                                "(tool, target, args) tuple already ran and a repeat "
                                "produces zero graph delta. "
                                + (
                                    f"Explore the current frontier instead: {next_best}."
                                    if next_best
                                    else "Pick an untested port/endpoint from the graph."
                                )
                            ),
                            "frontier_top_k": frontier[:5],
                        },
                    )

        started = time.perf_counter()
        try:
            upstream = await _forward_path(request, path, body)
        except httpx.TimeoutException as exc:
            elapsed = round(time.perf_counter() - started, 1)
            logger.error("upstream REST timed out after %ss: %s", elapsed, exc)
            _, timeout_graph = _open_graph(target, (payload or {}).get("scope"), scope_hint)
            frontier = timeout_graph.get_frontier(top_k=3)
            next_best = frontier[0]["id"] if frontier else None
            command_text = str((payload or {}).get("command") or "")[:300]
            _log_event(
                "timeout",
                tool_name,
                str(target),
                source="rest",
                path=path,
                command=command_text,
                elapsed_s=elapsed,
                proxy_ceiling_s=config.ROE_PROXY_UPSTREAM_TIMEOUT,
                next_best=next_best,
            )
            return JSONResponse(
                status_code=504,
                content={
                    "error": (
                        f"kali-server-mcp did not answer within "
                        f"{config.ROE_PROXY_UPSTREAM_TIMEOUT}s, so no result was "
                        "captured. The command may still be running upstream (it is "
                        "not cancelled by this timeout). Keep per-call work under "
                        "~180s and split long waits into shorter polls; the graph and "
                        "target state persist between calls."
                    ),
                    config.REFUSAL_TIMEOUT: True,
                    "elapsed_s": elapsed,
                    "command": command_text,
                    "frontier_top_k": frontier,
                    "next_best": next_best,
                },
            )
        except httpx.HTTPError as exc:
            logger.error("upstream REST unreachable: %s", exc)
            return JSONResponse(
                status_code=502,
                content={"error": f"kali-server-mcp unreachable at {upstream_base}: {exc}"},
            )
        elapsed = round(time.perf_counter() - started, 2)

        if not (is_write and payload is not None and 200 <= upstream.status_code < 300):
            return _response_from_upstream(upstream)
        if "application/json" not in upstream.headers.get("content-type", ""):
            return _response_from_upstream(upstream)
        try:
            data = upstream.json()
        except ValueError:
            return _response_from_upstream(upstream)

        text = _rest_text(data)
        exit_code = _extract_exit_code(text)
        if exit_code is None:
            exit_code = _rest_exit_code(data)
        if isinstance(data, dict) and not any(key in data for key in _REST_TEXT_KEYS):
            # Unknown envelope: make the shape visible in the proxy log instead
            # of silently returning no delta.
            logger.warning(
                "REST %s %s: no known text field in response (keys=%s); "
                "graph block stored under 'graph_summary'",
                request.method,
                path,
                sorted(data.keys())[:12],
            )

        async with app.state.graph_lock:
            scope_store, graph = _open_graph(target, (payload or {}).get("scope"), scope_hint)
            before = graph.snapshot()
            try:
                parsed = parse_tool_output(
                    tool_name=tool_name,
                    command=str((payload or {}).get("command") or ""),
                    stdout=text,
                    exit_code=exit_code,
                    graph=graph,
                    target=target,
                )
                delta = graph.compute_top_k_delta(
                    before, k=config.TOP_K_DELTA, tool=tool_name, target=target
                )
                if delta.get("counts", {}).get("new_nodes", 0) == 0:
                    surface_note = _surface_note(
                        graph, target, str((payload or {}).get("command") or "")
                    )
                if parsed.get("ok"):
                    graph.record_action(tool_name, target, payload or {})
                _commit_graph(scope_store, graph)
                counts = delta.get("counts", {})
                command_text = str((payload or {}).get("command") or "")[:160]
                zero_yield = counts.get("new_nodes", 0) == 0
                _log_event(
                    "ingest",
                    tool_name,
                    str(target),
                    source="rest",
                    command=command_text,
                    excerpt=(
                        str(parsed.get("excerpt") or "")[:200]
                        if zero_yield or not parsed.get("ok")
                        else ""
                    ),
                    path=path,
                    parser=parsed.get("parser"),
                    ok=parsed.get("ok"),
                    exit_code=exit_code,
                    flags=parsed.get("flags") or [],
                    new_nodes=counts.get("new_nodes", 0),
                    changed_nodes=counts.get("changed_nodes", 0),
                    new_edges=counts.get("new_edges", 0),
                    hint_nodes=parsed.get("hint_nodes", 0),
                    script_files=parsed.get("script_files", 0),
                    budget_warning=budget_note,
                    repeat=bool(repeat_note),
                    surface_hint=surface_note,
                    elapsed_s=elapsed,
                    delta_chars=len(str(delta.get("markdown", ""))),
                )
            except Exception as exc:  # noqa: BLE001 - never lose a tool result
                logger.exception("REST post-processing failed for %s: %s", tool_name, exc)
                return _response_from_upstream(upstream)

        has_text_field = isinstance(data, dict) and any(
            key in data for key in _REST_TEXT_KEYS
        )
        # The REST reply carries the full stdout, so repeating a head/tail excerpt
        # in the delta would only burn tokens. Keep it only for opaque envelopes.
        summary = _build_summary_block(
            parsed,
            delta,
            include_excerpt=not has_text_field,
            budget_note=budget_note,
            repeat_note=repeat_note,
            surface_note=surface_note,
        )
        return JSONResponse(
            status_code=upstream.status_code,
            content=_append_rest_summary(data, summary),
        )

    # -- routes ----------------------------------------------------------

    @app.get("/healthz")
    async def healthz() -> Dict[str, Any]:
        if app.state.scoping:
            store = ScopeStore.load(app.state.graph_path, mode=app.state.scope_mode)
            graph = store.graph_for()
            scope_payload = {
                "enabled": True,
                "proxy_mode": app.state.mode,
                "mode": app.state.scope_mode,
                "active": store.active,
                "count": len(store.engagements),
                "current_path": str(config.CURRENT_GRAPH_PATH),
                "log_path": app.state.graph_path,
            }
        else:
            graph = AssetGraph.load(app.state.graph_path)
            scope_payload = {"enabled": False, "proxy_mode": app.state.mode}
        snapshot = graph.get_prompt_snapshot(top_k=1)
        return {
            "status": "ok",
            "upstream": upstream_base,
            "upstream_mode": app.state.upstream_mode,
            "upstream_sse_path": config.UPSTREAM_SSE_PATH,
            "graph_path": app.state.graph_path,
            "run_events_path": app.state.run_events_path,
            "scoping": scope_payload,
            "timeouts": config.TIMEOUT_HIERARCHY,
            "graph_totals": snapshot["graph_totals"],
        }

    @app.api_route(MCP_PATH, methods=["GET", "POST", "DELETE", "PUT", "OPTIONS"])
    async def mcp_endpoint(request: Request) -> Response:
        body = await request.body()

        payload: Optional[Dict[str, Any]] = None
        if body:
            try:
                parsed_body = json.loads(body)
                if isinstance(parsed_body, dict):
                    payload = parsed_body
            except json.JSONDecodeError:
                payload = None  # not JSON (e.g. empty or malformed) -> transparent forward

        is_tool_call = bool(payload and payload.get("method") == "tools/call")
        request_id = payload.get("id") if payload else None
        params = (payload or {}).get("params") or {}
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, Mapping):
            arguments = {}

        target = tool_name
        params_for_hash: Dict[str, Any] = {}
        if is_tool_call:
            mcp_command = str(arguments.get("command") or arguments.get("cmd") or "")
            target = _scope_target(_first_target(arguments), mcp_command) or tool_name
            scope_hint = challenge_hint(mcp_command)
            params_for_hash = {
                key: value
                for key, value in arguments.items()
                if key not in ("timeout", "session_id", "call_id")
            }

            # ---- 1. Pre-flight RoE gate -----------------------------------
            try:
                DEFAULT_VALIDATOR.validate_tool_arguments(tool_name, arguments)
            except ScopeViolationError as exc:
                logger.warning("RoE blocked %s: %s", tool_name, exc)
                _log_event(
                    "blocked",
                    tool_name,
                    str(_first_target(arguments) or tool_name),
                    source="mcp",
                    reason=str(exc)[:300],
                )
                message = str(exc)
                if not message.lower().startswith("roe rejection"):
                    message = f"RoE rejection: {message}"
                return JSONResponse(
                    status_code=200,
                    content=_jsonrpc_error(
                        request_id,
                        ROE_VIOLATION_CODE,
                        message,
                        {
                            config.REFUSAL_ROE: True,
                            "tool": tool_name,
                            "allowed_targets": list(config.ALLOWED_TARGET_CIDRS),
                            "scope_source": config.SCOPE.source,
                            "target_vm": config.TARGET_VM_IP,
                        },
                    ),
                )

            # ---- 2. Duplicate action gate ---------------------------------
            _, graph = _open_graph(target, (arguments or {}).get("scope"), scope_hint)
            already_ran, digest = graph.has_executed(tool_name, target, params_for_hash)
            if already_ran:
                frontier = graph.get_frontier(top_k=config.FRONTIER_TOP_K)
                next_best = frontier[0]["id"] if frontier else None
                _log_event(
                    "duplicate",
                    tool_name,
                    str(target),
                    source="mcp",
                    action_md5=digest,
                    next_best=next_best,
                )
                return JSONResponse(
                    status_code=200,
                    content=_jsonrpc_error(
                        request_id,
                        DUPLICATE_ACTION_CODE,
                        (
                            f"Duplicate action blocked (md5={digest}): this exact "
                            f"(tool, target, args) tuple already ran and a repeat "
                            "produces zero graph delta. "
                            + (
                                f"Explore the current frontier instead: {next_best}."
                                if next_best
                                else "Pick an untested port/endpoint from the graph."
                            )
                        ),
                        {
                            config.REFUSAL_DUPLICATE: True,
                            "action_md5": digest,
                            "frontier_top_k": frontier[:5],
                        },
                    ),
                )

        # ---- 3. Transport dispatch ----------------------------------------
        if request.method == "GET":
            if app.state.upstream_mode == "sse":
                return JSONResponse(
                    status_code=405,
                    content={
                        "error": "server-initiated stream is not available while "
                        "upstream_mode=sse (MCP-SSE upstream)"
                    },
                    headers={"allow": "POST"},
                )
            return await _forward_stream(request)

        if app.state.upstream_mode == "sse":
            if payload is None:
                return JSONResponse(
                    status_code=400,
                    content={"error": "expected a JSON-RPC body while upstream_mode=sse"},
                )
            return await _handle_via_sse(
                payload, request_id, is_tool_call, tool_name, arguments, target, params_for_hash
            )

        try:
            upstream = await _forward(request, body)
        except httpx.TimeoutException as exc:
            logger.error("upstream MCP timed out: %s", exc)
            return JSONResponse(
                status_code=200,
                content=_jsonrpc_error(
                    request_id,
                    UPSTREAM_ERROR_CODE,
                    f"kali-server-mcp did not answer within "
                    f"{config.ROE_PROXY_UPSTREAM_TIMEOUT}s; no result captured. Keep "
                    "per-call work under ~180s and split long waits into shorter polls.",
                    {config.REFUSAL_TIMEOUT: True, "command": str((payload or {}).get("command") or "")[:300]},
                ),
            )
        except httpx.HTTPError as exc:
            logger.error("upstream MCP unreachable: %s", exc)
            if is_tool_call:
                return JSONResponse(
                    status_code=200,
                    content=_jsonrpc_error(
                        request_id,
                        UPSTREAM_ERROR_CODE,
                        f"kali-server-mcp unreachable at {upstream_base}: {exc}",
                        {"upstream": upstream_base},
                    ),
                )
            return JSONResponse(
                status_code=502,
                content={"error": f"kali-server-mcp unreachable: {exc}"},
            )

        # A 404/405/415 means the upstream is not a Streamable-HTTP MCP server
        # (e.g. the Flask MCP-SSE build). Auto mode retries over SSE.
        if upstream.status_code in (404, 405, 406, 415):
            upstream_status = upstream.status_code
            if app.state.upstream_mode == "auto" and payload is not None:
                logger.warning(
                    "upstream %s answered HTTP %s to POST %s; trying MCP-SSE %s",
                    upstream_base,
                    upstream_status,
                    MCP_PATH,
                    config.UPSTREAM_SSE_PATH,
                )
                try:
                    message = await _sse_request(payload)
                except MCPSSEError as exc:
                    logger.error("MCP-SSE fallback failed: %s", exc)
                    message = (
                        f"Upstream {upstream_base}{MCP_PATH} answered HTTP {upstream_status} "
                        "(it is not speaking Streamable HTTP) and the MCP-SSE fallback at "
                        f"{config.UPSTREAM_SSE_PATH} failed: {exc}. "
                        "Run ./script/verify_lab.sh to report the real transport."
                    )
                    return JSONResponse(
                        status_code=200,
                        content=_jsonrpc_error(
                            request_id,
                            UPSTREAM_ERROR_CODE,
                            message,
                            {
                                "upstream": upstream_base + MCP_PATH,
                                "upstream_status": upstream_status,
                                "sse_path": config.UPSTREAM_SSE_PATH,
                                "transport_mismatch": True,
                            },
                        ),
                    )
                app.state.upstream_mode = "sse"
                logger.warning("upstream transport locked to MCP-SSE")
                if message is None:
                    return Response(status_code=202)
                if not is_tool_call:
                    return JSONResponse(status_code=200, content=message)
                return await _finalize_tool_call(
                    message, tool_name, arguments, target, params_for_hash
                )
            message = (
                f"Upstream {upstream_base}{MCP_PATH} answered HTTP "
                f"{upstream_status}: kali-server-mcp is not speaking "
                "Streamable HTTP. Set GRAPHOUND_UPSTREAM_MODE=sse (or leave it on "
                "'auto') and verify with ./script/verify_lab.sh."
            )
            logger.error(message)
            if payload is not None:
                return JSONResponse(
                    status_code=200,
                    content=_jsonrpc_error(
                        request_id,
                        UPSTREAM_ERROR_CODE,
                        message,
                        {
                            "upstream": upstream_base + MCP_PATH,
                            "upstream_status": upstream_status,
                            "transport_mismatch": True,
                        },
                    ),
                )
            return JSONResponse(status_code=502, content={"error": message})

        if not is_tool_call:
            return _response_from_upstream(upstream)

        # ---- 4. Post-processing + graph ingestion ---------------------------
        content_type = upstream.headers.get("content-type", "")

        if "application/json" in content_type:
            try:
                message = json.loads(upstream.content or b"{}")
            except json.JSONDecodeError:
                return _response_from_upstream(upstream)
            if isinstance(message, dict) and message.get("result") is not None:
                response = await _finalize_tool_call(
                    message, tool_name, arguments, target, params_for_hash
                )
                session_id = upstream.headers.get("mcp-session-id")
                if session_id:
                    response.headers["mcp-session-id"] = session_id
                return response
            return _response_from_upstream(upstream)

        if "text/event-stream" in content_type:
            async with app.state.graph_lock:
                scope_store, graph = _open_graph(
                target, (arguments or {}).get("scope"), scope_hint
            )
                before = graph.snapshot()
                try:
                    rewritten, processed = _postprocess_sse(
                        upstream.content, tool_name, arguments, graph, before
                    )
                    if processed:
                        graph.record_action(tool_name, target, params_for_hash)
                    _commit_graph(scope_store, graph)
                except Exception as exc:  # noqa: BLE001
                    logger.exception("SSE post-processing failed: %s", exc)
                    return _response_from_upstream(upstream)
            return _response_from_upstream(upstream, content=rewritten)

        # Unknown content type: never swallow the payload; log an excerpt.
        logger.warning(
            "unparsed MCP content-type %r; excerpt=%s",
            content_type,
            summarize_fallback(
                stdout=upstream.text if upstream.content else "",
                exit_code=upstream.status_code,
                max_chars=200,
            ),
        )
        return _response_from_upstream(upstream)

    @app.api_route(
        "/{rest_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    )
    async def rest_endpoint(rest_path: str, request: Request) -> Response:
        """Transparent REST proxy for the Flask kali-server-mcp API.

        Hermes reaches it indirectly: FastMCP ``client.py --server
        http://127.0.0.1:5001`` -> this catch-all -> ``:5000``. Tool calls are
        RoE-checked, deduplicated and annotated with the Top-K graph delta.
        """
        return await _handle_rest(request, rest_path)

    return app


app = create_app()


def strategy_deprecation_notice(challenge_window: Optional[int]) -> Optional[str]:
    """Return the deprecation notice for the retired ``--challenge-window`` flag."""
    if challenge_window is None:
        return None
    return (
        "warning: --challenge-window is deprecated and ignored; challenge mode groups "
        "one published port per challenge. Use --mode engagement for a multi-port box, "
        "or 'graph_cli scope use' to merge engagements explicitly."
    )


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="GraphHound RoE proxy")
    parser.add_argument(
        "--mode",
        choices=["engagement", "challenge"],
        default=None,
        help="engagement: one graph for the whole run (log == state); "
        "challenge: one graph per challenge, previous ones archived",
    )
    parser.add_argument(
        "--challenge-window",
        type=int,
        default=None,
        metavar="SECONDS",
        help=argparse.SUPPRESS,  # deprecated: mode already decides the grouping
    )
    args = parser.parse_args()
    notice = strategy_deprecation_notice(args.challenge_window)
    if notice:
        print(notice, file=sys.stderr)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logger.info(
        "RoE proxy listening on http://%s:%s%s -> %s (upstream %ss)",
        config.ROE_PROXY_HOST,
        config.ROE_PROXY_PORT,
        MCP_PATH,
        UPSTREAM_BASE_URL,
        config.ROE_PROXY_UPSTREAM_TIMEOUT,
    )
    proxy_app = create_app(proxy_mode=args.mode)
    logger.info("mode=%s scoping=%s", proxy_app.state.mode, proxy_app.state.scoping)
    logger.info("scope: %s", config.SCOPE.describe())
    uvicorn.run(proxy_app, host=config.ROE_PROXY_HOST, port=config.ROE_PROXY_PORT)


if __name__ == "__main__":
    main()
