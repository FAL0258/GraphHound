"""Minimal MCP **SSE** transport client (the legacy / Flask `kali-server-mcp` mode).

Wire format this speaks (MCP SSE transport):

* ``GET /sse`` returns ``text/event-stream`` and announces the message channel
  with an ``event: endpoint`` frame whose data is a path such as
  ``/messages/?session_id=abcd``.
* JSON-RPC requests are POSTed to that endpoint (``202 Accepted``); the actual
  JSON-RPC responses arrive as ``event: message`` frames on the open stream.

The RoE proxy uses this as a fallback when the upstream answers ``404`` to
``POST /mcp`` (i.e. it is not a Streamable-HTTP MCP server). Requests are
correlated by JSON-RPC ``id``; notifications (no ``id``) are fire-and-forget.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any, AsyncIterator, Dict, List, Optional
from urllib.parse import urljoin

import httpx


class MCPSSEError(RuntimeError):
    """Raised when the SSE transport cannot be established or breaks."""


@dataclass
class SSEEvent:
    event: str
    data: str


async def iter_sse_events(response: httpx.Response) -> AsyncIterator[SSEEvent]:
    """Parse a ``text/event-stream`` response into ``(event, data)`` pairs."""
    event_name = "message"
    data_lines: List[str] = []
    async for line in response.aiter_lines():
        if line == "":
            if data_lines:
                yield SSEEvent(event_name, "\n".join(data_lines))
            event_name, data_lines = "message", []
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "event":
            event_name = value or "message"
        elif field == "data":
            data_lines.append(value)
    if data_lines:
        yield SSEEvent(event_name, "\n".join(data_lines))


class MCPSSEClient:
    """One long-lived MCP-SSE session against an upstream server."""

    def __init__(
        self,
        base_url: str,
        sse_path: str = "/sse",
        timeout: float = 270.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        endpoint_timeout: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.sse_path = sse_path
        self.timeout = timeout
        self.endpoint_timeout = endpoint_timeout
        self._transport = transport
        self._client: Optional[httpx.AsyncClient] = None
        self._stream_cm = None
        self._response: Optional[httpx.Response] = None
        self._iterator: Optional[AsyncIterator[SSEEvent]] = None
        self._reader: Optional[asyncio.Task] = None
        self._endpoint: Optional[str] = None
        self._pending: Dict[Any, asyncio.Future] = {}
        self._buffered: List[SSEEvent] = []
        self._closed = False

    # -- lifecycle -------------------------------------------------------

    async def open(self) -> "MCPSSEClient":
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(self.timeout, read=None, write=30.0, pool=30.0),
            transport=self._transport,
        )
        self._stream_cm = self._client.stream(
            "GET",
            self.sse_path,
            headers={"Accept": "text/event-stream", "Cache-Control": "no-cache"},
        )
        try:
            self._response = await self._stream_cm.__aenter__()
        except httpx.HTTPError as exc:
            await self.close()
            raise MCPSSEError(f"cannot open SSE stream at {self.sse_path}: {exc}") from exc

        if self._response.status_code != 200:
            status = self._response.status_code
            body = ""
            try:
                body = (await self._response.aread()).decode("utf-8", "replace")[:200]
            except Exception:  # pragma: no cover - best effort diagnostics
                pass
            await self.close()
            raise MCPSSEError(
                f"GET {self.sse_path} returned HTTP {status}"
                + (f": {body}" if body else "")
            )

        self._iterator = iter_sse_events(self._response).__aiter__()
        self._endpoint = await self._read_endpoint()
        self._reader = asyncio.create_task(self._read_loop())
        return self

    async def close(self) -> None:
        self._closed = True
        if self._reader is not None:
            self._reader.cancel()
            try:
                await self._reader
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            self._reader = None
        for future in self._pending.values():
            if not future.done():
                future.set_exception(MCPSSEError("SSE session closed"))
        self._pending.clear()
        if self._stream_cm is not None:
            try:
                await self._stream_cm.__aexit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
            self._stream_cm = None
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self._response = None
        self._iterator = None

    async def __aenter__(self) -> "MCPSSEClient":
        return await self.open()

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    # -- endpoint discovery ---------------------------------------------

    async def _next_event(self, timeout: float) -> SSEEvent:
        if self._buffered:
            return self._buffered.pop(0)
        assert self._iterator is not None
        try:
            return await asyncio.wait_for(self._iterator.__anext__(), timeout=timeout)
        except StopAsyncIteration as exc:
            raise MCPSSEError("upstream closed the SSE stream") from exc
        except asyncio.TimeoutError as exc:
            raise MCPSSEError("timed out waiting for the SSE endpoint announcement") from exc

    async def _read_endpoint(self) -> str:
        while True:
            event = await self._next_event(self.endpoint_timeout)
            if event.event == "endpoint":
                raw = event.data.strip()
                if not raw:
                    continue
                return raw if raw.startswith("http") else urljoin(self.base_url + "/", raw.lstrip("/"))
            # Server-initiated chatter before the endpoint frame: keep it.
            self._buffered.append(event)

    # -- request/response -----------------------------------------------

    async def request(self, payload: Dict[str, Any], timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Send a JSON-RPC message; await its response (``None`` for notifications)."""
        if self._client is None or self._endpoint is None:
            raise MCPSSEError("SSE session is not open")

        request_id = payload.get("id")
        if request_id is None:  # notification
            await self._post(payload)
            return None

        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        self._pending[request_id] = future
        try:
            await self._post(payload)
            return await asyncio.wait_for(future, timeout=timeout or self.timeout)
        finally:
            self._pending.pop(request_id, None)

    async def _post(self, payload: Dict[str, Any]) -> None:
        assert self._client is not None
        try:
            response = await self._client.post(
                self._endpoint,
                json=payload,
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
            )
        except httpx.HTTPError as exc:
            raise MCPSSEError(f"POST {self._endpoint} failed: {exc}") from exc

        if response.status_code >= 400:
            body = response.text[:300]
            raise MCPSSEError(
                f"POST {self._endpoint} returned HTTP {response.status_code}: {body}"
            )

        # Some servers answer synchronously instead of via the stream.
        if response.content:
            try:
                message = response.json()
            except ValueError:
                message = None
            if isinstance(message, dict) and message.get("id") is not None:
                future = self._pending.get(message["id"])
                if future is not None and not future.done():
                    future.set_result(message)

    # -- stream pump -----------------------------------------------------

    async def _read_loop(self) -> None:
        assert self._iterator is not None
        try:
            while not self._closed:
                event = await self._next_event(timeout=3600.0)
                if event.event != "message" or not event.data.strip():
                    continue
                try:
                    message = json.loads(event.data)
                except json.JSONDecodeError:
                    continue
                if not isinstance(message, dict):
                    continue
                request_id = message.get("id")
                future = self._pending.get(request_id) if request_id is not None else None
                if future is not None and not future.done():
                    future.set_result(message)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - surface to pending callers
            for future in self._pending.values():
                if not future.done():
                    future.set_exception(MCPSSEError(f"SSE stream error: {exc}"))
