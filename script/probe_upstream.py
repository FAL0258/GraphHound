#!/usr/bin/env python3
"""Discover what `kali-server-mcp` (:5000) actually exposes.

The Flask build logs "Kali Linux Tools API Server" and 404s on every standard
MCP path, so this probe enumerates likely REST and MCP routes and reports the
ones that exist. Standard-library only, read-only, 3s timeout per route.

Usage:
    python script/probe_upstream.py                  # full table
    python script/probe_upstream.py --brief          # only non-404 routes
    python script/probe_upstream.py --base http://127.0.0.1:5000
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Optional, Tuple

INIT_PAYLOAD = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "graphhound-probe", "version": "0"},
        },
    }
).encode()

GET_PATHS = [
    "/",
    "/health",
    "/healthz",
    "/status",
    "/version",
    "/tools",
    "/api",
    "/api/",
    "/api/tools",
    "/api/v1/tools",
    "/api/v1",
    "/v1/tools",
    "/command",
    "/execute",
    "/run",
    "/docs",
    "/openapi.json",
    "/sse",
    "/sse/",
    "/mcp",
    "/mcp/",
    "/mcp/sse",
    "/messages",
    "/messages/",
    "/message",
]

POST_PATHS = [
    "/mcp",
    "/mcp/",
    "/messages",
    "/messages/",
    "/message",
    "/api/command",
    "/api/execute",
    "/command",
    "/execute",
    "/run",
    "/api/v1/tools",
]


def request(url: str, method: str = "GET", body: Optional[bytes] = None) -> Tuple[int, str, str]:
    headers = {"Accept": "application/json, text/event-stream"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, response.headers.get("content-type", ""), response.read(200).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("content-type", "") if exc.headers else "", exc.read(200).decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001 - connection refused, timeout, ...
        return 0, "", f"{type(exc).__name__}: {exc}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe kali-server-mcp routes")
    parser.add_argument("--base", default="http://127.0.0.1:5000")
    parser.add_argument("--brief", action="store_true", help="only show non-404 routes")
    args = parser.parse_args()

    base = args.base.rstrip("/")
    found = 0

    print(f"# GET probes against {base}")
    for path in GET_PATHS:
        status, ctype, snippet = request(base + path)
        if status in (0, 404) and args.brief:
            continue
        live = status not in (0, 404)
        marker = "->" if live else "  "
        print(f"{marker} GET {path:<16} {status:>3} {ctype[:28]:<28} {snippet[:80]!r}")
        if live:
            found += 1

    print()
    print(f"# POST probes (MCP initialize / REST command shape) against {base}")
    for path in POST_PATHS:
        status, ctype, snippet = request(base + path, method="POST", body=INIT_PAYLOAD)
        if status in (0, 404) and args.brief:
            continue
        live = status not in (0, 404)
        marker = "->" if live else "  "
        print(f"{marker} POST {path:<15} {status:>3} {ctype[:28]:<28} {snippet[:80]!r}")
        if live:
            found += 1

    print()
    if found == 0:
        print("RESULT: no known route matched.")
        print("Next: list the real routes on the server host, e.g.")
        print("  grep -nE \"@app\\.(route|get|post)|add_url_rule|Blueprint\" ~/mcp-kali-server/*.py")
        print("  ls -la ~/mcp-kali-server   # an mcp_server.py / stdio entry point may exist")
        return 1
    print(f"RESULT: {found} live route(s) found - see the lines marked '->'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
