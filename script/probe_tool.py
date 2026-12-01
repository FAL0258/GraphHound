#!/usr/bin/env python3
"""Inspect one kali-server-mcp tool call: envelope shape, delta placement, guards.

Examples
--------
    # through the RoE proxy (what Hermes sees)
    python script/probe_tool.py --path /api/tools/nmap \
        --payload '{"target":"192.168.87.20","ports":"80,8080"}'

    # compare upstream (:5000) vs proxy (:5001) side by side
    python script/probe_tool.py --path /api/tools/nmap \
        --payload '{"target":"192.168.87.20","ports":"80,8080"}' --compare

Exit code: 0 if the proxy reply carries the graph delta, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Tuple

PROXY = "http://127.0.0.1:5001"
UPSTREAM = "http://127.0.0.1:5000"
MARKERS = ("[RoE-PROXY]", "Graph Δ", "Frontier Top-K")


def post(base: str, path: str, payload: Dict[str, Any]) -> Tuple[int, str, str]:
    url = base.rstrip("/") + "/" + path.lstrip("/")
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=280) as response:
            return response.status, response.headers.get("content-type", ""), response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("content-type", "") if exc.headers else "", exc.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return 0, "", f"{type(exc).__name__}: {exc}"


def find_markers(value: Any, path: str = "") -> List[Tuple[str, str]]:
    """Return (json-path, excerpt) for every string field containing a marker."""
    hits: List[Tuple[str, str]] = []
    if isinstance(value, str):
        if any(marker in value for marker in MARKERS):
            hits.append((path or "<root>", value))
    elif isinstance(value, dict):
        for key, item in value.items():
            hits.extend(find_markers(item, f"{path}.{key}" if path else key))
    elif isinstance(value, list):
        for index, item in enumerate(value[:5]):
            hits.extend(find_markers(item, f"{path}[{index}]"))
    return hits


def describe(body: str) -> None:
    try:
        data = json.loads(body)
    except ValueError:
        print(f"  body (not JSON): {body[:300]!r}")
        return
    if not isinstance(data, dict):
        print(f"  body type: {type(data).__name__} -> {str(data)[:200]}")
        return
    print("  top-level keys:")
    for key, value in data.items():
        kind = type(value).__name__
        if isinstance(value, str):
            print(f"    {key:<16} {kind:<6} len={len(value):<6} {value[:70]!r}")
        elif isinstance(value, (int, float, bool)) or value is None:
            print(f"    {key:<16} {kind:<6} {value!r}")
        else:
            print(f"    {key:<16} {kind:<6} {str(value)[:70]}")
    hits = find_markers(data)
    if hits:
        for path, text in hits:
            print(f"  DELTA found in '{path}': {text[:160]!r}")
    else:
        print("  DELTA not found in any string field (look for 'graph_summary'/'graph_delta')")


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect a kali-server-mcp tool call through the proxy")
    parser.add_argument("--path", required=True, help="e.g. /api/tools/nmap or /api/command")
    parser.add_argument("--payload", required=True, help="JSON body")
    parser.add_argument("--base", default=PROXY, help=f"proxy base url (default {PROXY})")
    parser.add_argument("--compare", action="store_true", help="also POST directly to the upstream :5000")
    args = parser.parse_args()

    try:
        payload = json.loads(args.payload)
    except ValueError as exc:
        print(f"invalid --payload JSON: {exc}")
        return 2

    print(f"== POST {args.base}{args.path}")
    status, ctype, body = post(args.base, args.path, payload)
    print(f"  status={status} content-type={ctype or '-'}")
    describe(body)

    ok = True
    try:
        data = json.loads(body)
        ok = bool(find_markers(data))
    except ValueError:
        ok = False

    if args.compare:
        print(f"\n== POST {UPSTREAM}{args.path} (direct upstream, no guard)")
        up_status, up_ctype, up_body = post(UPSTREAM, args.path, payload)
        print(f"  status={up_status} content-type={up_ctype or '-'}")
        describe(up_body)

    if ok:
        print("\nRESULT: proxy reply carries the graph delta.")
        return 0
    print("\nRESULT: no graph delta in the reply - check the proxy log line")
    print("        'no known text field in response (keys=...)' for the real schema.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
