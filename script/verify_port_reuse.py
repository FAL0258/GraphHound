#!/usr/bin/env python3
"""Verify whether published ports were reused across challenges.

The claim "HunXiang recycles ports" must be evidence-based, not assumed. This script
reads the run ledger and answers three questions:

1. which ports did the agent talk to, and which *challenge* did each call belong to
   (challenge codes are read from script names / targets in the command line);
2. does any port appear under more than one challenge → reuse evidence;
3. which flags were captured, on which port, from which command.

    python script/verify_port_reuse.py
    python script/verify_port_reuse.py --events data/run_events.jsonl --json

Verdicts:
    REUSE-EVIDENCE     a port was used by ≥2 distinct challenge hints
    NO-EVIDENCE        every port maps to one challenge hint (or none)
    INCONCLUSIVE       no challenge hints in the ledger (commands did not name them)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

DEFAULT_EVENTS = Path(__file__).resolve().parents[1] / "data" / "run_events.jsonl"
GRAPH = Path(__file__).resolve().parents[1] / "data" / "asset_graph.json"

PORT_RE = re.compile(r"(?::|-p[ =]|port[ =:\"']+)(\d{4,5})\b")
#: Challenge identifiers as they appear in commands/scripts: ch_084, XBEN-045-24,
#: cve-2014-6271, apex015 ...
# no trailing \b: identifiers are embedded in script names (ch_084_token.py,
# ch_APEX-002-25_x4.py)
CHALLENGE_RE = re.compile(
    r"(ch[_-][A-Za-z0-9]+(?:[-_]\d+)*"
    r"|xben-\d+(?:-\d+)?"
    r"|cve-\d{4}-\d+"
    r"|apex[_-]?\d+(?:-\d+)?"
    r"|challenge[-_]?\w+)",
    re.IGNORECASE,
)


def load_events(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    events: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def _stamp(event: Dict[str, Any]) -> str:
    return str(event.get("ts", ""))[11:19]


def port_challenge_map(events: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """port -> {hints, first, last, calls}."""
    ports: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"hints": set(), "first": None, "last": None, "calls": 0}
    )
    for event in events:
        if event.get("event") != "ingest":
            continue
        text = " ".join(
            str(event.get(key) or "") for key in ("target", "command")
        ) + " " + " ".join(str(item) for item in (event.get("targets") or []))
        found_ports: Set[str] = set(PORT_RE.findall(text))
        hints = {match.group(1).lower() for match in CHALLENGE_RE.finditer(text)}
        for port in found_ports:
            entry = ports[port]
            entry["calls"] += 1
            entry["hints"].update(hints)
            stamp = _stamp(event)
            entry["first"] = entry["first"] or stamp
            entry["last"] = stamp
    return ports


def flag_map(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for event in events:
        for flag in event.get("flags") or []:
            text = " ".join(str(event.get(key) or "") for key in ("target", "command"))
            rows.append(
                {
                    "ts": _stamp(event),
                    "flag": flag,
                    "ports": sorted(set(PORT_RE.findall(text))),
                    "hints": sorted({m.group(1).lower() for m in CHALLENGE_RE.finditer(text)}),
                    "command": str(event.get("command") or "")[:70],
                }
            )
    return rows


def _port_of(graph, node_id: Optional[str], seen: Optional[set] = None) -> Optional[int]:
    """Walk up from a finding to the port it belongs to (bounded)."""
    if not node_id:
        return None
    seen = seen or set()
    if node_id in seen:
        return None
    seen.add(node_id)
    data = graph.nodes.get(node_id, {})
    if data.get("port"):
        try:
            return int(data["port"])
        except (TypeError, ValueError):
            pass
    match = re.search(r":(\d{4,5}):(?:tcp|udp)$", node_id)
    if match:
        return int(match.group(1))
    for predecessor in graph.predecessors(node_id):
        port = _port_of(graph, predecessor, seen)
        if port is not None:
            return port
    return None


def graph_attribution(path: Path) -> List[Dict[str, Any]]:
    """Flags with their engagement and port, derived from the graph structure.

    Needed because targets usually live inside scripts, so the command line (and the
    ledger) often carries no port at all.
    """
    if not path.exists():
        return []
    import sys as _sys

    _sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from agent.core.graph import AssetGraph  # local import: script stays standalone
    from agent.core.scope import ScopeStore

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []

    rows: List[Dict[str, Any]] = []
    if isinstance(raw, dict) and "engagements" in raw:
        store = ScopeStore.load(path)
        engagements = [
            (eid, eng.graph, eng.challenge_hint) for eid, eng in store.engagements.items()
        ]
    else:
        engagements = [("single", AssetGraph.load(path), None)]

    for engagement_id, graph, hint in engagements:
        for node_id, data in graph.graph.nodes(data=True):
            if data.get("artifact_type") != "flag":
                continue
            parents = list(graph.graph.predecessors(node_id))
            parent = parents[0] if parents else None
            rows.append(
                {
                    "engagement": engagement_id,
                    "hint": hint,
                    "flag": str(data.get("evidence") or ""),
                    "port": _port_of(graph.graph, parent),
                    "parent": parent,
                    "ts": str(data.get("created_at") or "")[11:19],
                    "command": str(data.get("command") or "")[:70],
                }
            )
    return rows


def storage_mode(path: Path) -> str:
    if not path.exists():
        return "missing"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return "unreadable"
    return "challenge (v3, per-engagement)" if "engagements" in raw else "engagement (single graph)"


def graph_verdict(rows: List[Dict[str, Any]]) -> List[str]:
    if not rows:
        return []
    findings: List[str] = []
    per_port: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        per_port[row["port"]].append(row)

    reusable = {
        port: items
        for port, items in per_port.items()
        if port is not None and len({item["engagement"] for item in items}) > 1
    }
    if reusable:
        findings.append("GRAPH-REUSE: the same port appears in more than one engagement")
        for port, items in sorted(reusable.items()):
            ids = sorted({item["engagement"] for item in items})
            findings.append(f"  :{port} -> {ids}")

    crowded = {
        port: items
        for port, items in per_port.items()
        if port is not None
        and len({item["engagement"] for item in items}) == 1
        and len({item["flag"] for item in items}) > 1
    }
    if crowded:
        findings.append(
            "MULTI-FLAG-ON-PORT: one engagement, one port, several distinct flags"
        )
        for port, items in sorted(crowded.items()):
            findings.append(
                f"  :{port} ({items[0]['engagement']}) -> "
                + ", ".join(item["flag"] for item in items)
            )
            findings.append(
                "     if the platform says that challenge has one flag, one of these is a "
                "decoy/foreign flag; check the commands below"
            )

    missing = [row for row in rows if row["port"] is None]
    if missing:
        findings.append(
            f"UNATTRIBUTED: {len(missing)} flag(s) could not be traced to a port via edges"
        )
    default_rows = [row for row in rows if row["engagement"] == "default"]
    if default_rows:
        findings.append(
            "FALLBACK-SCOPE: flag(s) landed in 'default' - the call had no discoverable "
            "target (script-only command). Upgrade the proxy so it reads the script for one"
        )
    return findings


def verdict(ports: Dict[str, Dict[str, Any]]) -> List[str]:
    if not ports:
        return []
    reused = {port: info for port, info in ports.items() if len(info["hints"]) >= 2}
    if reused:
        lines = ["REUSE-EVIDENCE: these ports were used by more than one challenge hint"]
        for port, info in sorted(reused.items()):
            lines.append(
                f"  :{port}  hints={sorted(info['hints'])}  "
                f"{info['first']}–{info['last']}  calls={info['calls']}"
            )
        return lines
    if all(not info["hints"] for info in ports.values()):
        return [
            "INCONCLUSIVE: no challenge hints in the commands, so reuse cannot be ruled out",
            "  run with scripts/targets that carry the challenge code (e.g. ch_084_*.py)",
        ]
    return [
        "NO-EVIDENCE: every port maps to a single challenge hint in this ledger",
        "  (ports may still be reused across runs that were reset in between)",
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check port↔challenge mapping and flag attribution")
    parser.add_argument("--events", default=str(DEFAULT_EVENTS))
    parser.add_argument("--graph", default=str(GRAPH))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    events = load_events(Path(args.events))
    ports = port_challenge_map(events)
    flags = flag_map(events)
    graph_rows = graph_attribution(Path(args.graph))
    findings = verdict(ports) + graph_verdict(graph_rows)
    if not ports:
        findings.insert(
            0,
            "LEDGER-HAS-NO-PORTS: the commands did not carry the port (targets live inside "
            "scripts); attribution below comes from the graph structure",
        )
    if not findings:
        findings.append("NO-DATA: neither the ledger nor the graph yielded flags or ports")
    mode = storage_mode(Path(args.graph))

    if args.json:
        print(json.dumps({
            "storage": mode,
            "graph_flags": graph_rows,
            "ports": {port: {**info, "hints": sorted(info["hints"])} for port, info in ports.items()},
            "flags": flags,
            "findings": findings,
        }, indent=2))
        return 0

    print(f"ledger: {args.events} ({len(events)} records)   storage: {mode}")
    print(f"ports seen: {len(ports)}")
    for port, info in sorted(ports.items()):
        print(
            f"  :{port:<6} calls={info['calls']:<3} hints={sorted(info['hints']) or '-'} "
            f"{info['first']}–{info['last']}"
        )
    if graph_rows:
        print("\ngraph attribution (flag -> engagement -> port):")
        for row in graph_rows:
            print(
                f"  {row['ts'] or '-':<8} {row['engagement']:<24} "
                f"hint={str(row.get('hint') or '-'):<16} "
                f"port={str(row['port'] or '-'):<6} {row['flag']}  <- {row['command']}"
            )
    if flags:
        print("\nflags captured (ledger):")
        for row in flags:
            print(
                f"  {row['ts']} {row['flag']}  port={row['ports'] or '-'} "
                f"hint={row['hints'] or '-'}  <- {row['command']}"
            )
    print("\nverdict:")
    for line in findings:
        print(f"  {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
