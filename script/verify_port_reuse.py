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
# no trailing \b: identifiers are embedded in script names (ch_084_token.py)
CHALLENGE_RE = re.compile(
    r"\b(ch_\d+|xben-\d+(?:-\d+)?|cve-\d{4}-\d+|apex\d*|challenge[-_]?\w+)",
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
        text = " ".join(str(event.get(key) or "") for key in ("target", "command"))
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


def storage_mode(path: Path) -> str:
    if not path.exists():
        return "missing"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return "unreadable"
    return "challenge (v3, per-engagement)" if "engagements" in raw else "engagement (single graph)"


def verdict(ports: Dict[str, Dict[str, Any]]) -> List[str]:
    if not ports:
        return ["NO-EVIDENCE: no ingest events with a port in this ledger"]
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
    findings = verdict(ports)
    mode = storage_mode(Path(args.graph))

    if args.json:
        print(json.dumps({
            "storage": mode,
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
    if flags:
        print("\nflags captured:")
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
