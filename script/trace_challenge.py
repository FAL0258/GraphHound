#!/usr/bin/env python3
"""Trace one challenge in the run ledger and say whether the proxy interfered.

The proxy records every guarded call in ``data/run_events.jsonl``: tool, command,
target, exit code, parser, new nodes, elapsed seconds, budget/repeat advisories,
surface hints, and the refusal events (blocked / budget / duplicate / timeout).

    python script/trace_challenge.py --port 40565
    python script/trace_challenge.py --since 14:20 --until 14:45
    python script/trace_challenge.py --port 40565 --json

Verdict vocabulary:
    PROXY-BLOCKED   a call was refused (scope / budget / duplicate)
    PROXY-TIMEOUT   a call crossed the 270s ceiling; its result was lost
    PROXY-SURFACE   a stale-port hint may have misdirected the agent
    PROXY-NEUTRAL   nothing refused or timed out -> failure is agent/platform side
    NO-DATA         the port/time window never appears in the ledger
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_EVENTS = Path(__file__).resolve().parents[1] / "data" / "run_events.jsonl"
CEILING = 270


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


def _time_of(event: Dict[str, Any]) -> str:
    return str(event.get("ts", ""))[11:19]


def select(
    events: List[Dict[str, Any]],
    port: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    engagement: Optional[str] = None,
) -> List[Dict[str, Any]]:
    chosen: List[Dict[str, Any]] = []
    for event in events:
        blob = " ".join(
            str(event.get(key) or "")
            for key in ("target", "command", "path", "reason")
        )
        if port and port not in blob:
            continue
        if engagement and engagement not in blob:
            continue
        stamp = _time_of(event)
        if since and stamp < since:
            continue
        if until and stamp > until:
            continue
        chosen.append(event)
    return chosen


def summarize(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    kinds = Counter(str(event.get("event", "?")) for event in events)
    ingests = [event for event in events if event.get("event") == "ingest"]
    elapsed = [
        float(event.get("elapsed_s") or 0)
        for event in events
        if event.get("elapsed_s")
    ]
    wasted = sum(
        float(event.get("elapsed_s") or 0)
        for event in events
        if event.get("event") == "timeout"
        or (event.get("event") == "ingest" and event.get("ok") is False)
    )
    return {
        "total": len(events),
        "wasted_s": round(wasted, 1),
        "kinds": dict(kinds),
        "ingest": len(ingests),
        "failed": sum(1 for event in ingests if event.get("ok") is False),
        "fallback": sum(1 for event in ingests if event.get("parser") == "fallback"),
        "productive": sum(1 for event in ingests if event.get("new_nodes")),
        "max_elapsed": round(max(elapsed), 1) if elapsed else 0.0,
        "budget_warnings": sum(1 for event in ingests if event.get("budget_warning")),
        "repeats": sum(1 for event in ingests if event.get("repeat")),
        "surface_hints": [
            event.get("surface_hint")
            for event in ingests
            if event.get("surface_hint")
        ],
        "refusals": [
            {
                "ts": _time_of(event),
                "event": event.get("event"),
                "tool": event.get("tool"),
                "reason": str(event.get("reason") or "")[:160],
            }
            for event in events
            if event.get("event") in ("blocked", "budget", "budget_repeat", "duplicate", "timeout")
        ],
        "first": _time_of(events[0]) if events else None,
        "last": _time_of(events[-1]) if events else None,
    }


def verdict(summary: Dict[str, Any]) -> List[str]:
    if not summary["total"]:
        return ["NO-DATA: no ledger entries matched; widen the window or check the port"]

    findings: List[str] = []
    if summary["refusals"]:
        kinds = Counter(item["event"] for item in summary["refusals"])
        findings.append(
            "PROXY-BLOCKED: " + ", ".join(f"{kind}x{count}" for kind, count in kinds.items())
        )
        for item in summary["refusals"][:5]:
            findings.append(f"  {item['ts']} {item['event']}: {item['reason']}")
    if summary["wasted_s"] and summary["wasted_s"] >= 60:
        findings.append(
            f"PROXY-COST: ~{summary['wasted_s']}s spent in calls that returned nothing "
            "(timeouts/failures) - this is time the level budget paid for"
        )
    if summary["max_elapsed"] >= 240:
        findings.append(
            f"PROXY-TIMEOUT-RISK: slowest call {summary['max_elapsed']}s (ceiling {CEILING}s)"
        )
    if summary["surface_hints"]:
        findings.append(
            f"PROXY-SURFACE: {len(summary['surface_hints'])} stale-port hint(s) shown"
        )
    if summary["budget_warnings"]:
        findings.append(
            f"PROXY-BUDGET-ADVICE: {summary['budget_warnings']} call(s) carried a BUDGET note"
        )
    if summary["repeats"]:
        findings.append(
            f"PROXY-REPEAT: {summary['repeats']} identical command(s) flagged as repeats"
        )
    if not findings:
        findings.append(
            "PROXY-NEUTRAL: no refusals, timeouts or repeats in this window — the failure "
            "came from the agent, the payload, or the platform"
        )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Trace one challenge in the run ledger")
    parser.add_argument("--events", default=str(DEFAULT_EVENTS))
    parser.add_argument("--port", help="instance port, e.g. 40565")
    parser.add_argument("--engagement", help="engagement id, e.g. 192.168.87.20:40565")
    parser.add_argument("--since", help="HH:MM:SS lower bound (UTC, lexicographic)")
    parser.add_argument("--until", help="HH:MM:SS upper bound")
    parser.add_argument("--tail", type=int, default=20, help="timeline rows to print")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    events = select(
        load_events(Path(args.events)),
        port=args.port,
        since=args.since,
        until=args.until,
        engagement=args.engagement,
    )
    summary = summarize(events)
    findings = verdict(summary)

    if args.json:
        print(json.dumps({"summary": summary, "findings": findings}, indent=2))
        return 0

    window = f"{summary['first']}–{summary['last']}" if summary["first"] else "no window"
    print(f"events: {summary['total']} ({window})  kinds: {summary['kinds']}")
    print(
        f"  ingest={summary['ingest']} failed={summary['failed']} "
        f"fallback={summary['fallback']} productive={summary['productive']} "
        f"max_elapsed={summary['max_elapsed']}s wasted={summary['wasted_s']}s"
    )
    print("verdict:")
    for line in findings:
        print(f"  {line}")

    print(f"\nlast {args.tail} events:")
    for event in events[-args.tail:]:
        blob = str(event.get("command") or event.get("reason") or "")
        print(
            f"  {_time_of(event)} {str(event.get('event')):<8} "
            f"{str(event.get('tool') or ''):<10} "
            f"ok={str(event.get('ok')):<5} parser={str(event.get('parser') or '-'):<12} "
            f"+{event.get('new_nodes', 0):<3} {blob[:70]}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
