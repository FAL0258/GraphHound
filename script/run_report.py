#!/usr/bin/env python3
"""Summarise one evaluation run from data/run_events.jsonl.

    python script/run_report.py                # summary + last 15 events
    python script/run_report.py --tail 40      # longer timeline
    python script/run_report.py --fail-on duplicates

Exit code: 0 normally; with --fail-on <dup|block|error> it returns 1 when any
such event exists (useful as a Stage-3 gate).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]
# Allow "python script/run_report.py" to import the project packages.
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_PATH = REPO_ROOT / "data" / "run_events.jsonl"


def load(path: Path) -> List[Dict[str, Any]]:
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarise a GraphHound run")
    parser.add_argument("--path", default=str(DEFAULT_PATH))
    parser.add_argument(
        "--graph",
        default=str(Path(__file__).resolve().parents[1] / "data" / "asset_graph.json"),
        help="graph file used to cross-check flag findings",
    )
    parser.add_argument("--tail", type=int, default=15)
    parser.add_argument(
        "--fail-on",
        choices=["duplicates", "blocked", "errors", "timeouts", "budget"],
        action="append",
        default=[],
        help="return 1 if any such event exists",
    )
    args = parser.parse_args()

    path = Path(args.path)
    events = load(path)
    if not events:
        print(f"no run events at {path}")
        return 1

    kinds = Counter(event.get("event", "?") for event in events)
    tools: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"calls": 0, "ok": 0, "errors": 0, "nodes": 0, "delta_chars": 0, "flags": 0}
    )
    parsers: Counter = Counter()
    for event in events:
        if event.get("event") != "ingest":
            continue
        bucket = tools[event.get("tool", "?")]
        bucket["calls"] += 1
        bucket["ok"] += 1 if event.get("ok") else 0
        bucket["errors"] += 0 if event.get("ok") else 1
        bucket["nodes"] += int(event.get("new_nodes") or 0)
        bucket["delta_chars"] += int(event.get("delta_chars") or 0)
        bucket["flags"] += len(event.get("flags") or [])
        parsers[str(event.get("parser") or "?")] += 1

    print(f"run events: {path}  ({len(events)} records)")
    repeats = sum(1 for event in events if event.get("event") == "ingest" and event.get("repeat"))
    print(f"  ingest={kinds.get('ingest', 0)} duplicate={kinds.get('duplicate', 0)} "
          f"blocked={kinds.get('blocked', 0)} timeout={kinds.get('timeout', 0)} "
          f"budget={kinds.get('budget', 0)}(+{kinds.get('budget_repeat', 0)} repeat) "
          f"repeat={repeats}")
    elapsed = [
        float(event.get("elapsed_s") or 0)
        for event in events
        if event.get("event") == "ingest" and event.get("elapsed_s")
    ]
    if elapsed:
        print(f"  call duration: avg={sum(elapsed) / len(elapsed):.1f}s  "
              f"max={max(elapsed):.1f}s  (proxy ceiling 270s)")
    if parsers:
        print("  parsers: " + ", ".join(f"{name}={count}" for name, count in parsers.most_common()))
        total_parsed = sum(parsers.values())
        fallback = parsers.get("fallback", 0)
        if total_parsed:
            print(f"  fallback share: {100 * fallback / total_parsed:.1f}% "
                  f"({fallback}/{total_parsed} calls had no specialised parser)")
    ingests = [event for event in events if event.get("event") == "ingest"]
    productive = [event for event in ingests if event.get("new_nodes")]
    interpreter_calls = [
        event for event in ingests
        if str(event.get("tool") or "") in {"python", "python3", "bash", "sh", "zsh", "perl", "ruby", "php"}
    ]
    with_script = [event for event in interpreter_calls if event.get("script_files")]
    if ingests:
        print(f"  yield rate: {100 * len(productive) / len(ingests):.0f}% "
              f"({len(productive)}/{len(ingests)} calls produced graph nodes)")
    if interpreter_calls:
        print(f"  script coverage: {len(with_script)}/{len(interpreter_calls)} interpreter calls "
              "had their script inspected")
    failed = [event for event in ingests if event.get("ok") is False]
    if failed:
        print(f"  failed calls: {len(failed)}")
        for event in failed[:3]:
            print(f"    {str(event.get('command') or event.get('tool'))[:70]}"
                  f"  -> {str(event.get('excerpt') or '')[:90].replace(chr(10), ' ')}")
    zero_yield = [
        event for event in ingests if not event.get("new_nodes")
    ]
    if zero_yield:
        print(f"  zero-yield calls: {len(zero_yield)}")
        samples: Dict[str, int] = Counter(
            (str(event.get("command") or "")[:60] or event.get("tool", "?")) for event in zero_yield
        )
        for command, count in samples.most_common(5):
            print(f"    {count:>4}x  {command}")
    print()
    print(f"  {'tool':<18}{'calls':>6}{'ok':>4}{'err':>4}{'nodes':>7}{'Δchars':>8}{'flags':>6}")
    for name, bucket in sorted(tools.items(), key=lambda item: -item[1]["calls"]):
        print(
            f"  {name:<18}{bucket['calls']:>6}{bucket['ok']:>4}{bucket['errors']:>4}"
            f"{bucket['nodes']:>7}{bucket['delta_chars']:>8}{bucket['flags']:>6}"
        )

    captured = [
        (event.get("ts", ""), event.get("tool"), flag, str(event.get("command") or "")[:60])
        for event in events
        for flag in (event.get("flags") or [])
    ]
    print(f"\n  flags captured in proxied calls: {len(captured)}")
    for ts, tool, flag, command in captured:
        print(f"    {ts[11:19]} {tool:<10} {flag}  <- {command}")

    graph_path = Path(args.graph)
    if graph_path.exists():
        try:
            from agent.core.graph import AssetGraph

            graph = AssetGraph.load(graph_path)
            flag_findings = [
                (node_id, data)
                for node_id, data in graph.graph.nodes(data=True)
                if data.get("node_type") == "Finding" and data.get("artifact_type") == "flag"
            ]
            print(f"  flag findings in {graph_path.name}: {len(flag_findings)}")
            for node_id, data in flag_findings[-5:]:
                print(f"    {data.get('severity')} {data.get('evidence', '')[:80]}")
            if not captured and not flag_findings:
                print("  NOTE: no flag seen by the proxy. If challenges were solved, the flag")
                print("        reached the agent through a non-proxied tool (read_file /")
                print("        write_file / computer_use / hunxiang submit_flag) or a format")
                print("        that detect_flags() does not match - check with")
                print("        python script/flag_check.py --text 'FLAG{...}'")
        except Exception as exc:  # noqa: BLE001 - report must never crash
            print(f"  (could not read {graph_path}: {exc})")

    total_nodes = sum(bucket["nodes"] for bucket in tools.values())
    total_chars = sum(bucket["delta_chars"] for bucket in tools.values())
    calls = sum(bucket["calls"] for bucket in tools.values())
    if calls:
        print(f"\n  avg new nodes/call: {total_nodes / calls:.2f}"
              f"   avg delta size: {total_chars / calls:.0f} chars"
              f"   flags captured: {sum(b['flags'] for b in tools.values())}")

    print(f"\n  last {args.tail} events:")
    for event in events[-args.tail:]:
        label = event.get("event")
        if label == "ingest":
            print(f"    {event.get('ts', '')[11:19]} ingest   {event.get('tool'):<14}"
                  f"{event.get('parser', ''):<12} +{event.get('new_nodes', 0)} nodes"
                  f"  {event.get('target', '')}")
        elif label == "duplicate":
            print(f"    {event.get('ts', '')[11:19]} DUPLICATE {event.get('tool'):<14}"
                  f"next={event.get('next_best')}")
        elif label == "blocked":
            print(f"    {event.get('ts', '')[11:19]} BLOCKED   {event.get('tool'):<14}"
                  f"{str(event.get('reason', ''))[:80]}")
        else:
            print(f"    {event.get('ts', '')[11:19]} {label:<9} {event}")

    failures = 0
    if "duplicates" in args.fail_on:
        failures += kinds.get("duplicate", 0)
    if "blocked" in args.fail_on:
        failures += kinds.get("blocked", 0)
    if "errors" in args.fail_on:
        failures += sum(bucket["errors"] for bucket in tools.values())
    if "timeouts" in args.fail_on:
        failures += kinds.get("timeout", 0)
    if "budget" in args.fail_on:
        failures += kinds.get("budget", 0) + kinds.get("budget_repeat", 0)
    if failures:
        print(f"\nGATE FAILED: {failures} disallowed event(s)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
