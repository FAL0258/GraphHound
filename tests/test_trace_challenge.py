"""Triage tool: does the ledger blame the proxy or the agent?"""

import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "trace_challenge",
    Path(__file__).resolve().parents[1] / "script" / "trace_challenge.py",
)
trace = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trace)


def event(kind, **fields):
    base = {"ts": "2026-12-04T14:00:00+00:00", "event": kind}
    base.update(fields)
    return base


def test_select_filters_by_port_and_window():
    events = [
        event("ingest", target="192.168.87.20:40565", command="curl :40565"),
        event("ingest", target="192.168.87.20:46411", command="curl :46411"),
        {**event("budget", target="192.168.87.20:40565"), "ts": "2026-12-04T15:10:00+00:00"},
    ]
    assert len(trace.select(events, port="40565")) == 2
    assert len(trace.select(events, port="40565", until="14:30:00")) == 1
    assert len(trace.select(events, since="15:00:00")) == 1


def test_neutral_window_is_reported_as_neutral():
    events = [event("ingest", target="x:1", ok=True, new_nodes=2, elapsed_s=5.0)]
    findings = trace.verdict(trace.summarize(events))
    assert findings and findings[0].startswith("PROXY-NEUTRAL")


def test_refusals_timeouts_and_cost_are_reported():
    events = [
        event("ingest", target="x:1", ok=True, new_nodes=1, elapsed_s=10.0),
        event("budget", target="x:1", reason="exceeds the 240s shell cap"),
        event("duplicate", target="x:1", reason="identical command"),
        event("timeout", target="x:1", elapsed_s=268.0),
        event("ingest", target="x:1", ok=False, elapsed_s=20.0),
    ]
    summary = trace.summarize(events)
    findings = " | ".join(trace.verdict(summary))
    assert "PROXY-BLOCKED" in findings
    assert "PROXY-TIMEOUT-RISK" in findings
    assert "PROXY-COST" in findings
    assert summary["wasted_s"] == 288.0


def test_surface_hint_and_repeat_are_reported():
    events = [
        event("ingest", target="x:1", ok=True, new_nodes=0, elapsed_s=1.0,
              surface_hint="already has open port(s) 40565", repeat=True,
              budget_warning="can run ~218s"),
    ]
    findings = " | ".join(trace.verdict(trace.summarize(events)))
    assert "PROXY-SURFACE" in findings
    assert "PROXY-REPEAT" in findings
    assert "PROXY-BUDGET-ADVICE" in findings


def test_empty_window_is_no_data():
    assert trace.verdict(trace.summarize([]))[0].startswith("NO-DATA")
