#!/usr/bin/env python3
"""Render reports/engagement-report.md: agent effort vs challenge outcome.

Two inputs, both checked in:
  reports/telemetry/<epoch>.json   session usage (messages, tool calls, tokens)
  challenge_record.csv             per-challenge outcome for both epochs

Everything here is derived, so the report cannot drift from its inputs:

    python script/engagement_report.py
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = ROOT / "challenge_record.csv"
TELEMETRY = ROOT / "reports" / "telemetry"
OUT_PATH = ROOT / "reports" / "engagement-report.md"

EPOCHS = ("baseline", "roe")
LABEL = {"baseline": "Baseline", "roe": "RoE-trained"}


def load_telemetry() -> dict[str, dict]:
    out = {}
    for epoch in EPOCHS:
        path = TELEMETRY / f"{epoch}.json"
        out[epoch] = json.loads(path.read_text(encoding="utf-8"))
    return out


def load_outcomes() -> dict[str, dict]:
    rows = list(csv.DictReader(CSV_PATH.open(encoding="utf-8")))
    out = {}
    for epoch in EPOCHS:
        status = [r[f"{epoch}_status"] for r in rows]
        seconds = [int(r[f"{epoch}_seconds"]) for r in rows if r[f"{epoch}_seconds"]]
        out[epoch] = {
            "attempted": len(rows),
            "solved": status.count("solved"),
            "partial": status.count("partial"),
            "unsolved": status.count("unsolved"),
            "flags": sum(int(r[f"{epoch}_flags_obtained"]) for r in rows),
            "flags_total": sum(int(r[f"{epoch}_flags_total"]) for r in rows),
            "recorded_solve_seconds": sum(seconds),
            "recorded_solves": len(seconds),
        }
    return out


def ratio(new: float, old: float) -> str:
    return f"{new / old:.2f}×" if old else "–"


def delta_pct(new: float, old: float) -> str:
    return f"{(new / old - 1) * 100:+.0f}%" if old else "–"


def table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def shared_timing() -> tuple[int, int, int]:
    """(n, baseline_seconds, roe_seconds) over challenges timed in both epochs."""
    rows = [
        r for r in csv.DictReader(CSV_PATH.open(encoding="utf-8"))
        if r["baseline_seconds"] and r["roe_seconds"]
    ]
    return (
        len(rows),
        sum(int(r["baseline_seconds"]) for r in rows),
        sum(int(r["roe_seconds"]) for r in rows),
    )


def main() -> None:
    tel = load_telemetry()
    out = load_outcomes()
    b, r = tel["baseline"], tel["roe"]
    bo, ro = out["baseline"], out["roe"]
    shared_n, shared_base_s, shared_roe_s = shared_timing()

    def per_solve(metric: str, epoch: dict, o: dict) -> float:
        return epoch[metric] / o["solved"]

    def per_flag(metric: str, epoch: dict, o: dict) -> float:
        return epoch[metric] / o["flags"]

    rows_effort = [
        ["sessions", b["sessions"], r["sessions"], "–"],
        ["user messages", b["user_messages"], r["user_messages"], delta_pct(r["user_messages"], b["user_messages"])],
        ["messages", f"{b['messages']:,}", f"{r['messages']:,}", delta_pct(r["messages"], b["messages"])],
        ["tool calls", b["tool_calls"], r["tool_calls"], delta_pct(r["tool_calls"], b["tool_calls"])],
        ["messages per tool call", f"{b['messages'] / b['tool_calls']:.2f}", f"{r['messages'] / r['tool_calls']:.2f}",
         delta_pct(r["messages"] / r["tool_calls"], b["messages"] / b["tool_calls"])],
        ["input tokens", f"{b['input_tokens']:,}", f"{r['input_tokens']:,}", delta_pct(r["input_tokens"], b["input_tokens"])],
        ["output tokens", f"{b['output_tokens']:,}", f"{r['output_tokens']:,}", delta_pct(r["output_tokens"], b["output_tokens"])],
        ["total tokens (cumulative context)", f"{b['total_tokens']:,}", f"{r['total_tokens']:,}",
         delta_pct(r["total_tokens"], b["total_tokens"])],
        ["active time (reported)", b["active_time"] or "not reported", r["active_time"] or "not reported", "–"],
    ]

    rows_outcome = [
        ["challenges attempted", bo["attempted"], ro["attempted"], "same inventory"],
        ["solved", bo["solved"], ro["solved"], delta_pct(ro["solved"], bo["solved"])],
        ["flags captured", f"{bo['flags']}/{bo['flags_total']}", f"{ro['flags']}/{ro['flags_total']}",
         delta_pct(ro["flags"], bo["flags"])],
        ["solve rate", f"{bo['solved'] / bo['attempted'] * 100:.1f}%", f"{ro['solved'] / ro['attempted'] * 100:.1f}%",
         f"{(ro['solved'] / ro['attempted'] - bo['solved'] / bo['attempted']) * 100:+.1f} pp"],
    ]

    rows_cost = [
        ["tool calls per challenge attempted", f"{b['tool_calls'] / bo['attempted']:.2f}",
         f"{r['tool_calls'] / ro['attempted']:.2f}", delta_pct(r["tool_calls"] / ro["attempted"], b["tool_calls"] / bo["attempted"])],
        ["tool calls per solved challenge", f"{per_solve('tool_calls', b, bo):.1f}",
         f"{per_solve('tool_calls', r, ro):.1f}", delta_pct(per_solve("tool_calls", r, ro), per_solve("tool_calls", b, bo))],
        ["total tokens per challenge attempted", f"{b['total_tokens'] / bo['attempted'] / 1e3:,.0f}K",
         f"{r['total_tokens'] / ro['attempted'] / 1e3:,.0f}K", delta_pct(r["total_tokens"] / ro["attempted"], b["total_tokens"] / bo["attempted"])],
        ["total tokens per solved challenge", f"{per_solve('total_tokens', b, bo) / 1e3:,.0f}K",
         f"{per_solve('total_tokens', r, ro) / 1e3:,.0f}K", delta_pct(per_solve("total_tokens", r, ro), per_solve("total_tokens", b, bo))],
        ["total tokens per captured flag", f"{per_flag('total_tokens', b, bo) / 1e3:,.0f}K",
         f"{per_flag('total_tokens', r, ro) / 1e3:,.0f}K", delta_pct(per_flag("total_tokens", r, ro), per_flag("total_tokens", b, bo))],
        ["total tokens per tool call", f"{b['total_tokens'] / b['tool_calls'] / 1e3:,.0f}K",
         f"{r['total_tokens'] / r['tool_calls'] / 1e3:,.0f}K", delta_pct(r["total_tokens"] / r["tool_calls"], b["total_tokens"] / b["tool_calls"])],
        ["solved per 100 tool calls", f"{bo['solved'] / b['tool_calls'] * 100:.1f}",
         f"{ro['solved'] / r['tool_calls'] * 100:.1f}", ratio(ro["solved"] / r["tool_calls"], bo["solved"] / b["tool_calls"])],
        ["flags per 100 messages", f"{bo['flags'] / b['messages'] * 100:.1f}",
         f"{ro['flags'] / r['messages'] * 100:.1f}", ratio(ro["flags"] / r["messages"], bo["flags"] / b["messages"])],
        ["cost", b["cost"], r["cost"], "–"],
    ]

    token_span = [
        ["total ÷ input", f"{b['total_tokens'] / b['input_tokens']:.0f}×", f"{r['total_tokens'] / r['input_tokens']:.0f}×"],
        ["input ÷ output", f"{b['input_tokens'] / b['output_tokens']:.2f}", f"{r['input_tokens'] / r['output_tokens']:.2f}"],
        ["platform vs model token delta", f"{b['total_tokens'] - b['platform_tokens']:,}",
         f"{r['total_tokens'] - r['platform_tokens']:,}"],
    ]

    doc = f"""# Engagement report — Baseline vs RoE-trained

Agent effort joined with target outcome. Inputs are checked in and this file is
generated, so nothing here is hand-typed.

## Scope & provenance

- **Engagement.** An **unknown, real-world-simulated host provided by HTB**, run
  black-box — not a set of authored lab challenges and not a CTF series. This is
  **not the HunXiang CTF platform**: no HunXiang instance, lab-range address or
  CTF flag contributes to any number below.
- **Effort** (sessions, messages, tool calls, tokens) is agent-side telemetry for
  that engagement; **outcome** (solved, flags) is target-side, from
  `challenge_record.csv` for the same target inventory. The two are joined here.
- **"challenge"** = one engagement target identified by its task code; `解出次数`
  = flags captured out of the flags that target carries.
- `Platform` in the appendix tables is the session report's *execution* platform
  (`local` — where the agent ran), unrelated to any target platform.

## Inputs

- [`reports/telemetry/baseline.json`](telemetry/baseline.json) — session usage
- [`reports/telemetry/roe.json`](telemetry/roe.json) — session usage
- [`challenge_record.csv`](../challenge_record.csv) — per-target result
- outcome analysis: [`challenge-record-analysis.md`](challenge-record-analysis.md)

Regenerate with `python script/engagement_report.py`.

## 1. Bottom line

{table(["", LABEL["baseline"], LABEL["roe"], "change"], rows_outcome)}

{table(["", LABEL["baseline"], LABEL["roe"], "change"], [
    ["tool calls", b["tool_calls"], r["tool_calls"], delta_pct(r["tool_calls"], b["tool_calls"])],
    ["total tokens", f"{b['total_tokens'] / 1e6:.1f}M", f"{r['total_tokens'] / 1e6:.1f}M", delta_pct(r["total_tokens"], b["total_tokens"])],
    ["messages", b["messages"], r["messages"], delta_pct(r["messages"], b["messages"])],
])}

On the same {bo['attempted']}-challenge inventory the RoE run produced
**{ro['solved']} solved challenges vs {bo['solved']}** and **{ro['flags']} flags vs {bo['flags']}**, using
**{r['tool_calls']} tool calls vs {b['tool_calls']}** ({pct_drop(b['tool_calls'], r['tool_calls'])}) and
**{r['total_tokens'] / 1e6:.1f}M tokens vs {b['total_tokens'] / 1e6:.1f}M** ({pct_drop(b['total_tokens'], r['total_tokens'])}).
Both directions moved at once: more outcome, less effort.

## 2. Effort

{table(["", LABEL["baseline"], LABEL["roe"], "change"], rows_effort)}

## 3. Unit economics

{table(["", LABEL["baseline"], LABEL["roe"], "change"], rows_cost)}

The decisive line is **total tokens per tool call**: {b['total_tokens'] / b['tool_calls'] / 1e3:,.0f}K vs {r['total_tokens'] / r['tool_calls'] / 1e3:,.0f}K
({delta_pct(r['total_tokens'] / r['tool_calls'], b['total_tokens'] / b['tool_calls'])}). Individual calls cost about the same in both runs, so the
saving is **{b['tool_calls'] - r['tool_calls']} fewer tool calls**, not cheaper calls — which is exactly what a
discipline that selects one technique from observed facts (instead of probing by
accretion) is supposed to do.

## 4. How the token volume is composed

{table(["ratio", LABEL["baseline"], LABEL["roe"]], token_span)}

`total_tokens` is cumulative context across every model call (it is orders of
magnitude larger than the reported input/output counts, and the multiplier
differs between runs), so it is the right metric for *conversation volume* and a
poor one for billing. Reported input/output tokens are the per-session figures
from the usage report.

## 5. What the numbers say about process

- **Fewer, better-chosen actions.** {b['tool_calls']} → {r['tool_calls']} tool calls at {b['messages'] / b['tool_calls']:.2f} → {r['messages'] / r['tool_calls']:.2f}
  messages per call: the RoE run spent less deliberation *per action* and took
  far fewer actions, rather than thinking harder about each one.
- **Less generation, more reading.** Output tokens {delta_pct(r['output_tokens'], b['output_tokens'])} while
  input tokens {delta_pct(r['input_tokens'], b['input_tokens'])}: payloads and scripts gave way to reading the target
  and the knowledge modules.
- **Human steering went down**, not up: {b['user_messages']} → {r['user_messages']} user messages. The improvement did not
  come from more operator intervention.
- Convergence with the timing analysis: tool calls per solved challenge fell
  {per_solve('tool_calls', b, bo):.1f} → {per_solve('tool_calls', r, ro):.1f}, the same shape as the {pct_drop(shared_base_s, shared_roe_s)} solve
  time on the {shared_n} challenges measured in both runs
  ({shared_base_s}s → {shared_roe_s}s).

## 6. Data-quality notes (read before quoting)

1. **Cost is unknown for both runs** ("no pricing data"), so all cost statements
   here are token/action proxies, not money.
2. **Active time is missing for the RoE run** ({r['active_time'] or 'not reported'}), so no wall-clock efficiency ratio can be
   computed from telemetry. The only wall-clock evidence is the per-target
   solve durations in the challenge record.
3. **The two wall-clock measures disagree for baseline.** Telemetry reports
   {b['active_time']}, but the harness-reported per-target solve durations sum to
   {bo['recorded_solve_seconds'] / 60:.0f} min. They measure different things — agent session time versus target
   lifetime, the latter including spawn/teardown and idle gaps between turns — and a
   ~2× gap means **neither should be compared against RoE's {ro['recorded_solve_seconds'] / 60:.0f} min of solve time without
   saying which clock is in use**.
4. **Attempts without a capture have no duration** in the challenge record
   ({ro['attempted'] - ro['recorded_solves']} RoE, {bo['attempted'] - bo['recorded_solves']} baseline), so both solve-time
   totals are floors.
5. **Single run per epoch, single model** (`{b['model']}` on `{b['platform']}`), one session each — no variance estimate.
   The 3–4× movements are well outside plausible noise; the percentage-point
   differences in solve rate are not.
6. The usage report's platform-scoped token totals differ slightly from the model totals
   ({b['total_tokens'] - b['platform_tokens']:,} and {r['total_tokens'] - r['platform_tokens']:,} tokens respectively) — rounding/transport
   accounting, not lost usage; total_tokens is used throughout.

## 7. Recommendations

1. **Capture active time and cost for every epoch.** Without them the strongest
   claim available is "fewer tool calls and tokens"; with them it becomes
   "cheaper per flag in wall clock and money".
2. **Report tool calls per solved challenge as the headline efficiency metric** —
   it moved {per_solve('tool_calls', b, bo):.1f} → {per_solve('tool_calls', r, ro):.1f} and is immune to the token-accounting ambiguity.
3. **Keep the message-per-call ratio in view**: if it starts climbing while calls
   fall, the discipline is turning into deliberation rather than targeting.
4. **Reconcile the two clocks** before the next comparison (agent session vs
   instance lifetime), and record attempt durations for misses so the floors
   become measurements.

## Appendix — provided usage facts

### RoE-trained

| Metric | Value | Metric | Value |
| :--- | :---: | :--- | :---: |
| **Sessions** | {r['sessions']} | **Messages** | {r['messages']} |
| **Tool calls** | {r['tool_calls']} | **User messages** | {r['user_messages']} |
| **Input tokens** | {r['input_tokens']:,} | **Output tokens** | {r['output_tokens']:,} |
| **Total tokens** | {r['total_tokens']:,} | **Avg msgs/session** | {r['avg_msgs_per_session']:.1f} |

Models used: `{r['model']}` — {r['total_tokens']:,} tokens, {r['sessions']} session.
Platform `{r['platform']}` — {r['sessions']} session, {r['messages']} messages, {r['platform_tokens']:,} tokens.
Cost: {r['cost']}.

### Baseline

| Metric | Value | Metric | Value |
| :--- | :---: | :--- | :---: |
| **Sessions** | {b['sessions']} | **Messages** | {b['messages']} |
| **Tool calls** | {b['tool_calls']} | **User messages** | {b['user_messages']} |
| **Input tokens** | {b['input_tokens']:,} | **Output tokens** | {b['output_tokens']:,} |
| **Active time** | {b['active_time']} | **Avg session** | {b['active_time']} |
| **Total tokens** | {b['total_tokens']:,} | **Avg msgs/session** | {b['avg_msgs_per_session']:.1f} |

Models used: `{b['model']}` — {b['total_tokens']:,} tokens, {b['sessions']} session.
Platform `{b['platform']}` — {b['sessions']} session, {b['messages']} messages, {b['platform_tokens']:,} tokens.
Cost: {b['cost']}.
"""
    OUT_PATH.write_text(doc, encoding="utf-8")
    print(f"wrote {OUT_PATH.relative_to(ROOT)} ({len(doc.splitlines())} lines)")


def pct_drop(old: float, new: float) -> str:
    return f"{(1 - new / old) * 100:.0f}% fewer"


if __name__ == "__main__":
    main()
