#!/usr/bin/env python3
"""Render reports/engagement-report.md: an HTB box assessment, effort only.

Terminology (fixed for this repo):
  engagement = one HTB black-box box assessment
  challenge  = one HunXiang platform CTF training question

Those are different target types, so this report reads **agent telemetry only**
(reports/telemetry/*.json) and does not join to challenge outcomes — those live
in reports/challenge-record-analysis.md. Every figure below is derived:

    python script/engagement_report.py
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TELEMETRY = ROOT / "reports" / "telemetry"
OUT_PATH = ROOT / "reports" / "engagement-report.md"

EPOCHS = ("baseline", "roe")
LABEL = {"baseline": "Baseline", "roe": "RoE-trained"}


def load() -> dict[str, dict]:
    return {e: json.loads((TELEMETRY / f"{e}.json").read_text(encoding="utf-8")) for e in EPOCHS}


def challenge_solve_minutes() -> dict[str, int]:
    """Cross-check only: challenge-side solve-time totals, never joined to effort."""
    import csv

    rows = list(csv.DictReader((ROOT / "challenge_record.csv").open(encoding="utf-8")))
    return {
        e: round(sum(int(r[f"{e}_seconds"]) for r in rows if r[f"{e}_seconds"]) / 60)
        for e in EPOCHS
    }


def delta_pct(new: float, old: float) -> str:
    return f"{(new / old - 1) * 100:+.0f}%" if old else "–"


def reduction(old: float, new: float) -> str:
    return f"{(1 - new / old) * 100:.0f}% fewer" if old else "–"


def saving_pct(old: float, new: float) -> str:
    return f"{(1 - new / old) * 100:.0f}%" if old else "–"


def increase_pct(old: float, new: float) -> str:
    return f"{abs(new / old - 1) * 100:.0f}%" if old else "–"


def per(metric: str, epoch: dict, by: str) -> float:
    return epoch[metric] / epoch[by]


def table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def main() -> None:
    tel = load()
    b, r = tel["baseline"], tel["roe"]
    ch_min = challenge_solve_minutes()

    profile = [
        ["sessions", b["sessions"], r["sessions"], "–"],
        ["user messages", b["user_messages"], r["user_messages"], delta_pct(r["user_messages"], b["user_messages"])],
        ["assistant messages", f"{b['messages']:,}", f"{r['messages']:,}", delta_pct(r["messages"], b["messages"])],
        ["tool calls", b["tool_calls"], r["tool_calls"], delta_pct(r["tool_calls"], b["tool_calls"])],
        ["messages per tool call", f"{per('messages', b, 'tool_calls'):.2f}", f"{per('messages', r, 'tool_calls'):.2f}",
         delta_pct(per("messages", r, "tool_calls"), per("messages", b, "tool_calls"))],
        ["input tokens", f"{b['input_tokens']:,}", f"{r['input_tokens']:,}", delta_pct(r["input_tokens"], b["input_tokens"])],
        ["output tokens", f"{b['output_tokens']:,}", f"{r['output_tokens']:,}", delta_pct(r["output_tokens"], b["output_tokens"])],
        ["total tokens (cumulative context)", f"{b['total_tokens']:,}", f"{r['total_tokens']:,}",
         delta_pct(r["total_tokens"], b["total_tokens"])],
        ["elapsed (operator-reported)", f"{b['elapsed_minutes']} min", f"{r['elapsed_minutes']} min",
         delta_pct(r["elapsed_minutes"], b["elapsed_minutes"])],
        ["usage-report active time", b["active_time"] or "not reported", r["active_time"] or "not reported", "–"],
        ["model", f"`{b['model']}`", f"`{r['model']}`", "same"],
        ["cost", b["cost"], r["cost"], "–"],
    ]

    density = [
        ["total tokens per message", f"{per('total_tokens', b, 'messages') / 1e3:,.1f}K",
         f"{per('total_tokens', r, 'messages') / 1e3:,.1f}K",
         delta_pct(per("total_tokens", r, "messages"), per("total_tokens", b, "messages"))],
        ["total tokens per tool call", f"{per('total_tokens', b, 'tool_calls') / 1e3:,.0f}K",
         f"{per('total_tokens', r, 'tool_calls') / 1e3:,.0f}K",
         delta_pct(per("total_tokens", r, "tool_calls"), per("total_tokens", b, "tool_calls"))],
        ["total ÷ input tokens (context multiplier)", f"{b['total_tokens'] / b['input_tokens']:.0f}×",
         f"{r['total_tokens'] / r['input_tokens']:.0f}×", "–"],
        ["input ÷ output tokens", f"{b['input_tokens'] / b['output_tokens']:.2f}",
         f"{r['input_tokens'] / r['output_tokens']:.2f}", "–"],
        ["messages per user message", f"{b['messages'] / b['user_messages']:.1f}",
         f"{r['messages'] / r['user_messages']:.1f}",
         delta_pct(r["messages"] / r["user_messages"], b["messages"] / b["user_messages"])],
        ["usage-report platform vs model token delta", f"{b['total_tokens'] - b['platform_tokens']:,}",
         f"{r['total_tokens'] - r['platform_tokens']:,}", "–"],
    ]

    hypothetical_minutes = b["tool_calls"] * (r["elapsed_minutes"] * 60 / r["tool_calls"]) / 60
    turns_ratio = r["messages"] / b["messages"]
    density_ratio = per("total_tokens", r, "messages") / per("total_tokens", b, "messages")
    actual_ratio = r["total_tokens"] / b["total_tokens"]
    turns_only = (1 - turns_ratio) * 100
    density_pct = (density_ratio - 1) * 100
    actual_saving = (1 - actual_ratio) * 100
    offset_pp = turns_only - actual_saving

    doc = f"""# Engagement report — HTB box assessment (Baseline vs RoE-trained)

## Scope & provenance

- **Engagement = one HTB box assessment**: an unknown, real-world-simulated host,
  worked black-box (no source, no write-up). This report covers **agent effort on
  that box**.
- **Challenge = one HunXiang platform CTF training question.** Challenge outcomes
  (solved, flags, per-challenge timing) are a *different target type* and live in
  [`challenge-record-analysis.md`](challenge-record-analysis.md). **Nothing here is
  joined to them**, and no rate in this file should be read as "per challenge".
- **Inputs.** [`reports/telemetry/baseline.json`](telemetry/baseline.json) and
  [`reports/telemetry/roe.json`](telemetry/roe.json) — the session usage reports,
  reproduced verbatim in the appendix. Generated by `script/engagement_report.py`.
- **`Platform: local`** in the appendix is the session report's *execution*
  platform (where the agent ran), not a target platform.
- **What is measured.** Effort — turns, tool calls, tokens, steering — and
  **elapsed wall clock**, reported by the operator ({b['elapsed_minutes']} min baseline,
  {r['elapsed_minutes']} min RoE). **Not** outcome: no foothold/root timestamps, flags or
  phase boundaries were recorded for the box, so success cannot be asserted from
  this data (see §5).

## 1. Session profile

{table(["", LABEL["baseline"], LABEL["roe"], "change"], profile)}

## 2. Where the effort went

{table(["", LABEL["baseline"], LABEL["roe"], "change"], density)}

## 3. Wall clock

{table(["", LABEL["baseline"], LABEL["roe"], "change"], [
    ["elapsed", f"{b['elapsed_minutes']} min", f"{r['elapsed_minutes']} min",
     delta_pct(r['elapsed_minutes'], b['elapsed_minutes'])],
    ["tool calls per minute", f"{b['tool_calls'] / b['elapsed_minutes']:.2f}",
     f"{r['tool_calls'] / r['elapsed_minutes']:.2f}",
     delta_pct(r['tool_calls'] / r['elapsed_minutes'], b['tool_calls'] / b['elapsed_minutes'])],
    ["seconds per tool call", f"{b['elapsed_minutes'] * 60 / b['tool_calls']:.1f}s",
     f"{r['elapsed_minutes'] * 60 / r['tool_calls']:.1f}s",
     delta_pct(r['elapsed_minutes'] * 60 / r['tool_calls'], b['elapsed_minutes'] * 60 / b['tool_calls'])],
    ["messages per minute", f"{b['messages'] / b['elapsed_minutes']:.2f}",
     f"{r['messages'] / r['elapsed_minutes']:.2f}",
     delta_pct(r['messages'] / r['elapsed_minutes'], b['messages'] / b['elapsed_minutes'])],
    ["seconds per message", f"{b['elapsed_minutes'] * 60 / b['messages']:.1f}s",
     f"{r['elapsed_minutes'] * 60 / r['messages']:.1f}s",
     delta_pct(r['elapsed_minutes'] * 60 / r['messages'], b['elapsed_minutes'] * 60 / b['messages'])],
    ["tokens per minute", f"{b['total_tokens'] / b['elapsed_minutes'] / 1e3:,.0f}K",
     f"{r['total_tokens'] / r['elapsed_minutes'] / 1e3:,.0f}K",
     delta_pct(r['total_tokens'] / r['elapsed_minutes'], b['total_tokens'] / b['elapsed_minutes'])],
])}

**The box took {saving_pct(b['elapsed_minutes'], r['elapsed_minutes'])} less wall clock ({b['elapsed_minutes']} → {r['elapsed_minutes']} min), but the run was not
"faster" in the sense of doing the same thing quicker.** Actions per minute fell
{b['tool_calls'] / b['elapsed_minutes']:.2f} → {r['tool_calls'] / r['elapsed_minutes']:.2f} while time per action rose
{b['elapsed_minutes'] * 60 / b['tool_calls']:.1f}s → {r['elapsed_minutes'] * 60 / r['tool_calls']:.1f}s ({delta_pct(r['elapsed_minutes'] * 60 / r['tool_calls'], b['elapsed_minutes'] * 60 / b['tool_calls'])}): the RoE epoch ran
**fewer, longer steps** instead of many short probes. Time that used to go into
turn-taking and re-reads moved into the few actions that mattered (end-to-end
scripts, scans, waiting on a target-side process), and the run still closed
{saving_pct(b['elapsed_minutes'], r['elapsed_minutes'])} earlier overall.

Token rate confirms the same shape: {b['total_tokens'] / b['elapsed_minutes'] / 1e3:,.0f}K/min → {r['total_tokens'] / r['elapsed_minutes'] / 1e3:,.0f}K/min
({delta_pct(r['total_tokens'] / r['elapsed_minutes'], b['total_tokens'] / b['elapsed_minutes'])}), i.e. the agent consumed context about half as fast — consistent with
the message-count collapse in §1 rather than with shorter reasoning.

**The trade is not free, and it is fragile.** The whole {saving_pct(b['elapsed_minutes'], r['elapsed_minutes'])} wall-clock gain came from doing fewer
things, not from doing them quicker: per action the RoE epoch took
{increase_pct(b['elapsed_minutes'] * 60 / b['tool_calls'], r['elapsed_minutes'] * 60 / r['tool_calls'])} longer. At its own {r['elapsed_minutes'] * 60 / r['tool_calls']:.1f}s per action, a run
that needed the baseline's {b['tool_calls']} actions would have taken about
{hypothetical_minutes:.0f} min instead of {r['elapsed_minutes']} min. So the advantage holds only where the action
count can be kept low: an engagement that forces breadth (many hosts, many
vhosts, long brute-force runs) pays the per-action latency without the
action-count saving, and the clock advantage disappears — or reverses.

## 4. Interpretation

**The saving is selection, not thrift.** Total tokens per tool call barely moved
({per('total_tokens', b, 'tool_calls') / 1e3:,.0f}K → {per('total_tokens', r, 'tool_calls') / 1e3:,.0f}K,
{delta_pct(per('total_tokens', r, 'tool_calls'), per('total_tokens', b, 'tool_calls'))}), so an individual action cost roughly the
same in both epochs. What changed is the number of actions: {b['tool_calls']} → {r['tool_calls']}
({reduction(b['tool_calls'], r['tool_calls'])}), and with them messages ({reduction(b['messages'], r['messages'])}) and
cumulative context ({reduction(b['total_tokens'], r['total_tokens'])}). The discipline removed *exploratory
accretion* — probing until something answers — rather than making each probe cheaper.
That is the mechanism a fact-driven RoE is supposed to produce: fewer, better-targeted
actions on an unknown box.

**Turns got denser, not longer.** Tokens per message rose
{per('total_tokens', b, 'messages') / 1e3:,.1f}K → {per('total_tokens', r, 'messages') / 1e3:,.1f}K
({delta_pct(per('total_tokens', r, 'messages'), per('total_tokens', b, 'messages'))}) while the message count dropped ({reduction(b['messages'], r['messages'])}).
Each step carried more context and there were far fewer steps — consistent with
reading the target and the knowledge modules, then acting once, instead of
re-deriving state every turn.

**Turn count did the work; denser turns gave some of it back.** Cumulative context
decomposes as turns × tokens-per-turn: {turns_ratio:.2f}× the turns and {density_ratio:.2f}× the tokens per turn
multiply to {actual_ratio:.2f}× the tokens ({reduction(b['total_tokens'], r['total_tokens'])}). Fewer turns alone would have
cut {turns_only:.0f}%; the {density_pct:+.0f}% denser turns offset {offset_pp:.0f} points of that, leaving {actual_saving:.0f}%.
So the token reduction is a consequence of *fewer steps*, not of terser prompting —
and the per-turn context growth is what keeps it from being larger.

**Generation versus reading.** Input tokens {delta_pct(r['input_tokens'], b['input_tokens'])} while output tokens
{delta_pct(r['output_tokens'], b['output_tokens'])}: the RoE run wrote less (fewer payloads and ad-hoc
scripts) and read more per turn.

**Less human rescue, not more.** User messages fell {b['user_messages']} → {r['user_messages']}
({reduction(b['user_messages'], r['user_messages'])}), and the assistant-to-user message ratio went
{b['messages'] / b['user_messages']:.1f} → {r['messages'] / r['user_messages']:.1f}. The run did not improve by pulling the
operator in more often.

**Deliberation per action fell slightly** ({per('messages', b, 'tool_calls'):.2f} → {per('messages', r, 'tool_calls'):.2f} messages per
call): fewer thinking turns around each tool call, so the gain came from choosing
better actions rather than from reasoning harder about each one.

## 5. What this report cannot measure

1. **Outcome on the box.** No foothold/root time, flag count or phase boundary was
   recorded, so nothing here says the RoE epoch did better *at the engagement* —
   only that it consumed less to do whatever it did. Recording per-box outcome is
   recommendation #1 below.
2. **Two clocks for baseline.** The usage report's active time ({b['active_time']} = {b['active_minutes']} min)
   and the operator's elapsed figure ({b['elapsed_minutes']} min) differ by {b['elapsed_minutes'] - b['active_minutes']} min. All wall-clock
   maths here uses **elapsed**; the usage-report figure would shift the baseline rates by
   ~{abs(b['elapsed_minutes'] - b['active_minutes']) / b['elapsed_minutes'] * 100:.0f}%.
3. **Elapsed includes waiting**, not just agent compute: scans, bot/mail round-trips and
   target-side processing are inside these {b['elapsed_minutes']}/{r['elapsed_minutes']} minutes. Time per action therefore
   measures *latency of the chosen action*, not model speed.
4. **Where on the box the effort went.** The usage report has no per-phase or
   per-tool breakdown, so recon vs exploitation vs privesc cost cannot be separated.
5. **Cost.** "No pricing data" for both epochs — token figures are proxies, not money.
6. **Token accounting.** `total_tokens` is cumulative context across calls (it is
   {b['total_tokens'] / b['input_tokens']:.0f}× / {r['total_tokens'] / r['input_tokens']:.0f}× the reported input counts), suitable for
   conversation volume, not for billing. Usage-report platform totals differ from
   model totals by {b['total_tokens'] - b['platform_tokens']:,} and {r['total_tokens'] - r['platform_tokens']:,} tokens — accounting, not lost usage.
7. **Single session per epoch, single model, one box.** No variance estimate. The
   large movements ({saving_pct(b['tool_calls'], r['tool_calls'])} calls, {saving_pct(b['total_tokens'], r['total_tokens'])} tokens,
   {saving_pct(b['elapsed_minutes'], r['elapsed_minutes'])} wall clock) are credible; anything under ~10% is not.
8. **These minutes cannot be compared with the challenge-side solve-time totals.**
   Cross-check (not a join): {r['elapsed_minutes']} / {b['elapsed_minutes']} min of elapsed here versus
   {ch_min['roe']} / {ch_min['baseline']} min summed over HunXiang questions. The challenge totals
   exceed the whole engagement's wall clock, which is the clearest evidence that the
   two datasets are separate runs against different target types — do not add,
   subtract or divide across them.

## 6. Recommendations

1. **Record outcome for the engagement**: foothold time, user/root timestamps, flags
   captured. Without it this report can only describe effort, and effort alone cannot
   distinguish "efficient" from "gave up early".
2. **Timestamp the phases on the next box** (recon done / foothold / privesc / loot).
   With elapsed time now recorded, a phase split turns "{r['elapsed_minutes']} min total" into
   cost-per-phase, which is the number that would actually guide technique selection.
3. **Capture cost alongside elapsed** so money per box sits next to minutes and tokens.
4. **Keep the two target types in separate files** (as now): engagement telemetry here,
   HunXiang challenge outcomes in the challenge report. Do not compute
   tokens-per-challenge or calls-per-solve by dividing across the two — the denominators
   are different kinds of target.
5. **Treat total tokens per tool call as the process canary**: while it stays flat and
   call counts fall, the discipline is working; if per-call tokens climb, turns are
   getting heavier and the win is eroding.
6. **Log one session per box** so telemetry maps unambiguously to an engagement.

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


if __name__ == "__main__":
    main()
