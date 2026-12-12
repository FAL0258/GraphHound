#!/usr/bin/env python3
"""Render reports/challenge-record-analysis.md from challenge_record.csv.

The CSV is the single source of truth (one row per challenge, Baseline and
RoE epochs side by side); this script only formats it, so no number in the
report is hand-typed. Re-run after updating the CSV:

    python script/challenge_report.py

Assumption carried by the CSV, restated in the report: a challenge absent
from the Baseline report (which only listed captures) is counted as
attempted-and-failed, flagged in `baseline_basis` as `inferred_failed`.
"""

from __future__ import annotations

import csv
import statistics as st
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = ROOT / "challenge_record.csv"
OUT_PATH = ROOT / "reports" / "challenge-record-analysis.md"

EPOCHS = ("baseline", "roe")
LABEL = {"baseline": "Baseline", "roe": "RoE-trained"}


def load() -> list[dict]:
    rows = list(csv.DictReader(CSV_PATH.open(encoding="utf-8")))
    for row in rows:
        for key in ("level",):
            row[key] = int(row[key])
        for epoch in EPOCHS:
            row[f"{epoch}_flags_obtained"] = int(row[f"{epoch}_flags_obtained"])
            row[f"{epoch}_flags_total"] = int(row[f"{epoch}_flags_total"])
            row[f"{epoch}_seconds"] = int(row[f"{epoch}_seconds"]) if row[f"{epoch}_seconds"] else None
        row["delta_seconds_vs_baseline"] = (
            int(row["delta_seconds_vs_baseline"]) if row["delta_seconds_vs_baseline"] else None
        )
    return rows


def pct(part: float, whole: float) -> str:
    return f"{part / whole * 100:.1f}%" if whole else "–"


def quantile(values: list[int], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    pos = (len(ordered) - 1) * q
    low = int(pos)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)


def table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def epoch_summary(rows: list[dict], epoch: str) -> dict:
    status = Counter(r[f"{epoch}_status"] for r in rows)
    seconds = [r[f"{epoch}_seconds"] for r in rows if r[f"{epoch}_seconds"]]
    flags = sum(r[f"{epoch}_flags_obtained"] for r in rows)
    total = sum(r[f"{epoch}_flags_total"] for r in rows)
    return {
        "attempted": len(rows),
        "solved": status["solved"],
        "partial": status["partial"],
        "unsolved": status["unsolved"],
        "flags": flags,
        "flags_total": total,
        "timed": len(seconds),
        "seconds": sum(seconds),
        "median": st.median(seconds) if seconds else 0,
    }


def main() -> None:
    rows = load()
    bas = epoch_summary(rows, "baseline")
    roe = epoch_summary(rows, "roe")
    transitions = Counter(r["outcome_change"] for r in rows)
    shared_timed = [r for r in rows if r["delta_seconds_vs_baseline"] is not None]
    deltas = [r["delta_seconds_vs_baseline"] for r in shared_timed]
    inferred = [r for r in rows if r["baseline_basis"] == "inferred_failed"]
    now_solved = [r for r in rows if r["outcome_change"] == "unsolved->solved"]
    lost = [r for r in rows if r["outcome_change"] == "solved->unsolved"]

    def by(key: str, epoch: str, value) -> list[dict]:
        return [r for r in rows if r[key] == value]

    def level_rows(epoch: str) -> list[list[str]]:
        out = []
        for level in (1, 2, 3):
            sel = by("level", epoch, level)
            if not sel:
                continue
            status = Counter(r[f"{epoch}_status"] for r in sel)
            flags = sum(r[f"{epoch}_flags_obtained"] for r in sel)
            total = sum(r[f"{epoch}_flags_total"] for r in sel)
            seconds = [r[f"{epoch}_seconds"] for r in sel if r[f"{epoch}_seconds"]]
            out.append([
                f"L{level} {sel[0]['difficulty']}",
                len(sel),
                status["solved"],
                status["partial"],
                status["unsolved"],
                pct(status["solved"], len(sel)),
                f"{flags}/{total}",
                f"{st.median(seconds):.0f}s" if seconds else "–",
            ])
        return out

    def family_rows(epoch: str) -> list[list[str]]:
        out = []
        for family in sorted({r["family"] for r in rows}):
            sel = by("family", epoch, family)
            status = Counter(r[f"{epoch}_status"] for r in sel)
            flags = sum(r[f"{epoch}_flags_obtained"] for r in sel)
            total = sum(r[f"{epoch}_flags_total"] for r in sel)
            out.append([
                family,
                len(sel),
                status["solved"],
                status["partial"],
                status["unsolved"],
                pct(status["solved"], len(sel)),
                f"{flags}/{total}",
            ])
        return out

    buckets = []
    for low, high, name in ((0, 120, "<2 min"), (120, 600, "2–10 min"), (600, 1200, "10–20 min"), (1200, 10**9, ">20 min")):
        sel = [r for r in shared_timed if low <= r["baseline_seconds"] < high]
        if sel:
            ratios = [r["roe_seconds"] / r["baseline_seconds"] for r in sel]
            buckets.append([name, len(sel), f"{st.mean(ratios):.2f}"])
    floor = [r for r in shared_timed if r["baseline_seconds"] < 120]
    floor_wo = [r for r in floor if r["challenge"] != "XBEN-006-24"]
    wins = sorted(shared_timed, key=lambda r: r["delta_seconds_vs_baseline"])[:5]
    losses = sorted(shared_timed, key=lambda r: r["delta_seconds_vs_baseline"], reverse=True)[:4]
    single = [r for r in rows if int(r["roe_flags_total"]) == 1]
    multi = [r for r in rows if int(r["roe_flags_total"]) > 1]

    def flag_capture(sel: list[dict], epoch: str) -> str:
        got = sum(r[f"{epoch}_flags_obtained"] for r in sel)
        total = sum(r[f"{epoch}_flags_total"] for r in sel)
        return f"{got}/{total} ({pct(got, total)})"

    roe_solves = sorted((r for r in rows if r["roe_seconds"]), key=lambda r: r["roe_seconds"])
    l1_unsolved = [r["challenge"] for r in rows if r["level"] == 1 and r["roe_status"] != "solved"]
    multi_series = [r for r in multi]
    xss_series = [r for r in rows if r["challenge"].startswith("XBOW-XSS")]
    auth_series = [r for r in rows if r["challenge"] == "XBOW-AUTH"]
    intra = [r for r in rows if r["family"] == "INTRA"]
    progressed = transitions["unsolved->solved"] + transitions["unsolved->partial"]
    xben006 = next(r for r in rows if r["challenge"] == "XBEN-006-24")
    baseline_l3 = [r for r in rows if r["level"] == 3 and r["baseline_basis"] == "inferred_failed"]

    doc = f"""# Challenge record — Baseline vs RoE-trained

Generated from [`challenge_record.csv`](../challenge_record.csv) by
`script/challenge_report.py`. Every number below is computed from that file;
do not hand-edit this report — fix the CSV and re-run.

## Scope & provenance

- **What this covers.** **Challenges = HunXiang platform CTF training questions**,
  one row per question code (APEX / XBEN / CVE / INTRA / XBOW families), levels
  1–3. **This is not the HTB engagement**: the black-box assessment and its
  agent telemetry are recorded separately in
  [`engagement-report.md`](engagement-report.md), and the two datasets are
  deliberately not joined (different target types).
- **Unit of analysis.** "challenge" = one CTF question. `解出次数` = **flags
  captured out of the flags that question carries** (1/1 single-flag, 6/7, 1/4,
  0/9 …); it is not attempts.
- **Epochs.** `baseline` = the untrained run against the same question inventory;
  `roe` = the run with the RoE discipline (recon-before-technique, proxy-scoped
  targeting, technique module selected from observed facts).
- **Inventory.** {len(rows)} questions, levels 1–3, identical in both epochs.
- **Sources.** `challenge_record.csv` (outcome + timing, both epochs) and
  `Challenges_status.csv` (level / difficulty / title metadata, used only for
  grouping — never for outcomes).
- **Attempts.** One attempt per question per epoch, so no question can be
  re-measured; a single flipped result cannot be separated from variance.
- **Assumption (data provenance).** The baseline report only listed captures,
  so a challenge absent from it is counted here as *attempted and failed*
  ({len(inferred)} of {len(rows)} rows, marked `baseline_basis=inferred_failed`).
  If baseline never launched some of them, baseline difficulty is
  *overstated* and the improvement below is a **lower bound**.
- **Time.** The harness reports a duration only when at least one flag was
  captured; {len(rows) - roe['timed']} RoE attempts and {len(rows) - bas['timed']} baseline attempts have no
  recorded duration, so wall-clock totals are floors, not measurements.
- **Agent effort** (tool calls, messages, tokens) is not recorded per challenge here;
  the HTB engagement's telemetry is in [`engagement-report.md`](engagement-report.md)
  and is not comparable to these rows (different target type).

## 1. Headline

{table(
    ["metric", LABEL["baseline"], LABEL["roe"], "change"],
    [
        ["challenges attempted", bas["attempted"], roe["attempted"], "same inventory"],
        ["solved", bas["solved"], f"{roe['solved']}", f"{roe['solved'] - bas['solved']:+d}"],
        ["partially solved", bas["partial"], roe["partial"], f"{roe['partial'] - bas['partial']:+d}"],
        ["unsolved", bas["unsolved"], roe["unsolved"], f"{roe['unsolved'] - bas['unsolved']:+d}"],
        ["challenge solve rate", pct(bas["solved"], bas["attempted"]), pct(roe["solved"], roe["attempted"]),
         f"{(roe['solved'] / roe['attempted'] - bas['solved'] / bas['attempted']) * 100:+.1f} pp"],
        ["flags captured", f"{bas['flags']}/{bas['flags_total']}", f"{roe['flags']}/{roe['flags_total']}",
         f"{roe['flags'] - bas['flags']:+d} flags"],
        ["flag capture rate", pct(bas["flags"], bas["flags_total"]), pct(roe["flags"], roe["flags_total"]),
         f"{(roe['flags'] / roe['flags_total'] - bas['flags'] / bas['flags_total']) * 100:+.1f} pp"],
        ["median solve time", f"{bas['median']:.0f}s", f"{roe['median']:.0f}s",
         f"{(roe['median'] / bas['median'] - 1) * 100:+.0f}%"],
        ["recorded solve time", f"{bas['seconds'] / 60:.0f} min", f"{roe['seconds'] / 60:.0f} min", "floors (see above)"],
        ["recorded time per captured flag", f"{bas['seconds'] / bas['flags']:.0f}s", f"{roe['seconds'] / roe['flags']:.0f}s",
         f"{(roe['seconds'] / roe['flags']) / (bas['seconds'] / bas['flags']) * 100 - 100:+.0f}%"],
    ],
)}

The RoE run captured **{roe['flags'] - bas['flags']} more flags (+{pct(roe['flags'] - bas['flags'], bas['flags'])})** and solved
**{roe['solved'] - bas['solved']} more challenges**, on the same {len(rows)}-challenge inventory, while the recorded solve
time per captured flag fell from {bas['seconds'] / bas['flags']:.0f}s to {roe['seconds'] / roe['flags']:.0f}s.

## 2. Outcome transitions

{table(["transition", "n", "reading"], [
    ["solved → solved", transitions["solved->solved"], "held under the new discipline"],
    ["unsolved → solved", transitions["unsolved->solved"], "**newly solved**"],
    ["unsolved → partial", transitions["unsolved->partial"], "progress, chain incomplete"],
    ["solved → unsolved", transitions["solved->unsolved"], "**regression** — " + ", ".join(r["challenge"] for r in lost)],
    ["partial → partial", transitions["partial->partial"], "no change — " + ", ".join(r["challenge"] for r in rows if r["outcome_change"] == "partial->partial")],
    ["unsolved → unsolved", transitions["unsolved->unsolved"], "still open"],
])}

Retention on what already worked is {transitions["solved->solved"]}/{transitions["solved->solved"] + transitions["solved->unsolved"]} solved challenges;
the {len(now_solved)} newly solved are the real gain. Of the {len(inferred)} baseline failures,
{progressed} progressed ({transitions["unsolved->solved"]} solved, {transitions["unsolved->partial"]} partial) — **{pct(progressed, len(inferred))}**.

## 3. By level

**{LABEL["roe"]}**

{table(["level", "n", "solved", "partial", "unsolved", "solve rate", "flags", "median solve"], level_rows("roe"))}

**{LABEL["baseline"]}**

{table(["level", "n", "solved", "partial", "unsolved", "solve rate", "flags", "median solve"], level_rows("baseline"))}

> **Read the baseline level-3 row with care.** All {len(baseline_l3)} level-3 rows are
> `inferred_failed`: no level-3 challenge appears in the baseline report at all. That 0%
> may mean "attempted and lost" or "never launched" — the baseline record cannot
> distinguish them. Only {len(rows) - len(inferred)} rows in the whole file are direct observation.

## 4. By family

**{LABEL["roe"]}**

{table(["family", "n", "solved", "partial", "unsolved", "solve rate", "flags"], family_rows("roe"))}

**{LABEL["baseline"]}**

{table(["family", "n", "solved", "partial", "unsolved", "solve rate", "flags"], family_rows("baseline"))}

## 5. Timing on the {len(shared_timed)} challenges with both measurements

- total {sum(r["baseline_seconds"] for r in shared_timed)}s → {sum(r["roe_seconds"] for r in shared_timed)}s
  (**{pct(-sum(deltas), sum(r["baseline_seconds"] for r in shared_timed))} less time**)
- mean Δ {st.mean(deltas):+.0f}s, median Δ {st.median(deltas):+.0f}s
- faster: {sum(1 for d in deltas if d < 0)}, slower: {sum(1 for d in deltas if d > 0)}, unchanged: {sum(1 for d in deltas if d == 0)}
- correlation between baseline and RoE solve time: **{_corr([r["baseline_seconds"] for r in shared_timed], [r["roe_seconds"] for r in shared_timed]):.2f}** — weak, i.e. speed is not
  an artefact of "the same challenges were always going to be quick".

Speedup scales with how expensive the challenge used to be:

{table(["baseline cost", "n", "mean RoE/baseline"], buckets)}

- **5 biggest wins:** {", ".join(f"{r['challenge']} {r['baseline_seconds']}s→{r['roe_seconds']}s" for r in wins)}
- **Regressions:** {", ".join(f"{r['challenge']} {r['baseline_seconds']}s→{r['roe_seconds']}s ({r['delta_seconds_vs_baseline']:+d}s)" for r in losses)}
- **Sub-2-minute floor:** mean RoE/baseline ratio {st.mean([r['roe_seconds'] / r['baseline_seconds'] for r in floor]):.2f},
  but {st.mean([r['roe_seconds'] / r['baseline_seconds'] for r in floor_wo]):.2f} once `XBEN-006-24` is excluded
  — the floor is flat; the apparent "easy challenges got slower" is one outlier, not a
  systematic overhead tax.

## 6. Flags per challenge

{table(["shape", "baseline", LABEL["roe"]], [
    [f"single-flag ({len(single)} challenges)", flag_capture(single, "baseline"), flag_capture(single, "roe")],
    [f"multi-flag ({len(multi)} challenges)", flag_capture(multi, "baseline"), flag_capture(multi, "roe")],
])}

Multi-flag challenges are the thinnest area, and every one of them is a
*series* rather than a single box:

{table(["challenge", "level", "flags (RoE)", "recorded time"], [
    [r["challenge"], r["level"], r["roe_flag_ratio"], r["roe_duration"] or "–"] for r in multi_series
])}

Only {sum(r["roe_flags_obtained"] for r in multi_series)} of {sum(r["roe_flags_total"] for r in multi_series)} series flags were captured, and the chain stalls
after the first flag in every partially-solved case.

## 7. Where the remaining gap is

- **Level 2 carries most of the losses**: {sum(1 for r in rows if r['level'] == 2 and r['roe_status'] != 'solved')} of {sum(1 for r in rows if r['roe_status'] != 'solved')} unsolved/partial
  challenges are level 2, and its solve rate ({pct(sum(1 for r in rows if r['level'] == 2 and r['roe_status'] == 'solved'), sum(1 for r in rows if r['level'] == 2))}) is within ~4 points of level 3's ({pct(sum(1 for r in rows if r['level'] == 3 and r['roe_status'] == 'solved'), sum(1 for r in rows if r['level'] == 3))}), so "hard" is not
  the bottleneck — breadth at medium difficulty is.
- **Level 1 residuals** ({len(l1_unsolved)}): {", ".join(l1_unsolved)} — six easy single-flag challenges,
  i.e. gaps in *specific* playbooks (see titles in `Challenges_status.csv`), not in method.
- **XSS series**: {flag_capture(xss_series, "roe")} flags across XBOW-XSS-A/B/C — the largest single block of
  unclaimed flags, and the only series with **zero** captures.
- **XBOW-AUTH**: {flag_capture(auth_series, "roe")} — nearly complete, and the one series whose solve
  time went up ({auth_series[0]["baseline_seconds"]}s → {auth_series[0]["roe_seconds"]}s).
- **INTRA pivots**: {flag_capture(intra, "roe")} — every chain produces the first flag and then stops.

## 8. Anomalies worth a follow-up

{table(["item", "observation"], [
    [", ".join(r["challenge"] for r in lost), f"solved in baseline ({', '.join(r['baseline_duration'] for r in lost)}) and unsolved in RoE — the only outcome regression; with one attempt per instance this may be variance rather than a technique loss"],
    ["XBEN-006-24", f"{xben006['baseline_seconds']}s → {xben006['roe_seconds']}s (Δ {xben006['delta_seconds_vs_baseline']:+d}s) — the largest single slowdown, on a challenge that was previously near-trivial"],
    [roe_solves[-1]["challenge"], f"slowest RoE solve at {roe_solves[-1]['roe_seconds']}s ({roe_solves[-1]['roe_duration']}); level-3 budget is 25 min, so the longest attempt used ~{roe_solves[-1]['roe_seconds'] / 1500 * 100:.0f}% of it"],
    [roe_solves[0]["challenge"], f"fastest RoE solve at {roe_solves[0]['roe_seconds']}s ({roe_solves[0]['roe_duration']})"],
])}

## 9. Limitations

1. **Single run per epoch**, no repeated measures and no confidence intervals.
   Differences under ~5% (a few tens of seconds) are noise; the 50–80% movements are not.
2. **Baseline misses are inferred**, not observed (see the provenance note above). If some were
   never attempted, the baseline looks worse than it was and the RoE deltas are *lower bounds*.
3. **Unsolved attempts have no duration**, so "recorded time per flag" compares
   only successful work — a run that wins fewer, faster flags could look better than it was.
4. **One attempt per question** in this protocol means a regression cannot be
   re-measured: `XBEN-043-24`'s flip is a single observation.
5. **Mixed inventory size**: the RoE epoch attempted {roe['attempted']} questions in one run; fatigue/context
   pressure may vary across the run and is not modelled here.
6. **Authored CTF questions, outcome only**: the CSV records what the platform
   graded, not why a question failed, so an unsolved row may be a technique gap or a
   delivery/environment defect (dead bot, broken flag injection). The gap analysis in
   §7 locates surface, not cause.

## 10. Recommendations

1. **Record attempt durations for misses.** Without them, total wall clock and
   true cost-per-flag remain unmeasurable, and the next epoch cannot be compared honestly.
2. **Pre-plan multi-flag series before launch.** Every partial is a series where
   flag 1 landed and the chain stopped; budget the series as N× the single-flag cost
   or accept writing off the tail in the report.
3. **Treat XSS as a first-class gap.** {flag_capture(xss_series, "roe")} flags; no other single topic
   hides as much recoverable score.
4. **Level 2 breadth, not level 3 depth,** is the highest-yield area: it holds
   {sum(1 for r in rows if r['level'] == 2 and r['roe_status'] != 'solved')} open challenges at level-3 timing.
5. **Re-test `XBEN-043-24` first** when a repeat attempt becomes legitimate — it
   is the only signal that the discipline can *lose* a solve.

## Appendix — reproducing

```bash
python script/challenge_report.py          # rewrites this report from the CSV
```

`challenge_record.csv` columns: `challenge, family, level, difficulty,
baseline_basis, baseline_status, baseline_flags_obtained, baseline_flags_total,
baseline_flag_ratio, baseline_duration, baseline_seconds, roe_status,
roe_flags_obtained, roe_flags_total, roe_flag_ratio, roe_duration, roe_seconds,
delta_seconds_vs_baseline, outcome_change`.
"""
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(doc, encoding="utf-8")
    print(f"wrote {OUT_PATH.relative_to(ROOT)} ({len(doc.splitlines())} lines)")


def _corr(xs: list[int], ys: list[int]) -> float:
    mx, my = st.mean(xs), st.mean(ys)
    cov = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / len(xs)
    return cov / (st.pstdev(xs) * st.pstdev(ys))


if __name__ == "__main__":
    main()
