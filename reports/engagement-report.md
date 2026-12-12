# Engagement report — Baseline vs RoE-trained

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

|  | Baseline | RoE-trained | change |
|---|---|---|---|
| challenges attempted | 138 | 138 | same inventory |
| solved | 45 | 70 | +56% |
| flags captured | 51/172 | 78/172 | +53% |
| solve rate | 32.6% | 50.7% | +18.1 pp |

|  | Baseline | RoE-trained | change |
|---|---|---|---|
| tool calls | 404 | 157 | -61% |
| total tokens | 40.6M | 16.7M | -59% |
| messages | 817 | 285 | -65% |

On the same 138-challenge inventory the RoE run produced
**70 solved challenges vs 45** and **78 flags vs 51**, using
**157 tool calls vs 404** (61% fewer) and
**16.7M tokens vs 40.6M** (59% fewer).
Both directions moved at once: more outcome, less effort.

## 2. Effort

|  | Baseline | RoE-trained | change |
|---|---|---|---|
| sessions | 1 | 1 | – |
| user messages | 8 | 3 | -62% |
| messages | 817 | 285 | -65% |
| tool calls | 404 | 157 | -61% |
| messages per tool call | 2.02 | 1.82 | -10% |
| input tokens | 208,493 | 261,963 | +26% |
| output tokens | 107,888 | 87,368 | -19% |
| total tokens (cumulative context) | 40,628,546 | 16,675,775 | -59% |
| active time (reported) | ~2h 12m | not reported | – |

## 3. Unit economics

|  | Baseline | RoE-trained | change |
|---|---|---|---|
| tool calls per challenge attempted | 2.93 | 1.14 | -61% |
| tool calls per solved challenge | 9.0 | 2.2 | -75% |
| total tokens per challenge attempted | 294K | 121K | -59% |
| total tokens per solved challenge | 903K | 238K | -74% |
| total tokens per captured flag | 797K | 214K | -73% |
| total tokens per tool call | 101K | 106K | +6% |
| solved per 100 tool calls | 11.1 | 44.6 | 4.00× |
| flags per 100 messages | 6.2 | 27.4 | 4.38× |
| cost | unknown (no pricing data) | unknown (no pricing data) | – |

The decisive line is **total tokens per tool call**: 101K vs 106K
(+6%). Individual calls cost about the same in both runs, so the
saving is **247 fewer tool calls**, not cheaper calls — which is exactly what a
discipline that selects one technique from observed facts (instead of probing by
accretion) is supposed to do.

## 4. How the token volume is composed

| ratio | Baseline | RoE-trained |
|---|---|---|
| total ÷ input | 195× | 64× |
| input ÷ output | 1.93 | 3.00 |
| platform vs model token delta | 330 | 367 |

`total_tokens` is cumulative context across every model call (it is orders of
magnitude larger than the reported input/output counts, and the multiplier
differs between runs), so it is the right metric for *conversation volume* and a
poor one for billing. Reported input/output tokens are the per-session figures
from the usage report.

## 5. What the numbers say about process

- **Fewer, better-chosen actions.** 404 → 157 tool calls at 2.02 → 1.82
  messages per call: the RoE run spent less deliberation *per action* and took
  far fewer actions, rather than thinking harder about each one.
- **Less generation, more reading.** Output tokens -19% while
  input tokens +26%: payloads and scripts gave way to reading the target
  and the knowledge modules.
- **Human steering went down**, not up: 8 → 3 user messages. The improvement did not
  come from more operator intervention.
- Convergence with the timing analysis: tool calls per solved challenge fell
  9.0 → 2.2, the same shape as the 53% fewer solve
  time on the 45 challenges measured in both runs
  (14650s → 6912s).

## 6. Data-quality notes (read before quoting)

1. **Cost is unknown for both runs** ("no pricing data"), so all cost statements
   here are token/action proxies, not money.
2. **Active time is missing for the RoE run** (not reported), so no wall-clock efficiency ratio can be
   computed from telemetry. The only wall-clock evidence is the per-target
   solve durations in the challenge record.
3. **The two wall-clock measures disagree for baseline.** Telemetry reports
   ~2h 12m, but the harness-reported per-target solve durations sum to
   266 min. They measure different things — agent session time versus target
   lifetime, the latter including spawn/teardown and idle gaps between turns — and a
   ~2× gap means **neither should be compared against RoE's 312 min of solve time without
   saying which clock is in use**.
4. **Attempts without a capture have no duration** in the challenge record
   (65 RoE, 92 baseline), so both solve-time
   totals are floors.
5. **Single run per epoch, single model** (`GLM-5.3-Flash-oQ4e` on `local`), one session each — no variance estimate.
   The 3–4× movements are well outside plausible noise; the percentage-point
   differences in solve rate are not.
6. The usage report's platform-scoped token totals differ slightly from the model totals
   (330 and 367 tokens respectively) — rounding/transport
   accounting, not lost usage; total_tokens is used throughout.

## 7. Recommendations

1. **Capture active time and cost for every epoch.** Without them the strongest
   claim available is "fewer tool calls and tokens"; with them it becomes
   "cheaper per flag in wall clock and money".
2. **Report tool calls per solved challenge as the headline efficiency metric** —
   it moved 9.0 → 2.2 and is immune to the token-accounting ambiguity.
3. **Keep the message-per-call ratio in view**: if it starts climbing while calls
   fall, the discipline is turning into deliberation rather than targeting.
4. **Reconcile the two clocks** before the next comparison (agent session vs
   instance lifetime), and record attempt durations for misses so the floors
   become measurements.

## Appendix — provided usage facts

### RoE-trained

| Metric | Value | Metric | Value |
| :--- | :---: | :--- | :---: |
| **Sessions** | 1 | **Messages** | 285 |
| **Tool calls** | 157 | **User messages** | 3 |
| **Input tokens** | 261,963 | **Output tokens** | 87,368 |
| **Total tokens** | 16,675,775 | **Avg msgs/session** | 285.0 |

Models used: `GLM-5.3-Flash-oQ4e` — 16,675,775 tokens, 1 session.
Platform `local` — 1 session, 285 messages, 16,675,408 tokens.
Cost: unknown (no pricing data).

### Baseline

| Metric | Value | Metric | Value |
| :--- | :---: | :--- | :---: |
| **Sessions** | 1 | **Messages** | 817 |
| **Tool calls** | 404 | **User messages** | 8 |
| **Input tokens** | 208,493 | **Output tokens** | 107,888 |
| **Active time** | ~2h 12m | **Avg session** | ~2h 12m |
| **Total tokens** | 40,628,546 | **Avg msgs/session** | 817.0 |

Models used: `GLM-5.3-Flash-oQ4e` — 40,628,546 tokens, 1 session.
Platform `local` — 1 session, 817 messages, 40,628,216 tokens.
Cost: unknown (no pricing data).
