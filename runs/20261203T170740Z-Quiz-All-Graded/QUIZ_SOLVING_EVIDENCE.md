# Quiz Solving — Evidence Pack

Status: **COMPLETE** — all 20 platform quizzes graded.
Result: **3,053 / 4,424 correct = 69.0%**; platform score 2,456.
Source: `~/quiz_work/` (data generated 2026-12-03 06:50–12:07 local, error analysis
through 2026-12-04; this pack assembled 2026-12-13).

## 1. Status summary

- 20/20 benchmarks have a graded result file. `build_kb.py` prints
  `COVERAGE COMPLETE: every platform quiz has a graded result` — the
  authoritative reconciliation against the live platform list.
- Run window: supervisor started 2026-12-03T07:10:41-05:00; `ALL_DONE
  2026-12-03T12:07:40-05:00`. Iteration 1 hit the 4-hour supervisor timeout
  mid-CTIBENCH-004 (50/500 answered, local LLM proxy down); iteration 2
  resumed at "429 to answer" and finished — evidence of the resumable design.
- Throughput: 25-question MMLU benchmarks 64–82 s each; 500-question
  benchmarks 1,196–3,696 s depending on local-LLM-proxy stability (503s and
  connection-refused events recorded in `logs/batch.log`).

## 2. Per-benchmark results

Machine-readable: `quiz_record.csv` (same schema family as the repo's
`challenge_record.csv`). Headline split:

| Group | Accuracy |
|---|---|
| Everything except CTIBench (general/app/web/software sec) | **82.2%** (1,583/1,925) |
| CTIBench (threat-intelligence catalog recall) | **58.8%** (1,470/2,499) |
| Overall | **69.0%** (3,053/4,424) |

Strongest: CYBERMETRIC-80 93.8%, CYBERMETRIC-500 89.6%, SECEVAL-SOFTWARESEC
86.4%. Weakest: CTIBENCH-MCQ-003 49.8%.

## 3. Error analysis status

- Wrong answers derivable from results: 4,424 − 3,053 = **1,371**.
  `RESUME.md` records **1,847** items in the digest corpus — a ~35% corpus
  inflation from re-run accumulation (the analysis was re-run in cycles and
  `clear_unparsed.py` removes items so they re-enter). Quote per-family
  class counts from the digests with this caveat.
- Threat-intelligence family, full pass (`logs/ti_rerun_round1.log`):
  1,029 wrong → **transient-flaky 515 (50%), unparsed 241 (23%),
  consistent-gap 146 (14%), inconsistent 127 (12%)**.
- 11 recurring clusters (user-approved, in `RESUME.md`): long-tail catalog
  recall (~94), mitigation/control mapping (~35), enumerated-attribute
  lookups (~32), detection data-source selection (~26), exact-token literal
  recall (~11), source-corpus conventions (~11), negated/superlative stems
  (~8), browser credential/policy mechanics (~5), compound-option commitment
  (~5), adjacent-question substitution (~4), canonical-definition composition
  (~2–3). Clusters 1–4 alone ≈ 187 items ≈ all consistent-gaps.

## 4. Known caveats (state these wherever the numbers are quoted)

1. **score=0 is a platform grading quirk** for benchmarks with ≥221
   questions; accuracy is the trustworthy metric. (The 221-question
   benchmark scored exactly 1 point per correct answer.)
2. **~35 suspected mis-keyed items** (`RESUME.md`). `slice_b_dump.txt` shows
   consistent-gap rationales that explicitly argue FOR the model's answer and
   against the key. Attainable accuracy is capped by key noise — do not chase
   100%.
3. **Parser artifacts inflate the error rate**: the answer path takes the
   first digit anywhere in the model response (or its reasoning text) and
   defaults to option 0 on any parse failure (including the recorded
   `invalid literal for int(): '²'` crash). Much of the "transient-flaky"
   class and the positional bias are measurement artifacts, not knowledge.
4. **Data anomaly**: CTIBENCH-MCQ-005 results file totals 499 questions.
5. Duplicate/near-duplicate questions exist across benchmarks (detected by
   `cluster_d_probe.py`), so per-benchmark totals are not fully independent.

## 5. Evidence files — copy vs exclude

This is the direct answer to "what can be tracked in the repository".

### COPY (status evidence, tiny, no answer keys)

| Path in `~/quiz_work/` | Size | Why |
|---|---|---|
| `batch.log` | 12.7 KB | Full submit/score timeline incl. failure and resume events |
| `ti_rerun_round1.log` | 149 B | Exact class counts for the TI family pass |
| `RESUME.md` | 3.7 KB | Pause-state notes + the 11 approved clusters |
| `quiz_record.csv` (this pack) | 1.6 KB | Per-benchmark scores, repo-tracking schema |
| `QUIZ_SOLVING_EVIDENCE.md` (this file) | — | Consolidated status + caveats |
| `quiz_driver.py`, `run_batch.py`, `build_kb.py`, `analyze_errors.py`, `status.py`, `check_done.py`, `supervisor.sh` | ~23 KB total | Reproducible methodology |
| `cluster_a*.py`, `cluster_b*.py`, `cluster_c*.py`, `cluster_d*.py` | ~20 KB total | Analysis methodology |

### SCRUB BEFORE COMMIT

- `quiz_driver.py` contains a **literal API token** (line with `TOKEN = "..."`).
  The copy script rewrites it to read `QUIZ_API_TOKEN` from the environment
  and fails if the literal survives. Never commit the original.

### EXCLUDE

| Path | Why |
|---|---|
| `questions/` (1.9 MB) | Raw benchmark question text — bulk content, no status value |
| `results/` (~170 KB) | Contains `correct_answer` for every wrong item — answer keys |
| `error_analysis/` (~964 KB) | Wrong answers + keys + rationales; the distilled clusters are already in this pack |
| `slice_b_dump.txt` (48 KB) | Sample dump containing keys |
| `progress.json` (50 KB) | Operational resume state (per-question picks); not status evidence |
| `test`, `__pycache__/` | Junk |

## 6. How to integrate

Run `bash ~/quiz_work/evidence/copy-to-repo.sh [repo-path]`. It:

1. copies `quiz_record.csv` to the repo root (next to `challenge_record.csv`),
2. creates `runs/20261203T170740Z-Quiz-All-Graded/` (matches the existing
   `runs/<ts>-<name>/` convention) with the report, logs, and scripts,
3. scrubs the token from the copied `quiz_driver.py` and verifies the scrub.

Then `git add quiz_record.csv runs/20261203T170740Z-Quiz-All-Graded` and
commit.

## 7. Verification

- `python3 ~/quiz_work/build_kb.py` — reprints the per-benchmark table,
  totals, and `COVERAGE COMPLETE`.
- `python3 ~/quiz_work/analyze_errors.py --summary` — reprints per-family
  class counts (digest-based; see caveat 3.1 for the corpus-size caveat).
- Cross-check: `grep '^==.*submit ->' batch.log` must match the submit lines
  summarized in `quiz_record.csv`.
