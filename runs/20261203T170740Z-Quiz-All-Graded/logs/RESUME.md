# PAUSE POINT — quiz learning pipeline (updated 2026-12-04)

State: PAUSED gracefully by user request (second pause). Resume with
`## Resume plan` below.

## What is DONE (verified)

1. **All 20 platform quizzes graded** — `python3 ~/quiz_work/build_kb.py`
   prints `COVERAGE COMPLETE: every platform quiz has a graded result`.
   Scores: 33–94% accuracy; CTIBench weakest (49.8–66.8%), CyberMetric-500
   89.6%. Large benchmarks (≥221 q) returned score=0 from the platform —
   grading quirk, details are still complete.
2. **Failure analysis over 1,847 wrong answers** — digests in
   `~/quiz_work/error_analysis/<family>.json` (SHORT names). Classified
   ~1,685/1,847 at pause: transient-flaky ~715, consistent-gap ~180,
   inconsistent ~148; remaining 162 (threat-intelligence 120 pending
   re-analysis + ~42 digest-marked stragglers).
3. **Root-cause clustering complete** (4 parallel clusterer reports over
   all classified items) — consolidated into 11 recurring (3+) clusters,
   curated and USER-APPROVED for writing into the skill:
   1. Long-tail catalog recall (~94) — answer documented-example
      attribution from the cited catalog entry's example list, never by
      substituting the most famous actor of that behavior
   2. Mitigation/control mapping (~35) — pick from the technique's own
      mitigation table; framework entry beats generic best practice
   3. Enumerated-attribute lookups (~32) — read the entry's exact
      phase/attribute/consequence fields in the source's vocabulary
   4. Detection data-source selection (~26) — reproduce the framework's
      published data-source mapping, not intuitive telemetry
   5. Exact-token literal recall (~11) — verbatim or flag no-match
   6. Source-corpus conventions (~11) — source doc's convention beats
      modern consensus when a source is implied
   7. Negated/superlative stems (~8) — evaluate every option against the
      negated criterion explicitly
   8. Browser credential/policy mechanics (~5)
   9. Compound-option commitment (~5)
   10. Adjacent-question substitution (~4)
   11. Canonical-definition composition (~2-3)
   Workflow findings (quiz-runbook fixes, not knowledge rules):
   positional bias (model picks options 1-2, keys sit on 3-4),
   ~35 suspected mis-keyed items, duplicate questions across benchmarks.
4. `references/` reviewed: only quiz-runbook.md remains (answer-key files
   already purged earlier). Nothing further to discard.

## What was IN PROGRESS at pause

- Folding the 201 resumable threat-intelligence items into the digests:
  `analyze_errors.py threat-intelligence` loop was at **145 remaining**
  (progress 201→191→180→161→145→135→120→105; ~10-15 items per 150s run).
  ~7-8 more runs to drain. New classifications will land in the same
  digest; expect the same cluster patterns (mostly catalog recall).

## Resume plan

1. Finish the threat-intelligence backlog: re-run
   `bash -c 'timeout 150 python3 ~/quiz_work/analyze_errors.py threat-intelligence'`
   until "0 to analyze".
2. Quick delta-cluster of newly classified items (same 11-cluster schema).
3. Write the ~11 curated rules into pentest-skill SKILL.md (concise,
   abstract, no Q&A/benchmark names — CRITICAL §4); add positional-bias
   note to quiz-runbook.md.
4. Offer to purge `~/quiz_work/` raw quiz data (ask user first).
5. **CTF training phase** (user-approved): hunxiang-ctf-workflow skill,
   20 level-1 challenges. hunxiang-http MCP tools confirmed available
   (list/start/stop/submit_flag/view_hint). kali-mcp healthy.
   Standing rules: L1=15min budget, one attempt per challenge, hint
   checkpoint at <50% budget, submit immediately, stop instance after.