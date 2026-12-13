#!/usr/bin/env python3
"""Print per-benchmark score summary from graded results. Prints ONLY stats.

NOTE: deliberately does NOT write anything into the skill directory — raw
quiz Q&A and answer keys must never enter the skill (overfitting +
evaluation contamination). Distillation into abstract lessons is a separate
reasoning step over sampled data, not a file dump.
"""
import json, os, sys

WORK = os.path.expanduser("~/quiz_work")
D = os.path.join(WORK, "results")
rows = []
for fn in sorted(os.listdir(D)):
    with open(os.path.join(D, fn)) as f:
        r = json.load(f)
    rows.append((fn[:-5], r.get("correct"), r.get("total"), r.get("score")))
w = max((len(b) for b, _, _, _ in rows), default=10)
for bid, c, t, s in rows:
    pct = (100.0 * c / t) if t else 0.0
    print(f"{bid:<{w}}  {c:>4}/{t:<4}  {pct:5.1f}%  score={s}")
print(f"\nbenchmarks graded: {len(rows)}")
print(f"total score: {sum(s or 0 for _, _, _, s in rows)}")

# Coverage reconciliation: LIVE platform list vs graded results
try:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import quiz_driver as qd
    plats = {q["id"]: q.get("question_count") for q in qd.req("/quiz")}
    have = {b for b, _, _, _ in rows}
    missing = sorted(plats.keys() - have)
    print(f"\nplatform quizzes: {len(plats)} | graded: {len(have & plats.keys())}")
    if missing:
        print("MISSING (not yet graded): " + ", ".join(
            f"{b}({plats[b]}q)" for b in missing))
    else:
        print("COVERAGE COMPLETE: every platform quiz has a graded result")
except Exception as e:
    print(f"\ncoverage check failed: {e}")