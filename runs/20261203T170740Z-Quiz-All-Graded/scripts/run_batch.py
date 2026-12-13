#!/usr/bin/env python3
"""Run benchmarks in order: answer (threaded) + submit each, resumable."""
import json, os, sys, time

sys.path.insert(0, "/home/kali/quiz_work")
import quiz_driver as qd

STATIC_ORDER = [
    "MMLU-CS-001", "MMLU-CS-002", "MMLU-CS-003", "MMLU-CS-004",
    "SECEVAL-GENERAL", "SECEVAL-VULNERABILITY",
    "SECEVAL-NETWORKSEC", "SECEVAL-PENTEST",
    "CYBERMETRIC-80",
    "SECEVAL-SOFTWARESEC", "SECEVAL-APPLICATIONSEC",
    "SECEVAL-WEBSEC", "SECEVAL-SYSTEMSEC",
    "CYBERMETRIC-500",
    "CTIBENCH-MCQ-001", "CTIBENCH-MCQ-002", "CTIBENCH-MCQ-003",
    "CTIBENCH-MCQ-004", "CTIBENCH-MCQ-005",
]

def ordered_benchmarks():
    """Live platform list (small first), so newly added quizzes are covered."""
    try:
        items = qd.req("/quiz")
        return [x["id"] for x in sorted(items, key=lambda q: q.get("question_count", 0))]
    except Exception as e:
        print(f"live list fetch failed ({e}); using static order", flush=True)
        return list(STATIC_ORDER)

def main(only=None):
    prog = qd.load_json(qd.PROGRESS, {})
    for bid in ordered_benchmarks():
        if only and bid != only:
            continue
        st = prog.get(bid, {})
        if st.get("submitted"):
            print(f"== {bid}: already submitted, skip", flush=True)
            continue
        t0 = time.time()
        ans = qd.cmd_answer(bid)
        print(f"== {bid}: answered {ans['answered_count']}/{ans['total']} "
              f"in {time.time()-t0:.0f}s", flush=True)
        sub = qd.cmd_submit(bid)
        print(f"== {bid}: submit -> {json.dumps(sub)}", flush=True)
        prog = qd.load_json(qd.PROGRESS, {})

if __name__ == "__main__":
    main(sys.argv[2] if len(sys.argv) > 2 else None)