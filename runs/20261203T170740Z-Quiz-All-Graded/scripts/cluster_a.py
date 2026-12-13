#!/usr/bin/env python3
"""Cluster analysis of CTIBENCH-MCQ-001/002 wrong answers (threat-intelligence family)."""
import json, sys, collections

PATH = "/home/kali/quiz_work/error_analysis/threat-intelligence.json"

def load():
    with open(PATH) as f:
        return json.load(f)

def trunc(s, n):
    s = (s or "").replace("\n", " ")
    return s if len(s) <= n else s[:n] + "..."

def compact(r, tlen=160, clen=50, wlen=140):
    ch = " | ".join(trunc(c, clen) for c in r.get("choices", []))
    return (f"[{r.get('class')}] {r['benchmark']} {r['qid']} my={r.get('my')} corr={r.get('correct')} "
            f"fresh={r.get('fresh_pick')}\n  T: {trunc(r.get('text'), tlen)}\n  C: {ch}\n  W: {trunc(r.get('why'), wlen)}")

def stats(recs):
    by_class = collections.Counter(r.get("class") for r in recs)
    by_bm = collections.Counter(r["benchmark"] for r in recs)
    by_bm_class = collections.Counter((r["benchmark"], r.get("class")) for r in recs)
    print("TOTALS:", len(recs))
    print("BY CLASS:", dict(by_class))
    print("BY BENCH:", dict(by_bm))
    print("BENCH x CLASS:", dict(by_bm_class))
    # fresh_pick correctness
    fresh_ok = sum(1 for r in recs if r.get("fresh_pick") == r.get("correct"))
    same_wrong = sum(1 for r in recs if r.get("fresh_pick") == r.get("my") and r.get("class") == "consistent-gap")
    unparsed = [r for r in recs if r.get("class") == "unparsed" or not r.get("why")]
    print(f"fresh_pick==correct: {fresh_ok}/{len(recs)}")
    print(f"consistent-gap with fresh==my: {same_wrong}")
    print(f"unparsed/no-why: {len(unparsed)}")
    # class x fresh outcome matrix
    m = collections.Counter((r.get("class"), "fresh_correct" if r.get("fresh_pick") == r.get("correct") else "fresh_wrong")
                            for r in recs)
    print("CLASS x FRESH:", dict(m))

if __name__ == "__main__":
    stage = sys.argv[1] if len(sys.argv) > 1 else "stats"
    recs = load()
    mine = [r for r in recs if r["benchmark"] in ("CTIBENCH-MCQ-001", "CTIBENCH-MCQ-002")]
    if stage == "stats":
        stats(mine)
        # duplicate qids?
        qids = collections.Counter((r["benchmark"], r["qid"]) for r in mine)
        dups = {k: v for k, v in qids.items() if v > 1}
        print("DUP QIDS:", dict(dups) if dups else "none")
    elif stage == "cg":  # consistent-gap compact view
        cg = [r for r in mine if r.get("class") == "consistent-gap"]
        print(f"consistent-gap count: {len(cg)}")
        for r in cg:
            print(compact(r))
    elif stage == "inc":  # inconsistent compact view
        inc = [r for r in mine if r.get("class") == "inconsistent"]
        print(f"inconsistent count: {len(inc)}")
        for r in inc:
            print(compact(r))
    elif stage == "tf":  # transient-flaky: fresh correct (systematic traps?)
        tf = [r for r in mine if r.get("class") == "transient-flaky"]
        print(f"transient-flaky count: {len(tf)}")
        for r in tf:
            print(compact(r, tlen=120, clen=40, wlen=100))