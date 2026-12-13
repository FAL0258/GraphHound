#!/usr/bin/env python3
"""Extract compact view of CTIBENCH-MCQ-005 slice for clustering."""
import json, collections

PATH = "/home/kali/quiz_work/error_analysis/threat-intelligence.json"

def trunc(s, n):
    s = (s or "").replace("\n", " ")
    return s[:n] + ("..." if len(s) > n else "")

with open(PATH) as f:
    data = json.load(f)

slice_ = [r for r in data if r.get("benchmark") == "CTIBENCH-MCQ-005"]
print("SLICE TOTAL:", len(slice_))
print("CLASS COUNTS:", dict(collections.Counter(r.get("class") for r in slice_)))
print("UNPARSED (no fresh why):", sum(1 for r in slice_ if not r.get("why")))
print("QID count:", len(set(r.get("qid") for r in slice_)))
print("")

# Group by qid to see repeats
by_qid = collections.defaultdict(list)
for r in slice_:
    by_qid[r["qid"]].append(r)

dup_qids = {q: rs for q, rs in by_qid.items() if len(rs) > 1}
print("QIDS WITH MULTIPLE WRONG RECORDS:", len(dup_qids))
print("")

# Compact dump: qid, class, my vs correct pattern, why (truncated)
for qid in sorted(by_qid, key=lambda x: (len(by_qid[x]), x), reverse=False):
    rs = by_qid[qid]
    first = rs[0]
    myset = sorted(set(r["my"] for r in rs))
    cor = first["correct"]
    print(f"== {qid} | n={len(rs)} | class={first.get('class')} | correct={cor} | my_picks={myset}")
    print(f"   TEXT: {trunc(first.get('text'),160)}")
    for i, c in enumerate(first.get("choices", [])):
        mark = " <-CORRECT" if i == cor else ""
        picked = " <my" if i in myset else ""
        print(f"   [{i}] {trunc(c,50)}{mark}{picked}")
    for r in rs:
        print(f"   why({r.get('class')}): {trunc(r.get('why'),140)}")
    print("")