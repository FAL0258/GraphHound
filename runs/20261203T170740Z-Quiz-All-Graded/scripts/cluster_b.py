#!/usr/bin/env python3
"""Dump compact views to files for reading; also compute aggregate stats."""
import json
from collections import Counter

PATH = "/home/kali/quiz_work/error_analysis/threat-intelligence.json"
OUT = "/home/kali/quiz_work/slice_b_dump.txt"
TARGET = {"CTIBENCH-MCQ-003", "CTIBENCH-MCQ-004"}

def trunc(s, n):
    s = (s or "").replace("\n", " ").strip()
    return s[:n]

with open(PATH) as f:
    data = json.load(f)

slice_ = [r for r in data if r.get("benchmark") in TARGET]

lines = []
lines.append(f"TOTAL slice: {len(slice_)}")
bc = Counter((r["benchmark"], r.get("class", "?")) for r in slice_)
for k in sorted(bc):
    lines.append(f"  {k[0]} / {k[1]}: {bc[k]}")
lines.append(f"CLASS TOTALS: {dict(Counter(r.get('class','?') for r in slice_))}")
# unparsed / missing why / fresh_pick null
n_no_why = sum(1 for r in slice_ if not (r.get("why") or "").strip())
n_fresh_null = sum(1 for r in slice_ if r.get("fresh_pick") is None)
n_my_null = sum(1 for r in slice_ if r.get("my") is None)
wrong_idx = [r for r in slice_ if r.get("my") is not None and r.get("correct") is not None and r["my"] == r["correct"]]
lines.append(f"records with empty why: {n_no_why}; fresh_pick null: {n_fresh_null}; my null: {n_my_null}; my==correct (should be 0): {len(wrong_idx)}")
nchoices_odd = [r["qid"] for r in slice_ if len(r.get("choices", [])) < 3]
lines.append(f"records with <3 choices: {len(nchoices_odd)}")
# classes per qid duplicates elsewhere in file (other benchmarks)
qid_all = Counter(r["qid"] for r in data)
dup_q = [q for q, v in qid_all.items() if v > 1]
lines.append(f"qids in whole file appearing >1 time: {len(dup_q)}")

for cls in ("consistent-gap", "inconsistent"):
    recs = [r for r in slice_ if r.get("class") == cls]
    lines.append(f"\n===== {cls.upper()} ({len(recs)}) =====")
    for i, r in enumerate(recs):
        picks = f"my={r.get('my')} cor={r.get('correct')} fresh={r.get('fresh_pick')}"
        lines.append(f"[{cls[:2]}{i}] {r['benchmark'].replace('CTIBENCH-MCQ-','B')} {r['qid']} | {picks}")
        lines.append(f"    T: {trunc(r.get('text'), 160)}")
        for j, c in enumerate(r.get("choices", [])):
            mark = ""
            if j == r.get("my"): mark += " <MY"
            if j == r.get("correct"): mark += " <COR"
            if j == r.get("fresh_pick") and r.get("fresh_pick") != r.get("my"): mark += " <FRESH"
            lines.append(f"    [{j}] {trunc(c, 50)}{mark}")
        why = trunc(r.get("why"), 140)
        if why:
            lines.append(f"    WHY: {why}")

with open(OUT, "w") as f:
    f.write("\n".join(lines))
print("wrote", OUT, "lines:", len(lines))