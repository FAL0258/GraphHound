#!/usr/bin/env python3
"""Verification pass for CTIBENCH-MCQ-005 clustering."""
import json, collections

PATH = "/home/kali/quiz_work/error_analysis/threat-intelligence.json"
with open(PATH) as f:
    data = json.load(f)

print("BENCH COUNTS:", dict(collections.Counter(r["benchmark"] for r in data)))
sl = [r for r in data if r["benchmark"] == "CTIBENCH-MCQ-005"]
print("SLICE:", len(sl))

bad_tf = [r["qid"] for r in sl if r["class"] == "transient-flaky" and r.get("fresh_pick") != r["correct"]]
print("transient-flaky with fresh_pick != correct:", bad_tf)
bad_cg = [r["qid"] for r in sl if r["class"] == "consistent-gap" and r.get("fresh_pick") != r["my"]]
print("consistent-gap with fresh_pick != my:", bad_cg)
no_why = [r["qid"] for r in sl if not r.get("why")]
print("missing why:", no_why)
dupq = [q for q, c in collections.Counter(r["qid"] for r in sl).items() if c > 1]
print("duplicate qids in slice:", dupq)
# choice-count distribution (format oddities)
print("choice counts:", dict(collections.Counter(len(r.get("choices", [])) for r in sl)))
# index validity
oob = [r["qid"] for r in sl if not (0 <= r["my"] < len(r["choices"]) and 0 <= r["correct"] < len(r["choices"]))]
print("out-of-range indices:", oob)
# rationale-key contradictions among CG+INC (why endorses non-key option): count only
print("FAMILY field uniform:", set(r["family"] for r in sl))
# how many CG+INC have correct answer identical/similar to my pick position? (adjacency)
adj = sum(1 for r in sl if r["class"] in ("consistent-gap", "inconsistent") and abs(r["my"] - r["correct"]) == 1)
print("CG+INC with my adjacent to correct:", adj, "/", sum(1 for r in sl if r["class"] in ("consistent-gap","inconsistent")))