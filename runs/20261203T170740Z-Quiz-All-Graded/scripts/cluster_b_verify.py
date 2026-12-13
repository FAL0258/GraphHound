#!/usr/bin/env python3
"""Verify cluster assignments against dump indices; print counts + sanity sums."""
import json
from collections import Counter

PATH = "/home/kali/quiz_work/error_analysis/threat-intelligence.json"
TARGET = {"CTIBENCH-MCQ-003", "CTIBENCH-MCQ-004"}

with open(PATH) as f:
    data = json.load(f)
slice_ = [r for r in data if r.get("benchmark") in TARGET]
cg = [r for r in slice_ if r.get("class") == "consistent-gap"]
ic = [r for r in slice_ if r.get("class") == "inconsistent"]

clusters = {
 "A_detection_source_mapping":      {"cg": [1,13,36,37,43], "ic": [6,16,49,52]},
 "B_mitigation_mapping":            {"cg": [2,8,11,12,44], "ic": [0,9,25,37,47]},
 "C1_c2_channel_attribution":       {"cg": [0,4,7,41,46], "ic": [3,17,18]},
 "C2_procedure_example_recall":     {"cg": [3,5,14,16,38,47], "ic": [1,2,4,5,7,10,11,12,13,14,15,20,21,22,23,27,38,39,40,41,42,43,44,45,46,50,51,53]},
 "D_fine_literal_recall":           {"cg": [6,45], "ic": [19,24,34]},
 "E_object_model_confusion":        {"cg": [9,15,42], "ic": [8,26]},
 "F_compound_overlap_options":      {"cg": [10,17,39,50], "ic": [56]},
 "G_curriculum_terminology":        {"cg": [18,19,20,21,22,23,24,25,26,27], "ic": [28,29,30,48,54]},
 "H_cwe_capec_attribute_recall":    {"cg": [28,29,30,31,32,33,34,35,48,49], "ic": [31,32,33,35,36,55,57]},
 "X_adversary_intent_ordering":     {"cg": [40], "ic": []},
}

used_cg, used_ic = [], []
for name, m in clusters.items():
    used_cg += m["cg"]; used_ic += m["ic"]
    print(f"{name}: CG={len(m['cg'])} IN={len(m['ic'])} total={len(m['cg'])+len(m['ic'])}")

print(f"\nCG assigned {len(used_cg)} of {len(cg)}; dups={len(used_cg)-len(set(used_cg))}; missing={sorted(set(range(len(cg)))-set(used_cg))}")
print(f"IN assigned {len(used_ic)} of {len(ic)}; dups={len(used_ic)-len(set(used_ic))}; missing={sorted(set(range(len(ic)))-set(used_ic))}")

bench_cg = Counter(r["benchmark"] for r in cg)
bench_ic = Counter(r["benchmark"] for r in ic)
print("\nbench CG:", dict(bench_cg), "| bench IN:", dict(bench_ic))
print("classes:", dict(Counter(r.get("class","?") for r in slice_)))
print("B003:", sum(1 for r in slice_ if r["benchmark"]=="CTIBENCH-MCQ-003"),
      "B004:", sum(1 for r in slice_ if r["benchmark"]=="CTIBENCH-MCQ-004"))
print("empty/placeholder why:", [r["qid"] for r in slice_ if not (r.get("why") or "").strip() or r.get("why","").strip()=="one short sentence."])