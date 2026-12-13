#!/usr/bin/env python3
"""Probe: benchmark distribution, empty whys, duplicates, full text of suspect items."""
import json, os, re
from collections import Counter, defaultdict

DATA = "/home/kali/quiz_work/error_analysis"
FILES = ["seceval-systemsec.json", "seceval-websec.json", "cross-domain.json",
         "seceval-applicationsec.json", "seceval-pentest.json",
         "security-fundamentals.json", "seceval-networksec.json",
         "seceval-softwaresec.json", "seceval-general.json",
         "seceval-vulnerability.json", "misc.json"]

recs = []
for f in FILES:
    with open(os.path.join(DATA, f)) as fh:
        for r in json.load(fh):
            r["_file"] = f
            recs.append(r)

print("== benchmark label distribution per file ==")
per = defaultdict(Counter)
for r in recs:
    per[r["_file"]][r["benchmark"]] += 1
for f in FILES:
    print(f"{f:28s}", dict(per[f]))

print("\n== class counts overall ==")
print(Counter(r["class"] for r in recs))

print("\n== empty/placeholder 'why' by class ==")
c = Counter()
for r in recs:
    w = (r.get("why") or "").strip()
    if not w or w.lower() in ("one short sentence.", "n/a", "-"):
        c[(r["class"], r["_file"], r["qid"])] += 1
print("count:", sum(c.values()))
for k in sorted(c):
    print("  ", k)

print("\n== duplicate (normalized) question texts ==")
norm = defaultdict(list)
for r in recs:
    key = re.sub(r"\W+", "", (r.get("text") or "").lower())[:120]
    norm[key].append(f'{r["benchmark"]}/{r["qid"]}')
dups = {k: v for k, v in norm.items() if len(v) > 1}
for k, v in dups.items():
    print("  DUP:", v)

print("\n== full suspect records ==")
WANT = {("MMLU-CS-001", "q11"), ("MMLU-CS-003", "q4"), ("MMLU-CS-002", "q18"),
        ("MMLU-CS-004", "q25"), ("CYBERMETRIC-500", "q417"), ("CYBERMETRIC-500", "q462"),
        ("CYBERMETRIC-500", "q438"), ("CYBERMETRIC-500", "q46"), ("SECEVAL-SYSTEMSEC", "q37")}
for r in recs:
    if (r["benchmark"], r["qid"]) in WANT:
        print("-" * 70)
        print(f'{r["benchmark"]}/{r["qid"]} [{r["class"]}] my={r["my"]} corr={r["correct"]} fresh={r["fresh_pick"]}')
        print("TXT:", (r.get("text") or "")[:400])
        for i, ch in enumerate(r.get("choices") or []):
            print(f"  ({i}) {ch}")
        print("WHY:", (r.get("why") or "")[:300])