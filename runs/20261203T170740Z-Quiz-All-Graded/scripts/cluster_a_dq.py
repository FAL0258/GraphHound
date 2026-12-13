#!/usr/bin/env python3
"""Data-quality checks + transient-flaky sampling + index distributions."""
import json, sys, collections, re
sys.path.insert(0, "/home/kali/quiz_work")
from cluster_a import load, compact, trunc

recs = load()
mine = [r for r in recs if r["benchmark"] in ("CTIBENCH-MCQ-001", "CTIBENCH-MCQ-002")]

print("== 1. Non-unparsed records with empty/missing 'why' ==")
for r in mine:
    if r.get("class") != "unparsed" and not (r.get("why") or "").strip():
        print(f"  {r['benchmark']} {r['qid']} class={r['class']}")

print("== 2. Records with duplicate choice strings ==")
for r in mine:
    c = [x.strip().lower() for x in r.get("choices", [])]
    d = [x for x, n in collections.Counter(c).items() if n > 1]
    if d:
        print(f"  {r['benchmark']} {r['qid']} dup={d}")

print("== 3. Records with lettered-choice prefixes (A)/B) etc.) ==")
n = 0
for r in mine:
    if any(re.match(r"^\s*[A-D][\)\.]\s", str(c)) for c in r.get("choices", [])):
        n += 1
        print(f"  {r['benchmark']} {r['qid']}")
print(f"  total: {n}")

print("== 4. Question text containing an answer-fragment leak (group-ID style 'G####' or '(S0...' or '(ID:' appended) ==")
n = 0
for r in mine:
    t = r.get("text") or ""
    if re.search(r"\bG\d{4}\b|\(S\d{4}\)", t):
        n += 1
        print(f"  {r['benchmark']} {r['qid']}: {trunc(t, 130)}")
print(f"  total: {n}")

print("== 5. my-index distribution by class (A=0..D=3) ==")
for cls in ("consistent-gap", "inconsistent", "transient-flaky"):
    dist = collections.Counter(r.get("my") for r in mine if r.get("class") == cls)
    print(f"  {cls}: my={dict(sorted(dist.items()))}")
print("  correct-index distribution (all):",
      dict(sorted(collections.Counter(r.get("correct") for r in mine).items())))
print("  fresh-index distribution (all):",
      dict(sorted(collections.Counter(r.get("fresh_pick") for r in mine).items())))

print("== 6. unparsed: why present? qid list ==")
un = [r for r in mine if r.get("class") == "unparsed"]
print(f"  unparsed total={len(un)}, with-why={sum(1 for r in un if (r.get('why') or '').strip())}")
print("  unparsed by bench:", dict(collections.Counter(r['benchmark'] for r in un)))

print("== 7. transient-flaky keyword buckets (why text) ==")
kw = {
    "mitigation": r"mitigat|prevent|restrict|allowlist|blocking",
    "datasource/detection": r"data source|detection|monitor|DS\d{4}|log",
    "catalog-actor": r"\b(group|APT\d|G\d{4}|malware|trojan|backdoor|actor)\b",
    "numeric/cmd": r"command|flag|switch|port|octal|perm",
}
tf = [r for r in mine if r.get("class") == "transient-flaky"]
bucket = collections.Counter()
for r in tf:
    w = (r.get("why") or "") + " " + (r.get("text") or "")
    hit = False
    for name, pat in kw.items():
        if re.search(pat, w, re.I):
            bucket[name] += 1
            hit = True
    if not hit:
        bucket["other"] += 1
print("  ", dict(bucket))

print("== 8. Sample of transient-flaky (first 12, very compact) ==")
for r in tf[:12]:
    print(f"  {r['benchmark']} {r['qid']} my={r.get('my')} corr={r.get('correct')}: T={trunc(r.get('text'),90)} | myWhy={trunc(r.get('why'),80)}")