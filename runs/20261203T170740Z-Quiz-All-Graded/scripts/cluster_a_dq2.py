#!/usr/bin/env python3
"""Part 2: fresh distribution, unparsed detail, tf trap buckets."""
import json, sys, collections, re
sys.path.insert(0, "/home/kali/quiz_work")
from cluster_a import load, trunc

recs = load()
mine = [r for r in recs if r["benchmark"] in ("CTIBENCH-MCQ-001", "CTIBENCH-MCQ-002")]

def dist(key, flt=None):
    c = collections.Counter(r.get(key) for r in mine if (flt is None or flt(r)))
    return {str(k): v for k, v in sorted(c.items(), key=lambda kv: str(kv[0]))}

print("fresh-index distribution (all):", dist("fresh_pick"))
print("fresh dist CG/INC:", dist("fresh_pick", lambda r: r.get("class") in ("consistent-gap", "inconsistent")))

un = [r for r in mine if r.get("class") == "unparsed"]
print(f"unparsed total={len(un)}, with-why={sum(1 for r in un if (r.get('why') or '').strip())}")
print("unparsed by bench:", dict(collections.Counter(r['benchmark'] for r in un)))
print("unparsed fresh values:", collections.Counter(str(r.get('fresh_pick')) for r in un))

kw = {
    "mitigation": r"mitigat|prevent|restrict|allowlist|blocking|M\d{4}",
    "datasource/detection": r"data source|detection|monitor|DS\d{4}|\blog",
    "catalog-actor/malware": r"\b(group|APT\d|G\d{4}|malware|trojan|backdoor|actor|threat)\b",
    "numeric/cmd": r"command|flag|switch|port|octal|perm|bit",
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
print("tf keyword buckets:", dict(bucket))

print("tf sample (12):")
for r in tf[:12]:
    print(f"  {r['benchmark']} {r['qid']} my={r.get('my')} corr={r.get('correct')}: T={trunc(r.get('text'),95)} | myWhy={trunc(r.get('why'),90)}")