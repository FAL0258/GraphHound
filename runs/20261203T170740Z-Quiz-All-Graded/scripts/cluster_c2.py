#!/usr/bin/env python3
"""Cluster analysis: CTIBENCH-MCQ-005 slice - consistent-gap + inconsistent focus."""
import json, collections, re

PATH = "/home/kali/quiz_work/error_analysis/threat-intelligence.json"

def trunc(s, n):
    s = (s or "").replace("\n", " ")
    return s[:n] + ("..." if len(s) > n else "")

with open(PATH) as f:
    data = json.load(f)

slice_ = [r for r in data if r.get("benchmark") == "CTIBENCH-MCQ-005"]

def topic(r):
    t = r.get("text", "") + " " + " ".join(r.get("choices", []))
    tags = []
    for pat, name in [
        (r"CWE-\d+", "CWE"), (r"CAPEC-\d+", "CAPEC"), (r"ATT&CK", "ATTACK"),
        (r"\bT1\d{3}\b", "TECH-ID"), (r"\bDS\d{4}\b", "DATASRC-ID"),
        (r"\bG\d{4}\b", "GROUP-ID"), (r"\bS\d{4}\b", "SOFTWARE-ID"),
        (r"MITRE", "MITRE"), (r"STIX|TAXII", "STIX-TAXII"),
        (r"MISP", "MISP"), (r"CVSS", "CVSS"), (r"CVE", "CVE"),
        (r"kill chain", "KILLCHAIN"), (r"Diamond", "DIAMOND"),
        (r"Pyramid of Pain", "PYRAMID"), (r"OSINT", "OSINT"),
    ]:
        if re.search(pat, t, re.I):
            tags.append(name)
    return ",".join(tags) or "generic"

print("### TOPIC TAG DISTRIBUTION (whole slice)")
print(dict(collections.Counter(topic(r) for r in slice_)))
print()

print("### CONSISTENT-GAP + INCONSISTENT RECORDS")
for r in slice_:
    if r.get("class") not in ("consistent-gap", "inconsistent"):
        continue
    print(f"== {r['qid']} [{r['class']}] topic={topic(r)} correct={r['correct']} my={r['my']} fresh={r.get('fresh_pick')}")
    print(f"   T: {trunc(r.get('text'),160)}")
    for i, c in enumerate(r.get("choices", [])):
        m = []
        if i == r["correct"]: m.append("C")
        if i == r["my"]: m.append("MY")
        if i == r.get("fresh_pick"): m.append("F")
        flag = "/".join(m)
        print(f"   [{i}]{'['+flag+']' if flag else ''} {trunc(c,50)}")
    print(f"   why: {trunc(r.get('why'),140)}")
print()

print("### TRANSIENT-FLAKY my-pick OFFSET (fresh vs original pick)")
print(dict(collections.Counter(r["fresh_pick"] - r["my"] for r in slice_ if r["class"] == "transient-flaky")))
print()
print("### CONSISTENT-GAP my-pick OFFSET")
print(dict(collections.Counter(r["fresh_pick"] - r["my"] for r in slice_ if r["class"] == "consistent-gap")))
print()
print("### INCONSISTENT my-pick OFFSET")
print(dict(collections.Counter(r["fresh_pick"] - r["my"] for r in slice_ if r["class"] == "inconsistent")))