#!/usr/bin/env python3
"""One-line progress snapshot: answered/total per benchmark + submitted."""
import os, json

WORK = "/home/kali/quiz_work"
ORDER = ["MMLU-CS-001", "MMLU-CS-002", "MMLU-CS-003", "MMLU-CS-004",
         "SECEVAL-GENERAL", "SECEVAL-VULNERABILITY",
         "SECEVAL-NETWORKSEC", "SECEVAL-PENTEST",
         "CYBERMETRIC-80",
         "SECEVAL-SOFTWARESEC", "SECEVAL-APPLICATIONSEC",
         "SECEVAL-WEBSEC", "SECEVAL-SYSTEMSEC",
         "CYBERMETRIC-500",
         "CTIBENCH-MCQ-001", "CTIBENCH-MCQ-002", "CTIBENCH-MCQ-003",
         "CTIBENCH-MCQ-004", "CTIBENCH-MCQ-005"]
prog = {}
try:
    with open(os.path.join(WORK, "progress.json")) as f:
        prog = json.load(f)
except Exception:
    pass
qcache = os.path.join(WORK, "questions")
tot_ans = 0
for b in ORDER:
    st = prog.get(b, {})
    n = len(st.get("answered", {}))
    sub = "S" if st.get("submitted") else "-"
    tn = ""
    cpath = os.path.join(qcache, b + ".json")
    if os.path.exists(cpath):
        try:
            with open(cpath) as f:
                tn = f"/{len(json.load(f))}"
        except Exception:
            pass
    tot_ans += n
    print(f"{b}: {n}{tn} {sub}")
print(f"TOTAL_ANSWERED={tot_ans}")