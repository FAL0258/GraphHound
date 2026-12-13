#!/usr/bin/env python3
"""Print YES when all ORDER benchmarks have graded results, else NO + missing."""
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
missing = [b for b in ORDER if not os.path.exists(os.path.join(WORK, "results", b + ".json"))]
if missing:
    print("NO", " ".join(missing))
else:
    print("YES")