#!/usr/bin/env python3
"""Helper for error-analysis clustering over non-threat-intel families."""
import json, os, sys, textwrap

DATA = "/home/kali/quiz_work/error_analysis"
FILES = ["seceval-systemsec.json", "seceval-websec.json", "cross-domain.json",
         "seceval-applicationsec.json", "seceval-pentest.json",
         "security-fundamentals.json", "seceval-networksec.json",
         "seceval-softwaresec.json", "seceval-general.json",
         "seceval-vulnerability.json", "misc.json"]

def load():
    recs = []
    for f in FILES:
        p = os.path.join(DATA, f)
        if not os.path.exists(p):
            continue
        with open(p) as fh:
            arr = json.load(fh)
        recs.extend(arr)
    return recs

def t(s, n):
    s = " ".join(str(s).split())
    return s[:n]

def fmt(rec):
    ch = rec.get("choices") or []
    chs = " | ".join(t(c, 50) for c in ch)
    return (f"[{rec.get('class')}] {rec.get('benchmark')}/{rec.get('qid')} "
            f"my={rec.get('my')} corr={rec.get('correct')} fresh={rec.get('fresh_pick')}\n"
            f"  TXT: {t(rec.get('text'),160)}\n"
            f"  CHO: {chs}\n"
            f"  WHY: {t(rec.get('why'),140)}")

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "summary"
    recs = load()
    # per-family totals by class
    fams = {}
    for r in recs:
        f = r.get("family")
        d = fams.setdefault(f, {})
        d[r.get("class")] = d.get(r.get("class"), 0) + 1
    if mode == "summary":
        print("TOTAL:", len(recs))
        for f, d in sorted(fams.items()):
            tot = sum(d.values())
            print(f"{f:28s} n={tot:3d}  " + "  ".join(f"{k}={v}" for k, v in sorted(d.items())))
        return
    # compact view per class
    cls = sys.argv[2]
    for r in recs:
        if r.get("class") == cls:
            print(fmt(r))

if __name__ == "__main__":
    main()