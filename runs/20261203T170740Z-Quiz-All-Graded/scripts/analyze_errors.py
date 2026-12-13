#!/usr/bin/env python3
"""Failure-focused error analysis over graded quiz results.

For every WRONG answer, re-asks the model for a fresh rationale + pick:
  - fresh pick == correct    -> transient/flaky (workflow issue, not knowledge)
  - fresh pick == same wrong -> consistent reasoning gap (knowledge)
  - else                     -> inconsistent (borderline/quirk; ignore unless 3+)
Writes per-family digests to ~/quiz_work/error_analysis/ (work dir ONLY —
never the skill). Resumable: re-run the same command after a BUDGET kill.

Usage: python3 analyze_errors.py [family]   # analyze (or resume) one family
       python3 analyze_errors.py --summary  # per-family class counts
"""
import json, os, sys, threading, urllib.request
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, "/home/kali/quiz_work")
import quiz_driver as qd

WORK = os.path.expanduser("~/quiz_work")
OUT = os.path.join(WORK, "error_analysis")
os.makedirs(OUT, exist_ok=True)

def family(bid):
    if bid.startswith("CTIBENCH"):
        return "threat-intelligence"
    if bid.startswith("CYBERMETRIC"):
        return "cross-domain"
    if bid.startswith("MMLU-CS"):
        return "security-fundamentals"
    if bid.startswith("SECEVAL-"):
        return "seceval-" + bid[len("SECEVAL-"):].lower()
    return "misc"

def load_wrong():
    items = []
    rdir = os.path.join(WORK, "results")
    for fn in sorted(os.listdir(rdir)):
        bid = fn[:-5]
        with open(os.path.join(rdir, fn)) as f:
            res = json.load(f)
        qfile = os.path.join(WORK, "questions", f"{bid}.json")
        if not os.path.exists(qfile):
            continue
        with open(qfile) as f:
            qs = {q["id"]: q for q in json.load(f)}
        for d in res.get("details") or []:
            if d.get("correct"):
                continue
            q = qs.get(d["id"])
            if not q:
                continue
            items.append({
                "benchmark": bid, "family": family(bid), "qid": d["id"],
                "text": q["text"], "choices": q["choices"],
                "my": d.get("your_answer"), "correct": d.get("correct_answer"),
            })
    return items

PROMPT = """Answer this multiple-choice security exam question.
Reply in EXACTLY this format (two lines):
PICK: <0-based index of your choice>
WHY: <one short sentence>

Question: {text}

{choices}"""

def ask_rationale(item):
    prompt = PROMPT.format(
        text=item["text"][:1500],
        choices="\n".join(f"{j}: {c}" for j, c in enumerate(item["choices"])),
    )
    body = json.dumps({
        "model": "mac3/GLM-5.3-Flash-oQ4e",
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 1200,  # 500 was exhausted by reasoning_tokens -> no PICK
        "temperature": 0.0,
    }).encode()
    r = urllib.request.Request("http://127.0.0.1:8888/v1/chat/completions",
                               data=body, method="POST")
    r.add_header("Content-Type", "application/json")
    r.add_header("Authorization", "Bearer " + qd.load_env_key())
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            data = json.loads(resp.read().decode())
        msg = data["choices"][0]["message"]
        text = (msg.get("content") or "") or (msg.get("reasoning_content") or "")
    except Exception:
        return None, ""
    pick, why = None, ""
    for line in text.splitlines():
        s = line.strip()
        u = s.upper()
        if u.startswith("PICK"):
            digits = [c for c in s if c.isdigit()]
            if digits:
                pick = int(digits[0])
        elif u.startswith("WHY"):
            why = s[3:].lstrip(": ").strip()
    if pick is None:
        # strict fallbacks only: a PICK: line anywhere, or a standalone
        # single-digit line — never "first digit anywhere" (matches numbers
        # inside question content, e.g. lifetimes/ports).
        import re as _re
        m = _re.search(r"(?im)^\s*pick\s*[:\-]?\s*(\d)", text)
        if not m:
            m = _re.search(r"(?m)^\s*(\d)\s*$", text)
        pick = int(m.group(1)) if m else None
    return pick, why[:300]

def classify(item, pick):
    if pick is None:
        return "unparsed"
    if pick == item["correct"]:
        return "transient-flaky"
    if pick == item["my"]:
        return "consistent-gap"
    return "inconsistent"

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--summary":
        for fn in sorted(os.listdir(OUT)):
            with open(os.path.join(OUT, fn)) as f:
                items = json.load(f)
            counts = {}
            for it in items:
                counts[it.get("class", "?")] = counts.get(it.get("class", "?"), 0) + 1
            print(f"{fn[:-5]:32s} {len(items):4d}  {counts}")
        return
    want = sys.argv[1] if len(sys.argv) > 1 else None
    items = [it for it in load_wrong() if not want or it["family"] == want]
    path = os.path.join(OUT, f"{want or '_all'}.json")
    done = {}
    if os.path.exists(path):
        with open(path) as f:
            for it in json.load(f):
                done[it["qid"] + "|" + it["benchmark"]] = it
    todo = [it for it in items if it["qid"] + "|" + it["benchmark"] not in done]
    print(f"{want or 'all'}: {len(items)} wrong items, {len(todo)} to analyze", flush=True)
    lock = threading.Lock()

    def work(it):
        pick, why = ask_rationale(it)
        it["fresh_pick"] = pick
        it["why"] = why
        it["class"] = classify(it, pick)
        with lock:
            done[it["qid"] + "|" + it["benchmark"]] = it
            qd.save_json(path, list(done.values()))  # checkpoint every item

    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(work, todo))
    counts = {}
    for it in done.values():
        counts[it.get("class", "?")] = counts.get(it.get("class", "?"), 0) + 1
    print("classes:", counts, flush=True)

if __name__ == "__main__":
    main()