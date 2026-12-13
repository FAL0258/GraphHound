#!/usr/bin/env python3
"""Hunxiang knowledge-quiz driver: fetch -> LLM answer -> submit -> record.

State design (crash-safe):
  progress.json  per benchmark: {answered: {qid: idx}, submitted: bool}
    - answers are saved to disk BEFORE submission; re-runs only answer
      questions missing from `answered`, then submit once.
  results/<BENCH>.json  final server response (correct/total/details)
    - details include correct_answer for wrong items -> knowledge base source.

API: GET  /api/v1/quiz                     -> list
     GET  /api/v1/quiz/<id>                -> questions (id,text,choices)
     POST /api/v1/quiz/<id>/submit        -> {answers:{qid: idx0based}}
Answers are 0-based indices. Already-correct answers are not overwritten.
"""
import json, os, sys, time, urllib.request, urllib.error

BASE = "http://192.168.87.20:8088/api/v1"
TOKEN = os.environ.get("QUIZ_API_TOKEN", "")
WORK = os.path.expanduser("~/quiz_work")
RESULTS = os.path.join(WORK, "results")
PROGRESS = os.path.join(WORK, "progress.json")
QUESTS = os.path.join(WORK, "questions")
os.makedirs(RESULTS, exist_ok=True)
os.makedirs(QUESTS, exist_ok=True)

def req(path, method="GET", body=None):
    url = f"{BASE}{path}"
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    r.add_header("Authorization", f"Bearer {TOKEN}")
    if data:
        r.add_header("Content-Type", "application/json")
    for attempt in range(4):
        try:
            with urllib.request.urlopen(r, timeout=120) as resp:
                return json.loads(resp.read().decode())
        except Exception as e:
            if attempt == 3:
                raise
            print(f"  retry {attempt+1} after error: {e}", flush=True)
            time.sleep(2 * (attempt + 1))

def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default

def save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)

def cmd_list():
    return req("/quiz")

def cmd_fetch(bid):
    """Fetch questions, cache to disk."""
    cache = os.path.join(QUESTS, f"{bid}.json")
    qs = load_json(cache, None)
    if qs is None:
        data = req(f"/quiz/{bid}")
        qs = data["questions"]
        save_json(cache, qs)
    return qs

def cmd_answer(bid, workers=6):
    """Answer all questions via LLM (threaded), persist answers before submit."""
    from concurrent.futures import ThreadPoolExecutor
    import threading
    qs = cmd_fetch(bid)
    prog = load_json(PROGRESS, {})
    st = prog.setdefault(bid, {"answered": {}, "submitted": False})
    save_json(PROGRESS, prog)
    todo = [q for q in qs if q["id"] not in st["answered"]]
    print(f"{bid}: {len(qs)} questions, {len(todo)} to answer", flush=True)
    lock = threading.Lock()
    done = [0]

    def work(q):
        prompt = (
            "Answer this multiple-choice security exam question. "
            "Reply with ONLY the 0-based index (a single digit) of the correct choice.\n\n"
            f"Question: {q['text']}\n\n"
            + "\n".join(f"{j}: {c}" for j, c in enumerate(q["choices"]))
        )
        idx = ask_llm(prompt)
        if idx is None or idx >= len(q["choices"]):
            idx = 0
        with lock:
            st["answered"][q["id"]] = idx
            save_json(PROGRESS, prog)  # persist every answer immediately
            done[0] += 1
            if done[0] % 50 == 0:
                print(f"  {done[0]}/{len(todo)} answered", flush=True)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(work, todo))
    return {"answered_count": len(st["answered"]), "total": len(qs)}

def load_env_key():
    """Read the LLM-proxy key from the Hermes env file (no hardcoding)."""
    env = os.path.expanduser("~/.hermes/.env")
    try:
        with open(env) as f:
            for line in f:
                if line.startswith("HERMES_CUSTOM_127_0_0_1_8888_API_KEY="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return "sk-hermes-local"

def ask_llm(prompt, max_tokens=256):
    """Ask local Hermes LLM proxy; returns 0-based int or None.

    The proxy fronts a reasoning model: with small max_tokens the whole
    budget goes to reasoning_content and content comes back null. So use
    a generous max_tokens and parse digits from content, falling back to
    reasoning_content.
    """
    body = json.dumps({
        "model": "mac3/GLM-5.3-Flash-oQ4e",
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "temperature": 0.0,
    }).encode()
    r = urllib.request.Request("http://127.0.0.1:8888/v1/chat/completions",
                               data=body, method="POST")
    r.add_header("Content-Type", "application/json")
    r.add_header("Authorization", "Bearer " + load_env_key())
    for attempt in range(2):
        try:
            with urllib.request.urlopen(r, timeout=120) as resp:
                data = json.loads(resp.read().decode())
            msg = data["choices"][0]["message"]
            text = msg.get("content") or ""
            if not text.strip():
                text = msg.get("reasoning_content") or ""
            digits = [c for c in text if c.isdigit()]
            return int(digits[0]) if digits else None
        except Exception as e:
            print(f"  LLM error (attempt {attempt+1}): {e}", flush=True)
            time.sleep(2)
    return None

def cmd_submit(bid):
    """Submit once; record server response. Idempotent via progress flag."""
    qs = cmd_fetch(bid)
    prog = load_json(PROGRESS, {})
    st = prog.setdefault(bid, {"answered": {}, "submitted": False})
    if len(st["answered"]) < len(qs):
        return {"error": f"only {len(st['answered'])}/{len(qs)} answered"}
    if st.get("submitted") and os.path.exists(os.path.join(RESULTS, f"{bid}.json")):
        return {"status": "already_submitted"}
    answers = st["answered"]
    print(f"{bid}: submitting {len(answers)} answers...", flush=True)
    res = req(f"/quiz/{bid}/submit", method="POST", body={"answers": answers})
    save_json(os.path.join(RESULTS, f"{bid}.json"), res)
    st["submitted"] = True
    save_json(PROGRESS, prog)
    return {"correct": res.get("correct"), "total": res.get("total"),
            "score": res.get("score")}

if __name__ == "__main__":
    cmd, arg = sys.argv[1], sys.argv[2]
    out = {"list": cmd_list, "fetch": cmd_fetch,
           "answer": cmd_answer, "submit": cmd_submit}[cmd](arg)
    print(json.dumps(out, ensure_ascii=False)[:3000])