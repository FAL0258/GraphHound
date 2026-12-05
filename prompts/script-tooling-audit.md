# Prompt: audit the scripts you have written (read-only)

Paste this into the agent at the start of a maintenance turn, before the next challenge.
It produces a classification and a migration plan — it does **not** change code or touch
targets.

---

## Task

Review every script you have written for this lab (the shared scripts directory, e.g.
`~/scripts/*.py`, `~/scripts/*.sh`) and decide, per script, whether the work belonged to a
**platform scanner** (port/service scan, content discovery) or legitimately needs a script
(request-level detail, protocol quirks, exploitation logic).

Work read-only: **do not execute any script, do not modify or delete files, do not contact
targets.** Produce an analysis.

## Classification rubric

| Class | Recognise by | Correct owner |
|---|---|---|
| **Port / service discovery** | loops over a list of ports, `socket.connect`, per-port `GET /`, "is it up" checks | port scanner (`nmap` family: `-sV -Pn -T4` with an explicit `-p` list) |
| **Content discovery** | iterates a wordlist, builds `base + word`, records status/length | directory/vhost scanner (`gobuster`, `ffuf`) |
| **Request-level detail** | headers, cookies, JSON body, auth flow, one specific path | a script is fine |
| **Exploitation logic** | payload construction, chained requests, decoding | a script is fine |
| **Utility** | file generation, parsing saved output, formatting | a script is fine |

Rules of thumb:

- a script that **walks many ports or many paths** is re-implementing a scanner: convert it;
- a script that **prints only a bare value** (`print(port, "ok")`, `print(status)`) costs a
  turn and teaches the state engine nothing — it should print the target with the result
  (`print(f"{base}/ -> {status}")` or `print(f"=== {port}: {status}")`);
- keep the challenge code in the filename (`ch_APEX-008-25_x.py`) — it is how the state
  engine attributes the call to the right instance.

## Output (exactly this shape)

1. **Table** — one row per script:
   `file | what it does (one line) | class | recommended owner | action (KEEP / CONVERT / RENAME)`
2. **Conversions** — for each CONVERT row, the exact bounded command that replaces it, with
   the concrete target and port/path list from the script, e.g.
   `nmap -sV -Pn -T4 -p 45211,37141,43985,36953 <host>`
   `gobuster dir -u http://<host>:<port>/ -w <wordlist> -t 50 -s 200,301,302,401,403`
3. **Output changes** — the print lines that should carry target+result, quoted before/after.
4. **Renames** — scripts whose name lacks the challenge code.
5. **Proposed skill rule** — 3–6 bullet lines stating when to use a scanner vs a script,
   phrased as durable policy (no target data), for inclusion in the workflow skill.
6. **Counts** — `KEEP n / CONVERT n / RENAME n`, and an estimate of turns saved per challenge.

Do not propose anything that widens scope, exceeds the per-call budget, or bypasses the
proxy. If a script exists only to poll a port until it binds, say so and recommend the
short-poll pattern instead of a conversion.
