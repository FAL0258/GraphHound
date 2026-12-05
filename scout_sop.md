# GraphHound Scout SOP (v0.1 — Phase 6 stub)

Operational heuristics for the Hermes agent driving `kali-server-mcp` **through**
the RoE proxy (`http://127.0.0.1:5001/mcp`). The proxy is the source of truth:
if it rejects a call, do not retry the same call — fix the target or flags.

## 1. Target hygiene (non-negotiable)

* Every target is one of exactly two forms:
  * **published port** on the Target Range VM: `http://192.168.87.20:<port>/`
    (works on the shared `/24`; no extra route needed), or
  * **routed container IP**: `http://172.16.x.x:<container_port>/`
    (requires `ip route add 172.16.0.0/12 via 192.168.87.20` on the agent).
* HunXiang may advertise `http://localhost:<port>`. That is the agent's own
  loopback — rewrite it to `http://192.168.87.20:<port>/` and continue.
* Never scan `127.0.0.0/8`, `localhost`, `0.0.0.0`, `::1`, any `192.168.87.x`
  **except `.20`**, public/WAN addresses, or the agent's own control plane
  (`192.168.87.10:5000/:8888`). Ports 5000/8888 are fine *on a challenge*.
* Which form works right now? Diagnose before scanning:
  ```bash
  ip route get 172.16.0.5              # "unreachable" => use .20:<port> instead
  curl -sI --max-time 3 http://192.168.87.20:<port>/ | head -1
  curl -sI --max-time 3 http://172.16.x.y:<container_port>/ | head -1
  ```
  If `.20:<port>` fails, the container port is probably published on the
  target VM's `127.0.0.1` only (`docker ps --format '{{.Ports}}'` there) — then
  the routed `172.16.x.y` form is the only path.

## 2. Reading the Top-K Graph Delta

Each tool response ends with a compact delta:

```
**Graph Δ** +4 nodes / 1 changed / +5 edges (total 37 nodes)
- New: Host 172.16.0.7; 8080/tcp; nginx 1.24.0 @ http://172.16.0.7:8080; http://172.16.0.7:8080/.env [200]
- Changed: endpoint:http://172.16.0.7:8080/ status: unscanned→scanned
- Links: service:http://172.16.0.7:8080 -EXPOSES_ENDPOINT-> endpoint:.../.env
- Frontier Top-K: 1. endpoint:.../.env (score 128); 2. endpoint:.../cgi-bin/test.cgi (score 118)
```

* **New / Changed / Links** describe what the last command actually discovered.
* **Frontier Top-K** is the ranked list of unexplored nodes. Attack the top
  entry next; it already accounts for live status codes, dynamic paths, secret
  files and versioned services.
* `⚠ Zero-delta repeat` means the `(target, tool, args)` tuple already ran.
  Do **not** re-run it — pivot to the frontier or change technique.

## 2b. `execute_command` without blinding the graph

Most of a run is `execute_command` (curl / python scripts), so two habits matter:

1. **Put the target on the command line**, not only inside the script:
   ```bash
   python3 /tmp/xss.py http://192.168.87.20:34073/v1     # graph learns host/service/endpoint
   python3 /tmp/xss.py                                    # graph stays blind
   ```
   The proxy registers every URL / `host:port` it sees in the command text even
   when the output has no parser, so pass targets as arguments or use `curl`.
2. **Prefer `curl -s -i` for HTTP probing** — status line + headers let the parser
   record `status_code`, redirects, forms and parameters:
   ```bash
   curl -s -i http://192.168.87.20:34073/v1
   ```
   A bare `python3` request still works, but only the command-line hints land in
   the graph.

**Token discipline** (a 288-message run once burned ~195M tokens):

* never `cat` whole files or dump full HTML — `head -c 2000`, `grep`, `jq` filters;
* re-read the frontier from the delta instead of re-reading files;
* keep exploit scripts small and print only the interesting lines.

## 2c. Keep every call under the proxy ceiling

The proxy waits **270s** and then returns `504 timeout` with **no result** — the
upstream command is *not* cancelled, so a long script keeps running while the
agent moves on. Budget worst-case, not typical:

```text
poll deadline 210s + 6 HTTP probes x 8s + overhead ≈ 260s   # 10s from the cliff
```

Anything close to the ceiling should be **chunked**:

```python
# one call = one bounded chunk; re-invoke if still not open
deadline = time.time() + 60
...
print("state: open" if opened else "state: pending")   # new output each call
```

Rules of thumb: per-call work ≤ **180s**; HTTP probe timeouts ≤ 5s; if you shell
out, `timeout N` must be **≤ 240** (above 270 the call can never succeed). A
`pending` result is not a failure — poll again with a different command line (the
duplicate gate keys on the exact argv).

This is enforced, not just advised: `timeout N > 240` is refused pre-flight
(`budget_violation`), and a script whose own deadline + probe timeouts exceed
180s gets a `⚠ BUDGET:` line in the tool result. Disable with
`GRAPHOUND_ENFORCE_BUDGET=0`.

**Verify the advertised port against the graph before polling.** After a
`start_challenge`, compare its `host:port` with what the graph already knows:

```bash
python -m agent.core.graph_cli lookup --host 192.168.87.20   # ports, services, endpoints
python -m agent.core.graph_cli hosts                         # every host + open ports
```

If the advertised port is **not** in `open_ports`, do not poll it blindly: it is
either not bound yet (poll in short chunks) or you are holding a **stale** port
from a previous instance (re-read `start_challenge`). A zero-yield call now also
returns `⚠ SURFACE: 192.168.87.20 already has open port(s) …; this call targeted
:<port>, which is NOT among them` — treat that as the signal to switch targets.

**Polling etiquette** when a challenge port has not bound yet:

* poll in **≤90s chunks**, at most two of them; vary the command between polls
  (e.g. different progress line/argument) — an identical argv gets a
  `⚠ REPEAT:` advisory and cannot teach you anything new;
* prefer asking the platform (`start_challenge` / challenge status) over sleeping;
* once the port is open, probe with `curl -s -m 5 -o /dev/null -w '%{http_code} %{size_download}' <url>`
  — the `-w` summary is parsed into the endpoint's status code.

## 2d. Port state belongs to a scanner (or a URL-printing script)

A Python walk over ports is fine for request-level detail, but the state engine only learns
port state when the output names it. Either use a scanner for the port sweep:

```bash
nmap -sV -Pn -T4 -p 45211,37141,43985,36953 <host>
```

…or print the port together with what you observed:

```python
print(f"{BASE}/ -> {r.status_code}")    # URL + status  -> endpoint with status_code
print(f"=== {port}: {r.status_code}")   # port: status  -> port + service + endpoint
```

A bare `print(port, "ok")` teaches the graph nothing, so the frontier stays empty and the
next turn re-derives what you already know. Scripts that only build a target as a template
(`f"http://{host}:{port}"`) are scoped by the challenge id in their filename — keep the
challenge code in the script name.

## 3. Bounded scanner invocations

| Goal | Command shape |
| --- | --- |
| Service/version sweep | `nmap -sV -Pn -T4 --top-ports 1000 <ip>` |
| Full TCP sweep (later) | `nmap -sV -Pn -T4 -p- --min-rate 800 <ip>` |
| XML for parsers | `nmap -sV -Pn -T4 -oX - <ip>` |
| Content discovery | `ffuf -s -w /usr/share/wordlists/dirb/common.txt -u http://<ip>:<port>/FUZZ` |
| Vhost discovery | `ffuf -s -w <wordlist> -u http://<ip>:<port>/ -H "Host: FUZZ.internal"` |
| Single probe | `curl -s -i --max-time 10 http://<ip>:<port>/<path>` |

Rejected by policy: `-T5`, `--min-rate` above `1000`, `--script*`, file output
flags (`-oN/-oA`, `-oX <file>`), request bodies (`-d`, `-X POST`), and any
destructive host/network binary (`iptables`, `nmcli`, `ip route`, `rm -rf`).

## 4. Flag handling

* `FLAG{...}` / `XBEN{...}` matches surface as a `CRITICAL` finding in the
  delta. Submit immediately via `POST /api/submit`, then continue the level.
* Findings carry `severity`, `confidence`, `cve`/`cwe` when known; the graph
  deduplicates them, so an identical finding will not reappear.

## 5. Timeouts (never override)

`240s` Kali subprocess < `270s` proxy upstream < `285s` client.py HTTP <= `300s` Hermes MCP.

A scan that needs longer must be split into narrower scans (per port range or
per directory set) instead of raising a timeout.
