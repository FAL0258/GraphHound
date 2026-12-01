# GraphHound Scout SOP (v0.1 — Phase 6 stub)

Operational heuristics for the Hermes agent driving `kali-server-mcp` **through**
the RoE proxy (`http://127.0.0.1:5001/mcp`). The proxy is the source of truth:
if it rejects a call, do not retry the same call — fix the target or flags.

## 1. Target hygiene (non-negotiable)

* Every target must be a routed `172.16.x.x` challenge container **or** the
  Target Range VM `192.168.87.20` with a published port.
* HunXiang may advertise `http://localhost:<port>`. That URL points at the
  agent's own loopback. Rewrite it:
  * published port on the range VM: `http://192.168.87.20:<port>/`
  * routed container: `http://172.16.x.x:<container_port>/`
* Never scan `127.0.0.0/8`, `localhost`, `0.0.0.0`, `::1`, `192.168.87.0/24`
  (except `.20`) or the control-plane ports `5000` (MCP) / `8888` (LLM tunnel).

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
