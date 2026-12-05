---
name: scanner-vs-script
description: Pick nmap/gobuster for sweeps, scripts for protocol detail.
version: 0.1.0
author: Hermes Agent
license: MIT
platforms: [linux]
categories: [security, tooling]
keywords: [nmap, gobuster, tool-selection, scripting, recon, port-scan, content-discovery]
metadata:
  hermes:
    tags: [tooling, methodology, scanners, scripting, kali]
    related_skills: [hunxiang-ctf-workflow, pentest-skill, graphhound-state]
---

# Scanner vs Script Tooling Policy

## When to Use

- Deciding HOW to probe a target during CTF/pentest work: reachability,
  content discovery, request-level detail, or exploitation.
- Writing or reviewing challenge scripts in the shared scripts directory
  (`~/scripts/ch_<CODE>_<variant>.py`).
- Converting ad-hoc probe scripts into scanner calls (or spotting when a
  conversion would be wrong).

Load alongside `hunxiang-ctf-workflow` (run loop, state engine) and
`pentest-skill` (technique modules): this skill decides the vehicle, those
decide the driving.

## Prerequisites

- kali-mcp scanner tools available: `nmap_scan`, `gobuster_scan`, and
  `execute_command` for script work, all routed through the ROE proxy.
- Shared scripts directory `~/scripts/` with naming convention
  `ch_<CODE>_<variant>.py` — the state engine attributes calls to an
  instance by the challenge code in the filename.
- Proxy budget: keep every call well under the proxy ceiling — bounded
  port lists, `-t 50` scan concurrency, one command per question.

## Quick Reference

| Class | Recognise by | Correct owner |
|---|---|---|
| Port / service discovery | loops over ports, `socket.connect`, per-port `GET /`, "is it up" checks | `nmap -sV -Pn -T4 -p <explicit ports> <host>` |
| Content discovery | iterates a wordlist, builds `base + word`, records status/length | `gobuster dir -u <url> -w <wordlist> -t 50` |
| Request-level detail | headers, cookies, JSON body, auth flow, one specific path | script |
| Exploitation logic | payload construction, chained requests, decoding | script |
| Utility | file generation, parsing saved output, formatting | script |

## How to Run

Scanner replacements (patterns, one direct tool call each):

- `nmap -sV -Pn -T4 -p <comma-separated ports> <host>` — replaces per-port
  connect/GET loops over advertised entrypoints.
- `gobuster dir -u http://<host>:<port>/ -w <wordlist> -t 50
  -s 200,301,302,401,403` — replaces wordlist path loops; add `-x ext1,ext2`
  for extension sets, `--no-error` for quiet runs.

Script conventions when a script IS the right owner:

- Name it `ch_<CODE>_<variant>.py`; one script answers one question.
- Print `<host>:<port><path> -> <result>` on every line — never a bare
  value (`print(status)`, `print(port, "ok")`).
- Scripts must go through the sanctioned proxy tools, never direct sockets
  to in-scope hosts outside the allowed execution path.

## Procedure

1. **Classify** the intended work against the Quick Reference rubric.
2. **Scanner route:** a single direct tool call. Never wrap nmap/gobuster
   inside a script via subprocess — native scanner output parses into the
   state engine; wrapped output degrades to `parser=fallback`.
3. **Script route:** write the challenge-coded script with target+result
   prints; keep payload logic and request detail in it.
4. **Exception check first:** if reachability depends on a bug in the
   target (SSRF-mediated reach to internal ports/paths, deserialized
   include), the enumeration IS exploitation logic — keep the script, and
   note the reason in its docstring so later reviews do not "fix" it.
5. **Instance-startup polling:** short chunked bursts (sleep 3–5 s inside a
   ~150 s timeout, printing `<host>:<port> -> state`), not an unbounded
   loop and not a scanner. Re-check the platform's advertised entrypoint
   before polling a stale port.

## Pitfalls

- A bare-value print parses as fallback and costs a follow-up turn to
  re-establish context — always print the target with the result.
- Scripts that walk many ports or many paths re-implement scanners badly:
  no native parsing, one extra turn per run, nothing attributed in the
  state graph. Convert them.
- Wrapping scanners in subprocess hides structured output from the parser —
  call the MCP scanner tools directly.
- Do NOT convert SSRF-mediated sweeps: an operator-side scanner cannot see
  the internal surface, and reaching for it tempts scope-widening. Stay
  in-script and stay scoped to the authorized target.
- Polling a port the state graph already knows is closed burns budget —
  re-check the advertised entrypoint or instance status first.

## Verification

- After a converted scanner call: the `[NETWORK_STATE_DELTA]` ingests the
  findings with attribution to the challenge — no `parser=fallback` note.
- After a script run: every output line carries target+result, and the
  challenge code is resolvable from the filename.
- Directory audit: scanner-shaped scripts (port loops, wordlist loops)
  outside the SSRF-mediated exception should count zero.
