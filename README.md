## Project Overview & Objectives

`GraphHound` is an autonomous reconnaissance and attack surface management (ASM) agent framework built around **Hermes Agent**, **Kali MCP (`kali-server-mcp`)**, and the **HunXiang Evaluation Platform** inside a strictly air-gapped, hypervisor-isolated dual-VM lab.

The core engineering objectives are:
* **Zero-Leakage Evaluation Isolation:** Separate the reasoning agent (`kali-agent`) from target containers and challenge source files (`hunxiang-lab`) across isolated virtual networks with persistent `iptables` egress controls and no hypervisor shared folders.
* **Deterministic Guardrails Without Forking Hermes:** Place an MCP interception proxy (`roe_proxy.py` on `:5001`) in front of `kali-server-mcp` (`:5000`) to enforce subnet/IP Rules of Engagement (RoE), block `localhost` self-scan traps, and sanitize scanner commands before execution.
* **Graph-Driven Context Compression:** Parse noisy raw reconnaissance stdout (`nmap`, `ffuf`, `httpx`, `nikto`, etc.) into a persistent **NetworkX State Graph (`graph.py` / `asset_graph.json`)** and return compact **Top-$K$ Graph Deltas** in MCP tool responses so the LLM reasons over structured attack-surface changes instead of raw terminal logs.
* **Iterative Self-Improvement (RSI):** Evolve deterministic parsers (`tools/parsers.py`) and reconnaissance heuristics (`scout_sop.md`) across benchmark epochs, synced safely through a dual-remote SSH Git workflow.

---

## Architecture & Network Topology

```text
+-------------------------------------------------------------------------+
| Project Builder VM (Agent managed project workspace)                    |     
| - No git credential stored                                              |
| - Commit and allow the changes to be fetched from the host              |
| - eth0: 192.168.189.10                                                  |
+-------------------------------------------------------------------------+
                                    │(VMnet8: 192.168.189.0/24)
                                    ▼
+-------------------------------------------------------------------------+
| WINDOWS HOST / WSL2 (Browser + Git Bridge)                              |
|   ├── ssh -R 127.0.0.1:8888:LLMProvider:LLMPort ──> Agent VM (VMnet3) |
|   └── ssh -L 127.0.0.1:8088:127.0.0.1:8088      ──> HX VM (VMnet3)    |
+-------------------------------------------------------------------------+
                                    │(VMnet3: 192.168.87.0/24)
                                    ▼
+-------------------------------------------------------------------------+
| VM 1: AGENT VM (Kali Linux)       |   | VM 2: TARGET RANGE VM (Ubuntu)  |
| - Hermes Agent + RoE Proxy (:5001)|   | - HunXiang Platform (:8088)     |
| - Kali MCP Server (:5000)         |   | - Docker Challenges 172.16/12   |
| - eth0: 192.168.87.10             |   | - eth0: 192.168.87.20           |
+-----------------------------------+   +---------------------------------+
```

---

## Current Project State (Completed)

* **Dual-VM Isolation & Firewall Persistence:** Static IP addressing, IPv4 forwarding (`net.ipv4.ip_forward=1`), Docker bridge pool isolation (`"ip-masq": false` on `172.16.0.0/12`), and persistent `iptables` rules (`INPUT`, `OUTPUT`, `DOCKER-USER` via `netfilter-persistent`) are active and verified across both VMs.
* **Host Tunnels & Git Sync:** Reverse SSH tunneling exposes the LLM inference API on `kali-agent` at `http://127.0.0.1:8888/v1`, local port forwarding exposes the HunXiang dashboard to the host browser (`127.0.0.1:18088 -> 127.0.0.1:8088`), and dual-remote Git over SSH replaces VMware shared folders.
* **Challenge Container Fixes & Reachability:** Fixed container startup failures (`Exited (127)` due to missing `httpd-foreground` in Debian/Apache images such as `vulhub/bash:4.3.0-with-httpd`) by updating challenge `entrypoint.sh` scripts to launch `apache2ctl -D FOREGROUND` / `/usr/sbin/apache2 -D FOREGROUND`. End-to-end TCP/HTTP reachability from `kali-agent` to running challenge containers is verified.
* **Agent Hygiene & Hermes Configuration:** Removed all challenge files and cached Docker images from `kali-agent`. Hermes state is reset between runs by restoring the clean VM snapshot (no in-guest wipe script is used); `~/.hermes/.env` and `~/.hermes/config.yaml` are part of the snapshot and are re-deployed with the skill files. Configured `~/.hermes/config.yaml` with `model.provider: custom` (`127.0.0.1:8888/v1`), `terminal.timeout: 240`, `mcp_servers.kali_roe` on `http://127.0.0.1:5001/mcp` (`timeout: 300`), disabled WAN-dependent toolsets (`web`, `browser`, `tts`, `image_gen`, `vision`, `cronjob`), and hardcoded `approvals.deny` self-protection patterns.

---

## Key Architectural Constraints to Respect During Implementation
1. **The `localhost` Target URL Trap:** When HunXiang runs with `--public-accessible-host localhost`, `start_challenge` returns URLs like `http://localhost:<port>`. If `kali-agent` scans `localhost`, it scans its own loopback (`127.0.0.1`) instead of `hunxiang-lab`. Targets ingested by `graph.py` and permitted by `roe_proxy.py` must resolve strictly to either (a) the Target Range VM's published ports `192.168.87.20:<published_port>`, or (b) routed `172.16.0.0/12` container IPs — never `127.0.0.1` or `localhost`.

   Only `192.168.87.20` is in scope inside the management `/24`; the agent's own address (`.10`), the hypervisor bridge (`.1`) and every other host there are refused. Control-plane ports (`5000`, `8888`) are refused **only on the agent side** (loopback / `192.168.87.10`), because a challenge container may legitimately publish those ports on the Target VM.
2. **Timeout Hierarchy:** Keep timeouts strictly ordered so upstream callers do not drop connections mid-scan:
   $$\text{Kali Subprocess } (240\text{s}) < \text{RoE Proxy Upstream } (270\text{s}) < \text{client.py HTTP } (285\text{s}) \le \text{Hermes MCP } (300\text{s})$$
   `agent/core/config.py` asserts this ordering at import time (`validate_timeout_hierarchy()`).
3. **MCP Transport Parity:** `roe_proxy.py` (`:5001`) must speak the exact MCP HTTP transport expected by `hermes` (`Streamable HTTP` on `/mcp` or `SSE`) and cleanly proxy JSON-RPC `initialize`, `tools/list`, and `tools/call` methods to `kali-server-mcp` (`127.0.0.1:5000`). The proxy keeps `/mcp` Streamable HTTP towards Hermes and auto-negotiates the upstream side: `POST /mcp` first, then a legacy MCP-SSE fallback (`GET /sse` → `endpoint` announcement → `POST <endpoint>`), so a Flask `kali-server-mcp` build works without changing Hermes' config.

---

## Running It: State Files, Modes, and Verification

Two files, two roles — the same paths in both modes, so the skill can name them once:

| Path | Role | Content |
|---|---|---|
| `data/current_graph.json` | **active state** — what the agent and tooling read for "now" | `challenge` mode: the active challenge only; `engagement` mode: the whole engagement |
| `data/asset_graph.json` | **log** — everything observed so far | `challenge` mode: v3 store with one subgraph per engagement; `engagement` mode: the same graph as the state file |
| `data/run_events.jsonl` | per-call telemetry (`ingest` / `duplicate` / `blocked` / `budget` / `timeout`) | every guarded call |
| `data/failure_dossier.jsonl` | parse and turn failures | `runner.py` only |

Nothing resets itself: `./reset-run.sh` is your explicit "start over". It asks whether to
archive the current run first, then wipes both graph files, the event ledger and dossiers.

```bash
./reset-run.sh                  # interactive: "archive … before wiping? [y/N]"
./reset-run.sh --keep-history   # archive without asking
./reset-run.sh --no-archive     # wipe without asking
./reset-run.sh --yes            # non-interactive, accept the default (archive when state exists)
```

Archiving copies (never moves) into `runs/<UTC-DATE-TIME>/`:

| File | Content |
|---|---|
| `asset_graph.json` | the log (v3 store, all engagements) |
| `current_graph.json` | the active state at reset time |
| `run_events.jsonl` | per-call telemetry |
| `failure_dossier.jsonl` | parse/turn failures, when present |
| `report.txt` | `run_report.py` summary, generated before the wipe |
| `manifest.txt` | timestamp, host, storage mode (challenge vs engagement), file sizes |

Collisions get a `-2` suffix. In a non-interactive shell (no TTY, e.g. cron or a test) the
default is **not** to archive, so nothing can hang waiting for input — pass
`--keep-history` when you want the archive. `runs/` is gitignored: evidence stays local.

### Modes (chosen at proxy start)

| Mode | Use when | State file holds | Log holds |
|---|---|---|---|
| `engagement` | one box / one engagement (HTB-style): all hosts, ports and vhosts are correlated | the whole engagement | the same graph (state == log) |
| `challenge` | independent challenges (HunXiang) | the active challenge only | every challenge, archived as engagements |

```bash
python -m agent.core.roe_proxy --mode challenge    # HunXiang: one published port per challenge
python -m agent.core.roe_proxy --mode engagement   # HTB-style box: every port/vhost of one target
```

Scope resolution is automatic from the target of each call — the agent never sets, switches
or resets a scope:

| Target | Engagement |
|---|---|
| `192.168.87.20:<published_port>` | `instance`, key `ip:port` (one per challenge) |
| any other host / CIDR | `host`, key `ip` (ports and vhosts stay correlated) |
| target-less command (`python3 x.py`) | sticky: stays in the active engagement |
| explicit `scope` in the payload / `graph_cli scope use` | as given |

`GRAPHOUND_SCOPE_MODE=instance|host` forces one shape if a range does not fit the rule; a v2
single-graph file is migrated into a `legacy` engagement the first time challenge mode runs.

### Defining the scope (`scope.json`)

The only input that changes per engagement is the authorized target set. It lives in
`scope.json` in the project root (gitignored — it names target addresses), read once when
`agent.core.config` is imported, so restart the proxy to apply an edit.

```bash
cp scope.example.json scope.json     # example ships the current lab defaults
$EDITOR scope.json
python -m agent.core.roe_proxy --mode engagement
# startup log: scope: targets=10.10.10.5/32 hostnames=box.htb source=scope.json (/…/scope.json)
```

| Key | Meaning |
|---|---|
| `allowed_targets` | **required**, non-empty list of IPs/CIDRs — single hosts as `/32` |
| `allowed_hostnames` | vhost/lab names usable *as targets*; a `*.domain` entry authorizes that domain **and every child of it**, a plain entry stays exact. Omit to keep the shipped defaults |
| `blocked_targets` | optional extra blocks; can only ADD to the hardcoded floor |
| `engagement` | free label for logs |
| `note` / `description` / `_comment` | documentation, ignored |

Hostname matching is suffix-boundary safe: `*.box.htb` accepts `box.htb`, `portal.box.htb`
and `a.b.box.htb`, but never `notbox.htb` or `box.htb.evil.net`. The wildcard may only be the
leading label (no `box.*.htb`), and a scope covering a loopback name (`*.localhost`) is
refused outright.

Behaviour, and why it is strict:

* **Replace, never merge.** A scope file is the whole allowlist; the lab ranges disappear
  unless you list them. Merging would let a stale entry quietly keep a previous
  engagement's range open.
* **Fail closed.** Unknown keys (a `allowed_target` typo), bad JSON, an empty list, an
  invalid CIDR, a wildcard or loopback hostname, or an entry overlapping the blocked floor
  all raise `ScopeFileError` **at import**: the proxy refuses to start rather than starting
  wide.
* **The blocked floor is not configurable.** Loopback, link-local/metadata, multicast and
  reserved ranges stay blocked, and only the Target Range VM (`192.168.87.20`) may appear
  from the management LAN — that subnet also carries the agent VM and the hypervisor.
* **No file = shipped defaults** (`172.16.0.0/12` + `192.168.87.20/32`), so the HunXiang
  workflow is unaffected. `GRAPHOUND_SCOPE_FILE=<path>` points at another file;
  `GRAPHOUND_SCOPE_FILE=none` (or empty) ignores the file entirely for one run.

**Vhosts** are attributes of a host node, not scope entries: reach them as
`http://<target-ip>/` with a `Host:` header and engagement mode correlates them.
`gobuster vhost` rows (`Found: <name> Status: …`) are self-describing; `ffuf` needs
`-of json` **and** the `-H "Host: …FUZZ…"` template on the command line, because ffuf
keys its JSON `input` map by keyword (`{"FUZZ": "admin"}`), not by header name. Listing a
name in `allowed_hostnames` is only needed to use the vhost *name itself* as a target URL.

**Port identity.** `ip:port` is not guaranteed to identify a challenge forever — a
published port may be handed to a later instance. Challenge mode therefore treats each
instance as a session, with three boundaries, in order:

1. **challenge hint** — the identifier in the command/script name (`ch_APEX-002-25`,
   `XBEN-045-24`, `cve-2014-6271`). A different hint on the same port starts a new
   generation, which is the reliable boundary for script-driven runs;
2. **new instance** — opening a different instance closes the previous engagement;
3. **closed engagements are never matched** again.

A reused port therefore becomes `192.168.87.20:40565#2` instead of merging histories. Scope
resolution also looks **inside the script** when the command line has no target
(`python3 ch_x.py` → the URL in the script decides the engagement), so those calls no longer
land in the shared `default` bucket. When a script only builds its target as a template
(`f"http://{host}:{port}"` plus a literal port list), the engagement is keyed by the
challenge id taken from the script/command name (`ch_APEX-008-25`), and later `ip:port` calls
carrying the same id join it.

Whether a port was actually reused is *evidence*, not an assumption:

```bash
python script/verify_port_reuse.py                 # graph + ledger attribution
```

Two sources, because targets usually live inside scripts and never reach the ledger:

* **graph attribution** — each flag is traced through its parent endpoint/service to the
  port and engagement it belongs to (`GRAPH-REUSE` when one port spans several engagements,
  `MULTI-FLAG-ON-PORT` when one engagement holds several flags on one port);
* **ledger attribution** — ports and challenge identifiers parsed from commands/targets
  (`REUSE-EVIDENCE` when a port maps to two identifiers, `INCONCLUSIVE` when commands carry
  no identifier). New runs also record `targets` (the node ids a call touched) on every
  ingest event, which makes the ledger self-describing. Run it before concluding that a merged
graph came from reuse — the two other explanations are a proxy running in `engagement` mode
(one graph by design) and a flag-shaped string that is not the challenge's flag. Each flag finding also
records the command that produced it (`command`) and its `created_at`, both visible in the
viewer's details panel; `script/trace_challenge.py --port <port>` lists captured flags with
timestamps so two sessions on one port are obvious.

A challenge that publishes **several** ports is not guessed at: the mode is the decision.
Run that challenge with `--mode engagement` (one graph for the box) or merge engagements
explicitly with `graph_cli scope use`. The authoritative fix is the optional
`hunxiang-http` proxy, which would hand us the instance id and its full entrypoint list.
`--challenge-window` is deprecated and ignored; it is still accepted so old runbooks do not
break.

### Verify it works

```bash
# 1. proxy up: mode, active engagement, projection path
curl -s http://127.0.0.1:5001/healthz \
  | jq '{mode: .scoping.proxy_mode, active: .scoping.active, current: .scoping.current_path}'

# 2. one call through the proxy (use a live instance port)
curl -s -X POST http://127.0.0.1:5001/api/tools/nmap -H 'Content-Type: application/json' \
  -d '{"target":"192.168.87.20:<port>","ports":"<port>"}' \
  | jq -r '.graph_delta' | head -3

# 3. state vs log
python -m agent.core.graph_cli snapshot --top-k 3   # reads data/current_graph.json
python -m agent.core.graph_cli scopes               # reads the log (all engagements)
python -m agent.core.graph_cli lookup --host 192.168.87.20

# 4. viewer: hot state vs full log
python -m agent.core.viz --source current --serve 5002   # active state only (no scope selector)
python -m agent.core.viz --serve 5002                     # full log with the scope selector
#    on the host: ssh -L 5002:127.0.0.1:5002 kali@192.168.87.10

# 5. reset when *you* decide
./reset-run.sh --keep-history
```

Expected: (1) `mode` matches the flag you started with, `active` is an engagement id after
the first call; (2) a `Graph Δ` block appended to stdout; (3) `snapshot` shows only the
active challenge while `scopes` lists one engagement per challenge; (4) `--current` renders
the hot state, the default renders the merged log; (5) both graph files disappear and the
archive is written under `runs/`.

For the agent's skill: read state with `graph_cli snapshot|lookup` (or
`data/current_graph.json`), never the log; the log is for post-run review and the viewer.

## Agent Skills (three layers, no overlap)

The agent's behaviour lives in `.hermes/skills/` (versioned with the code) and is split so
each file has one owner:

| Skill | Owns | Never contains |
|---|---|---|
| `hunxiang-ctf-workflow` | run lifecycle: ordering, budgets, hints, submission, escalation | state/interface detail, exploitation technique, target data |
| `graphhound-state` | the state contract: which file is authoritative, delta semantics, guard advisories (`BUDGET` / `REPEAT` / `SURFACE`), state queries, retry rules | run ordering, exploitation technique, target data |
| `pentest-skill` | reusable assessment technique by vulnerability class | process rules, state interface, target data |

The split matters: `graphhound-state` is mode-agnostic (it works the same for HunXiang
`challenge` runs and HTB-style `engagement` runs), so workflow changes never have to touch
the state contract, and vice versa.

```
python script/skill_lint.py            # workflow skill: 0 errors / 0 warnings
python script/skill_lint.py --strict   # also fail on tool/recipe detail
```

The linter rejects concrete IPs, URLs, `host:port`, absolute paths, credentials and CVE
ids in a `SKILL.md`, warns on recipe/tool detail, and requires the lifecycle sections
(When to Use, Prerequisites, Lifecycle, State, Budgets, Failure/Escalation,
Anti-patterns, Verification). Reference files are exempt from the structural checks.

### Post-run triage (was it the proxy?)

A failed challenge produces three claims worth separating: "budget expired", "parser and
filters defeated the exfil", "the instance was terminated". Only the first two can be ours,
and the ledger already records the evidence:

```bash
python script/trace_challenge.py --port 40565          # one instance
python script/trace_challenge.py --since 14:20 --until 14:45 --json
python script/run_report.py                            # whole-run context
```

Verdicts it prints:

| Verdict | Meaning |
|---|---|
| `PROXY-BLOCKED` | a call was refused (`roe_violation`, `budget_violation`, `duplicate_action`) — the reason text is in the ledger |
| `PROXY-TIMEOUT-RISK` | a call ran ≥240 s against the 270 s ceiling; results beyond it are lost |
| `PROXY-COST` | seconds spent in calls that returned nothing — time the level budget paid for |
| `PROXY-SURFACE` / `PROXY-REPEAT` / `PROXY-BUDGET-ADVICE` | advisory lines the agent should have acted on |
| `PROXY-NEUTRAL` | nothing refused or lost in that window: the failure is agent-side, payload-side, or platform-side |
| `NO-DATA` | the port/time window never appears — the agent may have worked a different instance |

Read it alongside the proxy console (`RoE blocked …`, `budget blocked …`, `timed out after …`)
and the agent transcript. Three failure shapes and their usual owner:

| Symptom | Usual cause |
|---|---|
| "budget expired mid-work" with no `timeout`/`budget` events | the **level** budget (agent/platform), not the proxy window |
| "output parser / filters defeated exfil" with `parser=fallback` and a clean `ok` | challenge-side filtering, or the agent parsing our appended `[RoE-PROXY]` block as if it were data |
| "instance auto-terminated" | platform expiry — but repeated 270 s timeouts can consume the budget that led there; check `PROXY-COST` |

If the second case is ours, the fix is to stop appending the summary to stdout and rely on
the structured `graph_delta` field instead (reported as an option, not yet implemented).

### Advisory vocabulary (keep the skill in sync)

Every tool result can carry a small, fixed vocabulary. The agent's `graphhound-state` skill
documents each line; if the proxy learns a new one, that table must be updated in the same
commit or the agent meets an unknown signal mid-run.

| Signal | Emitted by | Meaning |
|---|---|---|
| `[RoE-PROXY] tool=… parser=… exit=… status=…` | `_build_summary_block` | which parser classified the output |
| `**Graph Δ** …` / `Frontier Top-K` | `compute_top_k_delta` | what the call changed, and what to try next |
| `⚠ BUDGET: …` | `budget.audit_command` | the command's own runtime budget is too large for the proxy window |
| `⚠ REPEAT: …` | `_handle_rest` | the identical command already ran; a re-run cannot add state |
| `⚠ SURFACE: …` | `_surface_note` | known open ports on the host, or a target port that is not among them |
| `403 roe_violation` / `403 budget_violation` | `safety` / `budget` | refused pre-flight; the message carries the remediation |
| `duplicate_action` (200) | dedupe gate | refused post-flight style; the error body carries the frontier |
| `504 timeout` / `timeout` event | upstream timeout | result unknown, upstream may still be running |
| JSON-RPC `-32001` / `-32002` / `-32003` | MCP path | scope / duplicate / transport failure |

The vocabulary is a single source of truth in `agent/core/config.py`:
`ADVISORY_TAGS` (`BUDGET`, `REPEAT`, `SURFACE`) and `REFUSAL_TAGS` (`roe_violation`,
`duplicate_action`, `budget_violation`, `timeout`). Emitters read those constants — no
signal is written as a string literal — and `tests/test_skill_lint.py` fails if any entry is
missing from the state skill (or from this table).

**Change checklist** (same commit, in this order):

1. add the tag to `ADVISORY_TAGS` / `REFUSAL_TAGS` in `config.py`, then emit it where it
   belongs (`roe_proxy.py`, `budget.py`, `safety.py`);
2. update the table in `.hermes/skills/security/graphhound-state/SKILL.md` and bump its
   `version:` when the meaning changes;
3. run `python script/skill_lint.py` and `pytest` — the drift test enforces steps 1–2;
4. if a new event kind is added, teach `script/run_report.py` to count it and note it in
   the `data/run_events.jsonl` row above.

### Tool selection and script audit

Discovery belongs to the scanners; scripts are for detail a scanner cannot express. The rule
lives in the workflow skill (`## Tool Selection`), and it is enforceable in two ways:

| Work | Owner | Why |
|---|---|---|
| port / service state | `nmap -sV -Pn -T4 -p <list> <host>` | one call, parsed into Port/Service nodes, dedupe-friendly |
| directory / vhost discovery | `gobuster` / `ffuf` | bounded, bounded output, parsed into Endpoint nodes |
| headers, cookies, JSON body, one path, auth flow | a script | scanners cannot express it |
| waiting for a port to bind | short polls | a long loop burns the level budget |

```bash
# mechanical check of scripts already written (static, executes nothing)
python script/audit_agent_scripts.py ~/scripts
```

Verdicts: `CONVERT-TO-NMAP` (port walk with its own HTTP/socket probe),
`CONVERT-TO-GOBUSTER` (wordlist sweep), `RENAME` (no challenge code in the filename),
`KEEP` (detail/exploitation/utility). Each CONVERT row prints the bounded command that
replaces it.

For a qualitative review — including the "was this really detail, or a scanner in
disguise?" judgement — paste `prompts/script-tooling-audit.md` into the agent: it classifies
every script, proposes conversions and output changes, and drafts the skill rule.

## Restore & Bring-Up Procedure (every evaluation run)

Hermes is reset by **restoring the clean VM snapshot** (no in-guest wipe script); GraphHound's own runtime state lives in `~/GraphHound/data/` and is wiped with `./reset-run.sh`.

### 1. Restore the snapshot (Agent VM / Target VM)

Restore the snapshot taken from a **clean state**: no `~/.hermes/state.db*`, no `sessions/`, no `data/asset_graph.json`. A snapshot taken after a run will re-introduce history and a stale duplicate-action ledger.

### 2. Re-deploy code, skill and config (no shared folders)

```bash
# Builder VM -> Agent VM (or host bridge per ENV_README.md)
cd ~/GraphHound && git pull builder main
git log --oneline -1          # confirm the expected commit
# manually copy: ~/.hermes/config.yaml, ~/.hermes/.env, skill files, scout_sop.md
```

Everything the agent needs must exist on disk after restore: `mcp_servers.kali_roe` (`http://127.0.0.1:5001/mcp`, `timeout: 300`), `terminal.timeout: 240`, the disabled WAN toolsets and `approvals.deny` patterns.

### 3. Validate the Python environment

```bash
cd ~/GraphHound
/usr/bin/python3.14 -m venv .venv        # only if the snapshot lacks .venv
source .venv/bin/activate
python -m pytest -q                      # expect: 124 passed
./reset-run.sh                           # no stale asset_graph.json
```

> `python3 -m venv` fails on this image because `/usr/bin/python3` reports an empty `sys.executable`; always use the explicit `/usr/bin/python3.14`.

### 4. Re-establish the host tunnels (WSL / Windows host)

```bash
ssh -N -a -x -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
  -R 127.0.0.1:8888:LLMProvider:Port kali@192.168.87.10
```

Snapshot restore does **not** restore tunnels: they terminate on the host. Without this, Hermes hangs on its first LLM call and it looks like a proxy timeout.

### 5. Start services in this order

```bash
# Tab A - Kali MCP backend (must bind loopback only)
kali-server-mcp --ip 127.0.0.1 --port 5000
# Tab B - RoE proxy
cd ~/GraphHound && source .venv/bin/activate && python -m agent.core.roe_proxy
# Tab C - Hermes
hermes
```

### 6. Per-call budget gate

`agent/core/budget.py` audits each command before forwarding:

* `timeout N > 240` → refused (`403 budget_violation`), because the proxy returns at 270s
  and the call can never produce a result;
* a referenced script whose `deadline = time.time() + N` plus HTTP probe timeouts exceeds
  180s → allowed, but the tool result carries a `⚠ BUDGET:` advisory.

Set `GRAPHOUND_ENFORCE_BUDGET=0` to downgrade refusals to warnings.

### 7. Graph visualisation (`agent/core/viz.py`)

The state graph doubles as a debugging surface: a single-page viewer renders any
`asset_graph.json` as an interactive diagram — pan, zoom, drag, filter, click through
relations.

**Usage**

| Command | Result |
|---|---|
| `python -m agent.core.viz --out graph.html` | static snapshot of the **log** (all engagements), self-contained HTML |
| `python -m agent.core.viz --source current --out graph.html` | static snapshot of the **active state** (`data/current_graph.json`) |
| `python -m agent.core.viz --serve 5002` | live view of the log on `127.0.0.1:5002`, re-reads every 3 s |
| `python -m agent.core.viz --source current --serve 5002` | live view of the active state only |
| `python -m agent.core.viz --graph <path>` | explicit file (overrides `--source`); label shows `custom` |

`--current` is an alias for `--source current`. The header pill reports which source is on
screen (`log`, `current`, `custom`) with the file path on hover, so a saved snapshot can
never be mistaken for live state.

In `--serve` mode the header also shows **`log` / `current` tabs**: switching a tab refetches
`graph.json?source=<kind>` without restarting the server, so you can flip between the active
challenge and the whole history while a run is in progress. The tabs are hidden in static
exports (the file is a snapshot of one source).

Live refreshes no longer disturb an inspection in progress:

* **`pause` / `resume`** freezes the view (`paused (view frozen)` in the status pill); polling
  continues to be skipped until you resume, and resuming fetches immediately.
* updates are **incremental**: nodes/edges are diffed, existing nodes keep their positions,
  the zoom/pan viewport is restored, and only *new* nodes are placed (next to a neighbour, or
  centre). The automatic layout runs on the first render and when you press **`re-layout`**.
* filtering a legend type or switching scope no longer re-lays out the graph; use
  `re-layout` when you want the tidy arrangement back.

```bash
# snapshot after a run, or per turn to keep an epoch trail
python -m agent.core.viz --out runs/epoch1/graph.html

# live during a run
python -m agent.core.viz --serve 5002
# on the host:
ssh -L 5002:127.0.0.1:5002 kali@192.168.87.10   # then open http://127.0.0.1:5002/
```

The server binds loopback only, exactly like the proxy: view it through the existing
tunnel instead of exposing a port on the range network. It serves `/` (the page),
`/graph.json` (a freshly built payload per request) and 404 for everything else.

**What is drawn**

| Element | Treatment |
|---|---|
| `Host` | cyan — `host: <ip>` |
| `Port` / `Service` | olive — `port: 22/tcp`, `service: ssh, OpenSSH 9.6` |
| `Endpoint` | purple — path plus status, e.g. `/admin  [403]` |
| `Finding` | red → amber by severity — `high: Exposed admin` |
| `Execution` | grey — duplicate-scan history |
| unscanned / unconfirmed | dashed border, dimmed fill |
| edges | labelled with the relation (`has_port`, `has_service`, `exposes`, `has_finding`, `redirects_to`), arrow-directed |

Layout is directed `breadthfirst`, so the chain reads top-down:
`host → port → service → endpoint → finding`.

**Interactions**

| Input | Effect |
|---|---|
| scroll / drag canvas / drag node | zoom, pan, reposition |
| click node | details panel: type, status, status code, product/version, CVE/CWE, evidence |
| double-click | fit the whole graph |
| filter box | hide nodes whose id/label does not match |
| legend rows (click) | toggle a whole node type; **`Execution` is hidden by default** (audit trail, not attack surface), choice persists in `localStorage` |
| `all` / `surface only` | show every type / restore the execution-free surface view |
| relationships card (bottom right) | edges grouped per relation, largest group first; groups above 8 rows collapse, above 60 rows load on demand; a row click selects and centres the neighbour, hover highlights it |
| `⇕` / `←` / Alt+← / Backspace | fold all groups / walk back through visited nodes (50-entry history) |

Selection survives live refreshes, collapsed groups are remembered per relation, and the
node counter reads `visible/total` whenever a type is filtered out. Navigating to a
hidden neighbour (via the relationships card or back-history) unhides its type first.
The status pill reports the mode: `static · <timestamp>` for an export,
`fetching…` → `live · <time>` while serving, `stale (graph not reachable)` if the graph
disappears.

**Implementation**

- `build_payload()` maps the `MultiDiGraph` to Cytoscape elements: colour by node type
  (findings overridden by severity), an `explored` flag derived from `ScanStatus`, and
  edge labels from `EdgeRelation`. The viewer therefore knows nothing about graph
  internals — the schema stays in one place.
- `render_html()` inlines `agent/core/viewer/vendor/cytoscape.min.js` (MIT, ~373 KB) and
  the payload, yielding a single file with no CDN or network dependency.
- `serve()` is a stdlib `ThreadingHTTPServer` handler; every request reloads
  `data/asset_graph.json` atomically, so the page tracks the proxy with no IPC or
  websockets.
- Dependencies: none added at runtime (stdlib server, vendored layout engine). Tests in
  `tests/test_viz.py` cover payload labels/colours/state, self-contained rendering, live
  mode, the CLI export, HTTP routes and the relationship/history behaviour markers.

**Notes and limits**

- A static file is a point-in-time snapshot — re-export per epoch (or use `--serve`).
- The viewer is read-only; mutations stay in `graph_cli` (`lookup`, `mark`,
  `record-action`).
- Graphs with thousands of nodes still render, but `breadthfirst` slows down; the filter
  box and per-relation folding are the practical mitigations.

### 8. Run telemetry (Stage 3 evidence)

```bash
# one JSON line per guarded call: ingest / duplicate / blocked
tail -f data/run_events.jsonl
python script/run_report.py                 # per-tool summary + timeline
python script/run_report.py --fail-on errors # gate a run on parser failures
```

Each record carries tool, parser, target, exit code, flag hits, new-node/edge
counts, the delta size, the command line and (for zero-yield calls) a bounded
excerpt, so a run can be compared epoch-over-epoch without re-reading raw
scanner output. `run_report.py` prints the parser mix, fallback share and the
top zero-yield commands — the three signals that decide whether to touch
`tools/parsers.py` or `scout_sop.md`.

### 9. Verify before scanning

```bash
cd ~/GraphHound && ./script/verify_lab.sh   # expect: failed: 0
```

Then run the stages in `scout_sop.md`: guard matrix → one real challenge → timeout/durability checks.

---

## Actual MCP / Tool Topology (verified in the lab, 2026-12-01)

```text
hermes --stdio--> ~/mcp-kali-server/client.py   (FastMCP: nmap_scan, nikto_scan, ...)
        --REST--> roe_proxy :5001  (RoE pre-flight, dedup, graph ingest, Top-K delta)
        ----------> kali-server-mcp :5000 (Flask: /health, /api/tools/<tool>, /api/command)
```

Kali MCP is **stdio, not HTTP**: `client.py` is the MCP server Hermes spawns, and it
takes the REST base URL as an argument. The Flask API on `:5000` exposes no MCP route
(`POST /mcp`, `GET /sse`, `/messages` all return 404), so the guardrail proxy sits on the
REST hop instead:

```yaml
mcp_servers:
  kali-mcp:
    command: "/home/kali/GraphHound/.venv/bin/python"
    args: ["/home/kali/mcp-kali-server/client.py", "--server", "http://127.0.0.1:5001", "--timeout", "285"]
    timeout: 300   # Hermes side: must exceed the proxy's 270s upstream wait
```

`roe_proxy.py` therefore does two jobs: an MCP-SSE / Streamable-HTTP endpoint on `/mcp`
(kept for other MCP-speaking tools) and a REST interceptor on every other path, which is
the one Hermes actually uses here. `hunxiang-http` (`http://192.168.87.20:8088/mcp/`) is
Hermes' challenge-management server and is not proxied.
