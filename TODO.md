## Phase 1: Workspace Initialization (`~/GraphHound`)
- [x] Initialize the repository layout under `~/GraphHound` with Python `.venv` and `pyproject.toml` / `requirements.txt` (`networkx`, `pydantic`, `httpx`, `fastapi`/`uvicorn` or `aiohttp`/`mcp` SDK, `pytest`):
  ```text
  ~/GraphHound/
  ├── agent/
  │   ├── __init__.py
  │   └── core/
  │       ├── __init__.py
  │       ├── config.py        # Subnet constants, paths, timeout thresholds, Top-K settings
  │       ├── safety.py        # Deterministic CIDR/target allowlist & command sanitizer
  │       ├── graph.py         # NetworkX state graph engine & Top-K delta generator
  │       └── roe_proxy.py     # MCP proxy (:5001 -> :5000) integrating safety + graph
  ├── tools/
  │   ├── __init__.py
  │   └── parsers.py           # Deterministic stdout -> structured entity parsers
  ├── data/
  │   └── asset_graph.json     # Runtime graph state (gitignored; wiped per run)
  ├── tests/                   # Unit tests for safety, parsers, graph deltas, and proxy
  └── scout_sop.md             # Agent reconnaissance SOP & tool usage heuristics
  ```
- [x] Add `.gitignore` excluding `.venv/`, `__pycache__/`, `data/asset_graph.json`, and runtime logs.

## Phase 2: Deterministic Scope & Command Guardrails (`agent/core/safety.py`)
- [x] Implement IP/CIDR/URL extraction and validation across tool arguments and raw shell strings:
  - **Allow:** `172.16.0.0/12` (challenge container bridges) and the active Target Range VM IP (`192.168.87.20`).
  - **Block:** `127.0.0.0/8`, `localhost`, `0.0.0.0`, `::1`, management subnets (`192.168.87.0/24` host/self IPs`), internal ports `:5000` / `:8888`, and any public/WAN IP.
- [x] Detect `http://localhost:<port>` or `127.0.0.1:<port>` target mistakes and return an explicit, actionable RoE rejection message instructing the agent to use the Target VM range IP or `172.16.x.x` container address.
- [x] Enforce command hygiene: reject destructive system binaries (`iptables`, `nmcli`, `ip route`, `shutdown`, `reboot`, `rm -rf`) and unbounded flood flags (`nmap -T5`, `--min-rate` above safe lab thresholds).

## Phase 3: NetworkX State Graph Engine (`agent/core/graph.py`)
- [x] Define typed graph schema using `networkx.MultiDiGraph` (or `DiGraph`):
  - **Node types:** `Host` (IP/hostname, status), `Port` (`host:proto:port`, state), `Service` (product, version, banner), `Endpoint` (URL path, HTTP status, content-type, parameters), `Finding` (vulnerability class, evidence, confidence, CVE/CWE), and `Execution` (command hash, timestamp, exit status—to prevent duplicate scans).
  - **Edge types:** `HAS_PORT`, `RUNS_SERVICE`, `EXPOSES_ENDPOINT`, `HAS_FINDING`, `REDIRECTS_TO`.
- [x] Implement atomic persistence (`load()` / `save()`) to `data/asset_graph.json` using write-to-temp + `os.replace()` so concurrent MCP calls cannot corrupt the JSON file.
- [x] Implement `ingest_observation()` and `compute_top_k_delta(k=10)`:
  - Diff pre-call vs. post-call graph state (newly discovered nodes, changed attributes, newly unlocked endpoints/services).
  - Rank frontier nodes (e.g., untested CGI/dynamic endpoints, versioned services with known CVEs, non-404 status codes, unauthenticated forms/params) and emit a compact Markdown/JSON **Top-$K$ Graph Delta** summary.
  - Flag redundant commands when a tool call produces zero graph delta on an already-scanned `(target, tool, args)` tuple.

## Phase 4: Tool Output Parsers (`tools/parsers.py`)
- [x] Build modular, fault-tolerant parsers mapping `(tool_name, command, stdout, stderr, exit_code)` to normalized graph entities:
  - `nmap` (XML `-oX -` or standard grepable/text port/service tables).
  - `curl` / `httpx` / `whatweb` (status codes, response headers, server banners, redirects, CGI/form paths).
  - `ffuf` / `gobuster` / `dirb` (discovered paths, status codes, content lengths, word/line filters).
  - `nikto` / `nuclei` / generic exploit/CGI probes (findings, status, key response snippets, and `FLAG{...}` pattern detection).
- [x] Implement a safe fallback summarizer when no specialized parser matches or when a command errors out: strip ANSI escape codes, deduplicate repetitive progress bars, and retain head/tail diagnostic lines (`<= 1,500` chars) alongside the graph delta.

## Phase 5: MCP RoE & Graph Proxy (`agent/core/roe_proxy.py`)
- [x] Inspect `kali-server-mcp` (`127.0.0.1:5000`) wire protocol (`Streamable HTTP` vs. `SSE`) so `roe_proxy.py` (`127.0.0.1:5001`) exposes an identical MCP interface to Hermes.
- [x] Wire the `tools/call` interception pipeline:
  1. **Pre-flight check:** Validate tool name and arguments through `safety.py`. If out-of-scope, return a structured MCP tool error response immediately without forwarding to `:5000`.
  2. **Upstream execution:** Forward approved calls to `http://127.0.0.1:5000` with a `270s` timeout.
  3. **Post-processing & Graph Ingestion:** Pass raw tool output through `tools/parsers.py`, update `graph.py` (`data/asset_graph.json`), and format the MCP response with:
     - Execution status & exit code
     - Any high-priority alert (e.g., `FLAG{...}` match or critical error)
     - **Top-$K$ Graph Delta** (new discoveries + top unexplored frontier nodes)
     - Compact diagnostic excerpt (if needed for exploit debugging).

## Phase 6: HunXiang Target Alignment, SOP & End-to-End Verification
- [ ] Align HunXiang target advertisement on `hunxiang-lab` (either set `--public-accessible-host` to the Target VM's range IP with allowed published ports or standardize on routed `172.16.0.0/12` container bridge IPs) so `start_challenge` never hands `localhost` URLs to Hermes.
- [x] Write `scout_sop.md` instructing Hermes how to interpret Top-$K$ Graph Deltas, select bounded scanner flags (e.g., `nmap -sV -Pn -T4 --top-ports 1000`, `ffuf -s`), avoid rescanning zero-delta targets, and verify `FLAG{...}` artifacts.
- [x] Update the run-reset flow (`~/GraphHound/reset-run.sh`) to clear `~/GraphHound/data/asset_graph.json` before each clean evaluation run; Hermes state is reset by restoring the clean VM snapshot instead of an in-guest wipe script.
- [ ] Run unit tests (`pytest`) and execute a full end-to-end smoke test against a live HunXiang challenge (`cve-2014-6271-web`), confirming `hermes mcp list` succeeds via `:5001`, `localhost` probes are blocked, `asset_graph.json` populates accurately, and token usage per turn stays bounded.
