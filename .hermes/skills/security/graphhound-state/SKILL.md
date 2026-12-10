---
name: graphhound-state
description: Read and act on the GraphHound state graph (frontier, deltas, guards).
version: 0.1.1
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [CTF, GraphHound, State, Tooling, Orchestration]
    related_skills: [hunxiang-ctf-workflow, ctf-web-exploitation]
---

# GraphHound State Interface

How to read the reconnaissance state the proxy maintains, and how to act on it. This skill
owns the **tool contract**: which file is authoritative, what the appended diagnostics mean,
and which queries replace "poking at JSON".

It contains no target data and no exploitation steps; those belong to the run's state and
to the capability modules.

## When to Use

- Before choosing the next action: read the frontier instead of re-deriving from memory.
- When a tool result ends with a `[RoE-PROXY]` block, a `⚠ BUDGET` / `⚠ REPEAT` /
  `⚠ SURFACE` line, or a refusal (scope, duplicate, budget, timeout).
- When resuming after compaction, to re-anchor on the current state rather than a summary.
- When comparing a finished run against earlier epochs.

## Prerequisites

- The proxy is running and the harness commands are available (`graph_cli`, `run_report`).
- You know the **active state file** (`data/current_graph.json`). The log
  (`data/asset_graph.json`) is history: never plan from it.
- The proxy mode is fixed for the run (`challenge` = one published port per challenge,
  `engagement` = one box). Do not try to switch it mid-run.

## Lifecycle

1. **Read state** — snapshot for the frontier, lookup for one host, scopes for the list of
   engagements. These are cheap and bounded; prefer them over reading raw files.
2. **Pick one action** — prefer the highest-ranked unexplored node; skip anything the
   previous call already covered.
3. **Execute one bounded step** through the proxy, keeping per-call work well under the
   proxy ceiling and naming the target in the command (so the state engine can attribute it).
4. **Read the delta** — new/changed nodes, new edges, frontier, plus any advisory.
5. **Record** — after an artifact (flag/credential/finding) submit or report it immediately;
   the state engine already deduplicates the action.
6. **Repeat** until the frontier is empty or the budget is spent, then summarise from the
   state, not from memory.

## The appended block (what it means)

| Line | Meaning | Action |
|---|---|---|
| `[RoE-PROXY] tool=… parser=… exit=… status=…` | which parser classified the output | `parser=fallback` with a JSON-looking excerpt means the envelope was not understood — say so instead of guessing |
| `**Graph Δ** …` | what the call added/changed | if empty, the call taught nothing: change approach, don't re-run it |
| `- Frontier Top-K: …` | ranked unexplored nodes | next action comes from here |
| `⚠ BUDGET: …` | the command's own runtime budget is near/over the proxy ceiling | chunk it or shorten probes |
| `⚠ REPEAT: …` | the identical command already ran | vary arguments; a re-run cannot produce new state |
| `⚠ SURFACE: …` | the host already exposes ports; the one you targeted is not among them | re-check the advertised port instead of polling a stale one |
| `roe_violation` / `budget_violation` | refused pre-flight (scope or runtime budget) | read the remediation text and adjust; never retry verbatim |
| `duplicate_action` | refused by the dedupe gate | the error body carries the frontier — use it |
| `timeout` | the call crossed the proxy ceiling | the result is unknown and upstream may still be running; inspect state before retrying |
| JSON-RPC `-32001` / `-32002` / `-32003` | MCP-path refusal (scope / duplicate / transport) | same remediation as the REST markers; the error data carries the details |

## Probe strings are not evidence

- The state engine builds nodes from the TARGET NAMES a command mentions: naming
  hosts/ports/URLs inside a probe command can create graph nodes as if those services
  exist.
- A node is evidence only when it carries an observed status code, response size, or
  timing delta. Nodes born from probe text prove nothing about reachability.
- Before pivoting on a graph-derived route, cross-check it against a real measured
  response from the current run.

## State queries (use these, not raw JSON)

- frontier and totals: `snapshot`
- one host's known surface: `lookup --host <host>`
- every host at a glance: `hosts`
- engagements in the log: `scopes` (ids, node/flag counts)
- run telemetry and yield rate: `run_report`

Paths are relative to the project root (`~/GraphHound`).

## Budgets, Timeouts, Retries

- Treat the proxy ceiling as a hard wall: results that cross it are lost, and upstream work
  may continue. Keep script timeouts well below it.
- On a timeout: the result is unknown. Inspect state and the process list, then retry at
  most once with meaningfully different parameters.
- On a duplicate refusal: the frontier in the error is the intended next step.
- Never raise an inner timeout above an outer one.

## Failure Handling and Escalation

- State file missing or empty → ask the operator to start the proxy / reset the run; do not
  invent a graph.
- Log file readable but state file stale → stop and report; the projection should be written
  on every call.
- Repeated guard refusals for the same command → escalate instead of looping.
- Two engagements for one challenge (multi-port instance) → report it; merging is an
  operator decision (`scope use`).

## Anti-patterns

- Planning from the log, memory, or a compacted summary instead of the active state.
- Re-running an identical command after a duplicate or budget refusal.
- Polling a port the graph already knows is closed, or one it has never seen open.
- Reading whole state files into context when a snapshot/lookup answers the question.
- Writing target data (hosts, ports, paths, credentials, flags) into this skill or memory.

## Verification

- After a run: `run_report` shows ingest/duplicate/blocked/timeout/budget counts, yield rate,
  flags captured, and flag findings cross-checked against the graph.
- `scopes` shows one engagement per challenge (challenge mode) or one per box (engagement
  mode), with the expected node counts.
- Spot-check one delta: the nodes it announced exist in the graph and in the viewer.
