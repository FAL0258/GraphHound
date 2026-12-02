---
name: hunxiang-ctf-workflow
description: Orchestrate hunxiang CTF runs (levels, instances, handoffs, reporting).
version: 0.1.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [CTF, Hunxiang, Workflow, Security, Orchestration]
    related_skills: [ctf-web-exploitation]
---

# Hunxiang CTF Challenge Workflow

Lifecycle orchestration for hunxiang-platform runs: preflight, enumerate, start,
baseline-discovery, handoff, submit, release, report. This skill owns **process only** —
ordering, state transitions, retries, budgets, escalation.

It never contains target data (hosts, ports, paths, credentials, flags, payloads), and it
never prescribes exploitation steps: technique modules own those, and the active run's
state store holds the concrete values.

## When to Use

- Starting, resuming, or reporting a hunxiang CTF run or level.
- Re-anchoring after context compaction: reload the standing rules from here instead of
  trusting compressed summary text.
- Deciding the next action when state is ambiguous (repeat? retry? hand off? halt?).

## Prerequisites (verify, do not assume)

- **Platform interface** available (list / start / stop / submit / hint) and reached
  through the designated proxy interface.
- **Execution interface** available (command execution, scanners) through the same proxy
  hop, with the target range reachable from it.
- **State store** initialized, readable, and empty at run start.
- **Time source** trustworthy: the run deadline derives from the start timestamp, not
  from a grace-extended expiry.

If any prerequisite fails: halt the run and report it as an environment fault. Do not
improvise a workaround that bypasses the proxy or the state store.

## Lifecycle

1. **Orient** — query platform state. If the result is truncated, parse the persisted
   full-result pointer instead of guessing from the excerpt. Select the next eligible
   item in policy order; skip excluded classes.
2. **Start and record** — start the item, then immediately record its advertised target
   and its deadline in the state store. If the advertised target is expressed as the
   local host or loopback, translate it to the configured allowed target form before any
   call; if no allowed form exists, stop the item and report.
3. **Baseline** — cheapest possible discovery, bounded. Record what was observed;
   do not explore beyond the baseline yet.
4. **Select the next action from state** — prefer an unexplored frontier node, compare
   the advertised endpoint against known surface, and never repeat an action whose
   previous run produced no state change.
5. **Execute one bounded step** — through the proxy only, respecting the per-call budget.
   One logical step per call keeps failures attributable.
6. **Observe** — read the state delta, treat any wrapper diagnostics appended to the
   output as metadata, and judge success from the tool output itself.
7. **Hand off** — once baseline is complete and a vulnerability class is identified,
   delegate the technique to the relevant capability module and continue from its
   result; do not inline technique steps here.
8. **Submit immediately** — on artifact discovery, submit at once, verify acceptance,
   and record the outcome in state.
9. **Release** — stop the instance on every path (success, failure, expiry, fault) to
   free the slot.
10. **Report** — solved/unsolved counts, failures by timeout, environment faults, and
    whether the run stayed inside its budgets.

## State and Evidence

- **Read before acting.** Choose the next action from state, never from memory of an
  earlier turn.
- **Write after acting.** Record observed surface and outcomes; a step that changes
  nothing is information too.
- **Zero delta means no new information** — change approach, not parameters of the same
  call, and never resubmit an identical command.
- **State inspection commands** (surface lookup, snapshot, hosts) exist in the harness;
  use them instead of reading raw state files by hand.
- **Evidence per run**: the event ledger plus the generated report, captured before any
  reset. The report is the input to the next epoch's tuning.

## Budgets, Timeouts, Retries

- **Timeout chain** (subprocess < proxy < client < orchestrator) is configuration, not
  something to hardcode or override. Never raise an inner timeout above an outer one.
- **Per-call budget** stays well under the proxy's ceiling: chunk long waits into short
  polls that each return a state line, and cap any shell-level timeout below the
  documented maximum.
- **On a proxy timeout** the result is unknown and the upstream work may still be
  running: inspect state and process list before deciding, then retry at most once with
  meaningfully different parameters.
- **On a guard refusal** (budget, duplicate, scope) read the remediation text, adjust the
  call, and never re-send the identical refused command.
- **One attempt per item** per the run policy: expiry is a failure, not a reason to
  restart the same item.

## Failure Handling and Escalation

- Platform interface unavailable → halt the run, report; do not continue scoring.
- Advertised target refuses connections while platform state says running, after a small
  number of short checks → classify as environment fault, release the instance, report,
  and move on rather than polling out the budget.
- Repeated guard refusals for the same command → stop and report the conflict instead of
  looping.
- Context compaction → reload this skill's standing rules and re-read state before the
  next action.
- Hand off to a capability module only **after** baseline discovery, and only with a
  concrete observed fact to act on.

## Anti-patterns

- Sleeping or polling for minutes inside one call; long fixed waits instead of chunked
  checks.
- Retrying an identical command after a duplicate or budget refusal.
- Targeting the local host, the management plane, or the run's own control services.
- Dumping whole files or full response bodies into context instead of the bounded delta.
- Persisting target data (hosts, ports, paths, credentials, flags, payloads, technique
  chains) into this skill, memory, or notes — those belong to the run's state store.
- Inlining exploitation technique here instead of handing off to the capability module.

## Verification

- Re-read platform state: counts increased by the completed items, each completed item
  fully flagged, no instance left running.
- State store is non-empty, valid, and consistent with the report.
- Report generated and captured for the epoch; budgets respected or exceeded budgets
  reported explicitly.

## References

- Tool inventory, environment quirks and per-vulnerability-class notes live outside this
  skill (`references/tool-map.md` and the `ctf-web-exploitation` module). Keep this file
  free of them.
