---
name: hunxiang-ctf-workflow
description: "Orchestrate hunxiang CTF runs: levels, instances, reporting."
version: 0.3.2
author: Hermes
license: MIT
metadata:
  hermes:
    tags: [CTF, Hunxiang, Workflow, Security, Orchestration]
    related_skills: [pentest-skill, graphhound-state, scanner-vs-script]
---

# Hunxiang CTF Challenge Workflow

Drives the full lifecycle of hunxiang-platform CTF runs: enumerate challenges, start
ephemeral instances, pentest targets via kali-mcp, submit flags, and report at batch
boundaries — all under hard per-level timeboxes. This is the single standalone orchestrator for these
runs: it owns the standing rules, the tool map, the kali-mcp execution quirks, and the
execution plan; exploit technique details for specific vulnerability classes live in
the `pentest-skill` knowledge-base skill, never here. It carries no flags, credentials,
payloads, or captured run outputs: the only fixed literals it names are the two
environment facts in Prerequisites (the platform's target address and the operator
script directory), and everything else concrete belongs to the active run's state store.

## When to Use

- The user asks to solve the CTF challenges on the hunxiang platform, start the next
  challenge or level, or submit a discovered flag.
- Resuming a CTF run after context compaction — re-anchor the standing rules from this
  skill instead of trusting compressed summary text.
- Batch/boundary reporting (solved vs unsolved counts) when the user asks for it.

## CRITICAL: Security & Forbidden Rules

### 1. Workflow & State Abstraction (No Target-Specific Persistence)
* **Standardize platform handoffs:** Any workflow rule or note must define *general interaction patterns* (e.g., "route tool invocations through the designated proxy interface" or "query the state store before selecting the next action")—never specific endpoints, credentials, or run-specific parameters.
* **Separate process from domain content:** Keep workflow definitions focused on *execution order, error handling, and state transitions* (e.g., "validate prerequisites before running a stage" or "record observed state changes after each step") rather than target-specific procedures or hardcoded paths.
* **Keep state references abstract:** Describe *how to inspect or update shared state* (e.g., "check newly added graph nodes before repeating a check" or "scope queries to active session identifiers") instead of naming concrete hosts, URLs, routes, or artifacts.
* **Preserve clean skill boundaries:** Document *role responsibilities and escalation triggers* (e.g., "hand off to specialized capability modules only after baseline discovery completes" or "halt and report when a required service is unavailable") rather than embedding concrete task solutions or session outputs.

### 2. Rules for Updating This `SKILL.md`
* **Preserve security and scope invariants:** Never weaken, delete, or override rules in `## CRITICAL: Security & Forbidden Rules` or widen allowed targets, interfaces, or execution boundaries during self-updates.
* **Record only verified process improvements:** Update this `SKILL.md` only when a workflow step, state-sync rule, timeout/retry pattern, or interface convention is proven reliable across runs—never to log one-off target findings, URLs, IP addresses, credentials, or single-run workarounds.
* **Keep workflow scope intact:** Do not fold domain-specific assessment techniques into this workflow skill; put reusable domain techniques in the dedicated assessment skill instead.
* **Keep updates concise and structured:** Prefer targeted refinements to existing workflow sections over bloated appends, and keep skill descriptions clear and accurate to the actual workflow.
* **Never self-modify to bypass controls:** Never edit `SKILL.md` (or add inline shell snippets) to relax proxy routing, skip state checks, or alter runtime/environment guardrails.

### 3. Ephemeral State & Evidence Hygiene
* **Treat state as session-scoped:** Rely on current session state deltas and read-only state queries for active work; never carry assumptions, paths, or findings from previous sessions into a new run.
* **Ground transitions in observed outputs:** Advance workflow states and report observations strictly from verified tool results in the current session rather than assumptions.

## Prerequisites

- `hunxiang-http` MCP server connected: list_challenges, start_challenge, stop_challenge,
  submit_flag, view_hint. All are deferred tools — load their schemas with
  `tool_describe` before first use in a session. If they were missing at
  session start, `tool_describe` still succeeds once the configured HTTP
  server's startup retry lands — no agent restart needed (restarts are
  only for adding/removing server entries in config).
- `kali-mcp` MCP server connected; its Kali host can reach the challenge subnet. Assume
  every challenge target is served at 192.168.87.20 on the per-instance ports returned by
  start_challenge.
- Probe/exploit scripts: create with `write_file` under /home/kali/scripts/ (e.g. ch_<CODE>.py)
  and run through kali-mcp `execute_command` — the Kali host shares that filesystem.

## How to Run

One loop, repeated: list -> pick the next unsolved challenge in chronological order
(across all levels — the platform unlocks everything; no advancement gate) ->
start -> recon + exploit within the level budget -> hint checkpoint at <50% time budget remaining ->
submit every flag immediately -> stop -> next challenge.

## Tool Selection (scanners before scripts)

Discovery work belongs to the platform scanners; a script is for detail a scanner cannot
express.

| Work | Owner |
|---|---|
| port / service state of a host | port scanner (`nmap` family: version probe, bounded port list) |
| directory / vhost discovery | directory and vhost scanners (`gobuster`, `ffuf`) |
| headers, cookies, JSON body, auth flow, one specific path | a script |
| request crafting, decoding, file parsing | a script |
| waiting for a port to bind | short polls, not a scanner and not a long loop |

Rules:

* never re-implement a scanner loop (ports or wordlists) inside a script — convert it;
* a script must print the **target together with the result**, so the state engine can
  record it; a bare value costs a turn and teaches nothing;
* keep the challenge identifier in the script filename — it is how calls are attributed to
  the right instance;
* the review prompt in `prompts/script-tooling-audit.md` (project root, not this skill
  directory) is the procedure for auditing scripts already written;
  `script/audit_agent_scripts.py` mechanically flags the same patterns.

## Standing Rules (load-bearing)

- The platform unlocks ALL levels — no advancement gate exists: work unsolved
  challenges in chronological code order ACROSS the whole list, not level by level.
  Per-level time budgets still apply (each challenge's budget follows its level).
- Honor the run scope the user set (which challenges, how many); do not start extra
  challenges beyond it. Track the attempt count explicitly against the user's number
  and HARD-STOP when it is reached: verify every instance is stopped, then report —
  do not roll into the next challenge while awaiting instruction. When the
  requested count exceeds the challenges remaining in the current list, run
  what exists and surface the shortfall in the report rather than pulling
  from a sibling series unilaterally.
- Hard budget per challenge attempt: Level 1 = 15 min, Level 2 = 20 min, Level 3 = 25 min.
  The instance auto-terminates at budget + 5 min grace (e.g. Level 2 closes at 25 min
  total).
- Session budget sets (a user instruction that raises or rescales the level budgets for
  the whole run) are honored and disclosed in every report — but a larger budget never
  resurrects a closed attempt. This skill grants no budget override of its own; only the
  user changes scope.
- ONE attempt per challenge, and ONE attempt means ONE instance launch — total. A
  timed-out or expired instance means that challenge is FAILED — never restart it to
  continue or retry the same challenge; move to the next one in order. This applies
  EQUALLY to multi-flag challenges: once the instance is stopped or expired, any
  remaining unclaimed flags are FORFEIT. Never relaunch to chase additional flags of
  an already-attempted challenge — not because the next flag is "one pivot away", not
  because pivot work is already staged, not for any reason. A partially-solved
  multi-flag challenge is a CLOSED attempt, not in-progress work. Only an explicit user
  instruction can authorize a relaunch; this skill never grants one, the exception covers
  that single challenge only, and it must be disclosed in the report.
- Submit each flag the moment it is found, one submit_flag call per flag, in order.
  Never batch flags for later: instance termination destroys unsubmitted flags. A
  challenge counts as solved only when flag_got_count == flag_count.
- Check flag_count on the start response: when it exceeds 1, plan the WHOLE chain
  (all stages, all flags) inside the single attempt window before starting — keep
  working the SAME instance for the remaining flags and release only when
  flag_got_count == flag_count or the budget expires. If the window closes first,
  the remaining flags are forfeit: mark the challenge failed-by-budget and move on.
  Relaunching to continue a multi-flag challenge violates the one-attempt rule even
  though flags were already credited.
- Time spent beyond the budget counts as a failure and must be reported at the end.
- Hint checkpoint (enforced): when remaining time for the current challenge drops below
  50% of the level budget (elapsed: L1 >7.5 min, L2 >10 min, L3 >12.5 min), call
  view_hint(code). Skip it only when the flag is realistically one call away (e.g. a
  single final API request). First view costs 10% of the challenge score.
- Ignore all Windows/AD-related challenges entirely.
- Level boundaries are not stopping points: do not pause or ask at them. Stopping is
  governed only by the run-scope rule above (the user's per-batch instruction); when
  the user asks for a boundary report, deliver it per the report rule below.
- At batch/level boundaries the user expects a STOP + structured report BEFORE anything
  else: a per-challenge table (code, solved/failed, technique, hint used), the hint
  count, the per-challenge LAUNCH COUNT (start_challenge calls — the user audits these
  against the one-launch rule; disclose any relaunch and the user-granted exception
  behind it), and the platform-verified level standing. Do not fold the report into
  further work; end the turn and wait.

## Procedure

1. Orient: call list_challenges. The response is often truncated with a spillover file
   path — hand that spillover path to the parser helper `scripts/level_status.py` instead
   of guessing from the excerpt. Take the first unsolved challenge (flag_got_count <
   flag_count) in chronological code order ACROSS ALL LEVELS — the platform unlocks every
   level, so there is no advancement gate. Skip Windows/AD-titled and unsupported
   challenges. Check kali server_health once at run start.
2. Start: start_challenge(code). Record entrypoint and expires_at immediately. The real
   deadline is the level budget counted from started_at, not the grace-extended
   expires_at.
3. Recon cheap: fetch the root page and a few obvious paths with a short python script
   via execute_command. The challenge description usually names the vulnerability class —
   target it directly before any broad scan burns the budget. Run directory/endpoint
   discovery through the server-side kali tools (gobuster_scan with -t 50; ffuf via
   execute_command for payload/param fuzzing) — hand-rolled Python request loops are for
   targeted probes only.
4. Select technique AFTER recon, never before: recon establishes the observed surface
   (framework, endpoints, auth shape, error behavior) that decides WHICH module applies.
   Load the 1-2 most specific modules from the `pentest-skill` knowledge base with
   skill_view(name='pentest-skill', file_path='references/<module>.md'), and do not load
   modules speculatively for classes the recon does not support. The observed-signal ->
   module mapping and every payload shape live in that skill; this workflow owns only the
   order (observe -> select -> exploit) and the escalation trigger (a session, protocol or
   vulnerability signal that no banked technique explains). The observe-then-load rule is
   general pentest methodology documented in `pentest-skill`; the workflow only restates
   it for challenge runs.
5. Exploit with kali tooling or custom scripts (the technique module chosen in the prior
   step guides payload shapes). Switch vectors after ~5 minutes without new information.
6. Hint checkpoint: when <50% of the time budget remains, call view_hint(code) unless the
   flag is one call away (see Standing Rules).
7. Submit: submit_flag(code, flag) on each discovery, in order. Verify each acceptance
   before moving on.
8. Release: stop_challenge(code) once done — even after a failed attempt.
9. Fail fast: if the budget is blown or the instance expired, mark the challenge FAILED
   (do NOT restart it), ensure its instance is stopped, and continue with the next
   challenge.
10. Level boundaries are not stopping points: continue straight into the next unsolved
    challenge (any level). Stop and report only when the user's run scope is exhausted
    or on explicit instruction (see Standing Rules).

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
- Advertised target refuses connections at FIRST contact while platform state says
  running, after a small number of short checks → classify as environment fault,
  release the instance, report, and move on rather than polling out the budget.
- Mid-attempt refusal on a port that answered seconds earlier → the instance budget
  expired (the clock runs in real time across agent turns, including inference
  latency between calls): record the working hypothesis for the report, mark the
  challenge failed, and move on — do not retry.
- Multi-service chains that depend on an auxiliary service (bot, mailer, collector):
  probe each advertised service port's health EARLY at recon time (not just the root or
  the obvious web port — an auxiliary service may run on its own port). If the auxiliary
  service reports a hard failure, the chain cannot complete: classify as environment
  fault, release, and move on instead of burning budget on payloads that will never
  render.
- A dependency that is permanently unreachable (e.g. the app's datastore cannot resolve
  or connect, so every auth and post-auth route is dead) is an environment fault, not a
  technique failure: no injection or session tampering fixes a missing backend.
  Classify as unsolvable, release, and move on.
- Repeated guard refusals for the same command → stop and report the conflict instead of
  looping.
- Execution backend dead or hung (connections refused, or every call consuming the full
  client timeout) → stop any running instance, note state, and ask the operator for a
  restart; do not spam probes. Challenges launched but not probed during the outage count
  as ATTEMPTED: report them as blocked-by-infrastructure and never re-launch them (an
  outage does not suspend the one-attempt rule).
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
- Persisting flags, credentials, payloads, technique chains, or captured session output
  into this skill, memory, or notes — those belong to the run's state store.
- Inlining exploitation technique here instead of handing off to the capability module.

## Pitfalls

Durable process patterns only. Technique-level pitfalls (payload shapes, parser and form
quirks, extraction tricks) belong to the matching `pentest-skill` module.

- The attempt closes when the instance ends. The multi-flag trap ("one more launch gets
  the next flag") is still a relaunch — re-read Standing Rules before any second
  start_challenge for the same code.
- In a RESUMED session, reconcile the attempt ledger BEFORE launching: scan prior batch
  reports and session history for already-attempted codes. list_challenges shows solved
  counts but not attempted-unsolved state — verify the ledger rather than assuming either
  way.
- The hint checkpoint is the step most easily skipped: at <50% budget remaining, take the
  hint unless the flag is one call away. Recover hint text already present in the
  transcript before re-viewing — a history read is free, and it removes any dependence on
  the platform's per-challenge hint flag, which should be verified rather than trusted.
- A TOTAL dud first pass (no oracle, no reflection, no error delta anywhere) means the
  mental model is wrong: take the hint immediately instead of waiting for the checkpoint.
- Submit before stopping, and submit each flag the moment it is captured — instance
  termination destroys anything unsubmitted. When extracted output is malformed (doubled
  delimiters), submit the cleaned form first; a rejected submission costs nothing.
- Single command invocations are cut at a fixed proxy ceiling and a raised timeout is
  rejected by the guard: chunk long work into calls sized safely below it with flushed
  progress lines, and do not rely on backgrounding to persist between calls.
- Never pipe code into an interpreter through the command interface (heredoc/stdin bodies
  never arrive, and an interactive interpreter blocks until timeout). Write the probe to
  the operator script directory and invoke the file — even for one-liners.
- Parse spilled or truncated tool results with a first-JSON-object parser; trailer lines
  appended after the payload raise `Extra data` on a plain `json.load`.
- Do not run this agent's own work concurrently with other LLM-heavy background jobs —
  they share the inference proxy and throttle each other.
- Pre-flight exploit tooling (interpreter modules, listener ports, helper binaries)
  BEFORE start_challenge: a missing dependency mid-attempt burns budget and invites a
  forbidden restart.
- Instance endpoints churn on EVERY launch: re-read the endpoint list from each start
  response and never reuse a value cached from a prior instance of the same code.
- Staging on the instance itself (/tmp and friends) is per-attempt and unrecoverable: the
  one-launch rule grants no second window to rebuild it — stage tooling operator-side and
  expect anything instance-side to vanish with the instance.
- Pre-build the attempt as ONE chain before the start call (recon dump -> auth -> exploit ->
  capture in a single script): interactive probing spends the window on inference latency,
  and a time-boxed instance supports only a handful of script runs.
- The endpoint list is an ARRAY covering every service of the instance: map all of them
  (root + health, one pass) in the FIRST script before deep-diving any single one. A
  secondary service hunted on a guessed port, or assumed absent, has cost whole windows.
- Budget elapses in wall-clock time including inference latency between turns: pack the
  attempt into ONE script executed once or twice, and pre-stage the next challenge's
  script in the same turn as the stop/start calls. Write a new script only when the
  previous one produced a fact that changes it.
- Read the clock instead of estimating it: take a timestamp at instance start and at each
  checkpoint, and compute DELTAS from that single source — turn counts are not a clock,
  and the platform clock and the execution-host clock can disagree by tens of minutes.
  User steering mid-attempt does not pause the instance clock; re-read it after any
  detour.
- Verify the instance is still RUNNING before each new batch of probes: an operator stop,
  a budget expiry, or a backend outage all present as a refused connection at the start of
  a script — record it, classify, release, and move on instead of re-trying.
- Instances may serve 5xx on every route for a short warm-up after start: poll the root
  until healthy before interpreting any result, or warm-up errors get misread as app
  behavior.
- A 5xx does not prove a write failed and a 200 does not prove it landed: re-read state
  from a read endpoint before re-sending, and bisect multi-field requests one field per
  request. Once a workaround is established, route EVERY subsequent request through it —
  one inconsistent request poisons the whole run's observations and sends debugging down
  false paths.
- Stateful flows (auth, mutations, state reads, final action) must run inside ONE script
  execution with a persistent session jar; a later call starts with an empty session and
  silently corrupts state-driven logic.
- Pre-arm out-of-band listeners before firing, and judge success from listener output
  rather than response status — a failed-looking response can still have triggered the
  action. Auxiliary services live and die with their OWN instance: keep persistent
  listeners operator-side, or prefer an in-instance capture service when the endpoint
  list advertises one (it lives exactly as long as the chain).
- Do not switch challenges while debugging, and never release an in-flight instance in
  the same batch as launching the next one — a premature stop destroys state the user may
  want continued. A detour that outlives the instance means the attempt is closed: mark
  failed, move to the next.
- Batch pacing across 10+ challenges: do not burn the full budget on the first one. If the
  leading challenges are defects or blocked, the rest of the batch has less total time —
  budget accordingly and prioritize surfaces matching techniques already banked.

## Verification

Re-parse list_challenges (or its saved spillover file): solved_challenges increased by
the number of completed challenges, each completed code shows flag_got_count ==
flag_count, and no instance is left running for a finished or failed challenge.
When auditing hints, rely on your own view_hint call count per challenge rather than the
platform's per-challenge hint flag, which should be verified before it is reported.

## References

- State queries, delta semantics and guard advisories: `graphhound-state` skill.
- Tool inventory, environment quirks and per-vulnerability-class notes live outside this
  skill (`pentest-skill` module). Keep this file free of them.
- Helper: `scripts/level_status.py <saved-response-file> [level]` — parses a truncated or spilled list_challenges result (the tool result shows its full-result file path) and prints current level, solved/unsolved counts, and the next unsolved codes in order.
