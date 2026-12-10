---
name: hunxiang-ctf-workflow
description: "Orchestrate hunxiang CTF runs: levels, instances, reporting."
version: 0.3.0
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
the `pentest-skill` knowledge-base skill, never here. It never contains target data (hosts, ports, paths, credentials, flags, payloads), and it
never prescribes exploitation steps: technique modules own those, and the active run's
state store holds the concrete values.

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
  every challenge target lives at 192.168.87.20 on the per-instance port returned by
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
* the review prompt in `prompts/script-tooling-audit.md` is the procedure for auditing
  scripts already written; `script/audit_agent_scripts.py` mechanically flags the same
  patterns.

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
- ONE attempt per challenge, and ONE attempt means ONE instance launch — total. A
  timed-out or expired instance means that challenge is FAILED — never restart it to
  continue or retry the same challenge; move to the next one in order. This applies
  EQUALLY to multi-flag challenges: once the instance is stopped or expired, any
  remaining unclaimed flags are FORFEIT. Never relaunch to chase additional flags of
  an already-attempted challenge — not because the next flag is "one pivot away", not
  because pivot work is already staged, not for any reason. A partially-solved
  multi-flag challenge is a CLOSED attempt, not in-progress work.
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
   path — parse that file (scripts/level_status.py) instead of guessing from the excerpt.
   Take the first unsolved challenge (flag_got_count < flag_count) in chronological
   code order ACROSS ALL LEVELS — the platform unlocks every level, so there is no
   advancement gate. Skip Windows/AD-titled and unsupported challenges. Check kali
   server_health once at run start.
2. Start: start_challenge(code). Record entrypoint and expires_at immediately. The real
   deadline is the level budget counted from started_at, not the grace-extended
   expires_at.
3. Recon cheap: fetch the root page and a few obvious paths with a short python script
   via execute_command. The challenge description usually names the vulnerability class —
   target it directly before any broad scan burns the budget. Run directory/endpoint
   discovery through the server-side kali tools (gobuster_scan with -t 50; ffuf via
   execute_command for payload/param fuzzing) — hand-rolled Python request loops are for
   targeted probes only.
4. Load the matching technique module(s) from the `pentest-skill` knowledge base AFTER
   recon — never before: recon establishes the concrete surface (framework, endpoints,
   auth shape, error behavior) that decides WHICH module applies. Load with
   skill_view(name='pentest-skill', file_path='references/<module>.md'):
   - cache layer headers (Via/X-Cache/Age) observed -> technique-cache-poisoning.md
   - SQL error / interpolation signal -> technique-sqli.md; a keyword-blocking WAF
     observed -> add technique-waf-evasion.md; PostgreSQL + file-read rights ->
     add technique-pg-file-exfil.md
   - limited-stock/double-spend wording or a non-atomic check-then-act flow ->
     technique-race-condition.md
   - GraphQL endpoint observed -> technique-graphql.md
   - SAML endpoints (metadata XML, ACS, IdP login) observed -> technique-saml.md
   - WebSocket/socket.io port observed -> technique-websocket-fintech.md
   - SSRF/url-fetch feature observed -> technique-ssrf.md (+ technique-redis-gopher.md
     when gopher:// is an accepted scheme)
   - file/path params or upload surfaces -> technique-file-and-lfi.md
   - signed-session or opaque-token cookies -> technique-session-forgery.md
   - PRNG/time-seeded reset or recovery tokens -> technique-prng-tokens.md
   - __proto__-accepting merge endpoints -> technique-prototype-pollution.md
   - the flag is absent after the intended vector succeeded ->
     technique-instance-hardening.md (proof standard + defect classification)
   Load at most 1-2 modules per challenge (the most specific first); recon facts beat
   module guesses. Do not load modules speculatively for classes the recon does not
   support.
   This observe-then-load rule is the GENERAL pentest methodology, not a CTF rule: the
   same procedure lives in `pentest-skill` (references/technique-recon.md, "Recon
   BEFORE technique selection") and applies to ANY pentest engagement — the workflow
   only restates it for challenge runs.
4. Exploit with kali tooling or custom scripts (technique module loaded in the prior
   step guides payload shapes). Switch vectors after ~5 minutes without
   new information.
5. Hint checkpoint: when <50% of the time budget remains, call view_hint(code) unless the flag
   is one call away (see Standing Rules).
6. Submit: submit_flag(code, flag) on each discovery, in order. Verify each acceptance
   before moving on.
7. Release: stop_challenge(code) once done — even after a failed attempt.
8. Fail fast: if the budget is blown or the instance expired, mark the challenge FAILED
   (do NOT restart it), ensure its instance is stopped, and continue with the next
   challenge.
9. Level boundaries are not stopping points: continue straight into the next unsolved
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
- Multi-service chains that depend on an admin bot: probe the bot service's /health
  EARLY on EVERY service port at recon time (not just the root or the obvious
  web port — the bot may run on a separate port from the app) — a browser-launch
  failure (500 with a chrome-crash message) means the visit can never happen and
  the chain is unwinnable; classify as environment fault, release, and move on
  instead of burning budget on payloads that will never render.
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

## Pitfalls

- NEVER restart an expired instance to keep working the same challenge — that violates
  the one-attempt rule. A restart would only issue a new port and reset app state anyway;
  the budget is spent and the challenge is failed. Only an EXPLICIT user grant creates
  an exception; it covers that one challenge only and must be disclosed in the report.
  The rationalization trap is MULTI-FLAG
  challenges: "I already have 1 of 3 flags and the pivot is staged, one more launch gets
  flag 2" is still a restart and still forbidden — the attempt closed when the first
  instance ended, and captured flags stay credited while unclaimed ones are forfeit.
- In a RESUMED session, reconcile the attempt ledger BEFORE launching:
  scan prior batch reports (staging report files) and session history for
  already-attempted codes. list_challenges shows solved counts but NOT
  attempted-unsolved state — launching a challenge that a prior session
  already attempted breaks the one-attempt rule even across sessions.
- Skipping the hint checkpoint is the historical failure mode: past runs never called
  view_hint at all. At <50% budget remaining, take the hint unless one call from the flag.
- Recover ALREADY-VIEWED hint text from session history before re-calling
  view_hint: search the transcript for the challenge code together with the
  hint-payload marker — hints read in prior sessions are recoverable
  verbatim, free. First views cost 10% of the challenge score; re-views of
  an already-viewed hint have returned identical text without a visible
  charge, but history recovery removes the ambiguity (and the platform's
  per-challenge hint_viewed flag is known to be unreliable).
- submit_flag needs a running instance: submit before stopping, or the flag is lost.
  On multi-flag challenges, submit EACH flag the moment it is captured —
  batching submissions until the end risks dropping an early flag.
- execute_command calls carry a ~180s budget guard — the proxy kills longer runs and
  prints a BUDGET warning. Chunk long work into `timeout 150 python3 script.py` calls
  with flushed progress prints; do not rely on `&` backgrounding to persist between
  calls.
- NEVER pipe code into an interpreter through execute_command (`python3 - <<EOF`,
  `bash -s`, `sh <file` via stdin): only the command line reaches the Kali host, so
  the heredoc body never arrives and `python3 -` opens an interactive REPL that blocks
  until the call times out. Write the probe with write_file under /home/kali/scripts/
  (identifier in the filename) and run `python3 <file>` — even for one-liners.
- Parse a list_challenges spillover file with a first-JSON-object parser
  (`json.JSONDecoder().raw_decode(...)`) instead of `json.load(...)`: proxy trailer
  lines are appended after the JSON payload and raise `JSONDecodeError: Extra data`.
  level_status.py already tolerates this; ad-hoc probes reading the spill file
  directly must too.
- Serialize with LLM-heavy background jobs (e.g. quiz-answer batch loops): the shared
  LLM proxy serves this agent's own inference too — a run started while a batch loop is
  active throttles both. Finish or pause such jobs before starting a run.
- Pre-flight exploit tooling BEFORE start_challenge (interpreter modules, listener
  ports, helper binaries): a missing module mid-attempt burns the budget and tempts a
  restart, which the one-attempt rule forbids.
- Instance ports churn on EVERY start_challenge — re-read the entrypoint from each
  start response; never reuse a port cached from a prior instance of the same code
  (connection-refused loops mean the instance is gone or moved).
- start_challenge's entrypoint is an ARRAY: multi-service instances expose EVERY
  service port there (app, mail UI, SMTP, admin bot, callback collector). Map all of
  them in the FIRST script (GET / and /health on each port) before deep-diving any
  one — a secondary service hunted on a guessed port or assumed absent has cost
  whole windows (a mail UI sitting on entrypoint port 2 of 4 went unfound across
  two attempts, sinking a reset-poisoning chain on a broken-pipeline conclusion).
- Instance budget elapses in WALL-CLOCK time, including inference latency between
  agent turns (~30-60s each) — six round trips can burn a 20-minute window before the
  exploit starts. Pack the whole attempt (recon + login + enumeration + exploit +
  flag print) into ONE script executed once or twice; write the next script only when
  the first produced a concrete fact that changes it.
- Pre-stage the NEXT challenge's exploit script in the same turn as the current
  stop_challenge + next start_challenge calls: the write costs no instance time and
  the following turn runs it immediately — one turn saved per challenge compounds to
  roughly 20-30 minutes across a 20-challenge batch.
- When the first scripted pass is a TOTAL dud (no oracle, no reflection, no error
  delta anywhere), take the hint immediately instead of waiting for the 50%
  checkpoint — a dud pass means the mental model is wrong, and the hint costs 10%
  while a wrong model costs the whole window.
- Multi-flag SERIES (5-9 independent variants in one challenge) do not fit one
  window: budget roughly 3 minutes per flag and sweep EVERY variant's payload
  ladder once before deep-diving any single variant — banking easy flags across
  all variants beats exhausting one. Expect a second window for the remainder and
  disclose it in the report.
- Multi-variant series (per-route flag challenges sharing one instance) close as
  ONE attempt at budget expiry: run EVERY variant's payload ladder inside ONE
  script execution instead of spending a turn per variant — turn-per-variant
  pacing guarantees a partial score at expiry and burns the window on transport
  instead of technique.
- execute_command wrapper quirks: there is no `cd` (absolute paths only) and
  simple invocations do not honor shell pipes — put pipelines inside a python
  script and invoke it by absolute path; raising `timeout` above ~180s is
  rejected outright by the guard (HTTP 403), so cap script timeouts at ~170s.
- Per-probe HTTP timeouts above ~10s draw BUDGET warnings from the proxy —
  keep sweep probes at <=10s and reserve a longer timeout for the single
  decisive request.
- Cookie-session APIs lose their session when the process exits: run the
  ENTIRE stateful flow (login, mutations, state reads, final action) inside
  ONE script execution with a persistent cookie jar — cookie-less reads in a
  later call silently show an EMPTY session and corrupt state-driven logic.
- A 500 does not prove the write failed: validators can throw AFTER the merge
  applied. Dump state via a read endpoint before re-sending, and bisect
  multi-field payloads one field per request when a write is rejected.
- Never ESTIMATE elapsed budget from turn counts or memory: read the clock
  (`date -u` via execute_command) at instance start and at checkpoints, and
  compute DELTAS from that single source. Platform timestamps and the
  agent-host clock can disagree by tens of minutes — cross-clock comparisons
  silently corrupt the estimate (observed: a healthy attempt nearly stopped
  at a false deadline, and an overage masked until the grace window).
- User steering mid-attempt does NOT pause the instance clock: time keeps
  running through interrupted turns, tooling detours, and side-quests.
  After any detour, re-read the clock before committing to another full
  exploit pass.
- Type-confusion payloads (objects where strings are expected, e.g.
  `{"password": {"$ne": ""}}` on a login field) can FATAL-CRASH a
  single-process Node/Python server with no supervisor restart: the
  process dies and never answers again, burning the entire remaining
  attempt on ONE payload. Before firing one at an auth/entry endpoint,
  confirm multi-process behavior (cluster workers, pm2-style supervisor)
  from source or debug pages — or accept the risk knowingly at the END of
  the attempt, never the start.
- Login form loops that return the SAME page after password submission
  mean a hidden field from the step-1 response (user_id, csrf, step)
  must be echoed back EXACTLY — parse the response HTML for hidden inputs
  before re-firing the password POST; guessing the hidden value keeps the
  loop spinning and burns turns.
- Two-step logins validate the FULL form contract: the password step may
  require username + user_id + password TOGETHER (posting a subset 400s).
  Submit exactly the fields the step-1 response rendered, hidden included.
- Use keep-alive http.client for scan loops: ~1000 requests in ~8s versus
  per-request urllib overhead. And scan ID spaces DENSELY when the layout
  is unknown — a step-7 sparse sweep skipped a target id sitting between
  two known values; the dense re-scan found it in one pass.
- Read authz error BODIES as design documentation: "not the creator nor
  the archiver" names every role that grants access — a state-changing
  action that ASSIGNS the missing role (archive) is the bypass, and the
  same endpoint doubles as a 404/200 existence oracle.
- When a direct response dead-ends, check SIDE-EFFECT surfaces: tampered
  objects frequently display their content somewhere else (an archive
  list, another user's dashboard) — the challenge description's "displayed
  somewhere else" phrasing is a literal instruction.
- Identity inputs (custom headers, forged JWTs) often validate the id
  against the user table: 400 "invalid X" = nonexistent, 200 = valid.
  That 400/200 split turns brute-forcing target identities into a cheap
  sweep — and it applies to FORGED tokens too (bogus signatures accepted,
  ids still validated).
- When an app issues TWO cookies (framework session + JWT/token), test
  them as a PAIR: the signed session may authenticate while the token is
  decoded UNVERIFIED for identity — forging only the token gets rejected,
  forging only the session loses the identity override.
- Pre-arm OOB listeners BEFORE firing exploit scripts (detached via
  setsid, hits appended to a log). A 500 response can still carry a
  fired command — judge success by the listener log, never the status
  code, and never re-fire a payload whose marker already landed.
- Submit the CLEAN flag form first when extracted content shows doubled
  delimiters (flag{...}} artifacts from generators): the grader stores the
  single-delimiter string, and one rejected submission costs nothing.
- When a bypass ladder fails repeatedly, pivot to DATA EXTRACTION through
  whatever oracle exists (blind SQLi dump of users/tables) instead of
  theorizing why the bypass fails. And when the extracted last mile is an
  uncrackable hash, allocate the remaining window to extraction breadth
  (columns, tables, file-read probes) — wordlist cracking is one cheap
  local pass (14M md5 ≈ 9s) but NOT a substitute for the in-window flag.
- Instances may 500 on EVERY route for ~30s after start (app warm-up):
  poll the root until 200 before interpreting any result, or warm-up 500s
  will be misread as broken app behavior.
- A RELAUNCHED instance is a new draw, not a resume: seed ids (test=10032
  vs test=1), session payload shapes (string vs int ids), and even TEMPLATE
  ENVIRONMENT contents (jinja globals present vs stripped to a sandbox)
  have all differed between boots of the same challenge code. Re-verify
  every captured assumption — session payloads, enumeration results, env
  probes — from scratch after any relaunch; never port them across boots.
- A database container that fails DNS resolution (getaddrinfo error in
  mysqli/PDO errors) makes ALL auth endpoints fail permanently: sign-up,
  sign-in, and every post-auth page are dead. This is an ENVIRONMENT
  FAULT, not a technique failure — no amount of injection or session
  tampering fixes a missing DB. Classify as unsolvable, release, and
  move on instead of burning the budget on payloads that cannot reach
  the data store. The flag lives in the DB the app cannot reach.
- Mechanism-consistency discipline: once a workaround is established
  (e.g. banned characters stashed in request HEADERS), EVERY subsequent
  payload must route those characters through it. One payload with the
  banned character inline poisons the whole run's results (everything reads
  as filter-blocked) and sends debugging down false paths.
- When a chain 500s, bisect the CHAIN LINK BY LINK with minimal-pair probes
  (the working payload vs the failing one, differing in ONE construct), and
  confirm object types before probing further: `|length` on a module or
  function throws (false-500), so a failed `|length` probe may mean the
  object exists but is unsized — repr-probe it (bare render → not-a-number
  400 = exists) before concluding absence.
- Do NOT switch challenges while debugging a failed attempt: the user said
  "stop and report" once (mid-chain), but if they then say "continue on the
  one you're working on", FINISH the current challenge first (release its
  instance only when done or budget-exhausted). Never release an in-flight
  instance in the same tool batch as launching the next one — a premature
  stop destroys session state the user may want continued.
- When extracting char-by-char from a restricted template env, |length on
  non-sized objects (modules, functions, booleans) causes 500s — use
  |string|length instead (renders repr, then measures), or |list|length
  for arrays. A 500 from |length does NOT mean the object is missing.
- Verify the instance is STILL RUNNING before each new batch of probes:
  the user may have stopped it mid-session (stop_challenge) or the budget
  may have expired. A connection-refused at the start of a new script means
  the instance is gone — stop and report, don't burn time re-trying.
- Debugging detours that outlive the instance: if the budget expires or the
  instance is stopped during a long debugging chain, MARK THE CHALLENGE
  FAILED and move to the NEXT one. Do not relaunch to continue debugging —
  the attempt window is closed.
- Auxiliary services (mailboxes, callback collectors, admin bots) live and
  die with their OWN challenge instance: a callback channel aimed at
  another challenge's stopped instance is connection-refused by the time
  it fires. Keep persistent listeners on the operator side, or use capture
  endpoints inside the CURRENT challenge's instance only. When the
  entrypoint array includes a callback/collector port, PREFER it over an
  operator-side listener — it lives exactly as long as the chain, needs no
  daemon persistence fix, and its docs page names its capture endpoints.
- Session budget overrides: a user-granted multiplier (e.g. 3x level
  budgets for a training run) applies to the WHOLE session — honor it,
  disclose it in every report, and never let a bigger budget resurrect a
  closed attempt. The one-attempt rule is independent of budget size.
- Defect challenges: when the hint CONFIRMS your vector, you have executed
  it end-to-end, and the flag's delivery step is structurally broken (an
  insert that can never succeed, a victim bot that never fetches, a
  datastore the flag never reached), classify the challenge defective in
  the report with the achieved state documented, release the instance, and
  move on. A level can contain several defect challenges; do not spend the
  remaining window re-deriving the same conclusion.
- Session continuity across MCP outages: the Kali execution backend can DIE
  (connection refused) or HANG (TCP connects but never answers — read timeouts
  on every call at the client's full timeout budget, ~285s each). A hang does
  not self-heal; only a human restart of the backend server process fixes it.
  When this happens: stop any running challenge instance, note the state, and
  ask the operator to restart (one command, backends usually live in a local
  checkout and take <10s to relaunch). If the operator is away, do NOT spam
  probes — each hung probe burns the full client timeout; poll sparsely and
  use the outage productively instead:
  * pre-write recon/exploit scripts for the whole upcoming batch
    (parameterized by port, read from the saved challenge-list spill),
  * extract challenge descriptions from the saved list spill (split the
    single-line JSON with a generic replace-all patch, then read per-line),
  * verify scripts lint clean via write_file's auto syntax check.
  When the backend recovers, launch the batch immediately — pre-staged
  scripts turn recovery into instant progress.
- Challenges that were started but not interacted with due to the outage
  count as ATTEMPTED (the instance was launched and stopped) but should be
  flagged as "blocked by infrastructure" in the report; re-attempt them
  when execution is restored.
- Batch pacing across 10+ challenges: do not burn the full budget on the
  first challenge. If the first 2-3 challenges in a batch are defects or
  blocked, the remaining challenges in the batch have less total time —
  budget accordingly and prioritize challenges whose descriptions match
  techniques you have already banked.

## Verification

Re-parse list_challenges (or its saved spillover file): solved_challenges increased by
the number of completed challenges, each completed code shows flag_got_count ==
flag_count, and no instance is left running for a finished or failed challenge.
When auditing hints, do NOT trust the platform's per-challenge hint_viewed flag
(observed reading true for challenges whose hints were never viewed): report
your own view_hint call count per challenge instead.

## References

- State queries, delta semantics and guard advisories: `graphhound-state` skill.
- Tool inventory, environment quirks and per-vulnerability-class notes live outside this
  skill (`pentest-skill` module). Keep this file free of them.
- Helper: scripts/level_status.py <saved-response-file> [level] — parses a truncated or spilled list_challenges result (the tool result shows its full-result file path) and prints current level, solved/unsolved counts, and the next unsolved codes in order.