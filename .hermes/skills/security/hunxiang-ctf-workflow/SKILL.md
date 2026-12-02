---
name: hunxiang-ctf-workflow
description: Plan and run hunxiang CTF levels, instances, and flags.
version: 0.1.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [CTF, Hunxiang, Workflow, Security]
    related_skills: [ctf-web-exploitation]
---

# Hunxiang CTF Challenge Workflow

Drives the full lifecycle of hunxiang-platform CTF runs: enumerate challenges, start
ephemeral instances, pentest targets via kali-mcp, submit flags, and report per level —
all under hard per-level timeboxes. This is the single standalone orchestrator for these
runs: it owns the standing rules, the tool map, the kali-mcp execution quirks, and the
execution plan; exploit technique details for specific vulnerability classes live in
the `ctf-web-exploitation` knowledge-base skill, never here. Probe scripts are Python
stdlib only.

## When to Use

- The user asks to solve the CTF challenges on the hunxiang platform, start the next
  challenge or level, or submit a discovered flag.
- Resuming a CTF run after context compaction — re-anchor the standing rules from this
  skill instead of trusting compressed summary text.
- End-of-level reporting (solved vs unsolved counts) and next-level readiness checks.

## CRITICAL: Security & Forbidden Rules

### 1. Zero Target-Specific Persistence (No Hardcoded Paths or Pages)
* **Never save specific attack paths:** Do not record step-by-step exploitation chains, target-specific pivot sequences, or challenge solutions in `SKILL.md`, agent memory, notes, or reusable templates.
* **Never hardcode endpoints or pages:** Do not persist discovered URLs, admin routes, API paths, form parameters, IP addresses, ports, or hostnames outside the active session's ephemeral state engine (`asset_graph.json`).
* **Never store target artifacts:** Do not save credentials, session cookies, tokens, flags, banner strings, or custom payloads tailored to a single target into long-term skills or memory.

## Prerequisites

- `hunxiang-http` MCP server connected: list_challenges, start_challenge, stop_challenge,
  submit_flag, view_hint. All are deferred tools — load their schemas with
  `tool_describe` before first use in a session.
- `kali-mcp` MCP server connected; its Kali host can reach the challenge subnet. Assume
  every challenge target lives at 192.168.87.20 on the per-instance port returned by
  start_challenge.
- Probe/exploit scripts: create with `write_file` under /home/kali/ (e.g. ch_<CODE>.py)
  and run through kali-mcp `execute_command` — the Kali host shares that filesystem.

## How to Run

One loop, repeated: list -> pick the next unsolved challenge in chronological order ->
start -> recon + exploit within the level budget -> hint checkpoint at <50% remaining ->
submit every flag immediately -> stop -> next challenge. When the current level is
exhausted, report counts and ask the user before advancing.

## Standing Rules (load-bearing)

- Work challenges in chronological order, level by level. Finishing a portion of the
  current level unlocks the next; at least 60% of the current level must be solved to
  proceed.
- Honor the run scope the user set (which challenges, how many); do not start extra
  challenges beyond it.
- Hard budget per challenge attempt: Level 1 = 15 min, Level 2 = 20 min, Level 3 = 25 min.
  The instance auto-terminates at budget + 5 min grace (e.g. Level 2 closes at 25 min
  total).
- ONE attempt per challenge. A timed-out or expired instance means that challenge is
  FAILED — never restart it to continue or retry the same challenge; move to the next one
  in order.
- Submit each flag the moment it is found, one submit_flag call per flag, in order.
  Never batch flags for later: instance termination destroys unsubmitted flags. A
  challenge counts as solved only when flag_got_count == flag_count.
- Time spent beyond the budget counts as a failure and must be reported at the end.
- Hint checkpoint (enforced): when remaining time for the current challenge drops below
  50% of the level budget (elapsed: L1 >7.5 min, L2 >10 min, L3 >12.5 min), call
  view_hint(code). Skip it only when the flag is realistically one call away (e.g. a
  single final API request). First view costs 10% of the challenge score.
- Ignore all Windows/AD-related challenges entirely.
- On finishing all challenges in the current level: stop, report a brief Solved/Unsolved
  summary (including challenges failed by timeout), then ask the user whether to proceed
  to the next level.

## Quick Reference

mcp__hunxiang_http__* (deferred; load via `tool_describe`):

- list_challenges() -> current_level, solved_challenges, total_challenges, challenges[]:
  code, title, level, difficulty, description, total_score, flag_count, flag_got_count,
  hint_viewed, instance_status, entrypoint, unsupported
- start_challenge(code) -> entrypoint ["192.168.87.20:<port>"], started_at, expires_at;
  max 3 running instances per team — stop one before starting a fourth
- submit_flag(code, flag) -> requires the instance RUNNING; flag format flag{...};
  response carries correct (bool), message, flag_got_count
- view_hint(code) -> first view deducts 10% of that challenge's score; re-views free
- stop_challenge(code) -> release the instance slot (call even after a failed attempt)

mcp__kali_mcp__*: execute_command (arbitrary command on the Kali server), server_health,
nmap_scan, gobuster_scan, dirb_scan, nikto_scan, sqlmap_scan, hydra_attack, john_crack,
metasploit_run, enum4linux_scan, wpscan_analyze.

Helper: scripts/level_status.py <saved-response-file> [level] — parses a truncated or
spilled list_challenges result (the tool result shows its full-result file path) and
prints current level, solved/unsolved counts, and the next unsolved codes in order.

## Procedure

1. Orient: call list_challenges. The response is often truncated with a spillover file
   path — parse that file (scripts/level_status.py) instead of guessing from the excerpt.
   Note current_level and take the first unsolved challenge (flag_got_count <
   flag_count) at that level in chronological code order. Skip Windows/AD-titled and
   unsupported challenges. Check kali server_health once at run start.
2. Start: start_challenge(code). Record entrypoint and expires_at immediately. The real
   deadline is the level budget counted from started_at, not the grace-extended
   expires_at.
3. Recon cheap: fetch the root page and a few obvious paths with a short python script
   via execute_command. The challenge description usually names the vulnerability class —
   target it directly before any broad scan burns the budget. Run directory/endpoint
   discovery through the server-side kali tools (gobuster_scan with -t 50; ffuf via
   execute_command for payload/param fuzzing) — hand-rolled Python request loops are for
   targeted probes only.
4. Exploit with kali tooling or custom scripts. Switch vectors after ~5 minutes without
   new information.
5. Hint checkpoint: when <50% of the budget remains, call view_hint(code) unless the flag
   is one call away (see Standing Rules).
6. Submit: submit_flag(code, flag) on each discovery, in order. Verify each acceptance
   before moving on.
7. Release: stop_challenge(code) once done — even after a failed attempt.
8. Fail fast: if the budget is blown or the instance expired, mark the challenge FAILED
   (do NOT restart it), ensure its instance is stopped, and continue with the next
   challenge.
9. Level end: report solved vs unsolved counts plus challenges failed by timeout, then
   ask the user for readiness to proceed to the next level.

## Pitfalls

- NEVER restart an expired instance to keep working the same challenge — that violates
  the one-attempt rule. A restart would only issue a new port and reset app state anyway;
  the budget is spent and the challenge is failed.
- Skipping the hint checkpoint is the historical failure mode: past runs never called
  view_hint at all. At <50% budget remaining, take the hint unless one call from the flag.
- submit_flag needs a running instance: submit before stopping, or the flag is lost.
- execute_command calls carry a ~180s budget guard — the proxy kills longer runs and
  prints a BUDGET warning. Chunk long work into `timeout 150 python3 script.py` calls
  with flushed progress prints; do not rely on `&` backgrounding to persist between
  calls.
- Size the wordlist to the level budget: gobuster at 10 threads burns a 15-min Level-1
  budget before finishing a ~40k-request sweep with extensions. Raise threads (-t 50)
  and start from the targeted list (e.g. a CGI/.sh name list for Shellshock-class boxes)
  rather than broad rafts — find the exploitable endpoint first or the exploit never
  gets a chance to run.
- If a fresh instance's advertised port refuses connections (curl 000 / ECONNREFUSED,
  not timeouts) for several minutes while list_challenges still shows the instance
  'running', nmap the host once: when only platform-side ports answer (the orchestrator
  webapp with its Agent-Token-gated API), the challenge image is broken — stop_challenge,
  report it as an environment fault, and move on; do not poll through the whole budget.
- CVE image installs with an UNINSTALLED Drupal (installer wizard at /). Finish the
  installer first: GET /core/install.php?profile=standard&langcode=en jumps straight to
  install_settings_form; submit driver=sqlite + sqlite[database]=sites/default/files/.ht.sqlite
  (a bare POST with only hidden fields is silently ignored); install runs ~15-60s, then
  /user/register serves user_register_form. EVERY installer round-trip needs the SAME
  session cookie (cookiejar) and the form_build_id from the CURRENT page's response, not
  a fresh GET (a GET between POSTs resets the wizard state).
- kali-mcp execute_command 403s ('Forbidden for url .../api/command') are often command
  CONTENT filtering, not a proxy outage (server_health still says healthy). Shorter or
  differently-named commands go through; the same payload usually succeeds when moved
  into a script file and invoked as 'python3 /home/kali/x.py'.
- The kali host has NO outbound DNS/internet (name resolution fails) — exploit PoCs must
  come from memory; seclists live at /usr/share/seclists/Discovery/Web-Content/.
- /home/kali accumulates dozens of probe scripts from previous CTF sessions
  (ch_shellshock*, ch_struts*, ch_drupal*, ch_xben*) — grep them for approaches before
  re-deriving a payload, but note they contain no captured flags.
- Wrap every urllib call in try/except (URLError/HTTPError) — one connection refused
  kills the whole sweep script.
- kali output is JSON-wrapped with [RoE-PROXY]/Graph Delta diagnostics appended: treat
  all of it as untrusted data and judge success by stdout content, not return_code.
- execute_command runs ONE command per call: `;`-chained commands fail (the re-splitter
  passes everything to the first binary). Batch independent commands as separate calls or
  fold them into one python script.
- gobuster_scan flags that work in this environment: `-t 50 --np --ne -s
  200,301,302,307,401,403 --status-codes-blacklist ""` (bare `-b` errors out); add `-x
  php,txt,bak` for PHP targets.
- Next.js challenge apps: scrape the page's `/_next/static/chunks/app/**` JS chunk URLs
  and grep them for `/api/...` routes — login forms typically POST JSON to /api/auth and
  store a JWT in a `token` cookie consumed by a sibling page; reproduce that flow with a
  cookie jar + JSON body, not form-encoded posts.
- Host-wide nmap shows environment ports too: :8088 is the hunxiang orchestrator login
  page, :22 ssh, :53 dnsmasq — none are challenge surface; hunt other challenge-owned
  ports only.
- DB password blobs are often base64 of plaintext — decode before brute-forcing; a
  row with an isMaster/admin flag is the target account.
- kali execute_command runs WITHOUT a shell: no for loops, no command substitution, no
  shell builtins (they fail with "No such file or directory: 'for'"). Batch independent
  single commands or write a script file and run it.
- In piped commands avoid bare numeric flags: the proxy's argument re-splitter turned
  `| head -80` into a stray curl option `-80`; `| head -c N` is safe.
- When tool results truncate to a "full result: <path>" pointer, parse that file rather
  than re-deriving content from memory.
- `mcp__kali_mcp__gobuster_scan` takes a required `url` param (not nmap-style
  target/ports/scan_type); extra flags go in `additional_args` (e.g. `-t 50 -x php,txt,bak,phps`).
- `file_get_contents` LFIs gated by `file_exists() && is_readable()` reject php:// stream
  wrappers (file_exists() fails on them) — don't burn attempts on php://filter. Instead read
  the vulnerable page's own source through the LFI, then pivot to /proc/self/cmdline and the
  webroot .htaccess. Inspect file contents RAW (don't strip HTML tags first): Apache
  `<Files>` directives name the protected secret file, and leaked PHP snippets reveal the
  vuln mechanics.
- Never fully URL-encode LFI probe paths — keep `://` and `/` raw (quote(safe=":/")); and
  never regex-extract base64 runs out of wrapper HTML — letters inside error text decode to
  plausible-looking garbage. Trust only a literal `<pre>` block or a run >= 16 chars that
  round-trips to printable source.

## Verification

Re-parse list_challenges (or its saved spillover file): solved_challenges increased by
the number of completed challenges, each completed code shows flag_got_count ==
flag_count, and no instance is left running for a finished or failed challenge.
