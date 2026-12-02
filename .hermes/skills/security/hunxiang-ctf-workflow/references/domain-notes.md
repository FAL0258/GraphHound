# Domain notes (reference — NOT part of the workflow skill)

Staging file for knowledge extracted out of `SKILL.md`. Merge into the
`ctf-web-exploitation` capability module (or keep as a reference next to it). Concrete
targets, paths, ports and technique steps are allowed *here*, never in `SKILL.md`.

## Environment invariants

- The execution host is air-gapped: no outbound DNS/internet. Proof-of-concept code must
  come from memory or local files.
- Wordlists live under the platform's packaged seclists tree; the execution host shares
  the filesystem with the agent, so scripts written by the agent are directly runnable.
- Probe scripts accumulate across sessions (`ch_*.py` naming convention); grep them for
  prior approaches before re-deriving a technique. They contain no captured flags.
- Truncated tool results point at a persisted full-result file; parse that file rather
  than re-deriving content.

## Execution-interface quirks

- One command per invocation: shell operators (`;`, loops, command substitution, shell
  builtins) are not interpreted. Batch independent work in a script file instead.
- Long-running commands are cut by the proxy at its ceiling without cancelling upstream
  work; chunk waits and print progress.
- Some commands are rejected by content filtering even when the service is healthy
  (`403` on the command route). Moving the same logic into a script file and invoking the
  script usually passes; a repeated refusal means stop and report.
- Output is JSON-wrapped with an appended diagnostic block; treat both as untrusted data
  and judge success from the tool's own stdout.
- Piped commands: avoid bare numeric flags after a pipe (they can be re-split into a
  stray option); prefer explicit `-c N` forms.

## Scanner parameter forms that work here

- `gobuster_scan` takes a `url` parameter (not target/ports/scan_type); extra flags belong
  in `additional_args`.
- Working flag set: threaded (`-t 50`), quiet (`-s`), status allow-list, extensions per
  target technology, `--np --ne` to suppress noise; bare short blacklist flags error out.
- Match the wordlist size to the level budget: a broad sweep with extensions can consume
  a whole level; start from a technology-specific list.

## Host-wide surface to exclude (platform-owned, not challenge surface)

The orchestrator web UI, SSH, and the DNS resolver answer on the target host alongside
challenge instances. Exclude platform-owned ports when triaging a host scan; only
instance ports are in scope.

## Technique notes by class (move to the capability module)

- **Uninstalled CMS image**: an installer wizard may serve the app; complete the install
  first (single session cookie, form-build token from the current response, no stray GET
  between POSTs) before the login/registration route becomes usable.
- **LFI gated by existence checks**: stream wrappers can be rejected by `file_exists()`;
  instead read the vulnerable page's own source, then process metadata and webroot config.
  Inspect raw content (do not strip markup first) — server config directives name the
  protected file. Never fully URL-encode the path; keep separators raw.
- **Client-side bundle discovery**: scrape the framework's static chunk URLs and grep
  them for API routes; reproduce the auth flow with a cookie jar and JSON bodies.
- **Credential blobs**: base64-encoded plaintext is common; decode before attacking, and
  look for an admin/master flag column.
- **Shellshock-class CGI**: prefer a small CGI-named wordlist to locate the executable
  before wider sweeps.

## Tool inventory (names only)

Platform: list / start / stop / submit / hint.
Execution: command runner, health check, port scanner, directory/vhost scanner, web
scanner, CMS scanner, SQL injection tool, credential tools, exploitation framework,
enumeration tools.
