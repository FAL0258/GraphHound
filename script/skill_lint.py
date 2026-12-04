#!/usr/bin/env python3
"""Lint a workflow SKILL.md against the abstraction rules.

Rules enforced (errors):
  ipv4        concrete IP address
  url         concrete URL
  host_port   host:port literal
  abs_path    absolute filesystem path
  credential  bearer token / password / api key material
  cve         challenge-specific CVE id
  domain      concrete domain name

Advisory (warnings):
  recipe      offensive-recipe detail (payload chains, wrappers, form tokens)
  tool        tool-specific capability detail (belongs in the tool map)

Structural checks (errors): the workflow sections a lifecycle skill must declare.

Usage:
    python script/skill_lint.py [SKILL.md ...] [--strict] [--include-references]

Add `lint:allow` anywhere on a line to exempt it.
Exit: 0 clean, 1 violations.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import List, Tuple

SKILL = (
    Path(__file__).resolve().parents[1]
    / ".hermes/skills/security/hunxiang-ctf-workflow/SKILL.md"
)

ERROR_RULES: List[Tuple[str, "re.Pattern[str]", str]] = [
    ("ipv4", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "concrete IP address"),
    ("url", re.compile(r"https?://", re.IGNORECASE), "concrete URL"),
    ("host_port", re.compile(r"\b[a-zA-Z][\w.-]*:\d{2,5}\b"), "host:port literal"),
    (
        "abs_path",
        re.compile(r"(?<![\w.:])/(?:home|tmp|usr|etc|var|opt|root)/"),
        "absolute filesystem path",
    ),
    (
        "credential",
        re.compile(
            r"(?i)\b(?:bearer\s+[A-Za-z0-9._-]{8,}|password\s*[:=]|api[_-]?key\s*[:=]|"
            r"authorization\s*[:=])"
        ),
        "credential material",
    ),
    ("cve", re.compile(r"(?i)\bcve-\d{4}-\d+\b"), "challenge-specific CVE id"),
    (
        "domain",
        re.compile(r"\b[a-z0-9][a-z0-9-]*\.(?:com|net|org|io|dev|internal|local)\b", re.I),
        "concrete domain name",
    ),
]

WARN_RULES: List[Tuple[str, "re.Pattern[str]", str]] = [
    (
        "recipe",
        re.compile(
            r"(?i)\b(?:reverse shell|payload|exploit chain|php://|/proc/self|"
            r"form_build_id|cookiejar|jwt|csrf|installer wizard|lfi|rfi)\b"
        ),
        "offensive-recipe detail (move to the capability module)",
    ),
    (
        "tool",
        re.compile(r"(?i)\b(?:sqlmap|metasploit|hydra|john|nikto|wpscan|enum4linux)\w*"),
        "tool-specific detail (move to the tool map)",
    ),
]

REQUIRED_SECTIONS = {
    "When to Use": r"(?im)^#{2,3}\s*when to use",
    "Prerequisites": r"(?im)^#{2,3}\s*prerequisites",
    "Lifecycle": r"(?im)^#{2,3}\s*lifecycle|^#{2,3}\s*procedure",
    "State": r"(?im)^#{2,3}\s*(?:\d+[.)]\s*)?(?:ephemeral\s+)?state",
    "Budgets/Timeouts": r"(?im)^#{2,3}\s*(?:\d+[.)]\s*)?(?:budgets|timeouts|retries)",
    "Failure/Escalation": r"(?im)^#{2,3}\s*(?:\d+[.)]\s*)?(?:failure|escalation)",
    "Anti-patterns": r"(?im)^#{2,3}\s*(?:\d+[.)]\s*)?anti-patterns",
    "Verification": r"(?im)^#{2,3}\s*verification",
}


def lint_file(path: Path, strict: bool) -> Tuple[int, int]:
    text = path.read_text(encoding="utf-8", errors="replace")
    errors = 0
    warnings = 0

    for number, line in enumerate(text.splitlines(), start=1):
        if "lint:allow" in line:
            continue
        for rule, pattern, description in ERROR_RULES:
            for match in pattern.finditer(line):
                print(f"{path}:{number}: [ERROR] {rule}: {description} -> {match.group(0)!r}")
                errors += 1
        for rule, pattern, description in WARN_RULES:
            for match in pattern.finditer(line):
                print(f"{path}:{number}: [WARN] {rule}: {description} -> {match.group(0)!r}")
                warnings += 1

    # Structural requirements apply to the skill entry point only; reference
    # files are free-form by design.
    if path.name == "SKILL.md":
        for name, pattern in REQUIRED_SECTIONS.items():
            if not re.search(pattern, text):
                print(f"{path}: [ERROR] section: missing required section {name!r}")
                errors += 1

    if strict:
        errors += warnings
        warnings = 0
    return errors, warnings


def main() -> int:
    parser = argparse.ArgumentParser(description="Lint a workflow SKILL.md")
    parser.add_argument("paths", nargs="*", help="files to lint (default: the harness skill)")
    parser.add_argument("--strict", action="store_true", help="treat warnings as errors")
    parser.add_argument(
        "--include-references",
        action="store_true",
        help="also lint reference files (they are allowed to hold specifics)",
    )
    args = parser.parse_args()

    paths = [Path(p) for p in args.paths] or ([SKILL] if SKILL.exists() else [])
    if not paths:
        print("no SKILL.md found; pass a path explicitly")
        return 2

    if args.include_references:
        for candidate in sorted({p.parent for p in paths}):
            paths.extend(sorted((candidate / "references").glob("*.md")))

    total_errors = total_warnings = 0
    for path in paths:
        if not path.exists():
            print(f"{path}: missing")
            total_errors += 1
            continue
        errors, warnings = lint_file(path, args.strict)
        total_errors += errors
        total_warnings += warnings

    print(f"\n{total_errors} error(s), {total_warnings} warning(s)")
    return 1 if total_errors else 0


if __name__ == "__main__":
    sys.exit(main())
