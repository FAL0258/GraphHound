#!/usr/bin/env python3
"""Heuristic audit of agent-written scripts: scanner work done by hand?

A script that loops over ports or wordlists re-implements a scanner, which costs turns and
teaches the state engine nothing. This is a static check (nothing is executed):

    python script/audit_agent_scripts.py ~/scripts
    python script/audit_agent_scripts.py ~/scripts --json

Verdicts per file:
    CONVERT-TO-NMAP      port/service walk (socket or per-port GET) -> use the port scanner
    CONVERT-TO-GOBUSTER  wordlist sweep -> use gobuster/ffuf
    RENAME               no challenge code in the filename
    KEEP                 request-level detail, exploitation logic, utilities
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

PORT_LOOP_RE = re.compile(
    r"for\s+\w+\s+in\s+\[[^\]]*\d{2,5}[^\]]*\]|for\s+\w+\s+in\s+range\(\s*\d{2,5}|"
    r"for\s+\w+\s+in\s+PORTS",
)
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
SOCKET_RE = re.compile(r"socket\.socket|\.connect\(")
HTTP_RE = re.compile(r"requests\.(?:get|post|head)|urllib\.request")
WORDLIST_RE = re.compile(r"wordlist|seclists|common\.txt|\.lst|/dirb/|/wfuzz/")
SCANNER_RE = re.compile(r"\b(nmap|gobuster|ffuf|feroxbuster|dirb)\b")
CHALLENGE_RE = re.compile(
    r"(ch[_-][A-Za-z0-9]+(?:[-_]\d+)*|xben-\d+(?:-\d+)?|cve-\d{4}-\d+|apex[_-]?\d+)",
    re.IGNORECASE,
)
BARE_PRINT_RE = re.compile(r"print\(\s*(?:port|status|code)\s*[,)]")


def classify(path: Path, source: str) -> Dict[str, Any]:
    hints: List[str] = []
    verdict = "KEEP"

    port_walk = bool(PORT_LOOP_RE.search(source)) and (
        bool(SOCKET_RE.search(source)) or bool(HTTP_RE.search(source))
    )
    word_sweep = bool(WORDLIST_RE.search(source)) and bool(HTTP_RE.search(source))
    uses_scanner = bool(SCANNER_RE.search(source))

    if port_walk and not uses_scanner:
        verdict = "CONVERT-TO-NMAP"
        hints.append("loops over ports with its own HTTP/socket probe")
    elif word_sweep and not uses_scanner:
        verdict = "CONVERT-TO-GOBUSTER"
        hints.append("sweeps a wordlist with its own HTTP client")

    if BARE_PRINT_RE.search(source):
        hints.append("prints a bare value; print the target with the result instead")

    if not CHALLENGE_RE.search(path.name):
        if verdict == "KEEP":
            verdict = "RENAME"
        hints.append("filename carries no challenge code")
    elif verdict == "RENAME":
        verdict = "KEEP"

    hosts = IPV4_RE.findall(source)
    ports = re.findall(r"\b(\d{4,5})\b", source)
    return {
        "file": str(path),
        "verdict": verdict,
        "hints": hints,
        "hosts": sorted(set(hosts)),
        "ports": sorted({int(port) for port in ports if int(port) < 65536})[:12],
    }


def suggest(entry: Dict[str, Any]) -> str:
    host = entry["hosts"][0] if entry["hosts"] else "<host>"
    ports = ",".join(str(port) for port in entry["ports"][:8]) or "<ports>"
    if entry["verdict"] == "CONVERT-TO-NMAP":
        return f"nmap -sV -Pn -T4 -p {ports} {host}"
    if entry["verdict"] == "CONVERT-TO-GOBUSTER":
        return f"gobuster dir -u http://{host}:<port>/ -w <wordlist> -t 50 -s 200,301,302,401,403"
    if entry["verdict"] == "RENAME":
        return "rename with the challenge code, e.g. ch_APEX-008-25_purpose.py"
    return "-"


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit agent scripts for scanner work done by hand")
    parser.add_argument("directory", nargs="?", default=str(Path.home() / "scripts"))
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--glob", default="*.py", help="file pattern (default *.py)")
    args = parser.parse_args()

    root = Path(args.directory)
    if not root.exists():
        print(f"no such directory: {root}")
        return 2

    rows: List[Dict[str, Any]] = []
    for path in sorted(root.glob(args.glob)):
        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rows.append(classify(path, source))

    if args.json:
        print(json.dumps(rows, indent=2))
        return 0

    counts: Dict[str, int] = {}
    print(f"audited {len(rows)} script(s) in {root}")
    for row in rows:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
        print(f"\n{row['verdict']:<20} {Path(row['file']).name}")
        for hint in row["hints"]:
            print(f"  - {hint}")
        suggestion = suggest(row)
        if suggestion != "-":
            print(f"  -> {suggestion}")

    print("\nsummary: " + ", ".join(f"{kind}={count}" for kind, count in sorted(counts.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
