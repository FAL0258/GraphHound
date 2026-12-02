"""Per-call budget guardrails.

The proxy waits 270 s and then returns ``504`` with **no result**, while the
upstream command keeps running. Commands whose own budget cannot fit inside that
window are therefore guaranteed to waste a full call (a 210 s poll plus six 8 s
HTTP probes ≈ 260 s leaves ~10 s of margin).

This module inspects the command *before* it is forwarded:

* **Violations** (blocking, ``GRAPHOUND_ENFORCE_BUDGET=1`` by default): a shell
  ``timeout N`` above ``MAX_SHELL_TIMEOUT`` can never return in time.
* **Warnings** (advisory): a referenced script whose own deadline or probe
  timeout is larger than the guidance, reported back in the tool result so the
  agent can chunk the work.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import List, Optional

from agent.core import config
from tools.parsers import _script_paths_from_command

_TIMEOUT_PREFIX_RE = re.compile(r"(?:^|[\s;&|])timeout\s+(?P<secs>\d+(?:\.\d+)?)\b")
_DEADLINE_RE = re.compile(r"time\.time\(\)\s*\+\s*(?P<secs>\d{1,4})")
_PROBE_TIMEOUT_RE = re.compile(r"timeout\s*=\s*(?P<secs>\d{1,3})\b")
_SLEEP_RE = re.compile(r"time\.sleep\(\s*(?P<secs>\d{1,3})\s*\)")


@dataclass
class BudgetReport:
    """Outcome of a pre-flight budget audit."""

    violations: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    scripts_read: int = 0
    deadline_s: Optional[int] = None
    probe_timeout_s: Optional[int] = None

    @property
    def ok(self) -> bool:
        return not self.violations

    def warning_text(self) -> str:
        return "; ".join(self.warnings)

    def violation_text(self) -> str:
        return " ".join(self.violations)


def _read_script(path: str) -> Optional[str]:
    """Read a script if it lives under an approved root and is small enough."""
    real = os.path.realpath(path)
    roots = [os.path.realpath(root) for root in config.SCRIPT_SCAN_ROOTS]
    if not any(real.startswith(root + os.sep) for root in roots):
        return None
    try:
        if not os.path.isfile(real) or os.path.getsize(real) > config.SCRIPT_SCAN_MAX_BYTES:
            return None
        with open(real, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read(config.SCRIPT_SCAN_MAX_BYTES)
    except OSError:
        return None


def audit_command(command: str) -> BudgetReport:
    """Audit one shell command against the proxy's time budget."""
    report = BudgetReport()
    text = str(command or "")
    if not text.strip():
        return report

    for match in _TIMEOUT_PREFIX_RE.finditer(text):
        seconds = float(match.group("secs"))
        if seconds > config.MAX_SHELL_TIMEOUT:
            report.violations.append(
                f"`timeout {seconds:g}` exceeds the {config.MAX_SHELL_TIMEOUT}s shell cap: "
                f"the proxy returns at {config.ROE_PROXY_UPSTREAM_TIMEOUT}s, so this call "
                "can never produce a result. Lower it to "
                f"<= {config.MAX_SHELL_TIMEOUT}s, or split the work into chunks."
            )

    for path in _script_paths_from_command(text):
        source = _read_script(path)
        if source is None:
            continue
        report.scripts_read += 1

        deadlines = [int(m.group("secs")) for m in _DEADLINE_RE.finditer(source)]
        probes = [int(m.group("secs")) for m in _PROBE_TIMEOUT_RE.finditer(source)]
        sleeps = [int(m.group("secs")) for m in _SLEEP_RE.finditer(source)]

        if deadlines:
            report.deadline_s = max(deadlines)
        if probes:
            report.probe_timeout_s = max(probes)

        # Worst case the script can burn: its own deadline plus probe timeouts.
        estimate = (report.deadline_s or 0) + sum(probes)
        if estimate > config.MAX_SCRIPT_DEADLINE:
            report.warnings.append(
                f"{os.path.basename(path)} can run ~{estimate}s (self-budget "
                f"{report.deadline_s or 0}s + up to {sum(probes) or 0}s of HTTP probe "
                f"timeouts; guidance <= {config.MAX_SCRIPT_DEADLINE}s per call). "
                "Chunk the wait or shorten the probes."
            )
        if report.probe_timeout_s and report.probe_timeout_s > config.MAX_PROBE_TIMEOUT:
            report.warnings.append(
                f"{os.path.basename(path)} allows {report.probe_timeout_s}s per HTTP probe "
                f"(guidance: <= {config.MAX_PROBE_TIMEOUT}s)."
            )
        if sleeps and sum(sleeps) > config.MAX_SCRIPT_DEADLINE:
            report.warnings.append(
                f"{os.path.basename(path)} sleeps {sum(sleeps)}s in total; consider "
                "polling across multiple calls instead."
            )

    return report


__all__ = ["BudgetReport", "audit_command"]
