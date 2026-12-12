"""Rules-of-Engagement scope file (``scope.json``).

The authorized target set changes with every engagement, so it belongs in a
file that can be reviewed, diffed and archived with the run -- not in a code
constant and not in a shell variable that leaves no trace.

Contract (fail closed):

* **No file** -- the caller's shipped defaults apply (the air-gapped lab range).
* **File present** -- it REPLACES the allowed set. Nothing is merged: an
  engagement scope is the whole truth or it is a typo waiting to happen.
* **Any schema error** -- unknown key, wrong type, invalid CIDR, empty list,
  an entry overlapping the hard blocked floor, or a management-LAN entry other
  than the Target Range VM raises :class:`ScopeFileError`. The error surfaces at
  import time, so the proxy refuses to start instead of starting wide.

The file may only ever *narrow* what is reachable: ``blocked_targets`` adds to
the hardcoded floor and there is no key that removes it.

Example (see ``scope.example.json``)::

    {
      "engagement": "htb-box",
      "allowed_targets": ["10.10.10.5/32"],
      "allowed_hostnames": ["box.htb", "portal.box.htb"]
    }

This module imports nothing from the project, so ``config`` can call it during
import without a cycle and tests can exercise it with temporary paths.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional, Sequence

#: Environment override for the scope file path.
#: Empty, ``none``, ``off`` or ``0`` disables the file entirely (defaults win).
SCOPE_FILE_ENV = "GRAPHOUND_SCOPE_FILE"

#: Keys the loader understands. ``note``/``description``/``_comment`` are
#: documentation-only and cost nothing.
KNOWN_KEYS = frozenset(
    {
        "engagement",
        "allowed_targets",
        "allowed_hostnames",
        "blocked_targets",
        "note",
        "description",
        "_comment",
    }
)

#: Accepted single-label and FQDN shapes (``hunxiang-lab``, ``box.htb``).
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))*$"
)

_DISABLED_VALUES = frozenset({"", "none", "off", "0", "false", "no"})


class ScopeFileError(RuntimeError):
    """A scope file exists but cannot be trusted; the caller must not start."""


@dataclass(frozen=True)
class ScopeSpec:
    """Resolved Rules of Engagement for the current engagement."""

    allowed_targets: tuple[str, ...]
    allowed_hostnames: tuple[str, ...]
    allowed_hostname_suffixes: tuple[str, ...] = ()
    blocked_targets: tuple[str, ...] = ()
    engagement: str = ""
    source: str = "defaults"
    path: Optional[Path] = None
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def from_file(self) -> bool:
        return self.path is not None

    def matches_hostname(self, name: str) -> bool:
        """True when ``name`` is an exact entry or a child of a ``*.suffix`` entry."""
        clean = str(name or "").strip().lower().rstrip(".")
        if not clean:
            return False
        if clean in self.allowed_hostnames:
            return True
        return any(
            clean == suffix or clean.endswith(f".{suffix}")
            for suffix in self.allowed_hostname_suffixes
        )

    def describe(self) -> str:
        """One-line summary for startup logs and refusal payloads."""
        origin = f"scope.json ({self.path})" if self.path else "defaults"
        label = f" engagement={self.engagement}" if self.engagement else ""
        hostnames = ",".join(self.allowed_hostnames) or "-"
        if self.allowed_hostname_suffixes:
            wildcards = ",".join(f"*.{s}" for s in self.allowed_hostname_suffixes)
            hostnames = f"{hostnames},{wildcards}" if self.allowed_hostnames else wildcards
        return (
            f"targets={','.join(self.allowed_targets)} "
            f"hostnames={hostnames} "
            f"source={origin}{label}"
        )


# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------


def resolve_scope_path(project_root: Path) -> Optional[Path]:
    """Return the scope file to load, or ``None`` when the defaults apply.

    ``GRAPHOUND_SCOPE_FILE`` wins when set (an explicitly named file is
    honoured even when missing -- that is a hard error, not a silent fallback).
    Otherwise ``<project_root>/scope.json`` is used when it exists.
    """
    raw = os.environ.get(SCOPE_FILE_ENV)
    if raw is not None:
        value = raw.strip()
        if value.lower() in _DISABLED_VALUES:
            return None
        return Path(value).expanduser()
    candidate = project_root / "scope.json"
    return candidate if candidate.is_file() else None


# ---------------------------------------------------------------------------
# Loading / validation
# ---------------------------------------------------------------------------


def load_scope_file(
    path: Optional[Path],
    *,
    default_targets: Sequence[str],
    default_hostnames: Iterable[str],
    hard_blocked_cidrs: Sequence[str],
    blocked_hostnames: Iterable[str] = (),
    management_cidr: str = "",
    target_vm_cidr: str = "",
) -> ScopeSpec:
    """Load and validate ``path``; fall back to the defaults when it is ``None``."""
    defaults = ScopeSpec(
        allowed_targets=tuple(default_targets),
        allowed_hostnames=tuple(sorted({h.lower() for h in default_hostnames})),
        blocked_targets=(),
    )
    if path is None:
        return defaults

    path = Path(path)
    if not path.is_file():
        raise ScopeFileError(
            f"Scope file {path} does not exist (unset {SCOPE_FILE_ENV} to use the defaults)."
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ScopeFileError(f"Scope file {path} is unreadable or not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ScopeFileError(f"Scope file {path} must contain a JSON object, got {type(raw).__name__}.")

    unknown = sorted(set(raw) - KNOWN_KEYS)
    if unknown:
        raise ScopeFileError(
            f"Scope file {path} has unknown key(s) {unknown}. "
            f"Allowed: {sorted(KNOWN_KEYS)}. Refusing to guess what a typo meant."
        )

    hard_blocked = _networks(hard_blocked_cidrs, path, "hardcoded blocked floor")

    extra_blocked = _cidr_list(raw.get("blocked_targets", []), path, "blocked_targets")
    blocked_all = list(hard_blocked)
    for net in extra_blocked:
        if not any(_is_subnet_of(net, hard) for hard in hard_blocked):
            blocked_all.append(net)

    targets = _cidr_list(raw.get("allowed_targets"), path, "allowed_targets", required=True)
    management = _network_or_none(management_cidr)
    target_vm = _network_or_none(target_vm_cidr)
    for net in targets:
        for hard in hard_blocked:
            if _overlaps(net, hard):
                raise ScopeFileError(
                    f"Scope file {path}: allowed_targets entry {net} overlaps the blocked "
                    f"range {hard}. The blocked floor cannot be widened by a scope file."
                )
        for blocked in blocked_all:
            if _overlaps(net, blocked):
                raise ScopeFileError(
                    f"Scope file {path}: allowed_targets entry {net} overlaps "
                    f"blocked_targets entry {blocked}. Remove one of them."
                )
        if management is not None and _overlaps(net, management):
            if target_vm is None or not _is_subnet_of(net, target_vm):
                raise ScopeFileError(
                    f"Scope file {path}: allowed_targets entry {net} touches the management LAN "
                    f"{management}. Only the Target Range VM ({target_vm_cidr or 'target VM'}) is in "
                    "scope there -- that subnet also carries the agent VM and the hypervisor."
                )

    hostnames_raw = raw.get("allowed_hostnames", list(defaults.allowed_hostnames))
    hostnames, suffixes = _hostname_list(hostnames_raw, path, "allowed_hostnames")
    _reject_loopback_hostnames(hostnames, suffixes, blocked_hostnames, path)

    engagement = raw.get("engagement", "")
    if not isinstance(engagement, str):
        raise ScopeFileError(f"Scope file {path}: 'engagement' must be a string.")

    notes = tuple(
        str(raw[key]) for key in ("note", "description", "_comment") if raw.get(key)
    )
    return ScopeSpec(
        allowed_targets=tuple(str(net) for net in targets),
        allowed_hostnames=hostnames,
        allowed_hostname_suffixes=suffixes,
        blocked_targets=tuple(
            str(net) for net in blocked_all if not any(_is_subnet_of(net, h) for h in hard_blocked)
        ),
        engagement=engagement.strip(),
        source=str(path),
        path=path,
        notes=notes,
    )


# ---------------------------------------------------------------------------
# Small validators
# ---------------------------------------------------------------------------


def _overlaps(a, b) -> bool:
    """Version-safe ``a.overlaps(b)`` -- mixed IPv4/IPv6 raises in ipaddress."""
    return a.version == b.version and a.overlaps(b)


def _is_subnet_of(a, b) -> bool:
    """Version-safe ``a.subnet_of(b)``."""
    return a.version == b.version and a.subnet_of(b)


def _networks(cidrs: Sequence[str], path: Path, label: str) -> list:
    networks = []
    for cidr in cidrs:
        try:
            networks.append(ipaddress.ip_network(str(cidr), strict=False))
        except ValueError as exc:  # pragma: no cover - constants are valid
            raise ScopeFileError(f"Invalid {label} entry {cidr!r}: {exc}") from exc
    return networks


def _network_or_none(cidr: str):
    if not cidr:
        return None
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:  # pragma: no cover - constants are valid
        return None


def _cidr_list(
    value: object, path: Path, key: str, required: bool = False
) -> list:
    missing = value is None or value == [] or value == ""
    if missing:
        if required:
            raise ScopeFileError(
                f"Scope file {path}: '{key}' is required and must be a non-empty list of "
                "CIDRs (a single host as /32). An empty allowlist is not a scope."
            )
        return []
    if not isinstance(value, list):
        raise ScopeFileError(
            f"Scope file {path}: '{key}' must be a list of CIDRs (single hosts as /32), "
            f"got {type(value).__name__}."
        )
    networks = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ScopeFileError(f"Scope file {path}: '{key}' entries must be strings, got {item!r}.")
        try:
            networks.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError as exc:
            raise ScopeFileError(
                f"Scope file {path}: '{key}' entry {item!r} is not a valid IP or CIDR: {exc}"
            ) from exc
    return networks


def _hostname_list(value: object, path: Path, key: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split ``allowed_hostnames`` into exact names and ``*.suffix`` children rules.

    ``*.example.com`` authorizes ``example.com`` and every child of it
    (``box.example.com``, ``a.b.example.com``) while a plain entry stays exact.
    The wildcard may only be the leading label.
    """
    if not isinstance(value, list):
        raise ScopeFileError(f"Scope file {path}: '{key}' must be a list of hostnames.")
    exact: list[str] = []
    suffixes: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ScopeFileError(f"Scope file {path}: '{key}' entries must be strings, got {item!r}.")
        name = item.strip().lower().rstrip(".")
        if not name:
            raise ScopeFileError(f"Scope file {path}: '{key}' entry {item!r} is empty.")
        if name.startswith("*."):
            suffix = name[2:]
            if not _HOSTNAME_RE.match(suffix):
                raise ScopeFileError(
                    f"Scope file {path}: '{key}' entry {item!r} is not a valid domain "
                    '(use "*.example.com", not "*.com" typos or wildcards mid-name).'
                )
            if suffix not in suffixes:
                suffixes.append(suffix)
            continue
        if "*" in name:
            raise ScopeFileError(
                f"Scope file {path}: '{key}' entry {item!r} is a wildcard mid-name. "
                'Only a leading "*.domain" is supported.'
            )
        if not _HOSTNAME_RE.match(name):
            raise ScopeFileError(
                f"Scope file {path}: '{key}' entry {item!r} is not a valid hostname."
            )
        exact.append(name)
    return tuple(sorted(set(exact))), tuple(sorted(set(suffixes)))


def _reject_loopback_hostnames(
    hostnames: Sequence[str],
    suffixes: Sequence[str],
    blocked_hostnames: Iterable[str],
    path: Path,
) -> None:
    blocked = {h.lower() for h in blocked_hostnames}
    for name in hostnames:
        if name in blocked:
            raise ScopeFileError(
                f"Scope file {path}: hostname {name!r} always resolves to the agent VM "
                "(the localhost self-scan trap) and can never be a target."
            )
    for suffix in suffixes:
        # *.localhost would make every <x>.localhost a target, i.e. the agent VM.
        if suffix in blocked or any(name.endswith(f".{suffix}") for name in blocked):
            raise ScopeFileError(
                f"Scope file {path}: wildcard '*.{suffix}' covers loopback hostnames "
                "and can never be a target."
            )
