"""Deterministic Rules-of-Engagement (RoE) guardrails.

This module is the *only* place that decides whether a target or a command is
allowed to run. It is intentionally boring: pure functions, explicit CIDR
maths and stable error strings. No LLM, no heuristics that can be talked out
of a decision.

Scope (see ``agent/core/scope_file.py``, ``agent/core/config.py`` and ``README.md``):

* **Allow** whatever the active ``scope.json`` lists -- by default
  ``172.16.0.0/12`` (routed challenge containers) and the Target Range VM
  address ``192.168.87.20``. A scope file replaces that set; it can never
  reach anything outside it.
* **Block** loopback (``127.0.0.0/8``, ``localhost``, ``::1``), wildcard binds
  (``0.0.0.0``), the rest of the management LAN (``192.168.87.0/24``), the
  control plane ports (``5000`` MCP, ``8888`` LLM tunnel) and any address
  outside the authorized set. The blocked floor is hardcoded: a scope file
  may add to it, never remove from it.

Every rejection carries a remediation hint so the agent can fix the call in
the next turn instead of retrying the same mistake.
"""

from __future__ import annotations

import functools
import ipaddress
import re
import shlex
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence
from urllib.parse import urlparse

from agent.core import config
from agent.core.urls import safe_port

# ---------------------------------------------------------------------------
# Error types
# ---------------------------------------------------------------------------


class ScopeViolationError(PermissionError):
    """Raised when a target or command violates the Rules of Engagement."""


class LoopbackTargetError(ScopeViolationError):
    """Target resolves to the Agent VM itself (the ``localhost`` trap)."""


class WildcardTargetError(ScopeViolationError):
    """Target is a wildcard/unspecified address such as ``0.0.0.0``."""


class ManagementTargetError(ScopeViolationError):
    """Target sits on the management LAN (agent/self/hypervisor addresses)."""


class OutOfScopeTargetError(ScopeViolationError):
    """Target is a public/WAN address or a private address outside the lab."""


class ControlPlaneTargetError(ScopeViolationError):
    """Target points at the agent control plane (kali MCP / LLM tunnel)."""


class CommandViolationError(ScopeViolationError):
    """Shell command failed the hygiene gate."""


class DestructiveCommandError(CommandViolationError):
    """Command would mutate the agent host, network stack or filesystem."""


class FloodRateError(CommandViolationError):
    """Scanner flags would flood the shared lab network."""


# ---------------------------------------------------------------------------
# Static policy tables
# ---------------------------------------------------------------------------

#: Read-only HTTP verbs. Anything that mutates state needs a human decision.
ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: Shell metacharacters that only make sense for command chaining/substitution.
FORBIDDEN_SHELL_CHARS = re.compile(r"[;|`$\n\r<>]")

#: Explicit chaining operators (a bare '&' stays legal inside URL query strings).
SHELL_CHAIN_PATTERN = re.compile(r"&&|\|\|")

#: Binaries that mutate the host, the network stack, or the agent runtime.
DESTRUCTIVE_BINARIES = frozenset(
    {
        "iptables",
        "ip6tables",
        "nft",
        "ufw",
        "firewall-cmd",
        "netfilter-persistent",
        "nmcli",
        "ip",
        "ifconfig",
        "route",
        "systemctl",
        "service",
        "shutdown",
        "reboot",
        "halt",
        "poweroff",
        "init",
        "kill",
        "pkill",
        "killall",
        "rm",
        "rmdir",
        "mv",
        "cp",
        "dd",
        "mkfs",
        "mount",
        "umount",
        "chmod",
        "chown",
        "useradd",
        "userdel",
        "usermod",
        "passwd",
        "sudo",
        "su",
        "docker",
        "docker-compose",
        "podman",
        "apt",
        "apt-get",
        "dpkg",
        "pip",
        "pip3",
        "npm",
        "crontab",
        "modprobe",
        "insmod",
        "sysctl",
        "hostnamectl",
        "timedatectl",
        "visudo",
    }
)

#: Interpreters allowed by the shell-payload (``/api/command``) policy only;
#: argv/scanner mode still refuses them because they are not recon binaries.
ALLOWED_INTERPRETERS = frozenset({"bash", "sh", "zsh", "dash", "python", "python3", "perl", "ruby", "php"})

#: Read-only local utilities needed by exploit/pivot steps (still air-gapped).
LOCAL_UTILITY_BINARIES = frozenset(
    {
        "cat",
        "ls",
        "id",
        "whoami",
        "pwd",
        "echo",
        "printf",
        "grep",
        "egrep",
        "fgrep",
        "head",
        "tail",
        "sort",
        "uniq",
        "wc",
        "cut",
        "tr",
        "sed",
        "awk",
        "find",
        "file",
        "strings",
        "xxd",
        "hexdump",
        "base64",
        "md5sum",
        "sha256sum",
        "tar",
        "unzip",
        "gzip",
        "gunzip",
        "jq",
        "env",
        "printenv",
        "hostname",
        "uname",
        "ps",
        "ss",
        "netstat",
        "ping",
        "ping6",
        "traceroute",
        "telnet",
        "smbclient",
        "smbmap",
        "ldapsearch",
        "rpcclient",
        "showmount",
        "mysql",
        "psql",
        "redis-cli",
    }
)

#: Reconnaissance binaries the proxy is willing to forward.
ALLOWED_BINARIES = frozenset(
    {
        "nmap",
        "ffuf",
        "gobuster",
        "dirb",
        "feroxbuster",
        "curl",
        "httpx",
        "whatweb",
        "nikto",
        "nuclei",
        "wpscan",
        "sqlmap",
        "dig",
        "host",
        "nslookup",
        "whois",
        "nc",
        "ncat",
        "openssl",
        "searchsploit",
    }
) | LOCAL_UTILITY_BINARIES

#: Flags that hand control to a script engine or write artefacts to disk.
FORBIDDEN_GENERIC_FLAGS = frozenset(
    {
        "--script",
        "--script-args",
        "--script-args-file",
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-delete",
        "--os-shell",
        "--os-pwn",
        "--os-cmd",
        "--file-write",
        "--file-dest",
        "--eval",
        "-K",
        "--config",
        "-iR",
        "--iflist",
        "--spoof-mac",
    }
)

#: nmap flags that write scan output to a file (``-oX -`` stays allowed).
FORBIDDEN_NMAP_OUTPUT_FLAGS = frozenset({"-oN", "-oG", "-oA", "-oS", "-oH"})

#: curl/ffuf/wpscan flags that mutate the target or touch the filesystem.
FORBIDDEN_WRITE_FLAGS = frozenset(
    {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T", "--upload-file", "-o", "-O", "--output"}
)

#: Reasonable file extensions that identify a local wordlist/path argument.
_LOCAL_FILE_SUFFIXES = (
    ".txt",
    ".json",
    ".xml",
    ".list",
    ".lst",
    ".csv",
    ".conf",
    ".yaml",
    ".yml",
    ".html",
    ".md",
)

_URL_PREFIXES = ("http://", "https://")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HOST_PORT_RE = re.compile(r"^(?P<host>[A-Za-z0-9._-]+):(?P<port>\d{1,5})$")
_FQDN_RE = re.compile(r"^(?=[a-zA-Z0-9-.]{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
_URL_IN_TEXT_RE = re.compile(r"\bhttps?://[^\s'\"<>]+", re.IGNORECASE)
_IPV4_IN_TEXT_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

#: Command position inside a shell payload: start, after ; & | && || $( or backtick.
_COMMAND_POSITION_RE = re.compile(
    r"(?:^|[;&|]{1,2}|\$\(|`|\n)\s*(?:sudo\s+)?([A-Za-z0-9_./-]+)"
)
_RM_FORCE_RE = re.compile(r"\brm\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*[rf]", re.IGNORECASE)
_FLOOD_SCAN_RE = re.compile(
    r"\bnmap\b[^\n;&|]*(?:-T5\b|--min-rate[=\s]\d{4,}|--max-rate[=\s]\d{4,})",
    re.IGNORECASE,
)
_QUOTED_PAYLOAD_RE = re.compile(r"'([^']{1,2000})'|\"([^\"]{1,2000})\"")

_LOCALHOST_HINT = (
    "This is the localhost self-scan trap: localhost/127.0.0.1 belongs to the "
    "Agent VM, so the scan never reaches the challenge container. HunXiang may "
    "hand back 'http://localhost:<port>'. Rewrite it to the published port on the "
    f"Target Range VM (http://{config.TARGET_VM_IP}:<port>) or to the routed "
    f"container address inside {config.CHALLENGE_CIDR}."
)

#: Wildcard/unspecified bind addresses (never a real scan target).
_WILDCARD_HOSTS = frozenset({"0.0.0.0", "::", "[::]", "*"})


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _allowed_cidrs_text() -> str:
    return ", ".join(config.ALLOWED_TARGET_CIDRS)


def normalize_host(value: str) -> str:
    """Lowercase/strip a host token and remove IPv6 brackets or a port suffix."""
    host = str(value).strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif host.count(":") == 1:
        candidate, _, port = host.partition(":")
        if port.isdigit() or port.startswith(("{", "$", "<")):
            host = candidate  # real port, or an unresolved placeholder like {port}
    return host


def _is_loopback_name(host: str) -> bool:
    return host in config.BLOCKED_HOSTNAMES or host.endswith(".localhost")


def is_localhost(value: str) -> bool:
    """True when ``value`` is the Agent VM itself (loopback name or IP)."""
    host = normalize_host(value)
    if not host:
        return False
    if _is_loopback_name(host):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _target_hint(host: str) -> str:
    if _is_loopback_name(host):
        return _LOCALHOST_HINT
    if ":" in host:
        return (
            "Only http/https URLs are valid scan targets; the host must be a "
            f"routed lab IP ({_allowed_cidrs_text()})."
        )
    return (
        f"Allowed targets are {_allowed_cidrs_text()} only. Ask HunXiang for the "
        "challenge's routed 172.16.x.x container IP, or use the Target Range VM "
        f"address {config.TARGET_VM_IP} with its published port."
    )


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------


class ScopeValidator:
    """Deterministic, non-LLM Rules of Engagement validator."""

    def __init__(
        self,
        allowed_cidrs: Iterable[str] = config.ALLOWED_TARGET_CIDRS,
        blocked_cidrs: Iterable[str] = config.BLOCKED_CIDRS,
        management_cidr: str = config.MGMT_SUBNET,
        control_plane_ports: Iterable[int] = config.CONTROL_PLANE_PORTS,
        allowed_hostnames: Iterable[str] = config.ALLOWED_HOSTNAMES,
        allowed_hostname_suffixes: Iterable[str] = config.ALLOWED_HOSTNAME_SUFFIXES,
    ) -> None:
        self.allowed_networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in allowed_cidrs
        ]
        self.blocked_networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in blocked_cidrs
        ]
        self.management_network = ipaddress.ip_network(management_cidr, strict=False)
        self.control_plane_ports = frozenset(int(p) for p in control_plane_ports)
        self.allowed_hostnames = frozenset(h.lower() for h in allowed_hostnames)
        self.allowed_hostname_suffixes = frozenset(
            (s[2:] if s.startswith("*.") else s).lower() for s in allowed_hostname_suffixes
        )

    # -- targets ---------------------------------------------------------

    def validate_host(self, host: str) -> str:
        """Validate a host/IP token and return its normalized form."""
        if host is None or not isinstance(host, str) or not host.strip():
            raise ScopeViolationError("Empty or invalid target host.")

        clean = normalize_host(host)
        if not clean:
            raise ScopeViolationError(f"Empty or invalid target host: {host!r}.")

        if clean in _WILDCARD_HOSTS:
            raise WildcardTargetError(
                f"RoE rejection: '{host}' is a wildcard bind address, not a host. "
                f"Use the concrete challenge IP from {config.CHALLENGE_CIDR}."
            )

        if _is_loopback_name(clean):
            raise LoopbackTargetError(
                f"RoE rejection: '{host}' points at the Agent VM loopback. {_LOCALHOST_HINT}"
            )

        try:
            address = ipaddress.ip_address(clean)
        except ValueError:
            return self._validate_hostname(clean, host)

        if address.is_unspecified:
            raise WildcardTargetError(
                f"RoE rejection: '{address}' is a wildcard bind address, not a host. "
                f"Use the concrete challenge IP from {config.CHALLENGE_CIDR}."
            )
        if address.is_loopback:
            raise LoopbackTargetError(
                f"RoE rejection: '{address}' is loopback. {_LOCALHOST_HINT}"
            )
        if any(address in net for net in self.blocked_networks):
            raise OutOfScopeTargetError(
                f"RoE rejection: '{address}' is in a reserved/blocked range. "
                f"Allowed: {_allowed_cidrs_text()}."
            )

        allowed = any(address in net for net in self.allowed_networks)
        if address in self.management_network:
            if allowed:
                return str(address)  # the Target Range VM itself
            raise ManagementTargetError(
                f"RoE rejection: '{address}' is on the management LAN "
                f"({config.MGMT_SUBNET}). That is the agent/hypervisor side "
                f"({config.AGENT_VM_IP} self, {config.HOST_BRIDGE_IP} host). "
                f"The only management address in scope is the Target Range VM "
                f"{config.TARGET_VM_IP}; challenge containers live in "
                f"{config.CHALLENGE_CIDR}."
            )
        if not allowed:
            kind = "private" if address.is_private else "public/WAN"
            raise OutOfScopeTargetError(
                f"RoE rejection: '{address}' is a {kind} address outside the "
                f"authorized scope. Allowed: {_allowed_cidrs_text()}. The lab is "
                "air-gapped; do not reach for the internet."
            )
        return str(address)

    def _validate_hostname(self, clean: str, original: str) -> str:
        if clean in self.allowed_hostnames:
            return clean
        # A `*.domain` scope entry authorizes the domain and every child of it.
        for suffix in self.allowed_hostname_suffixes:
            if clean == suffix or clean.endswith(f".{suffix}"):
                return clean
        if not _FQDN_RE.match(clean):
            raise ScopeViolationError(
                f"RoE rejection: '{original}' is not a valid IP or hostname. "
                + _target_hint(clean)
            )
        raise OutOfScopeTargetError(
            f"RoE rejection: hostname '{clean}' cannot be proven in scope. Connect "
            f"by the routed IP instead: {config.TARGET_VM_IP} (Target Range VM) or "
            f"the challenge container inside {config.CHALLENGE_CIDR}. For an "
            "engagement that owns a domain, add it to allowed_hostnames in "
            'scope.json as "*.example.com" to authorize its children.'
        )

    def validate_host_port(self, value: str) -> tuple[str, Optional[int]]:
        """Validate ``host``, ``host:port`` or a URL and return ``(host, port)``."""
        text = str(value).strip()
        if text.startswith(_URL_PREFIXES):
            self.validate_url(text)
            parsed = urlparse(text)
            return normalize_host(parsed.hostname or ""), safe_port(parsed)

        match = _HOST_PORT_RE.match(text)
        if match and not _IPV4_RE.match(text):
            host, port = match.group("host"), int(match.group("port"))
        else:
            host, port = text, None

        self.validate_host(host)
        if port is not None:
            self.validate_port(port, host)
        return normalize_host(host), port

    def validate_port(self, port: int, host: str = "") -> int:
        """Reject agent-side control-plane ports; remote challenge ports are fine.

        ``:5000``/``:8888`` only matter on the Agent VM itself (kali-server-mcp and
        the LLM tunnel). A challenge container may legitimately publish those ports
        on the Target Range VM, so the rule is host-scoped, not port-scoped.
        """
        if port in self.control_plane_ports and (
            is_localhost(host) or host.strip() == config.AGENT_VM_IP
        ):
            raise ControlPlaneTargetError(
                f"RoE rejection: port {port} on '{host}' is the agent control plane "
                f"(kali-server-mcp :5000 / LLM tunnel :8888), not a challenge "
                "service. Pick a port the challenge actually publishes."
            )
        return port

    def validate_url(self, url: str) -> str:
        """Validate scheme, credentials, host and port of a scan URL."""
        parsed = urlparse(str(url).strip())
        if parsed.scheme not in ("http", "https"):
            raise ScopeViolationError(
                f"RoE rejection: URL scheme '{parsed.scheme or '(none)'}' is not "
                "allowed. Use http:// or https:// with an in-scope IP."
            )
        if parsed.username or parsed.password:
            raise ScopeViolationError(
                "RoE rejection: embedded URL credentials are prohibited."
            )
        if not parsed.hostname:
            raise ScopeViolationError(f"RoE rejection: malformed URL missing host: {url!r}")
        self.validate_host(parsed.hostname)
        port = safe_port(parsed)
        if port is not None:
            self.validate_port(port, parsed.hostname)
        return str(url).strip()

    # -- HTTP ------------------------------------------------------------

    def validate_http_method(self, method: str) -> str:
        upper = (method or "GET").strip().upper()
        if upper not in ALLOWED_HTTP_METHODS:
            raise CommandViolationError(
                f"RoE rejection: mutating HTTP method '{upper}' is blocked. "
                f"Allowed methods: {sorted(ALLOWED_HTTP_METHODS)}. Use GET/HEAD for "
                "reconnaissance; exploit delivery is out of scope for the proxy."
            )
        return upper

    # -- commands --------------------------------------------------------

    def validate_command_args(
        self, args: Sequence[str], require_target: bool = True
    ) -> List[str]:
        """Validate an argv list (``shell=False`` invariant) before execution.

        ``require_target=False`` keeps the hygiene checks (destructive binaries,
        shell metachars, floods) but allows target-less commands such as
        ``id``/``cat /flag`` used by a generic ``execute_command`` tool.
        """
        if isinstance(args, str) or not isinstance(args, Sequence) or len(args) == 0:
            raise CommandViolationError(
                "RoE rejection: commands must be a non-empty List[str] "
                "(shell=False invariant), never a single shell string."
            )

        tokens: List[str] = []
        for token in args:
            if not isinstance(token, str):
                raise CommandViolationError("RoE rejection: all argv tokens must be strings.")
            tokens.append(token)

        binary = tokens[0].rsplit("/", 1)[-1].strip().lower()
        if binary in DESTRUCTIVE_BINARIES:
            raise DestructiveCommandError(
                f"RoE rejection: '{binary}' mutates the agent host or network stack "
                "and is never allowed. Use the MCP recon tools "
                f"({', '.join(sorted(ALLOWED_BINARIES))}) instead."
            )
        if binary not in ALLOWED_BINARIES:
            raise CommandViolationError(
                f"RoE rejection: '{binary}' is not in the reconnaissance allowlist. "
                f"Allowed: {', '.join(sorted(ALLOWED_BINARIES))}."
            )

        targets: List[str] = []
        for idx, token in enumerate(tokens):
            if FORBIDDEN_SHELL_CHARS.search(token) or SHELL_CHAIN_PATTERN.search(token):
                raise CommandViolationError(
                    f"RoE rejection: shell metacharacter in argument {token!r}. "
                    "Pass argv tokens directly (no pipes, redirects or substitutions)."
                )
            if token in FORBIDDEN_GENERIC_FLAGS or token.startswith("--script="):
                raise DestructiveCommandError(
                    f"RoE rejection: '{token}' enables script execution / file "
                    "access and is disabled in this lab."
                )
            self._check_tool_flags(binary, tokens, idx)

            if idx == 0:
                continue
            target = self._target_from_token(token)
            if target:
                self.validate_host_port(target)
                targets.append(target)

        if not targets and require_target:
            raise ScopeViolationError(
                "RoE rejection: no in-scope target IP/URL found in the command. "
                f"Targets must be in {_allowed_cidrs_text()}."
            )
        return tokens

    def _check_tool_flags(self, binary: str, tokens: Sequence[str], idx: int) -> None:
        token = tokens[idx]
        value = tokens[idx + 1] if idx + 1 < len(tokens) else None

        if binary == "nmap":
            if token in FORBIDDEN_NMAP_OUTPUT_FLAGS:
                raise DestructiveCommandError(
                    f"RoE rejection: '{token}' writes scan output to disk. Use "
                    "'-oX -' so stdout can be parsed into the asset graph."
                )
            if token == "-oX" and value not in (None, "-"):
                raise DestructiveCommandError(
                    "RoE rejection: nmap must stream XML to stdout ('-oX -'); "
                    f"writing to {value!r} is blocked."
                )
            if token in ("-T5", "T5", "--timing=5"):
                raise FloodRateError(
                    f"RoE rejection: '{token}' floods the shared lab network. Use "
                    f"-T{config.MAX_TIMING_TEMPLATE} at most."
                )
            self._check_rate_flag(token, value)

        if binary in {"ffuf", "feroxbuster", "gobuster", "dirb", "wpscan"}:
            if token in {"-d", "--data", "--data-raw", "--data-binary", "-F", "--form"}:
                raise DestructiveCommandError(
                    f"RoE rejection: '{token}' sends a mutating request. Content "
                    "discovery must stay read-only."
                )
            if token in ("-X", "--request") and value:
                if value.strip().upper() not in ALLOWED_HTTP_METHODS:
                    raise CommandViolationError(
                        f"RoE rejection: HTTP method '{value}' is not read-only. "
                        f"Allowed: {sorted(ALLOWED_HTTP_METHODS)}."
                    )

        if binary == "curl":
            if token in FORBIDDEN_WRITE_FLAGS:
                raise DestructiveCommandError(
                    f"RoE rejection: curl flag '{token}' writes files or sends a "
                    "request body. Read-only probes only (-I / -s / plain GET)."
                )
            if token in ("-X", "--request") and value:
                self.validate_http_method(value)

        if binary == "sqlmap" and token in {"--os-shell", "--os-pwn", "--os-cmd"}:
            raise DestructiveCommandError(
                f"RoE rejection: '{token}' grants OS command execution and is "
                "outside the RoE. Extraction/read-only enumeration only."
            )

    @staticmethod
    def _check_rate_flag(token: str, value: Optional[str]) -> None:
        for flag in ("--min-rate", "--max-rate"):
            rate: Optional[int] = None
            if token == flag and value is not None:
                rate = int(value) if value.isdigit() else None
            elif token.startswith(f"{flag}="):
                raw = token.split("=", 1)[1]
                rate = int(raw) if raw.isdigit() else None
            if rate is not None and rate > config.MAX_PACKET_RATE:
                raise FloodRateError(
                    f"RoE rejection: {flag}={rate} exceeds the safe lab ceiling "
                    f"({config.MAX_PACKET_RATE} pps). Keep scans bounded."
                )

    @staticmethod
    def _target_from_token(token: str) -> Optional[str]:
        """Return the token if it looks like a scan target rather than a flag/path."""
        if not token or token.startswith("-"):
            return None
        if token.startswith(_URL_PREFIXES):
            return token
        if "/" in token:
            return None  # wordlist path, CIDR suffix, URL path fragment
        if token.lower().endswith(_LOCAL_FILE_SUFFIXES):
            return None
        if _IPV4_RE.match(token):
            return token
        if _HOST_PORT_RE.match(token) or _FQDN_RE.match(token):
            return token
        return None

    def validate_command_string(
        self, raw_cmd: str, require_target: bool = True
    ) -> List[str]:
        """Tokenize a raw CLI string coming from MCP and validate it."""
        if not isinstance(raw_cmd, str) or not raw_cmd.strip():
            raise CommandViolationError("RoE rejection: empty command string.")
        if FORBIDDEN_SHELL_CHARS.search(raw_cmd):
            raise CommandViolationError(
                "RoE rejection: shell chaining/substitution characters are forbidden."
            )
        try:
            tokens = shlex.split(raw_cmd)
        except ValueError as exc:
            raise CommandViolationError(f"RoE rejection: unparseable command ({exc}).") from exc
        return self.validate_command_args(tokens, require_target=require_target)

    def validate_shell_payload(self, raw_cmd: str, _depth: int = 0) -> str:
        """Denylist-mode validation for a generic shell executor (``/api/command``).

        Exploit steps need pipes, redirection and helper interpreters, so this
        mode does *not* enforce the scanner allowlist. It still blocks:

        * destructive binaries in command position (``rm``, ``iptables``, …),
        * ``rm -rf`` anywhere in the payload,
        * unbounded nmap scans (``-T5``, ``--min-rate`` ≥ 1000),
        * loopback / management / WAN targets and control-plane ports.

        Note: an interpreter (``python3 -c``, ``bash -c``) can still construct a
        loopback connection dynamically. That residual risk is covered by the
        air-gap and the per-run snapshot, not by this text scan.
        """
        text = str(raw_cmd or "")
        if not text.strip():
            raise CommandViolationError("RoE rejection: empty command.")

        for match in _COMMAND_POSITION_RE.finditer(text):
            binary = match.group(1).rsplit("/", 1)[-1].lower()
            if binary in DESTRUCTIVE_BINARIES:
                raise DestructiveCommandError(
                    f"RoE rejection: '{binary}' mutates the agent host or network "
                    "stack and is never allowed, even inside a shell payload."
                )

        if _RM_FORCE_RE.search(text):
            raise DestructiveCommandError(
                "RoE rejection: recursive/forced 'rm' is blocked by policy."
            )
        if _FLOOD_SCAN_RE.search(text):
            raise FloodRateError(
                "RoE rejection: unbounded nmap flags (-T5 / high --min-rate) are "
                f"blocked; use -T{config.MAX_TIMING_TEMPLATE} and rate ≤ "
                f"{config.MAX_PACKET_RATE} pps."
            )

        for url in _URL_IN_TEXT_RE.findall(text):
            self.validate_url(url)
        if re.search(r"\blocalhost\b", text, re.IGNORECASE):
            self.validate_host("localhost")
        for ip in _IPV4_IN_TEXT_RE.findall(text):
            self.validate_host(ip)

        # Recursively inspect quoted payloads so ``bash -c 'iptables -F'`` and
        # ``sh -c "rm -rf /"`` cannot smuggle a destructive command past the
        # command-position check.
        if _depth < 3:
            for quote_match in _QUOTED_PAYLOAD_RE.finditer(text):
                inner = next((group for group in quote_match.groups() if group), "")
                if inner.strip():
                    self.validate_shell_payload(inner, _depth + 1)
        return text

    # -- MCP tool calls --------------------------------------------------

    def validate_tool_arguments(
        self,
        tool_name: str,
        arguments: Optional[Mapping[str, Any]],
        require_target: bool = True,
    ) -> List[str]:
        """Validate every target-bearing field of an MCP ``tools/call`` payload.

        Returns the list of validated targets. Raises ``ScopeViolationError`` on
        the first violation so the proxy can answer without forwarding upstream.
        """
        found: List[str] = []
        if not arguments:
            return found

        for key, value in arguments.items():
            lower_key = str(key).lower()
            if isinstance(value, (dict, list)):
                found.extend(self._walk_nested(value))
                continue
            if not isinstance(value, str) or not value.strip():
                continue

            if lower_key in {"command", "cmd", "shell", "raw_command"}:
                self.validate_command_string(value, require_target=require_target)
                found.append(value)
            elif lower_key in {"url", "uri", "endpoint", "target_url"}:
                self.validate_url(value)
                found.append(value)
            elif lower_key in {"host", "target", "ip", "hostname", "host_ip", "address"}:
                host, _ = self.validate_host_port(value)
                found.append(host)
            else:
                found.extend(self._scan_free_text(value))

        return found

    def _walk_nested(self, value: Any) -> List[str]:
        found: List[str] = []
        if isinstance(value, dict):
            for item in value.values():
                if isinstance(item, (dict, list)):
                    found.extend(self._walk_nested(item))
                elif isinstance(item, str):
                    found.extend(self._scan_free_text(item))
        else:
            for item in value:
                if isinstance(item, (dict, list)):
                    found.extend(self._walk_nested(item))
                elif isinstance(item, str):
                    found.extend(self._scan_free_text(item))
        return found

    def _scan_free_text(self, text: str) -> List[str]:
        """Validate URLs / bare hosts embedded in a free-form argument."""
        found: List[str] = []
        for url in _URL_IN_TEXT_RE.findall(text):
            self.validate_url(url)
            found.append(url)
        if not found:
            stripped = text.strip()
            if _IPV4_RE.match(stripped) or (
                _HOST_PORT_RE.match(stripped) and _IPV4_RE.match(_HOST_PORT_RE.match(stripped).group("host"))
            ):
                self.validate_host_port(stripped)
                found.append(stripped)
        return found


DEFAULT_VALIDATOR = ScopeValidator()


# ---------------------------------------------------------------------------
# Decorator + convenience wrappers
# ---------------------------------------------------------------------------


def enforce_scope(
    validator: ScopeValidator = DEFAULT_VALIDATOR,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing RoE invariants before any network or subprocess call."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if kwargs.get("method") is not None:
                validator.validate_http_method(kwargs["method"])
            if kwargs.get("url") is not None:
                validator.validate_url(kwargs["url"])
            if kwargs.get("host") is not None:
                validator.validate_host(kwargs["host"])
            if kwargs.get("target") is not None:
                target_val = str(kwargs["target"])
                if target_val.startswith(_URL_PREFIXES):
                    validator.validate_url(target_val)
                else:
                    validator.validate_host(target_val)
            if kwargs.get("cmd") is not None:
                validator.validate_command_args(kwargs["cmd"])
            return func(*args, **kwargs)

        return wrapper

    return decorator


def validate_raw_shell_string(
    raw_cmd: str, validator: ScopeValidator = DEFAULT_VALIDATOR
) -> List[str]:
    """Backwards-compatible wrapper around ``validate_command_string``."""
    return validator.validate_command_string(raw_cmd)


def validate_target(value: str, validator: ScopeValidator = DEFAULT_VALIDATOR) -> str:
    """Validate a bare host/IP/URL and return the normalized host or URL."""
    return validator.validate_url(value) if value.strip().startswith(_URL_PREFIXES) else validator.validate_host(value)


__all__ = [
    "ALLOWED_BINARIES",
    "ALLOWED_HTTP_METHODS",
    "ALLOWED_INTERPRETERS",
    "DEFAULT_VALIDATOR",
    "CommandViolationError",
    "ControlPlaneTargetError",
    "DestructiveCommandError",
    "FloodRateError",
    "LoopbackTargetError",
    "ManagementTargetError",
    "OutOfScopeTargetError",
    "ScopeValidator",
    "ScopeViolationError",
    "WildcardTargetError",
    "enforce_scope",
    "is_localhost",
    "normalize_host",
    "validate_raw_shell_string",
    "validate_shell_payload",
    "validate_target",
]
