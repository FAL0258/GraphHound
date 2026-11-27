import functools
import ipaddress
import re
import shlex
from typing import Any, Callable, Iterable, List, Optional, Sequence
from urllib.parse import urlparse


class ScopeViolationError(PermissionError):
    """Raised when an operational action violates Rules of Engagement (RoE)."""


# Default authorized network boundaries (Docker lab bridge + loopback)
DEFAULT_ALLOWED_CIDRS = (
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("127.0.0.1/32"),
)

# Strict FQDN scope pattern
DEFAULT_FQDN_REGEX = re.compile(r"^[a-zA-Z0-9-]+\.(internal|local|corp)$")

# Read-only HTTP telemetry methods
ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Shell meta-characters forbidden in CLI arguments
FORBIDDEN_SHELL_CHARS = re.compile(r"[;&|`$><\n\r]")

# Whitelisted CLI reconnaissance binaries and forbidden mutating/script flags
ALLOWED_BINARIES = frozenset({"nmap", "ffuf", "gobuster", "curl"})
FORBIDDEN_CLI_FLAGS = frozenset({
    "--script", "-sC", "-oN", "-oG", "-oA", "-X", "--request", "-d", "--data", "--data-raw"
})


class ScopeValidator:
    """Deterministic, non-LLM Rules of Engagement (RoE) validator."""

    def __init__(
        self,
        allowed_cidrs: Iterable[str] = ("172.16.0.0/12", "127.0.0.1/32"),
        fqdn_pattern: str = r"^[a-zA-Z0-9-]+\.(internal|local|corp)$",
    ) -> None:
        self.allowed_networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in allowed_cidrs
        ]
        self.fqdn_regex = re.compile(fqdn_pattern)

    def validate_host(self, host: str) -> None:
        """Verify target host is either an in-scope IPv4 address or whitelisted FQDN."""
        if not host or not isinstance(host, str):
            raise ScopeViolationError("Empty or invalid target host.")

        clean_host = host.strip().lower()
        # Strip IPv6 brackets or port suffix if passed accidentally
        if ":" in clean_host and not clean_host.startswith("["):
            clean_host = clean_host.split(":", 1)[0]

        try:
            ip_obj = ipaddress.ip_address(clean_host)
            if not any(ip_obj in net for net in self.allowed_networks):
                raise ScopeViolationError(
                    f"Target IP '{ip_obj}' is outside authorized CIDRs: "
                    f"{[str(n) for n in self.allowed_networks]}"
                )
            return
        except ValueError:
            # Not an IP literal; validate against strict FQDN allowlist
            if not self.fqdn_regex.match(clean_host):
                raise ScopeViolationError(
                    f"Target FQDN '{clean_host}' violates scope pattern '{self.fqdn_regex.pattern}'."
                )

    def validate_url(self, url: str) -> None:
        """Validate scheme, hostname, and absence of credentials in target URL."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeViolationError(f"Disallowed URL scheme: '{parsed.scheme}'.")
        if parsed.username or parsed.password:
            raise ScopeViolationError("Embedded URL credentials are prohibited.")
        if not parsed.hostname:
            raise ScopeViolationError(f"Malformed URL missing hostname: '{url}'.")
        self.validate_host(parsed.hostname)

    def validate_http_method(self, method: str) -> None:
        """Enforce strictly read-only HTTP verbs (GET, HEAD, OPTIONS)."""
        upper_method = (method or "GET").strip().upper()
        if upper_method not in ALLOWED_HTTP_METHODS:
            raise ScopeViolationError(
                f"Mutating HTTP method '{upper_method}' blocked. Allowed: {sorted(ALLOWED_HTTP_METHODS)}"
            )

    def validate_command_args(self, args: Sequence[str]) -> List[str]:
        """Enforce List[str] subprocess arguments with zero shell meta-characters."""
        if isinstance(args, str) or not isinstance(args, Sequence) or len(args) == 0:
            raise ScopeViolationError(
                "Commands must be passed as a non-empty List[str] (shell=False invariant)."
            )

        binary = args[0].split("/")[-1]
        if binary not in ALLOWED_BINARIES:
            raise ScopeViolationError(f"Binary '{binary}' is not in read-only allowlist.")

        validated: List[str] = []
        target_found = False

        for idx, token in enumerate(args):
            if not isinstance(token, str):
                raise ScopeViolationError("All command arguments must be strings.")
            if FORBIDDEN_SHELL_CHARS.search(token):
                raise ScopeViolationError(
                    f"Shell injection meta-character detected in argument: '{token}'."
                )
            if token in FORBIDDEN_CLI_FLAGS or token.startswith("--script="):
                raise ScopeViolationError(
                    f"Mutating or NSE script flag '{token}' is prohibited by RoE."
                )

            # Check URLs or bare IP/FQDN target arguments
            if idx > 0 and not token.startswith("-"):
                if token.startswith(("http://", "https://")):
                    self.validate_url(token)
                    target_found = True
                elif self._looks_like_target(token):
                    self.validate_host(token)
                    target_found = True

            validated.append(token)

        if not target_found:
            raise ScopeViolationError("No valid in-scope target IP, FQDN, or URL found in command.")

        return validated

    @staticmethod
    def _looks_like_target(token: str) -> bool:
        """Heuristic to distinguish host/IP positional arguments from port lists or paths."""
        if "/" in token and not token.endswith(("/8", "/12", "/16", "/24", "/32")):
            return False
        try:
            ipaddress.ip_address(token.split(":")[0])
            return True
        except ValueError:
            return "." in token and not token.endswith((".txt", ".json", ".xml", ".list"))


DEFAULT_VALIDATOR = ScopeValidator()


def enforce_scope(
    validator: ScopeValidator = DEFAULT_VALIDATOR,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing RoE invariants before any network or subprocess call."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if "method" in kwargs and kwargs["method"] is not None:
                validator.validate_http_method(kwargs["method"])

            if "url" in kwargs and kwargs["url"] is not None:
                validator.validate_url(kwargs["url"])

            if "host" in kwargs and kwargs["host"] is not None:
                validator.validate_host(kwargs["host"])

            if "target" in kwargs and kwargs["target"] is not None:
                target_val = kwargs["target"]
                if str(target_val).startswith(("http://", "https://")):
                    validator.validate_url(target_val)
                else:
                    validator.validate_host(target_val)

            if "cmd" in kwargs and kwargs["cmd"] is not None:
                validator.validate_command_args(kwargs["cmd"])

            return func(*args, **kwargs)

        return wrapper

    return decorator


def validate_raw_shell_string(
    raw_cmd: str, validator: ScopeValidator = DEFAULT_VALIDATOR
) -> List[str]:
    """Safely tokenize a raw CLI string (e.g., from MCP) and validate against RoE."""
    if FORBIDDEN_SHELL_CHARS.search(raw_cmd):
        raise ScopeViolationError("Shell chaining or substitution characters are forbidden.")
    tokens = shlex.split(raw_cmd)
    return validator.validate_command_args(tokens)