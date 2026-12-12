"""Central configuration for the GraphHound RoE proxy / graph engine.

Contains the deterministic constants: subnet boundaries, filesystem paths,
the timeout hierarchy, and prompt-context (Top-K) budgets.

The authorized target set is the one input that changes per engagement, so it
is read from an optional ``scope.json`` (see ``agent/core/scope_file.py``) at
import time -- one file read, no other I/O, and the shipped lab defaults apply
when the file is absent. Nothing else here imports project code or performs
I/O, so it stays safe to import from tests, the MCP proxy, the graph engine
and CLI helpers alike.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Final

from agent.core import scope_file

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
PROJECT_VERSION: Final[str] = "0.1.0"
PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parents[2]
DATA_DIR: Final[Path] = PROJECT_ROOT / "data"
ASSET_GRAPH_PATH: Final[Path] = DATA_DIR / "asset_graph.json"
FAILURE_DOSSIER_PATH: Final[Path] = DATA_DIR / "failure_dossier.jsonl"
#: One JSON line per guarded tool call (ingest / duplicate / blocked).
RUN_EVENTS_PATH: Final[Path] = DATA_DIR / "run_events.jsonl"
LOG_DIR: Final[Path] = DATA_DIR / "logs"

# ---------------------------------------------------------------------------
# Rules of Engagement (RoE) network scope
# ---------------------------------------------------------------------------
#: Docker challenge bridges on the Target Range VM (source of routed targets).
CHALLENGE_CIDR: Final[str] = "172.16.0.0/12"
#: The only authorized Management-LAN address (Target Range VM itself).
TARGET_VM_IP: Final[str] = "192.168.87.20"
TARGET_VM_CIDR: Final[str] = f"{TARGET_VM_IP}/32"

#: Everything a scan is allowed to touch when no ``scope.json`` is present.
DEFAULT_ALLOWED_TARGET_CIDRS: Final[tuple[str, ...]] = (CHALLENGE_CIDR, TARGET_VM_CIDR)

#: Management LAN shared by the Agent VM, Target VM and the hypervisor host.
MGMT_SUBNET: Final[str] = "192.168.87.0/24"
AGENT_VM_IP: Final[str] = "192.168.87.10"
HOST_BRIDGE_IP: Final[str] = "192.168.87.1"

#: Hardcoded block floor. A ``scope.json`` may ADD to it, never remove from it.
HARD_BLOCKED_CIDRS: Final[tuple[str, ...]] = (
    "0.0.0.0/8",  # "this network" / wildcard binds
    "127.0.0.0/8",  # loopback: hits the Agent VM itself, not the challenge
    "169.254.0.0/16",  # link-local / cloud metadata
    "224.0.0.0/4",  # multicast
    "240.0.0.0/4",  # reserved
    "::1/128",  # IPv6 loopback
    "fc00::/7",  # IPv6 unique-local
    "fe80::/10",  # IPv6 link-local
)

#: Literal hostnames that always resolve to the Agent VM (self-scan trap).
BLOCKED_HOSTNAMES: Final[frozenset[str]] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "localhost6",
        "localhost6.localdomain6",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "broadcasthost",
        "0.0.0.0",
        "::",
        "::1",
        "metadata.google.internal",
    }
)

#: Shipped default of hostnames resolvable into the lab (kept narrow: the
#: air-gapped range is addressed by IP, so this set only names the lab itself).
DEFAULT_ALLOWED_HOSTNAMES: Final[frozenset[str]] = frozenset({"hunxiang-lab", "target-vm"})

#: Control-plane ports (kali-server-mcp, LLM reverse tunnel). Never probe them
#: as "targets": they are the agent's own infrastructure.
CONTROL_PLANE_PORTS: Final[frozenset[int]] = frozenset({5000, 8888})

#: MCP / proxy listeners.
KALI_MCP_HOST: Final[str] = "127.0.0.1"
KALI_MCP_PORT: Final[int] = 5000
ROE_PROXY_HOST: Final[str] = "127.0.0.1"
ROE_PROXY_PORT: Final[int] = 5001
ROE_PROXY_MCP_PATH: Final[str] = "/mcp"

#: Upstream MCP transport. ``auto`` probes Streamable HTTP (``POST /mcp``) and
#: falls back to the legacy MCP-SSE transport (``GET /sse`` + endpoint POST).
UPSTREAM_MODE: Final[str] = os.environ.get("GRAPHOUND_UPSTREAM_MODE", "auto").strip().lower()
#: SSE announcement endpoint on kali-server-mcp (Flask builds expose ``/sse``).
UPSTREAM_SSE_PATH: Final[str] = os.environ.get("GRAPHOUND_UPSTREAM_SSE_PATH", "/sse")

# ---------------------------------------------------------------------------
# Timeout hierarchy (strictly ordered, asserted below)
# ---------------------------------------------------------------------------
#: Timeout for the Kali subprocess executed by kali-server-mcp.
KALI_SUBPROCESS_TIMEOUT: Final[int] = 240
#: Timeout the RoE proxy allows for the upstream REST/MCP call.
ROE_PROXY_UPSTREAM_TIMEOUT: Final[int] = 270
#: HTTP timeout inside ~/mcp-kali-server/client.py (FastMCP -> REST). Deploy with
#: ``--timeout 285`` so it sits between the proxy and the Hermes MCP timeout.
KALI_MCP_CLIENT_TIMEOUT: Final[int] = 285
#: Timeout Hermes applies to the MCP server connection.
HERMES_MCP_TIMEOUT: Final[int] = 300
#: Short-lived helper calls (health checks, single HTTP probes).
HTTP_PROBE_TIMEOUT: Final[int] = 30

TIMEOUT_HIERARCHY: Final[dict[str, int]] = {
    "kali_subprocess": KALI_SUBPROCESS_TIMEOUT,
    "roe_proxy_upstream": ROE_PROXY_UPSTREAM_TIMEOUT,
    "kali_mcp_client": KALI_MCP_CLIENT_TIMEOUT,
    "hermes_mcp": HERMES_MCP_TIMEOUT,
}


def validate_timeout_hierarchy() -> None:
    """Raise ``ValueError`` unless 240s < 270s < 285s < 300s holds.

    Called at import time so a mis-edit can never silently invert the ordering
    (an inverted hierarchy makes upstream callers drop live scans).
    """
    if not (
        KALI_SUBPROCESS_TIMEOUT
        < ROE_PROXY_UPSTREAM_TIMEOUT
        < KALI_MCP_CLIENT_TIMEOUT
        <= HERMES_MCP_TIMEOUT
    ):
        raise ValueError(
            "Timeout hierarchy violated: expected "
            f"kali_subprocess ({KALI_SUBPROCESS_TIMEOUT}s) < "
            f"roe_proxy_upstream ({ROE_PROXY_UPSTREAM_TIMEOUT}s) < "
            f"kali_mcp_client ({KALI_MCP_CLIENT_TIMEOUT}s) <= "
            f"hermes_mcp ({HERMES_MCP_TIMEOUT}s)"
        )


validate_timeout_hierarchy()

# ---------------------------------------------------------------------------
# Graph / prompt-context budgets
# ---------------------------------------------------------------------------
#: Maximum number of nodes reported back to the LLM per tool call.
TOP_K_DELTA: Final[int] = 10
#: Maximum number of frontier nodes reported in a prompt snapshot.
FRONTIER_TOP_K: Final[int] = 10
#: Hard cap for the Markdown delta so a single response cannot blow the context.
MAX_DELTA_MARKDOWN_CHARS: Final[int] = 1500
#: Hard cap for the fallback diagnostic excerpt (Phase 4).
MAX_DIAGNOSTIC_CHARS: Final[int] = 1500
#: How much tool output is scanned for target hints (URLs / host:port).
HINT_SCAN_MAX_CHARS: Final[int] = 20000
#: Directories the proxy may read to inspect interpreter scripts (read-only).
SCRIPT_SCAN_ROOTS: Final[tuple[str, ...]] = ("/home/kali",)
#: Max bytes read from a script when extracting target hints.
SCRIPT_SCAN_MAX_BYTES: Final[int] = 65536

# ---------------------------------------------------------------------------
# Command-hygiene thresholds
# ---------------------------------------------------------------------------
#: Highest nmap timing template allowed in the shared lab network (-T5 floods).
MAX_TIMING_TEMPLATE: Final[int] = 4
#: Highest packet rate (packets/second) allowed for --min-rate / --max-rate.
MAX_PACKET_RATE: Final[int] = 1000
#: Default bounded scanner invocations advertised by scout_sop.md.
SAFE_NMAP_ARGS: Final[tuple[str, ...]] = ("-sV", "-Pn", "-T4", "--top-ports", "1000")

# ---------------------------------------------------------------------------
# Per-call budget (see agent/core/budget.py and scout_sop.md §2c)
# ---------------------------------------------------------------------------
#: Largest shell ``timeout N`` accepted; above this a call cannot beat the proxy.
MAX_SHELL_TIMEOUT: Final[int] = 240
#: Advisory ceiling for a script's own polling deadline.
MAX_SCRIPT_DEADLINE: Final[int] = 180
#: Advisory ceiling for a single HTTP probe timeout inside a script.
MAX_PROBE_TIMEOUT: Final[int] = 10
#: Proxy operating mode, chosen at startup (--mode / GRAPHOUND_MODE):
#:   engagement -> one graph for the whole engagement; the file IS the log (no reset)
#:   challenge  -> one graph per challenge instance; previous ones are archived in the log
PROXY_MODE: Final[str] = os.environ.get("GRAPHOUND_MODE", "").strip().lower()
#: Active state, refreshed on every call in both modes: this is what the agent
#: and the tooling read when they need "right now".
CURRENT_GRAPH_PATH: Final[Path] = DATA_DIR / "current_graph.json"

#: Engagement scoping: one JSON artefact, one subgraph per challenge/box.
#: Off by default so existing single-graph runs are untouched.
SCOPING_ENABLED: Final[bool] = os.environ.get(
    "GRAPHOUND_SCOPING", "0"
).strip().lower() in {"1", "true", "yes", "on"}
#: auto = instance-per-port on the shared range host, host-wide elsewhere.
#: instance / host force one shape for every target.
SCOPE_MODE: Final[str] = os.environ.get("GRAPHOUND_SCOPE_MODE", "auto").strip().lower()

#: Advisory vocabulary. The proxy, the state skill and the tests all read these,
#: so a new signal cannot be emitted without being documented.
ADVISORY_PREFIX: Final[str] = "⚠"
ADVISORY_TAGS: Final[tuple[str, ...]] = ("BUDGET", "REPEAT", "SURFACE")

#: Refusal markers carried in tool results / JSON-RPC error data.
REFUSAL_ROE: Final[str] = "roe_violation"
REFUSAL_DUPLICATE: Final[str] = "duplicate_action"
REFUSAL_BUDGET: Final[str] = "budget_violation"
REFUSAL_TIMEOUT: Final[str] = "timeout"
REFUSAL_TAGS: Final[tuple[str, ...]] = (
    REFUSAL_ROE,
    REFUSAL_DUPLICATE,
    REFUSAL_BUDGET,
    REFUSAL_TIMEOUT,
)

#: When true, budget violations are refused pre-flight instead of burning a call.
BUDGET_ENFORCE: Final[bool] = os.environ.get(
    "GRAPHOUND_ENFORCE_BUDGET", "1"
).strip().lower() not in {"0", "false", "no", "off"}

# ---------------------------------------------------------------------------
# Active Rules of Engagement (scope.json overrides the shipped defaults)
# ---------------------------------------------------------------------------
#: ``scope.json`` in the project root, or the path in ``GRAPHOUND_SCOPE_FILE``.
#: Unset the variable (or set it to ``none``) to fall back to the lab defaults.
#: A broken file raises at import: the proxy must not start on a guessed scope.
SCOPE_FILE: Final[Path | None] = scope_file.resolve_scope_path(PROJECT_ROOT)
SCOPE: Final[scope_file.ScopeSpec] = scope_file.load_scope_file(
    SCOPE_FILE,
    default_targets=DEFAULT_ALLOWED_TARGET_CIDRS,
    default_hostnames=DEFAULT_ALLOWED_HOSTNAMES,
    hard_blocked_cidrs=HARD_BLOCKED_CIDRS,
    blocked_hostnames=BLOCKED_HOSTNAMES,
    management_cidr=MGMT_SUBNET,
    target_vm_cidr=TARGET_VM_CIDR,
)

#: Everything a scan may touch -- from ``scope.json`` when present, else defaults.
ALLOWED_TARGET_CIDRS: Final[tuple[str, ...]] = SCOPE.allowed_targets
#: Hostnames usable as targets (vhosts are normally reached by IP + Host header).
ALLOWED_HOSTNAMES: Final[frozenset[str]] = frozenset(SCOPE.allowed_hostnames)
#: Parent domains from ``*.domain`` entries: the domain and every child are targets.
ALLOWED_HOSTNAME_SUFFIXES: Final[tuple[str, ...]] = SCOPE.allowed_hostname_suffixes
#: Hardcoded floor plus any ``blocked_targets`` extra from the scope file.
BLOCKED_CIDRS: Final[tuple[str, ...]] = HARD_BLOCKED_CIDRS + SCOPE.blocked_targets

# ---------------------------------------------------------------------------
# Pre-parsed network objects (cheap, import once)
# ---------------------------------------------------------------------------
ALLOWED_NETWORKS: Final[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]] = tuple(
    ipaddress.ip_network(cidr, strict=False) for cidr in ALLOWED_TARGET_CIDRS
)
BLOCKED_NETWORKS: Final[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]] = tuple(
    ipaddress.ip_network(cidr, strict=False) for cidr in BLOCKED_CIDRS
)
MGMT_NETWORK: Final[ipaddress.IPv4Network] = ipaddress.ip_network(MGMT_SUBNET, strict=False)
TARGET_VM_ADDRESS: Final[ipaddress.IPv4Address] = ipaddress.ip_address(TARGET_VM_IP)
