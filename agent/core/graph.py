"""NetworkX state-graph engine for GraphHound.

Responsibilities
----------------
* Typed ASM schema: ``Host`` -> ``Port`` -> ``Service`` -> ``Endpoint`` plus
  ``Finding`` / ``Execution`` leaves and ``REDIRECTS_TO`` links.
* Atomic JSON persistence (``tempfile`` + fsync + ``os.replace``) so concurrent
  MCP calls can never publish a half-written ``data/asset_graph.json``.
* ``ingest_observation()``: the single, scope-checked entry point that turns
  parsed tool output into graph mutations.
* ``snapshot()`` + ``compute_top_k_delta()``: bounded (Top-K) deltas and a
  ranked exploration frontier so the LLM sees structured change instead of raw
  scanner stdout.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

import networkx as nx

from agent.core import config
from agent.core.urls import looks_like_template, safe_port

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


class NodeType(str, Enum):
    HOST = "Host"
    PORT = "Port"
    SERVICE = "Service"
    ENDPOINT = "Endpoint"
    FINDING = "Finding"
    EXECUTION = "Execution"


class ScanStatus(str, Enum):
    UNSCANNED = "unscanned"
    IN_PROGRESS = "in_progress"
    SCANNED = "scanned"


class EdgeRelation(str, Enum):
    HAS_PORT = "HAS_PORT"
    RUNS_SERVICE = "RUNS_SERVICE"
    EXPOSES_ENDPOINT = "EXPOSES_ENDPOINT"
    HAS_FINDING = "HAS_FINDING"
    REDIRECTS_TO = "REDIRECTS_TO"


#: Paths that usually hide source, secrets or admin surfaces.
HIGH_VALUE_PATH_TOKENS: Tuple[str, ...] = (
    ".git",
    ".env",
    ".map",
    ".bak",
    ".sql",
    "swagger",
    "openapi",
    "graphql",
    "actuator",
    "admin",
    "internal",
    "backup",
    "config",
    "debug",
    "metrics",
    "console",
    "upload",
)

#: Extensions that usually imply server-side logic worth fuzzing/exploiting.
DYNAMIC_PATH_SUFFIXES: Tuple[str, ...] = (
    ".php",
    ".cgi",
    ".asp",
    ".aspx",
    ".jsp",
    ".jspx",
    ".pl",
    ".py",
    ".do",
    ".action",
)

_NOISY_STATUS = (404, 410)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def atomic_write_json(path: str | Path, payload: Any) -> Path:
    """Write JSON atomically: temp file in the same directory + fsync + os.replace."""
    target_path = Path(path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target_path.parent), prefix=f".{target_path.stem}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(_json_safe(payload), handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target_path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target_path


def _json_safe(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v) for v in value]
    return str(value)


def assert_in_scope(host: str) -> str:
    """Reject the loopback/wildcard/management trap at the graph boundary.

    IP literals are validated against the full RoE allowlist. Non-loopback
    hostnames are accepted as *vhost labels* (``portal.internal`` is a routing
    label on an in-scope IP, not a reachable host) - but ``localhost`` and
    friends are refused, which is exactly the trap described in README.md.
    """
    from agent.core.safety import DEFAULT_VALIDATOR, is_localhost, normalize_host

    text = str(host).strip()
    if is_localhost(text):
        DEFAULT_VALIDATOR.validate_host(text)  # raises LoopbackTargetError
    try:
        ipaddress.ip_address(normalize_host(text))
    except ValueError:
        return text.lower()
    return DEFAULT_VALIDATOR.validate_host(text)


def _node_summary(node_id: str, data: Mapping[str, Any]) -> str:
    node_type = data.get("node_type", "?")
    if node_type == NodeType.ENDPOINT.value:
        status = data.get("status_code")
        suffix = f" [{status}]" if status is not None else ""
        return f"{data.get('url', node_id)}{suffix}"
    if node_type == NodeType.SERVICE.value:
        bits = [data.get("name") or data.get("kind") or "service"]
        if data.get("product"):
            bits.append(str(data["product"]))
        if data.get("version"):
            bits.append(str(data["version"]))
        target = data.get("url") or f"{data.get('ip')}:{data.get('port')}"
        return f"{' '.join(bits)} @ {target}"
    if node_type == NodeType.PORT.value:
        return f"{data.get('ip')}:{data.get('port')}/{data.get('proto', 'tcp')}"
    if node_type == NodeType.HOST.value:
        return f"{data.get('ip')}"
    if node_type == NodeType.FINDING.value:
        return f"{data.get('title')} ({data.get('severity')})"
    if node_type == NodeType.EXECUTION.value:
        return f"{data.get('tool')} {data.get('target')} (exit={data.get('exit_status')})"
    return node_id


# ---------------------------------------------------------------------------
# Snapshots
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GraphSnapshot:
    """Immutable pre-call copy used to diff against post-call state."""

    nodes: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    edges: frozenset = frozenset()
    taken_at: str = ""

    def __len__(self) -> int:
        return len(self.nodes)


class AssetGraph:
    """Deterministic NetworkX MultiDiGraph holding the whole reconnaissance state."""

    def __init__(self, storage_path: str | Path = config.ASSET_GRAPH_PATH) -> None:
        self.storage_path = Path(storage_path)
        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()
        # MD5 action hash -> metadata (tool, target, params, turn, timestamp)
        self.action_ledger: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # Low-level upserts
    # ------------------------------------------------------------------

    def _upsert_node(
        self,
        node_id: str,
        node_type: NodeType,
        default_priority: float,
        status: ScanStatus | str = ScanStatus.UNSCANNED,
        **attrs: Any,
    ) -> str:
        now = _utc_now()
        status_value = status.value if isinstance(status, ScanStatus) else str(status)
        clean = {k: _json_safe(v) for k, v in attrs.items() if v is not None}

        if self.graph.has_node(node_id):
            existing = self.graph.nodes[node_id]
            for key, value in clean.items():
                existing[key] = value
            existing["priority"] = max(
                float(existing.get("priority", 0.0)), float(default_priority)
            )
            existing["updated_at"] = now
        else:
            self.graph.add_node(
                node_id,
                node_type=node_type.value,
                status=status_value,
                priority=float(default_priority),
                created_at=now,
                updated_at=now,
                **clean,
            )
        return node_id

    def _ensure_edge(self, src: str, dst: str, relation: EdgeRelation, **attrs: Any) -> None:
        if not self.graph.has_node(src) or not self.graph.has_node(dst):
            return
        if not self.graph.has_edge(src, dst, key=relation.value):
            self.graph.add_edge(
                src,
                dst,
                key=relation.value,
                relation=relation.value,
                created_at=_utc_now(),
                **{k: _json_safe(v) for k, v in attrs.items()},
            )

    # ------------------------------------------------------------------
    # Entity upserts
    # ------------------------------------------------------------------

    def add_host(
        self,
        ip: str,
        hostnames: Optional[Sequence[str]] = None,
        os_hint: Optional[str] = None,
        in_scope: bool = True,
    ) -> str:
        """Create/update a Host node. Loopback and management hosts are refused."""
        clean_ip = str(ip).strip()
        if in_scope:
            clean_ip = assert_in_scope(clean_ip)

        node_id = f"host:{clean_ip}"
        existing_hosts = (
            set(self.graph.nodes[node_id].get("hostnames", []))
            if self.graph.has_node(node_id)
            else set()
        )
        if hostnames:
            existing_hosts.update(str(h).strip().lower() for h in hostnames if str(h).strip())

        return self._upsert_node(
            node_id=node_id,
            node_type=NodeType.HOST,
            default_priority=50.0,
            ip=clean_ip,
            hostnames=sorted(existing_hosts),
            os_hint=os_hint,
        )

    def add_port(
        self,
        ip: str,
        port: int,
        proto: str = "tcp",
        service: Optional[str] = None,
        product: Optional[str] = None,
        version: Optional[str] = None,
        banner: Optional[str] = None,
        state: str = "open",
        in_scope: bool = True,
    ) -> str:
        """Create/update ``Port`` and (when identified) its ``Service`` child."""
        host_id = self.add_host(ip, in_scope=in_scope)
        clean_ip = str(ip).strip()
        clean_proto = str(proto).strip().lower()
        port_num = int(port)
        node_id = f"port:{clean_ip}:{port_num}:{clean_proto}"

        # Non-standard ports are more interesting than 80/443 (admin/debug panels).
        base_priority = 70.0 if port_num not in (80, 443) else 65.0
        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.PORT,
            default_priority=base_priority,
            status=ScanStatus.SCANNED,
            ip=clean_ip,
            port=port_num,
            proto=clean_proto,
            state=state,
            service=service,
            product=product,
            version=version,
            banner=banner,
        )
        self._ensure_edge(host_id, node_id, EdgeRelation.HAS_PORT)

        if service or product:
            service_id = f"service:{clean_ip}:{port_num}:{clean_proto}"
            self._upsert_node(
                node_id=service_id,
                node_type=NodeType.SERVICE,
                default_priority=60.0 if port_num not in (80, 443) else 55.0,
                status=ScanStatus.SCANNED,  # identified banner, not yet fuzzed
                ip=clean_ip,
                port=port_num,
                proto=clean_proto,
                name=service,
                product=product,
                version=version,
                banner=banner,
                kind="network",
            )
            self._ensure_edge(node_id, service_id, EdgeRelation.RUNS_SERVICE)
        return node_id

    def add_service(
        self,
        ip: str,
        port: int,
        proto: str = "tcp",
        name: Optional[str] = None,
        product: Optional[str] = None,
        version: Optional[str] = None,
        banner: Optional[str] = None,
        url: Optional[str] = None,
        vhost: Optional[str] = None,
        in_scope: bool = True,
    ) -> str:
        """Explicit ``Service`` upsert (used by ``ingest_observation``)."""
        port_id = self.add_port(
            ip=ip,
            port=port,
            proto=proto,
            service=name,
            product=product,
            version=version,
            banner=banner,
            in_scope=in_scope,
        )
        if url:
            node_id = f"service:{url.rstrip('/')}"
        else:
            node_id = f"service:{str(ip).strip()}:{int(port)}:{str(proto).strip().lower()}"
        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.SERVICE,
            default_priority=75.0,
            status=ScanStatus.UNSCANNED,
            ip=str(ip).strip(),
            port=int(port),
            proto=str(proto).strip().lower(),
            name=name,
            product=product,
            version=version,
            banner=banner,
            url=url.rstrip("/") if url else None,
            vhost=vhost.strip().lower() if vhost else None,
            kind="webapp" if url else "network",
        )
        self._ensure_edge(port_id, node_id, EdgeRelation.RUNS_SERVICE)
        return node_id

    def add_webapp(
        self,
        ip: str,
        port: int,
        scheme: str = "http",
        vhost: Optional[str] = None,
        title: Optional[str] = None,
        server_header: Optional[str] = None,
        tech_stack: Optional[Sequence[str]] = None,
        in_scope: bool = True,
    ) -> str:
        """Create/update the ``Service`` node backing a web application."""
        # Only the web-facing Service node is created here; nmap-derived network
        # services keep their own ``service:<ip>:<port>:<proto>`` node.
        port_id = self.add_port(ip=ip, port=port, proto="tcp", in_scope=in_scope)
        clean_scheme = str(scheme).strip().lower()
        clean_ip = str(ip).strip()
        host_part = vhost.strip().lower() if vhost else clean_ip
        default_port = (clean_scheme == "http" and int(port) == 80) or (
            clean_scheme == "https" and int(port) == 443
        )
        base_url = (
            f"{clean_scheme}://{host_part}"
            if default_port
            else f"{clean_scheme}://{host_part}:{int(port)}"
        )
        node_id = f"service:{base_url}"

        existing_tech = (
            set(self.graph.nodes[node_id].get("tech_stack", []))
            if self.graph.has_node(node_id)
            else set()
        )
        if tech_stack:
            existing_tech.update(str(t) for t in tech_stack if t)

        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.SERVICE,
            # A discovered vhost is a much better lead than a bare IP web root.
            default_priority=85.0 if vhost else 75.0,
            status=ScanStatus.UNSCANNED,
            url=base_url,
            ip=clean_ip,
            port=int(port),
            proto="tcp",
            scheme=clean_scheme,
            name=clean_scheme,
            vhost=vhost.strip().lower() if vhost else None,
            title=title,
            product=server_header,
            tech_stack=sorted(existing_tech),
            kind="webapp",
        )
        self._ensure_edge(port_id, node_id, EdgeRelation.RUNS_SERVICE)
        return node_id

    def _find_service_by_url(self, base_url: str) -> Optional[str]:
        target = base_url.rstrip("/")
        for node_id, data in self.graph.nodes(data=True):
            if data.get("node_type") == NodeType.SERVICE.value and str(
                data.get("url", "")
            ).rstrip("/") == target:
                return node_id
        return None

    def add_endpoint(
        self,
        webapp_url: str,
        path: str,
        status_code: Optional[int] = None,
        content_length: Optional[int] = None,
        content_type: Optional[str] = None,
        source_tool: Optional[str] = None,
        parameters: Optional[Sequence[str]] = None,
    ) -> str:
        """Create/update an ``Endpoint`` under its web ``Service``."""
        if looks_like_template(str(webapp_url)):
            raise ValueError(f"templated URL is not a concrete endpoint: {webapp_url!r}")
        parsed = urlparse(str(webapp_url))
        clean_base = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
        service_id = self._find_service_by_url(clean_base)
        if service_id is None:
            host = parsed.hostname or ""
            port = safe_port(parsed) or (443 if parsed.scheme == "https" else 80)
            service_id = self.add_webapp(ip=host, port=port, scheme=parsed.scheme or "http")

        norm_path = "/" + str(path).lstrip("/")
        full_url = f"{clean_base}{norm_path}"
        node_id = f"endpoint:{full_url}"

        lower_path = norm_path.lower()
        high_value = any(tok in lower_path for tok in HIGH_VALUE_PATH_TOKENS)
        dynamic = "?" in lower_path or "=" in lower_path or lower_path.endswith(
            DYNAMIC_PATH_SUFFIXES
        )
        if high_value:
            priority = 95.0
        elif status_code in (200, 206, 401, 403):
            priority = 80.0
        elif status_code in _NOISY_STATUS:
            priority = 20.0
        else:
            priority = 60.0
        if dynamic:
            priority += 5.0

        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.ENDPOINT,
            default_priority=priority,
            url=full_url,
            path=norm_path,
            status_code=status_code,
            content_length=content_length,
            content_type=content_type,
            source_tool=source_tool,
            parameters=sorted(set(parameters)) if parameters else None,
        )
        self._ensure_edge(service_id, node_id, EdgeRelation.EXPOSES_ENDPOINT)
        return node_id

    def add_redirect(self, from_endpoint_id: str, to_url: str) -> Optional[str]:
        """Link two endpoints discovered via an HTTP 3xx ``Location`` header."""
        parsed = urlparse(str(to_url))
        if not parsed.scheme or not parsed.netloc:
            return None
        base = f"{parsed.scheme}://{parsed.netloc}"
        target = self.add_endpoint(base, parsed.path or "/")
        if self.graph.has_node(from_endpoint_id) and from_endpoint_id != target:
            self._ensure_edge(from_endpoint_id, target, EdgeRelation.REDIRECTS_TO)
        return target

    def add_finding(
        self,
        parent_node_id: str,
        title: str,
        severity: str = "INFO",
        evidence: str = "",
        artifact_type: Optional[str] = None,
        confidence: Optional[str] = None,
        vulnerability_class: Optional[str] = None,
        cve: Optional[str] = None,
        cwe: Optional[str] = None,
        source_command: Optional[str] = None,
    ) -> str:
        digest = hashlib.md5(f"{parent_node_id}:{title}".encode("utf-8")).hexdigest()[:10]
        node_id = f"finding:{digest}"
        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.FINDING,
            default_priority=0.0,
            status=ScanStatus.SCANNED,
            title=title,
            severity=str(severity).upper(),
            evidence=str(evidence)[:1000],  # bounded so JSON stays small
            artifact_type=artifact_type,
            confidence=confidence,
            vulnerability_class=vulnerability_class,
            cve=cve,
            cwe=cwe,
            command=str(source_command)[:200] if source_command else None,
        )
        if self.graph.has_node(parent_node_id):
            self._ensure_edge(parent_node_id, node_id, EdgeRelation.HAS_FINDING)
        return node_id

    def add_execution(
        self,
        tool_name: str,
        target: str,
        params: Optional[Mapping[str, Any]] = None,
        exit_status: Optional[int] = None,
        command: Optional[str] = None,
        turn: Optional[int] = None,
    ) -> str:
        """Record an ``Execution`` node so duplicate scans stay detectable."""
        digest = self.compute_action_hash(tool_name, target, dict(params or {}))
        node_id = f"execution:{digest}"
        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.EXECUTION,
            default_priority=0.0,
            status=ScanStatus.SCANNED,
            command_hash=digest,
            tool=str(tool_name).strip().lower(),
            target=str(target).strip(),
            params=dict(params or {}),
            command=command,
            exit_status=exit_status,
            turn=turn,
        )
        return node_id

    def mark_status(self, node_id: str, status: ScanStatus | str) -> None:
        if not self.graph.has_node(node_id):
            raise KeyError(f"Unknown graph node_id: '{node_id}'")
        self.graph.nodes[node_id]["status"] = (
            status.value if isinstance(status, ScanStatus) else str(status)
        )
        self.graph.nodes[node_id]["updated_at"] = _utc_now()

    def host_state(self, host: str) -> Dict[str, Any]:
        """Known surface for one host: ports, services, endpoints, findings.

        Lets the agent (or the proxy's zero-delta hint) compare an advertised
        challenge port against what the graph has already observed, instead of
        re-polling a stale port.
        """
        clean = str(host).strip()
        ports: List[Dict[str, Any]] = []
        services: List[Dict[str, Any]] = []
        endpoints: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []

        for node_id, data in self.graph.nodes(data=True):
            node_type = data.get("node_type")
            if node_type == NodeType.PORT.value and str(data.get("ip")) == clean:
                ports.append(
                    {
                        "id": node_id,
                        "port": data.get("port"),
                        "proto": data.get("proto"),
                        "state": data.get("state", "open"),
                        "service": data.get("service"),
                    }
                )
            elif node_type == NodeType.SERVICE.value and str(data.get("ip")) == clean:
                services.append(
                    {
                        "id": node_id,
                        "url": data.get("url"),
                        "port": data.get("port"),
                        "kind": data.get("kind"),
                    }
                )
            elif node_type == NodeType.ENDPOINT.value and clean in str(data.get("url", "")):
                endpoints.append(
                    {
                        "id": node_id,
                        "url": data.get("url"),
                        "status_code": data.get("status_code"),
                    }
                )
            elif node_type == NodeType.FINDING.value:
                evidence = str(data.get("evidence", ""))
                if clean in evidence or clean in str(data.get("title", "")):
                    findings.append(
                        {
                            "id": node_id,
                            "title": data.get("title"),
                            "severity": data.get("severity"),
                        }
                    )

        ports.sort(key=lambda item: int(item.get("port") or 0))
        return {
            "host": clean,
            "ports": ports,
            "open_ports": [item for item in ports if item.get("state") == "open"],
            "services": services,
            "endpoints": endpoints[:20],
            "findings": findings,
            "known": bool(ports or services or endpoints or findings),
        }

    # ------------------------------------------------------------------
    # Deterministic action deduplication
    # ------------------------------------------------------------------

    @staticmethod
    def compute_action_hash(
        tool_name: str,
        target: str,
        params: Optional[Mapping[str, Any]] = None,
    ) -> str:
        canonical = json.dumps(
            {
                "tool": str(tool_name).strip().lower(),
                "target": str(target).strip().lower().rstrip("/"),
                "params": _json_safe(dict(params or {})),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.md5(canonical.encode("utf-8")).hexdigest()

    def has_executed(
        self,
        tool_name: str,
        target: str,
        params: Optional[Mapping[str, Any]] = None,
    ) -> Tuple[bool, str]:
        digest = self.compute_action_hash(tool_name, target, params)
        return (digest in self.action_ledger), digest

    def record_action(
        self,
        tool_name: str,
        target: str,
        params: Optional[Mapping[str, Any]] = None,
        turn: Optional[int] = None,
        exit_status: Optional[int] = None,
    ) -> Tuple[bool, str]:
        """Record an action. Returns ``(is_new, digest)``; ``False`` means duplicate."""
        already_ran, digest = self.has_executed(tool_name, target, params)
        if already_ran:
            self.add_execution(
                tool_name=tool_name,
                target=target,
                params=params,
                exit_status=exit_status,
                turn=turn,
            )
            return False, digest

        self.action_ledger[digest] = {
            "tool": str(tool_name).strip().lower(),
            "target": str(target).strip(),
            "params": _json_safe(dict(params or {})),
            "turn": turn,
            "timestamp": _utc_now(),
        }
        self.add_execution(
            tool_name=tool_name,
            target=target,
            params=params,
            exit_status=exit_status,
            turn=turn,
        )
        return True, digest

    def complete_execution(self, digest: str, exit_status: Optional[int]) -> None:
        """Attach the exit status to an already-recorded execution node."""
        node_id = f"execution:{digest}"
        if self.graph.has_node(node_id):
            self.graph.nodes[node_id]["exit_status"] = exit_status
            self.graph.nodes[node_id]["updated_at"] = _utc_now()

    # ------------------------------------------------------------------
    # Observation ingestion
    # ------------------------------------------------------------------

    def ingest_observation(
        self,
        observation: Mapping[str, Any] | Iterable[Mapping[str, Any]],
        in_scope: bool = True,
    ) -> List[str]:
        """Apply one normalized observation (or a list) to the graph.

        Expected shape: ``{"kind": "host|port|service|endpoint|finding|redirect|execution", ...}``.
        Raises ``ScopeViolationError`` when a target is loopback/management/WAN.
        """
        if isinstance(observation, Mapping):
            records: Sequence[Mapping[str, Any]] = [observation]
        else:
            records = list(observation)

        touched: List[str] = []
        for record in records:
            touched.extend(self._ingest_one(record, in_scope=in_scope))
        return touched

    def _ingest_one(self, record: Mapping[str, Any], in_scope: bool = True) -> List[str]:
        kind = str(record.get("kind") or record.get("type") or "").strip().lower()
        if kind == "host":
            ip = str(record.get("ip") or record.get("host") or "")
            node = self.add_host(
                ip,
                hostnames=record.get("hostnames"),
                os_hint=record.get("os_hint"),
                in_scope=in_scope,
            )
            if record.get("status") in ("up", "down"):
                self.graph.nodes[node]["state"] = record["status"]
            return [node]

        if kind == "port":
            return [
                self.add_port(
                    ip=str(record.get("ip") or ""),
                    port=int(record.get("port") or 0),
                    proto=str(record.get("proto") or "tcp"),
                    service=record.get("service") or record.get("name"),
                    product=record.get("product"),
                    version=record.get("version"),
                    banner=record.get("banner"),
                    state=str(record.get("state") or "open"),
                    in_scope=in_scope,
                )
            ]

        if kind == "service":
            return [
                self.add_service(
                    ip=str(record.get("ip") or ""),
                    port=int(record.get("port") or 0),
                    proto=str(record.get("proto") or "tcp"),
                    name=record.get("name") or record.get("service"),
                    product=record.get("product"),
                    version=record.get("version"),
                    banner=record.get("banner"),
                    url=record.get("url"),
                    vhost=record.get("vhost"),
                    in_scope=in_scope,
                )
            ]

        if kind == "endpoint":
            base = record.get("webapp_url") or record.get("base_url")
            path = record.get("path")
            if base is None:
                url = str(record.get("url") or "")
                parsed = urlparse(url)
                base = f"{parsed.scheme}://{parsed.netloc}"
                path = path or (parsed.path or "/")
            node = self.add_endpoint(
                webapp_url=str(base),
                path=str(path or "/"),
                status_code=record.get("status_code"),
                content_length=record.get("content_length"),
                content_type=record.get("content_type"),
                source_tool=record.get("source_tool"),
                parameters=record.get("parameters"),
            )
            touch = [node]
            if record.get("redirect_to"):
                redirect = self.add_redirect(node, str(record["redirect_to"]))
                if redirect:
                    touch.append(redirect)
            return touch

        if kind == "finding":
            parent = str(record.get("parent") or record.get("parent_node_id") or "")
            return [
                self.add_finding(
                    parent_node_id=parent,
                    title=str(record.get("title") or "Unnamed finding"),
                    severity=str(record.get("severity") or "INFO"),
                    evidence=str(record.get("evidence") or ""),
                    artifact_type=record.get("artifact_type"),
                    confidence=record.get("confidence"),
                    vulnerability_class=record.get("vulnerability_class")
                    or record.get("vuln_class"),
                    cve=record.get("cve"),
                    cwe=record.get("cwe"),
                )
            ]

        if kind == "redirect":
            src = str(record.get("src") or "")
            dst = str(record.get("dst") or record.get("url") or "")
            target = self.add_redirect(src, dst)
            return [src, target] if target else [src]

        if kind == "execution":
            return [
                self.add_execution(
                    tool_name=str(record.get("tool") or ""),
                    target=str(record.get("target") or ""),
                    params=record.get("params"),
                    exit_status=record.get("exit_status"),
                    command=record.get("command"),
                    turn=record.get("turn"),
                )
            ]

        raise ValueError(
            f"Unknown observation kind {kind!r}. Expected one of: "
            "host, port, service, endpoint, finding, redirect, execution."
        )

    # ------------------------------------------------------------------
    # Frontier ranking + Top-K delta
    # ------------------------------------------------------------------

    @staticmethod
    def _score(node_id: str, data: Mapping[str, Any]) -> float:
        """Rank how promising an unexplored node is (higher = explore sooner)."""
        score = float(data.get("priority", 0.0))
        node_type = data.get("node_type")

        if node_type == NodeType.ENDPOINT.value:
            status = data.get("status_code")
            if status in (200, 206, 401, 403):
                score += 10.0
            elif status in (500, 502, 503):
                score += 4.0
            elif status in _NOISY_STATUS:
                score -= 20.0
            path = str(data.get("path") or "").lower()
            if any(tok in path for tok in HIGH_VALUE_PATH_TOKENS):
                score += 15.0
            if "?" in path or "=" in path or path.endswith(DYNAMIC_PATH_SUFFIXES):
                score += 8.0
            if data.get("parameters"):
                score += 5.0
        elif node_type == NodeType.SERVICE.value:
            if data.get("product") and data.get("version"):
                score += 6.0  # versioned software: CVE lookup candidate
            if data.get("cve_hints"):
                score += 10.0
            if data.get("kind") == "webapp":
                score += 5.0
            if data.get("vhost"):
                score += 4.0
        elif node_type == NodeType.HOST.value:
            score += 2.0
        elif node_type == NodeType.PORT.value:
            score += 1.0

        if data.get("status") == ScanStatus.UNSCANNED.value:
            score += 10.0
        return score

    def get_frontier(self, top_k: int = config.FRONTIER_TOP_K) -> List[Dict[str, Any]]:
        """Return at most ``top_k`` unexplored nodes ranked by heuristic score."""
        candidates: List[Dict[str, Any]] = []
        for node_id, data in self.graph.nodes(data=True):
            if data.get("node_type") in (NodeType.FINDING.value, NodeType.EXECUTION.value):
                continue
            if data.get("status") != ScanStatus.UNSCANNED.value:
                continue
            candidates.append(
                {
                    "id": node_id,
                    "type": data.get("node_type"),
                    "score": round(self._score(node_id, data), 2),
                    "priority": data.get("priority"),
                    "target": data.get("url") or data.get("ip"),
                    "port": data.get("port"),
                    "service": data.get("name") or data.get("service"),
                    "status_code": data.get("status_code"),
                    "vhost": data.get("vhost"),
                }
            )

        candidates.sort(key=lambda item: (-float(item["score"]), item["id"]))
        return candidates[:top_k]

    def get_prompt_snapshot(self, top_k: int = config.FRONTIER_TOP_K) -> Dict[str, Any]:
        """Compact, deterministic JSON payload safe to inject into a prompt tail."""
        counts: Dict[str, int] = {t.value: 0 for t in NodeType}
        unscanned_total = 0
        findings: List[Dict[str, Any]] = []

        for node_id, data in self.graph.nodes(data=True):
            node_type = data.get("node_type", "Unknown")
            counts[node_type] = counts.get(node_type, 0) + 1
            if (
                data.get("status") == ScanStatus.UNSCANNED.value
                and node_type not in (NodeType.FINDING.value, NodeType.EXECUTION.value)
            ):
                unscanned_total += 1
            if node_type == NodeType.FINDING.value:
                findings.append(
                    {
                        "id": node_id,
                        "severity": data.get("severity"),
                        "title": data.get("title"),
                    }
                )

        return {
            "graph_totals": {
                "nodes": self.graph.number_of_nodes(),
                "edges": self.graph.number_of_edges(),
                "unscanned_remaining": unscanned_total,
                "executed_actions": len(self.action_ledger),
                "by_type": counts,
            },
            "frontier_top_k": self.get_frontier(top_k=top_k),
            "recent_findings": findings[-5:],
        }

    def snapshot(self) -> GraphSnapshot:
        """Deep, immutable copy of the current state (used for pre/post diffs)."""
        nodes = {
            node_id: _json_safe(dict(data)) for node_id, data in self.graph.nodes(data=True)
        }
        edges = frozenset(
            (src, str(data.get("relation", key)), dst)
            for src, dst, key, data in self.graph.edges(keys=True, data=True)
        )
        return GraphSnapshot(nodes=nodes, edges=edges, taken_at=_utc_now())

    def compute_top_k_delta(
        self,
        before: GraphSnapshot,
        k: int = config.TOP_K_DELTA,
        duplicate: bool = False,
        tool: Optional[str] = None,
        target: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Diff ``before`` against the live graph and return a bounded Top-K delta.

        ``duplicate=True`` marks the call as a repeat of an already-executed
        ``(target, tool, args)`` tuple, so a zero-delta result is flagged as
        redundant instead of being reported as "nothing found".
        """
        new_ids: List[Tuple[float, str]] = []
        changed: List[Dict[str, Any]] = []
        for node_id, data in self.graph.nodes(data=True):
            if node_id not in before.nodes:
                new_ids.append((self._score(node_id, data), node_id))
                continue
            previous = before.nodes[node_id]
            diff_keys = [
                key
                for key in set(previous) | set(data)
                if _json_safe(previous.get(key)) != _json_safe(data.get(key))
                and key not in ("created_at", "updated_at")
            ]
            if diff_keys:
                changed.append(
                    {
                        "id": node_id,
                        "type": data.get("node_type"),
                        "changes": {
                            key: [previous.get(key), data.get(key)]
                            for key in sorted(diff_keys)[:5]
                        },
                    }
                )

        new_ids.sort(key=lambda item: (-item[0], item[1]))
        new_nodes = [
            {
                "id": node_id,
                "type": self.graph.nodes[node_id].get("node_type"),
                "score": round(score, 2),
                "summary": _node_summary(node_id, self.graph.nodes[node_id]),
            }
            for score, node_id in new_ids[:k]
        ]

        current_edges = set(
            (src, str(data.get("relation", key)), dst)
            for src, dst, key, data in self.graph.edges(keys=True, data=True)
        )
        new_edges = [
            {"source": src, "relation": relation, "target": dst}
            for src, relation, dst in sorted(current_edges - set(before.edges))[:k]
        ]

        changed.sort(key=lambda item: item["id"])
        frontier = self.get_frontier(top_k=k)
        empty_delta = not new_nodes and not changed and not new_edges

        delta: Dict[str, Any] = {
            "new_nodes": new_nodes,
            "changed_nodes": changed[:k],
            "new_edges": new_edges,
            "counts": {
                "new_nodes": len(new_ids),
                "changed_nodes": len(changed),
                "new_edges": len(current_edges - set(before.edges)),
                "total_nodes": self.graph.number_of_nodes(),
                "total_edges": self.graph.number_of_edges(),
                "truncated": len(new_ids) > k or len(changed) > k,
            },
            "empty_delta": empty_delta,
            "redundant_repeat": bool(duplicate),
            "frontier_top_k": frontier,
            "next_best": frontier[0]["id"] if frontier else None,
            "tool": tool,
            "target": target,
        }
        delta["markdown"] = self.format_delta_markdown(delta)
        return delta

    @staticmethod
    def format_delta_markdown(delta: Mapping[str, Any]) -> str:
        """Render a compact Markdown block (hard-capped for prompt safety)."""
        counts = delta.get("counts", {})
        lines: List[str] = [
            f"**Graph Δ** +{counts.get('new_nodes', 0)} nodes / "
            f"{counts.get('changed_nodes', 0)} changed / "
            f"+{counts.get('new_edges', 0)} edges "
            f"(total {counts.get('total_nodes', 0)} nodes)"
        ]

        if delta.get("new_nodes"):
            lines.append("- New: " + "; ".join(n["summary"] for n in delta["new_nodes"]))
        for node in delta.get("changed_nodes", []):
            changes = ", ".join(
                f"{key}: {old}→{new}" for key, (old, new) in node["changes"].items()
            )
            lines.append(f"- Changed: {node['id']} ({changes})")
        if delta.get("new_edges"):
            lines.append(
                "- Links: "
                + "; ".join(
                    f"{edge['source']} -{edge['relation']}-> {edge['target']}"
                    for edge in delta["new_edges"]
                )
            )

        frontier = delta.get("frontier_top_k") or []
        if frontier:
            top = "; ".join(
                f"{idx + 1}. {item['id']} (score {item['score']})"
                for idx, item in enumerate(frontier)
            )
            lines.append(f"- Frontier Top-K: {top}")

        if delta.get("redundant_repeat") and delta.get("empty_delta"):
            lines.append(
                "- ⚠ Zero-delta repeat: this (target, tool, args) tuple already ran. "
                "Do not rescan; pivot to the frontier node above."
            )
        elif delta.get("empty_delta"):
            lines.append("- No graph change: this path yielded nothing new.")

        text = "\n".join(lines)
        if len(text) > config.MAX_DELTA_MARKDOWN_CHARS:
            text = text[: config.MAX_DELTA_MARKDOWN_CHARS - 20].rstrip() + "\n…(truncated)"
        return text

    # ------------------------------------------------------------------
    # Atomic persistence
    # ------------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": "2.0",
            "saved_at": _utc_now(),
            "action_ledger": _json_safe(self.action_ledger),
            "graph": nx.node_link_data(self.graph, edges="edges"),
        }

    def save(self, path: Optional[str | Path] = None) -> Path:
        """Atomically persist to JSON (temp file in the same dir + ``os.replace``)."""
        target_path = Path(path) if path else self.storage_path
        return atomic_write_json(target_path, self.to_dict())

    @classmethod
    def load(cls, path: str | Path = config.ASSET_GRAPH_PATH) -> "AssetGraph":
        """Load graph state; a missing or corrupt file yields a fresh graph."""
        target_path = Path(path)
        instance = cls(storage_path=target_path)
        if not target_path.exists() or target_path.stat().st_size == 0:
            return instance

        try:
            raw = json.loads(target_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            # Never crash the proxy on a half-written/corrupt runtime artefact.
            return instance

        instance.action_ledger = raw.get("action_ledger", {})
        graph_payload = raw.get("graph")
        if graph_payload:
            instance.graph = nx.node_link_graph(
                graph_payload, directed=True, multigraph=True, edges="edges"
            )
        return instance


__all__ = [
    "AssetGraph",
    "DYNAMIC_PATH_SUFFIXES",
    "EdgeRelation",
    "GraphSnapshot",
    "HIGH_VALUE_PATH_TOKENS",
    "NodeType",
    "ScanStatus",
    "assert_in_scope",
    "atomic_write_json",
]
