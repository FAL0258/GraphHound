from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import networkx as nx


class NodeType(str, Enum):
    HOST = "Host"
    PORT = "Port"
    WEBAPP = "WebApp"
    ENDPOINT = "Endpoint"
    FINDING = "Finding"


class ScanStatus(str, Enum):
    UNSCANNED = "unscanned"
    IN_PROGRESS = "in_progress"
    SCANNED = "scanned"


class EdgeRelation(str, Enum):
    HAS_PORT = "HAS_PORT"
    HOSTS_WEBAPP = "HOSTS_WEBAPP"
    EXPOSES_ENDPOINT = "EXPOSES_ENDPOINT"
    YIELDS_FINDING = "YIELDS_FINDING"
    ROUTES_VHOST = "ROUTES_VHOST"


# High-signal artifact substrings that boost frontier priority
HIGH_VALUE_PATH_TOKENS = (
    ".git",
    ".env",
    ".map",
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
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AssetGraph:
    """
    Deterministic NetworkX MultiDiGraph tracking ASM reconnaissance state,
    MD5 action deduplication, and O(1) top-k frontier extraction.
    """

    def __init__(self, storage_path: str | Path = "asset_graph.json") -> None:
        self.storage_path = Path(storage_path)
        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()
        # Maps MD5 action hash -> metadata dict (tool, target, timestamp, turn)
        self.action_ledger: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # Canonical Node Upserts & Edge Wiring
    # ------------------------------------------------------------------

    def _upsert_node(
        self,
        node_id: str,
        node_type: NodeType,
        default_priority: float,
        **attrs: Any,
    ) -> str:
        now = _utc_now()
        if self.graph.has_node(node_id):
            existing = self.graph.nodes[node_id]
            for k, v in attrs.items():
                if v is not None:
                    existing[k] = v
            existing["priority"] = max(float(existing.get("priority", 0.0)), default_priority)
            existing["updated_at"] = now
        else:
            self.graph.add_node(
                node_id,
                node_type=node_type.value,
                status=attrs.pop("status", ScanStatus.UNSCANNED.value),
                priority=default_priority,
                created_at=now,
                updated_at=now,
                **{k: v for k, v in attrs.items() if v is not None},
            )
        return node_id

    def _ensure_edge(self, src: str, dst: str, relation: EdgeRelation, **attrs: Any) -> None:
        if not self.graph.has_edge(src, dst, key=relation.value):
            self.graph.add_edge(
                src,
                dst,
                key=relation.value,
                relation=relation.value,
                created_at=_utc_now(),
                **attrs,
            )

    def add_host(
        self,
        ip: str,
        hostnames: Optional[List[str]] = None,
        os_hint: Optional[str] = None,
    ) -> str:
        clean_ip = ip.strip()
        node_id = f"host:{clean_ip}"
        existing_hosts = set(self.graph.nodes[node_id].get("hostnames", [])) if self.graph.has_node(node_id) else set()
        if hostnames:
            existing_hosts.update(h.strip().lower() for h in hostnames if h.strip())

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
    ) -> str:
        host_id = self.add_host(ip)
        clean_proto = proto.strip().lower()
        port_num = int(port)
        node_id = f"port:{ip.strip()}:{port_num}:{clean_proto}"

        # Non-standard ports often hide secondary admin/debug services
        base_priority = 70.0 if port_num not in (80, 443) else 65.0

        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.PORT,
            default_priority=base_priority,
            ip=ip.strip(),
            port=port_num,
            proto=clean_proto,
            service=service,
            product=product,
            version=version,
            banner=banner,
        )
        self._ensure_edge(host_id, node_id, EdgeRelation.HAS_PORT)
        return node_id

    def add_webapp(
        self,
        ip: str,
        port: int,
        scheme: str = "http",
        vhost: Optional[str] = None,
        title: Optional[str] = None,
        server_header: Optional[str] = None,
        tech_stack: Optional[List[str]] = None,
    ) -> str:
        port_id = self.add_port(ip=ip, port=port, service=scheme)
        clean_scheme = scheme.strip().lower()
        host_part = vhost.strip().lower() if vhost else ip.strip()
        default_port = (clean_scheme == "http" and int(port) == 80) or (
            clean_scheme == "https" and int(port) == 443
        )
        base_url = f"{clean_scheme}://{host_part}" if default_port else f"{clean_scheme}://{host_part}:{int(port)}"
        node_id = f"webapp:{base_url}"

        # Discovered virtual hosts carry higher exploration priority than bare IP webapps
        priority = 85.0 if vhost else 75.0
        existing_tech = set(self.graph.nodes[node_id].get("tech_stack", [])) if self.graph.has_node(node_id) else set()
        if tech_stack:
            existing_tech.update(tech_stack)

        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.WEBAPP,
            default_priority=priority,
            url=base_url,
            ip=ip.strip(),
            port=int(port),
            scheme=clean_scheme,
            vhost=vhost.strip().lower() if vhost else None,
            title=title,
            server_header=server_header,
            tech_stack=sorted(existing_tech),
        )
        relation = EdgeRelation.ROUTES_VHOST if vhost else EdgeRelation.HOSTS_WEBAPP
        self._ensure_edge(port_id, node_id, relation)
        return node_id

    def add_endpoint(
        self,
        webapp_url: str,
        path: str,
        status_code: Optional[int] = None,
        content_length: Optional[int] = None,
        content_type: Optional[str] = None,
        source_tool: Optional[str] = None,
    ) -> str:
        parsed = urlparse(webapp_url)
        clean_base = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
        webapp_id = f"webapp:{clean_base}"
        if not self.graph.has_node(webapp_id):
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            self.add_webapp(ip=host, port=port, scheme=parsed.scheme or "http")

        norm_path = "/" + path.lstrip("/")
        full_url = f"{clean_base}{norm_path}"
        node_id = f"endpoint:{full_url}"

        lower_path = norm_path.lower()
        is_high_value = any(tok in lower_path for tok in HIGH_VALUE_PATH_TOKENS)
        priority = 95.0 if is_high_value else (80.0 if status_code in (200, 206, 401, 403) else 60.0)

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
        )
        self._ensure_edge(webapp_id, node_id, EdgeRelation.EXPOSES_ENDPOINT)
        return node_id

    def add_finding(
        self,
        parent_node_id: str,
        title: str,
        severity: str = "INFO",
        evidence: str = "",
        artifact_type: Optional[str] = None,
    ) -> str:
        digest = hashlib.md5(f"{parent_node_id}:{title}".encode("utf-8")).hexdigest()[:10]
        node_id = f"finding:{digest}"
        self._upsert_node(
            node_id=node_id,
            node_type=NodeType.FINDING,
            default_priority=0.0,
            status=ScanStatus.SCANNED.value,
            title=title,
            severity=severity.upper(),
            evidence=evidence[:1000],  # Cap raw evidence length to preserve compact JSON
            artifact_type=artifact_type,
        )
        if self.graph.has_node(parent_node_id):
            self._ensure_edge(parent_node_id, node_id, EdgeRelation.YIELDS_FINDING)
        return node_id

    def mark_status(self, node_id: str, status: ScanStatus | str) -> None:
        if not self.graph.has_node(node_id):
            raise KeyError(f"Unknown graph node_id: '{node_id}'")
        val = status.value if isinstance(status, ScanStatus) else str(status)
        self.graph.nodes[node_id]["status"] = val
        self.graph.nodes[node_id]["updated_at"] = _utc_now()

    # ------------------------------------------------------------------
    # Deterministic MD5 Action Deduplication
    # ------------------------------------------------------------------

    @staticmethod
    def compute_action_hash(
        tool_name: str,
        target: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> str:
        canonical = json.dumps(
            {
                "tool": tool_name.strip().lower(),
                "target": target.strip().lower().rstrip("/"),
                "params": params or {},
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.md5(canonical.encode("utf-8")).hexdigest()

    def has_executed(
        self,
        tool_name: str,
        target: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, str]:
        digest = self.compute_action_hash(tool_name, target, params)
        return (digest in self.action_ledger), digest

    def record_action(
        self,
        tool_name: str,
        target: str,
        params: Optional[Dict[str, Any]] = None,
        turn: Optional[int] = None,
    ) -> Tuple[bool, str]:
        """
        Records an action hash. Returns (is_new_action, md5_digest).
        If False, the caller should short-circuit duplicate execution.
        """
        already_ran, digest = self.has_executed(tool_name, target, params)
        if already_ran:
            return False, digest

        self.action_ledger[digest] = {
            "tool": tool_name.strip().lower(),
            "target": target.strip(),
            "params": params or {},
            "turn": turn,
            "timestamp": _utc_now(),
        }
        return True, digest

    # ------------------------------------------------------------------
    # O(1) Prompt Context & Top-k Frontier Extraction
    # ------------------------------------------------------------------

    def get_frontier(self, top_k: int = 5) -> List[Dict[str, Any]]:
        """
        Return at most `top_k` unscanned nodes ordered by priority descending,
        preventing linear context window growth as the graph expands.
        """
        candidates: List[Dict[str, Any]] = []
        for node_id, data in self.graph.nodes(data=True):
            if data.get("status") == ScanStatus.UNSCANNED.value and data.get("node_type") != NodeType.FINDING.value:
                entry = {"id": node_id, **data}
                candidates.append(entry)

        candidates.sort(key=lambda item: (-float(item.get("priority", 0.0)), item["id"]))
        return candidates[:top_k]

    def get_prompt_snapshot(self, top_k: int = 5) -> Dict[str, Any]:
        """
        Compact, deterministic JSON payload safe to inject at the tail of an LLM turn
        without busting prefix caches or overflowing token budgets.
        """
        counts: Dict[str, int] = {t.value: 0 for t in NodeType}
        unscanned_total = 0
        high_findings: List[Dict[str, Any]] = []

        for node_id, data in self.graph.nodes(data=True):
            ntype = data.get("node_type", "Unknown")
            counts[ntype] = counts.get(ntype, 0) + 1
            if data.get("status") == ScanStatus.UNSCANNED.value and ntype != NodeType.FINDING.value:
                unscanned_total += 1
            if ntype == NodeType.FINDING.value:
                high_findings.append(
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
            "frontier_top_k": [
                {
                    "id": n["id"],
                    "type": n["node_type"],
                    "priority": n["priority"],
                    "target": n.get("url") or n.get("ip"),
                    "port": n.get("port"),
                    "service": n.get("service"),
                    "status_code": n.get("status_code"),
                }
                for n in self.get_frontier(top_k=top_k)
            ],
            "recent_findings": high_findings[-5:],
        }

    # ------------------------------------------------------------------
    # Atomic JSON Serialization
    # ------------------------------------------------------------------

    def save(self, path: Optional[str | Path] = None) -> Path:
        target_path = Path(path) if path else self.storage_path
        target_path.parent.mkdir(parents=True, exist_ok=True)

        payload = {
            "version": "1.0",
            "saved_at": _utc_now(),
            "action_ledger": self.action_ledger,
            "graph": nx.node_link_data(self.graph, edges="edges"),
        }

        fd, tmp_name = tempfile.mkstemp(
            dir=str(target_path.parent), prefix=".tmp_graph_", suffix=".json"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
            os.replace(tmp_name, target_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

        return target_path

    @classmethod
    def load(cls, path: str | Path = "asset_graph.json") -> "AssetGraph":
        target_path = Path(path)
        instance = cls(storage_path=target_path)
        if not target_path.exists():
            return instance

        raw = json.loads(target_path.read_text(encoding="utf-8"))
        instance.action_ledger = raw.get("action_ledger", {})
        instance.graph = nx.node_link_graph(raw["graph"], directed=True, multigraph=True, edges="edges")
        return instance