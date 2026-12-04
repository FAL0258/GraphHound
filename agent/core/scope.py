"""Engagement-scoped graph storage.

One file keeps the full history of a run, but every tool call reads and writes only the
**engagement** it targets, so frontier, dedupe and surface hints never leak between
independent challenges.

Two shapes are supported, chosen automatically from the target:

* **instance** — several challenges share one host and are told apart by their published
  port (HunXiang). Scope key is ``ip:port``; each instance gets its own subgraph.
* **host** — one box with many correlated ports and vhosts (HTB-style). Scope key is the
  host (or CIDR); all ports land in the same subgraph, which is what makes pivoting and
  vhost correlation visible.

Resolution order for every call: explicit scope → existing engagement whose targets
match → new engagement (kind from ``config.TARGET_VM_IP`` / mode) → sticky active scope
for target-less commands. No agent cooperation and no manual reset is required.

File formats
------------
v3 (scoping on)::

    {"version": "3.0", "active": "<id>",
     "engagements": {"<id>": {"kind": ..., "targets": [...], "graph": ..., "action_ledger": ...}}}

v2 (scoping off) keeps a single ``AssetGraph`` payload; a v2 file is migrated into a
``legacy`` engagement when scoping is first enabled, so nothing is lost.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from agent.core import config
from agent.core.graph import AssetGraph, atomic_write_json


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _target_parts(target: Optional[str]) -> Optional[Tuple[str, Optional[int]]]:
    """Return ``(ip, port)`` for an IP-literal target; hostnames are not scope keys."""
    text = str(target or "").strip()
    if not text:
        return None
    candidate = text if "://" in text else f"//{text}"
    from urllib.parse import urlparse

    parsed = urlparse(candidate)
    host = parsed.hostname
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host, parsed.port


@dataclass
class Engagement:
    """One challenge instance or one target box."""

    id: str
    kind: str  # instance | host | manual | legacy | default
    targets: List[str] = field(default_factory=list)
    label: str = ""
    created_at: str = field(default_factory=_utc_now)
    last_seen: str = field(default_factory=_utc_now)
    closed_at: Optional[str] = None
    graph: AssetGraph = field(default_factory=AssetGraph)

    def matches(self, host: str, port: Optional[int]) -> bool:
        for target in self.targets:
            parts = _target_parts(target)
            if parts is None:
                continue
            target_host, target_port = parts
            if target_host != host:
                continue
            if target_port is None:  # host-wide engagement: any port
                return True
            if port is not None and target_port == port:
                return True
        return False

    def summary(self) -> Dict[str, Any]:
        nodes = self.graph.graph.nodes(data=True)
        findings = [data for _, data in nodes if data.get("node_type") == "Finding"]
        flags = [item for item in findings if item.get("artifact_type") == "flag"]
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "targets": list(self.targets),
            "created_at": self.created_at,
            "closed_at": self.closed_at,
            "nodes": self.graph.graph.number_of_nodes(),
            "edges": self.graph.graph.number_of_edges(),
            "findings": len(findings),
            "flags": len(flags),
            "actions": len(self.graph.action_ledger),
        }


class ScopeStore:
    """All engagements of a run, persisted in one JSON artefact."""

    def __init__(
        self,
        storage_path: str | Path = config.ASSET_GRAPH_PATH,
        mode: str = "auto",
        window_seconds: int = 0,
    ):
        self.storage_path = Path(storage_path)
        self.mode = mode if mode in ("auto", "instance", "host") else "auto"
        self.window_seconds = max(0, int(window_seconds))
        self.engagements: Dict[str, Engagement] = {}
        self.active: Optional[str] = None

    # -- persistence -----------------------------------------------------

    @classmethod
    def load(
        cls,
        path: str | Path = config.ASSET_GRAPH_PATH,
        mode: str = "auto",
        window_seconds: int = 0,
    ) -> "ScopeStore":
        store = cls(path, mode, window_seconds)
        target = Path(path)
        if not target.exists() or target.stat().st_size == 0:
            return store
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return store

        if "engagements" in raw and isinstance(raw["engagements"], dict):
            for engagement_id, payload in raw["engagements"].items():
                graph = AssetGraph(storage_path=target)
                if payload.get("graph"):
                    import networkx as nx

                    graph.graph = nx.node_link_graph(
                        payload["graph"], directed=True, multigraph=True, edges="edges"
                    )
                graph.action_ledger = payload.get("action_ledger", {})
                store.engagements[engagement_id] = Engagement(
                    id=engagement_id,
                    kind=str(payload.get("kind", "manual")),
                    targets=list(payload.get("targets", [])),
                    label=str(payload.get("label", "")),
                    created_at=str(payload.get("created_at", _utc_now())),
                    last_seen=str(payload.get("last_seen", payload.get("created_at", _utc_now()))),
                    closed_at=payload.get("closed_at"),
                    graph=graph,
                )
            store.active = raw.get("active") if raw.get("active") in store.engagements else None
            return store

        if raw.get("graph"):  # legacy v2 single graph
            graph = AssetGraph.load(target)
            store.engagements["legacy"] = Engagement(
                id="legacy", kind="legacy", targets=[], label="pre-scoping history", graph=graph
            )
            store.active = "legacy"
        return store

    def save(self) -> Path:
        payload = {
            "version": "3.0",
            "saved_at": _utc_now(),
            "active": self.active,
            "engagements": {
                engagement_id: {
                    "id": engagement.id,
                    "kind": engagement.kind,
                    "targets": engagement.targets,
                    "label": engagement.label,
                    "created_at": engagement.created_at,
                    "last_seen": engagement.last_seen,
                    "closed_at": engagement.closed_at,
                    "graph": engagement.graph.to_dict()["graph"],
                    "action_ledger": engagement.graph.action_ledger,
                }
                for engagement_id, engagement in self.engagements.items()
            },
        }
        return atomic_write_json(self.storage_path, payload)

    # -- resolution ------------------------------------------------------

    def _within_window(self, engagement: Engagement) -> bool:
        """True when the engagement saw traffic inside the multi-port window."""
        if self.window_seconds <= 0:
            return False
        try:
            last = datetime.fromisoformat(engagement.last_seen)
        except ValueError:
            return False
        age = (datetime.now(timezone.utc) - last).total_seconds()
        return 0 <= age <= self.window_seconds

    def _join_active(self, host: str, port: int) -> Optional[Engagement]:
        """Fold an extra port into the active challenge (multi-port instance)."""
        active = self.engagements.get(self.active or "")
        if active is None or active.kind != "instance" or active.closed_at:
            return None
        if host != config.TARGET_VM_IP or not self._within_window(active):
            return None
        target = f"{host}:{port}"
        if target not in active.targets:
            active.targets.append(target)
        active.last_seen = _utc_now()
        return active

    def _create(self, host: str, port: Optional[int]) -> Engagement:
        if self.mode == "host":
            kind: str = "host"
        elif self.mode == "instance":
            kind = "instance" if port is not None else "host"
        else:  # auto: the shared range host means "one instance per published port"
            kind = "instance" if (host == config.TARGET_VM_IP and port is not None) else "host"

        if kind == "instance" and port is not None:
            engagement_id = f"{host}:{port}"
            targets = [engagement_id]
        else:
            engagement_id = host
            targets = [host]

        if engagement_id in self.engagements:
            self.active = engagement_id
            return self.engagements[engagement_id]

        engagement = Engagement(
            id=engagement_id,
            kind=kind,
            targets=targets,
            label=engagement_id,
            graph=AssetGraph(storage_path=self.storage_path),
        )
        self.engagements[engagement_id] = engagement
        self.active = engagement_id
        return engagement

    def resolve(self, target: Optional[str] = None, explicit: Optional[str] = None) -> Engagement:
        """Return the engagement a call belongs to, creating it when needed."""
        if explicit:
            engagement = self.engagements.get(explicit)
            if engagement is None:
                engagement = Engagement(
                    id=explicit,
                    kind="manual",
                    targets=[],
                    label=explicit,
                    graph=AssetGraph(storage_path=self.storage_path),
                )
                self.engagements[explicit] = engagement
            self.active = engagement.id
            return engagement

        parts = _target_parts(target)
        if parts is not None:
            host, port = parts
            for engagement in self.engagements.values():
                if engagement.kind == "legacy":
                    continue
                if engagement.matches(host, port):
                    engagement.last_seen = _utc_now()
                    self.active = engagement.id
                    return engagement
            if host == config.TARGET_VM_IP and port is None:
                # Ambiguous shared host without a port: stay where we are.
                return self.active_engagement()
            joined = self._join_active(host, port) if port is not None else None
            if joined is not None:
                return joined
            return self._create(host, port)

        return self.active_engagement()

    def active_engagement(self) -> Engagement:
        if self.active and self.active in self.engagements:
            return self.engagements[self.active]
        if not self.engagements:
            engagement = Engagement(
                id="default",
                kind="default",
                targets=[],
                label="unscoped",
                graph=AssetGraph(storage_path=self.storage_path),
            )
            self.engagements["default"] = engagement
            self.active = "default"
            return engagement
        # Prefer a live engagement over migrated history.
        for engagement in self.engagements.values():
            if engagement.kind != "legacy":
                self.active = engagement.id
                return engagement
        self.active = next(iter(self.engagements))
        return self.engagements[self.active]

    def graph_for(self, target: Optional[str] = None, explicit: Optional[str] = None) -> AssetGraph:
        return self.resolve(target, explicit).graph

    # -- lifecycle -------------------------------------------------------

    def use(self, engagement_id: str) -> Engagement:
        if engagement_id not in self.engagements:
            raise KeyError(f"unknown engagement '{engagement_id}'")
        self.active = engagement_id
        return self.engagements[engagement_id]

    def close(self, engagement_id: Optional[str] = None) -> Engagement:
        engagement = self.engagements[engagement_id] if engagement_id else self.active_engagement()
        engagement.closed_at = engagement.closed_at or _utc_now()
        return engagement

    def summaries(self) -> List[Dict[str, Any]]:
        return [
            {**engagement.summary(), "active": engagement.id == self.active}
            for engagement in self.engagements.values()
        ]


__all__ = ["Engagement", "ScopeStore"]
