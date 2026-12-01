from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import httpx

from agent.core import config
from agent.core.graph import AssetGraph
from agent.core.safety import DEFAULT_VALIDATOR, ScopeViolationError, enforce_scope
from tools.parsers import (
    parse_ffuf_json,
    parse_gobuster_text,
    parse_http_response,
    parse_nmap_output,
    parse_tool_output,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ScoutRunner:
    """
    Deterministic execution and ingestion bridge combining:
    MD5 deduplication -> RoE safety gate -> parser ingestion -> AssetGraph + failure dossier.
    """

    def __init__(
        self,
        graph_path: str | Path = config.ASSET_GRAPH_PATH,
        dossier_path: str | Path = config.FAILURE_DOSSIER_PATH,
        max_turns: int = 20,
    ) -> None:
        self.graph = AssetGraph.load(graph_path)
        self.dossier_path = Path(dossier_path)
        self.max_turns = max_turns
        self.current_turn = 0

    def _log_dossier(
        self,
        event_type: str,
        tool: str,
        target: str,
        reason: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.dossier_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": _utc_now(),
            "turn": self.current_turn,
            "event_type": event_type,
            "tool": tool,
            "target": target,
            "params": params or {},
            "reason": reason,
        }
        with self.dossier_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def _check_turn_and_dedup(
        self,
        tool: str,
        target: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        if self.current_turn >= self.max_turns:
            msg = f"Turn ceiling reached ({self.max_turns}). Halt and summarize."
            self._log_dossier("turn_limit", tool, target, msg, params)
            return {"status": "halted", "reason": msg}

        is_new, digest = self.graph.record_action(
            tool_name=tool, target=target, params=params, turn=self.current_turn + 1
        )
        if not is_new:
            msg = f"Duplicate action blocked (MD5={digest}). Choose a different frontier node."
            self._log_dossier("duplicate_action", tool, target, msg, params)
            return {"status": "skipped_duplicate", "action_md5": digest, "reason": msg}

        self.current_turn += 1
        return None

    @enforce_scope(DEFAULT_VALIDATOR)
    def _send_http(self, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None) -> httpx.Response:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            return client.request(method=method, url=url, headers=headers or {})

    def run_http_probe(
        self,
        url: str,
        method: str = "GET",
        vhost_header: Optional[str] = None,
        target_ip_hint: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute a RoE-guarded read-only HTTP probe and commit findings to AssetGraph."""
        params = {"method": method.upper(), "vhost": vhost_header}
        blocked = self._check_turn_and_dedup("http_probe", url, params)
        if blocked:
            return blocked

        headers = {"Host": vhost_header} if vhost_header else {}
        try:
            resp = self._send_http(url=url, method=method, headers=headers)
            delta = parse_http_response(
                url=url,
                status_code=resp.status_code,
                headers=dict(resp.headers),
                body=resp.text,
                graph=self.graph,
                target_ip_hint=target_ip_hint,
            )
            self.graph.save()
            return {
                "status": "ok",
                "turn": self.current_turn,
                "http_status": resp.status_code,
                "delta": delta,
                "frontier": self.graph.get_prompt_snapshot(top_k=5),
            }
        except ScopeViolationError as exc:
            self._log_dossier("scope_violation", "http_probe", url, str(exc), params)
            return {"status": "blocked_roe", "error": str(exc)}
        except Exception as exc:
            self._log_dossier("execution_error", "http_probe", url, str(exc), params)
            return {"status": "error", "error": str(exc)}

    def ingest_tool_output(
        self,
        tool: str,
        target: str,
        raw_output: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Ingest raw stdout/XML/JSON returned by kali-server-mcp (nmap, ffuf, gobuster)
        directly into AssetGraph without keeping raw output in LLM context.
        """
        blocked = self._check_turn_and_dedup(tool, target, params)
        if blocked:
            return blocked

        try:
            normalized = parse_tool_output(
                tool_name=tool,
                command=str((params or {}).get("command") or (params or {}).get("cmd") or ""),
                stdout=raw_output,
                stderr=str((params or {}).get("stderr") or ""),
                exit_code=(params or {}).get("exit_code"),
                graph=self.graph,
                target=target,
            )
            self.graph.save()
            return {
                "status": "ok",
                "turn": self.current_turn,
                "parser": normalized["parser"],
                "alert": normalized["alert"],
                "excerpt": normalized["excerpt"],
                "delta": normalized["payload"],
                "entities": normalized["entities"],
                "frontier": self.graph.get_prompt_snapshot(top_k=5),
            }
        except Exception as exc:
            self._log_dossier("parse_error", tool, target, str(exc), params)
            return {"status": "parse_error", "error": str(exc)}
