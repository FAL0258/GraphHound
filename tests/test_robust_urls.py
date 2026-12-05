"""Templated URLs in scripts must never crash the proxy or pollute the graph."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from agent.core import config
from agent.core.graph import AssetGraph
from agent.core.roe_proxy import create_app
from agent.core.scope import ScopeStore
from agent.core.safety import DEFAULT_VALIDATOR
from agent.core.urls import looks_like_template, safe_port
from tools.parsers import discover_targets, parse_tool_output


class Upstream:
    def transport(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, json={"success": True, "stdout": "ok\n", "return_code": 0}
            )

        return httpx.MockTransport(handler)


def post(app, path: str, payload: dict) -> httpx.Response:
    async def _run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as client:
            return await client.post(path, json=payload)

    return asyncio.run(_run())


def test_safe_port_tolerates_templates():
    from urllib.parse import urlparse

    assert safe_port(urlparse("http://192.168.87.20:35601/x")) == 35601
    assert safe_port(urlparse("http://192.168.87.20:{port}/x")) is None
    assert safe_port(urlparse("http://192.168.87.20:{port}/x"), 80) == 80
    assert looks_like_template("http://host:{port}/") is True
    assert looks_like_template("http://host:8080/") is False


def test_discovery_skips_templated_urls(tmp_path, monkeypatch):
    script = tmp_path / "ch_APEX-002-25_x.py"
    script.write_text(
        "BASE = 'http://192.168.87.20:{port}'\n"
        "OTHER = 'http://192.168.87.20:35601/admin'\n"
    )
    monkeypatch.setattr(config, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))
    found = discover_targets(f"python3 {script}")
    assert found[0] == "http://192.168.87.20:35601/admin"
    assert not any("{port}" in candidate for candidate in found)


def test_scope_rejects_templates_without_raising(tmp_path):
    store = ScopeStore(tmp_path / "g.json")
    engagement = store.resolve("http://192.168.87.20:{port}/")
    assert engagement.id in ("default",)
    assert not store.engagements or all(
        "{port}" not in target
        for eng in store.engagements.values()
        for target in eng.targets
    )


def test_validator_survives_templated_port():
    # no exception, even though the port is not numeric
    DEFAULT_VALIDATOR.validate_url("http://192.168.87.20:{port}/x")
    assert DEFAULT_VALIDATOR.validate_host_port("192.168.87.20:{port}")[0] == "192.168.87.20"


def test_graph_rejects_templated_endpoint():
    graph = AssetGraph()
    with pytest.raises(ValueError):
        graph.add_endpoint("http://192.168.87.20:{port}", "/x")


def test_parser_ignores_templated_hints(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))
    script = tmp_path / "ch_APEX-002-25_x.py"
    script.write_text("BASE = 'http://192.168.87.20:{port}'\n")
    graph = AssetGraph()
    result = parse_tool_output(
        "python3",
        command=f"python3 {script}",
        stdout="STATUS: 200\n",
        exit_code=0,
        graph=graph,
        target="python3",
    )
    assert all("{port}" not in node for node in result["entities"])


def test_proxy_does_not_500_on_a_script_with_a_template(tmp_path, monkeypatch):
    """Regression: POST /api/command returned 500 when a script held `:{port}`."""
    monkeypatch.setattr(config, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))
    monkeypatch.setattr(config, "CURRENT_GRAPH_PATH", tmp_path / "current.json")
    script = tmp_path / "ch_APEX-002-25_x.py"
    script.write_text("BASE = 'http://192.168.87.20:{port}'\nprint('hi')\n")

    app = create_app(
        upstream_transport=Upstream().transport(),
        graph_path=tmp_path / "graph.json",
        run_events_path=str(tmp_path / "events.jsonl"),
        proxy_mode="challenge",
    )
    response = post(app, "/api/command", {"command": f"timeout 90 python3 {script}"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert "Graph Δ" in body["stdout"]

    # and nothing templated leaked into the store
    store = ScopeStore.load(tmp_path / "graph.json")
    assert all("{port}" not in target for eng in store.engagements.values() for target in eng.targets)
