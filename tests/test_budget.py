"""Budget pre-flight: refuse impossible calls, advise on oversized scripts."""

import asyncio
import json
from pathlib import Path

import httpx

from agent.core import config
from agent.core.budget import audit_command
from agent.core.roe_proxy import create_app


def test_shell_timeout_above_cap_is_a_violation():
    report = audit_command(f"timeout {config.MAX_SHELL_TIMEOUT + 60} python3 /home/kali/x.py")
    assert not report.ok
    assert "can never produce a result" in report.violation_text()


def test_shell_timeout_at_cap_is_allowed():
    report = audit_command(f"timeout {config.MAX_SHELL_TIMEOUT} python3 /home/kali/x.py")
    assert report.ok


def test_script_deadline_and_probe_timeouts_are_warnings(tmp_path, monkeypatch):
    script = tmp_path / "wait.py"
    script.write_text(
        "import time, urllib.request\n"
        "deadline = time.time() + 210\n"
        "r = urllib.request.urlopen(url, timeout=8)\n"
        "time.sleep(5)\n"
    )
    monkeypatch.setattr(config, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))

    report = audit_command(f"python3 {script}")
    assert report.ok, "warnings must not block"
    assert report.scripts_read == 1
    assert report.deadline_s == 210 and report.probe_timeout_s == 8
    text = report.warning_text()
    assert "can run ~218s" in text
    assert "self-budget 210s" in text
    assert "chunk the wait" in text.lower()


def test_script_outside_roots_is_not_read(tmp_path, monkeypatch):
    script = tmp_path / "wait.py"
    script.write_text("deadline = time.time() + 999\n")
    monkeypatch.setattr(config, "SCRIPT_SCAN_ROOTS", ("/home/kali/GraphHound",))
    report = audit_command(f"python3 {script}")
    assert report.scripts_read == 0 and not report.warnings


def _call(app, path: str, payload: dict) -> httpx.Response:
    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://proxy"
        ) as client:
            return await client.post(path, json=payload)

    return asyncio.run(_run())


def test_proxy_refuses_impossible_budget_without_upstream_io(tmp_path):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"success": True, "stdout": "x", "return_code": 0})

    events = tmp_path / "run_events.jsonl"
    app = create_app(
        upstream_transport=httpx.MockTransport(handler),
        graph_path=tmp_path / "g.json",
        run_events_path=str(events),
    )
    response = _call(
        app,
        "/api/command",
        {"command": "timeout 300 python3 /home/kali/apex015_wait.py"},
    )
    assert response.status_code == 403
    body = response.json()
    assert body["budget_violation"] is True
    assert str(config.MAX_SHELL_TIMEOUT) in body["error"]
    assert calls == []

    kinds = [json.loads(line)["event"] for line in events.read_text().splitlines() if line.strip()]
    assert kinds == ["budget"]


def test_budget_can_be_disabled(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "BUDGET_ENFORCE", False)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": True, "stdout": "ran", "return_code": 0})

    app = create_app(
        upstream_transport=httpx.MockTransport(handler),
        graph_path=tmp_path / "g.json",
        run_events_path=str(tmp_path / "e.jsonl"),
    )
    response = _call(app, "/api/command", {"command": "timeout 300 python3 /home/kali/x.py"})
    assert response.status_code == 200


def test_repeated_impossible_command_escalates(tmp_path):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"success": True, "stdout": "x", "return_code": 0})

    events = tmp_path / "run_events.jsonl"
    app = create_app(
        upstream_transport=httpx.MockTransport(handler),
        graph_path=tmp_path / "g.json",
        run_events_path=str(events),
    )
    command = "timeout 280 python3 /home/kali/a15_wait2.py"
    first = _call(app, "/api/command", {"command": command}).json()
    second = _call(app, "/api/command", {"command": command}).json()

    assert first["retry_count"] == 1
    assert second["retry_count"] == 2
    assert "refused 2 times" in second["error"]
    assert second["frontier_top_k"] == []
    assert calls == []

    kinds = [json.loads(line)["event"] for line in events.read_text().splitlines() if line.strip()]
    assert kinds == ["budget", "budget_repeat"]


def test_identical_command_gets_repeat_advisory(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": True, "stdout": "closed", "return_code": 0})

    app = create_app(
        upstream_transport=httpx.MockTransport(handler),
        graph_path=tmp_path / "g.json",
        run_events_path=str(tmp_path / "e.jsonl"),
    )
    payload = {"command": "python3 /home/kali/a15_poll.py"}
    assert "REPEAT" not in _call(app, "/api/command", payload).json()["stdout"]
    assert "REPEAT" in _call(app, "/api/command", payload).json()["stdout"]
