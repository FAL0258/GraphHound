import json
from pathlib import Path
from agent.core.runner import ScoutRunner


def test_runner_ingest_and_dedup(tmp_path: Path):
    db = tmp_path / "graph.json"
    dossier = tmp_path / "dossier.jsonl"
    runner = ScoutRunner(graph_path=db, dossier_path=dossier, max_turns=5)

    nmap_txt = "Nmap scan report for 172.20.0.10\n8080/tcp open http nginx\n"
    res1 = runner.ingest_tool_output("nmap_scan", "172.20.0.10", nmap_txt, {"flags": "-sV"})
    assert res1["status"] == "ok"
    assert res1["turn"] == 1
    assert "service:http://172.20.0.10:8080" in res1["delta"]["webapps_seeded"]

    # Repeating the exact same action must be blocked and logged to failure_dossier.jsonl
    res2 = runner.ingest_tool_output("nmap_scan", "172.20.0.10", nmap_txt, {"flags": "-sV"})
    assert res2["status"] == "skipped_duplicate"
    assert runner.current_turn == 1

    lines = dossier.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["event_type"] == "duplicate_action"


def test_runner_blocks_out_of_scope_http_probe(tmp_path: Path):
    runner = ScoutRunner(
        graph_path=tmp_path / "graph.json",
        dossier_path=tmp_path / "dossier.jsonl",
    )
    res = runner.run_http_probe(url="http://1.1.1.1/admin", method="GET")
    assert res["status"] == "blocked_roe"
    assert "RoE rejection" in res["error"]
    assert "1.1.1.1" in res["error"]


def test_runner_enforces_turn_ceiling(tmp_path: Path):
    runner = ScoutRunner(
        graph_path=tmp_path / "graph.json",
        dossier_path=tmp_path / "dossier.jsonl",
        max_turns=1,
    )
    runner.ingest_tool_output("nmap_scan", "172.20.0.10", "Nmap scan report for 172.20.0.10\n80/tcp open http\n")
    res = runner.ingest_tool_output("nmap_scan", "172.20.0.11", "Nmap scan report for 172.20.0.11\n80/tcp open http\n")
    assert res["status"] == "halted"