"""Port-reuse evidence: the claim must be verifiable from the ledger."""

import importlib.util
import json
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "verify_port_reuse",
    Path(__file__).resolve().parents[1] / "script" / "verify_port_reuse.py",
)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def ingest(ts, command, target, flags=None):
    return {
        "ts": ts,
        "event": "ingest",
        "tool": "python3",
        "ok": True,
        "new_nodes": 1,
        "command": command,
        "target": target,
        "flags": flags or [],
    }


def test_two_challenges_on_one_port_are_evidence():
    events = [
        ingest("2026-12-04T14:39:00+00:00", "python3 /home/kali/ch_084_token.py",
               "http://192.168.87.20:40565/", ["flag{AAAA}"]),
        ingest("2026-12-04T14:52:00+00:00", "python3 /home/kali/ch_098_flag.py",
               "http://192.168.87.20:40565/", ["flag{BBBB}"]),
    ]
    ports = mod.port_challenge_map(events)
    assert ports["40565"]["hints"] == {"ch_084", "ch_098"}
    assert mod.verdict(ports)[0].startswith("REUSE-EVIDENCE")

    flags = mod.flag_map(events)
    assert {row["flag"] for row in flags} == {"flag{AAAA}", "flag{BBBB}"}
    assert all(row["ports"] == ["40565"] for row in flags)


def test_single_challenge_per_port_is_not_evidence():
    events = [
        ingest("2026-12-04T14:39:00+00:00", "python3 /home/kali/ch_084_a.py",
               "http://192.168.87.20:40565/"),
        ingest("2026-12-04T14:40:00+00:00", "python3 /home/kali/ch_084_b.py",
               "http://192.168.87.20:40565/"),
    ]
    assert mod.verdict(mod.port_challenge_map(events))[0].startswith("NO-EVIDENCE")


def test_unlabelled_commands_are_inconclusive():
    events = [ingest("2026-12-04T14:39:00+00:00", "curl -s http://192.168.87.20:40565/",
                     "http://192.168.87.20:40565/")]
    assert mod.verdict(mod.port_challenge_map(events))[0].startswith("INCONCLUSIVE")


def test_storage_mode_distinguishes_scoped_from_single(tmp_path):
    scoped = tmp_path / "scoped.json"
    scoped.write_text(json.dumps({"version": "3.0", "engagements": {}}))
    single = tmp_path / "single.json"
    single.write_text(json.dumps({"version": "2.0", "graph": {}}))
    assert mod.storage_mode(scoped).startswith("challenge")
    assert mod.storage_mode(single).startswith("engagement")
    assert mod.storage_mode(tmp_path / "absent.json") == "missing"


def test_ports_are_read_from_targets_and_commands():
    events = [
        ingest("2026-12-04T14:00:00+00:00", "nmap -p 40565 192.168.87.20", "192.168.87.20"),
        ingest("2026-12-04T14:01:00+00:00", "python3 x.py --port 46411", "python3"),
    ]
    ports = mod.port_challenge_map(events)
    assert set(ports) == {"40565", "46411"}


def build_store(path):
    from agent.core.scope import ScopeStore

    return ScopeStore(path)


def test_graph_attribution_maps_flags_to_engagements_and_ports(tmp_path):
    store = build_store(tmp_path / "g.json")
    graph = store.graph_for("192.168.87.20:40565")
    endpoint = graph.add_endpoint("http://192.168.87.20:40565", "/flag", status_code=200)
    graph.add_finding(endpoint, "f", "CRITICAL", "flag{AAAA}", "flag",
                      source_command="python3 ch_APEX-002-25_x4.py")
    store.save()

    rows = mod.graph_attribution(tmp_path / "g.json")
    assert len(rows) == 1
    assert rows[0]["port"] == 40565
    assert rows[0]["engagement"] == "192.168.87.20:40565"
    assert rows[0]["flag"] == "flag{AAAA}"


def test_reuse_across_engagements_is_detected_from_the_graph(tmp_path):
    store = build_store(tmp_path / "g.json")
    for command in ("python3 ch_APEX-002-25_x4.py", "python3 ch_APEX-004-25_x2.py"):
        graph = store.graph_for(f"192.168.87.20:{40565 if '002' in command else 40565}")
        endpoint = graph.add_endpoint("http://192.168.87.20:40565", "/flag", status_code=200)
        graph.add_finding(endpoint, "f", "CRITICAL", f"flag{{{command[-12:]}}}", "flag",
                          source_command=command)
        store.graph_for("192.168.87.20:46411")  # a different instance in between
    store.save()

    rows = mod.graph_attribution(tmp_path / "g.json")
    findings = " | ".join(mod.graph_verdict(rows))
    assert "GRAPH-REUSE" in findings
    assert len({row["engagement"] for row in rows}) == 2


def test_two_flags_on_one_port_in_one_engagement_are_flagged(tmp_path):
    store = build_store(tmp_path / "g.json")
    graph = store.graph_for("192.168.87.20:46411")
    for tag in ("flag{CCCC}", "flag{DDDD}"):
        endpoint = graph.add_endpoint("http://192.168.87.20:46411", f"/{tag[-4:]}", status_code=200)
        graph.add_finding(endpoint, "f", "CRITICAL", tag, "flag")
    store.save()

    findings = " | ".join(mod.graph_verdict(mod.graph_attribution(tmp_path / "g.json")))
    assert "MULTI-FLAG-ON-PORT" in findings
    assert "decoy" in findings


def test_challenge_ids_survive_script_naming():
    rows = [ingest("2026-12-04T05:44:43+00:00",
                   "timeout 90 python3 /home/kali/scripts/ch_APEX-002-25_x4.py",
                   "python3", ["flag{AAAA}"])]
    flags = mod.flag_map(rows)
    assert flags[0]["hints"] == ["ch_apex-002-25"]
