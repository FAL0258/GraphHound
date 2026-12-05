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
