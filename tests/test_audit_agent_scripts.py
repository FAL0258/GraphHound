"""Static audit of agent scripts: scanner work done by hand is flagged."""

import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "audit_agent_scripts",
    Path(__file__).resolve().parents[1] / "script" / "audit_agent_scripts.py",
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


def test_port_walk_is_flagged_as_nmap_work(tmp_path):
    script = tmp_path / "ch_APEX-008-25_x.py"
    script.write_text(
        "import requests\n"
        "for port in [45211, 37141, 43985, 36953]:\n"
        "    BASE = f'http://192.168.87.20:{port}'\n"
        "    r = requests.get(BASE + '/', timeout=10)\n"
        "    print(f'=== {port}: {r.status_code}')\n"
    )
    row = audit.classify(script, script.read_text())
    assert row["verdict"] == "CONVERT-TO-NMAP"
    assert row["hosts"] == ["192.168.87.20"]
    assert "45211" in audit.suggest(row)


def test_wordlist_sweep_is_flagged_as_gobuster_work(tmp_path):
    script = tmp_path / "sweep.py"
    script.write_text(
        "import requests\n"
        "words = open('/usr/share/seclists/Discovery/Web-Content/common.txt').read().split()\n"
        "for word in words:\n"
        "    r = requests.get('http://192.168.87.20:8080/' + word)\n"
        "    print(word, r.status_code)\n"
    )
    row = audit.classify(script, script.read_text())
    assert row["verdict"] == "CONVERT-TO-GOBUSTER"
    assert "gobuster" in audit.suggest(row)


def test_request_detail_script_stays(tmp_path):
    script = tmp_path / "ch_084_login.py"
    script.write_text(
        "import requests\n"
        "r = requests.post('http://192.168.87.20:8080/login', json={'user': 'a', 'pass': 'b'})\n"
        "print(r.status_code, r.headers.get('set-cookie'))\n"
    )
    row = audit.classify(script, script.read_text())
    assert row["verdict"] == "KEEP"


def test_missing_challenge_code_is_flagged(tmp_path):
    script = tmp_path / "helper.py"
    script.write_text("print('utility')\n")
    assert audit.classify(script, script.read_text())["verdict"] == "RENAME"


def test_scripts_that_already_use_a_scanner_are_kept(tmp_path):
    script = tmp_path / "ch_084_scan.py"
    script.write_text(
        "import subprocess\n"
        "subprocess.run(['nmap', '-sV', '-p', '45211', '192.168.87.20'])\n"
    )
    row = audit.classify(script, script.read_text())
    assert row["verdict"] == "KEEP"
