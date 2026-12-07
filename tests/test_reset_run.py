"""reset-run.sh: prompt/flags, archive layout, and the wipe itself."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "reset-run.sh"


def sandbox(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    (root / "data").mkdir(parents=True)
    shutil.copy2(SCRIPT, root / "reset-run.sh")
    (root / "reset-run.sh").chmod(0o755)
    (root / "data" / "asset_graph.json").write_text(
        json.dumps({"version": "3.0", "engagements": {"a": {}}})
    )
    (root / "data" / "current_graph.json").write_text(json.dumps({"version": "2.0", "graph": {}}))
    (root / "data" / "run_events.jsonl").write_text('{"event": "ingest"}\n')
    return root


def run(root: Path, *args, stdin: str = ""):
    return subprocess.run(
        ["./reset-run.sh", *args],
        cwd=root,
        input=stdin,
        capture_output=True,
        text=True,
    )


def test_non_interactive_default_does_not_archive(tmp_path):
    root = sandbox(tmp_path)
    result = run(root, stdin="")
    assert result.returncode == 0, result.stderr
    assert "not archiving" in result.stdout
    assert not (root / "runs").exists()
    assert not (root / "data" / "asset_graph.json").exists()
    assert not (root / "data" / "current_graph.json").exists()
    assert not (root / "data" / "run_events.jsonl").exists()


def test_keep_history_archives_before_wiping(tmp_path):
    root = sandbox(tmp_path)
    result = run(root, "--keep-history")
    assert result.returncode == 0, result.stderr

    archives = list((root / "runs").iterdir())
    assert len(archives) == 1
    archive = archives[0]
    for name in ("asset_graph.json", "current_graph.json", "run_events.jsonl", "manifest.txt"):
        assert (archive / name).exists(), name
    manifest = (archive / "manifest.txt").read_text()
    assert "storage: challenge (v3, per-engagement)" in manifest
    assert "archive" in result.stdout

    # state is gone, archive kept the bytes
    assert not (root / "data" / "asset_graph.json").exists()
    assert json.loads((archive / "asset_graph.json").read_text())["version"] == "3.0"


def test_no_archive_flag_skips_even_with_state(tmp_path):
    root = sandbox(tmp_path)
    result = run(root, "--no-archive")
    assert result.returncode == 0
    assert "archive skipped" in result.stdout
    assert not (root / "runs").exists()


def test_unknown_flag_is_rejected(tmp_path):
    root = sandbox(tmp_path)
    result = run(root, "--nonsense")
    assert result.returncode == 2
    assert "unknown argument" in result.stderr


def test_missing_state_is_a_clean_noop(tmp_path):
    root = sandbox(tmp_path)
    for name in ("asset_graph.json", "current_graph.json", "run_events.jsonl"):
        (root / "data" / name).unlink()
    result = run(root, "--keep-history")
    assert result.returncode == 0
    assert "nothing to archive" in result.stdout
    assert not (root / "runs").exists()


@pytest.mark.skipif(shutil.which("script") is None, reason="needs a pty helper")
@pytest.mark.parametrize("answer,expect_archive", [("y\n", True), ("n\n", False), ("\n", False)])
def test_interactive_prompt(tmp_path, answer, expect_archive):
    root = sandbox(tmp_path)
    result = subprocess.run(
        ["script", "-qec", "./reset-run.sh", "/dev/null"],
        cwd=root,
        input=answer,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "archive the current run state" in result.stdout
    assert (root / "runs").exists() is expect_archive
