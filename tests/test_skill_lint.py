"""The workflow-skill linter must reject specifics and demand structure."""

from pathlib import Path

import pytest

import importlib.util

SPEC = importlib.util.spec_from_file_location(
    "skill_lint", Path(__file__).resolve().parents[1] / "script" / "skill_lint.py"
)
skill_lint = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(skill_lint)


def write(tmp_path: Path, body: str, name: str = "SKILL.md") -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


MINIMAL_OK = """# Workflow

## When to Use
x
## Prerequisites
x
## Lifecycle
x
## State
x
## Budgets
x
## Failure and Escalation
x
## Anti-patterns
x
## Verification
x
"""


def test_clean_skill_passes(tmp_path, capsys):
    errors, warnings = skill_lint.lint_file(write(tmp_path, MINIMAL_OK), strict=False)
    assert (errors, warnings) == (0, 0)


@pytest.mark.parametrize(
    "line,rule",
    [
        ("target is 10.0.0.5", "ipv4"),
        ("see https://example.test/x", "url"),
        ("connect to app:8080", "host_port"),
        ("write it under /home/user/x.py", "abs_path"),
        ("Authorization: Bearer abcdef123456", "credential"),
        ("exploit CVE-2021-41773", "cve"),
        ("host is range.internal", "domain"),
    ],
)
def test_specifics_are_rejected(tmp_path, capsys, line, rule):
    errors, _ = skill_lint.lint_file(write(tmp_path, MINIMAL_OK + line + "\n"), strict=False)
    out = capsys.readouterr().out
    assert errors >= 1
    assert rule in out


def test_offensive_recipe_is_a_warning(tmp_path, capsys):
    errors, warnings = skill_lint.lint_file(
        write(tmp_path, MINIMAL_OK + "use php://filter and a reverse shell\n"), strict=False
    )
    out = capsys.readouterr().out
    assert errors == 0 and warnings >= 2
    assert "recipe" in out


def test_strict_promotes_warnings(tmp_path, capsys):
    errors, _ = skill_lint.lint_file(
        write(tmp_path, MINIMAL_OK + "sqlmap_scan is available\n"), strict=True
    )
    assert errors >= 1


def test_missing_sections_are_errors(tmp_path, capsys):
    errors, _ = skill_lint.lint_file(write(tmp_path, "# Workflow\n\n## When to Use\nx\n"), strict=False)
    out = capsys.readouterr().out
    assert errors >= 5
    assert "missing required section" in out


def test_reference_files_skip_structure_checks(tmp_path):
    errors, _ = skill_lint.lint_file(
        write(tmp_path, "# Notes\n\n10.0.0.5 and /home/kali/x.py\n", name="notes.md"),
        strict=False,
    )
    assert errors == 2  # two content errors, zero structural ones


def test_lint_allow_marker_exempts_a_line(tmp_path):
    errors, _ = skill_lint.lint_file(
        write(tmp_path, MINIMAL_OK + "10.0.0.5  <!-- lint:allow -->\n"), strict=False
    )
    assert errors == 0


def test_every_advisory_and_refusal_tag_is_documented_in_the_state_skill():
    """config.py owns the vocabulary; the state skill must document every entry."""
    import re

    from agent.core import config

    root = Path(__file__).resolve().parents[1]
    proxy = (root / "agent/core/roe_proxy.py").read_text(encoding="utf-8")
    skill = (
        root / ".hermes/skills/security/graphhound-state/SKILL.md"
    ).read_text(encoding="utf-8")

    # 1. no emitter may bypass the constants
    assert 'f"⚠ ' not in proxy, "advisory emitted as a literal instead of config.ADVISORY_TAGS"
    assert "config.ADVISORY_TAGS" in proxy

    # 2. every tag in the vocabulary reaches the skill and the docs
    for tag in config.ADVISORY_TAGS:
        assert tag in skill, f"advisory {tag!r} missing from graphhound-state"
        assert tag in (root / "README.md").read_text(encoding="utf-8")
    for tag in config.REFUSAL_TAGS:
        assert tag in skill, f"refusal {tag!r} missing from graphhound-state"

    # 3. the core delta tokens stay documented too
    for token in ("[RoE-PROXY]", "Graph Δ", "Frontier Top-K"):
        assert token in skill, f"{token!r} missing from graphhound-state"

    # 4. the proxy's JSON-RPC codes are still documented by name
    from agent.core import roe_proxy

    for code in (
        roe_proxy.ROE_VIOLATION_CODE,
        roe_proxy.DUPLICATE_ACTION_CODE,
        roe_proxy.UPSTREAM_ERROR_CODE,
    ):
        assert f"-{abs(code)}" in skill, f"JSON-RPC code {code} missing from graphhound-state"
