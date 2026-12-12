"""Rules-of-Engagement scope file: schema, fail-closed validation, wiring.

The loader is pure (path in, spec out) so these tests do not depend on the
import-time configuration of ``agent.core.config``; one end-to-end test does
spawn a subprocess to prove the file actually reaches the constants.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent.core import config, scope_file
from agent.core.scope_file import ScopeFileError, load_scope_file
from agent.core.safety import ScopeValidator

ROOT = Path(__file__).resolve().parents[1]
#: ``sys.executable`` can be empty (embedded/venv-less runners); fall back.
PYTHON = sys.executable or "python3"
PRINT_TARGETS = "from agent.core import config; print(','.join(config.ALLOWED_TARGET_CIDRS))"


def write(tmp_path: Path, payload: dict | str) -> Path:
    path = tmp_path / "scope.json"
    path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    return path


def load(path, **overrides):
    kwargs = dict(
        default_targets=config.DEFAULT_ALLOWED_TARGET_CIDRS,
        default_hostnames=config.DEFAULT_ALLOWED_HOSTNAMES,
        hard_blocked_cidrs=config.HARD_BLOCKED_CIDRS,
        blocked_hostnames=config.BLOCKED_HOSTNAMES,
        management_cidr=config.MGMT_SUBNET,
        target_vm_cidr=config.TARGET_VM_CIDR,
    )
    kwargs.update(overrides)
    return load_scope_file(path, **kwargs)


# -- defaults ---------------------------------------------------------------


def test_no_file_keeps_shipped_defaults():
    spec = load(None)
    assert spec.path is None
    assert spec.from_file is False
    assert spec.allowed_targets == config.DEFAULT_ALLOWED_TARGET_CIDRS
    assert set(spec.allowed_hostnames) == set(config.DEFAULT_ALLOWED_HOSTNAMES)
    assert spec.allowed_hostname_suffixes == ()
    assert spec.blocked_targets == ()


def test_resolve_is_disabled_by_env(tmp_path, monkeypatch):
    monkeypatch.setenv(scope_file.SCOPE_FILE_ENV, "none")
    assert scope_file.resolve_scope_path(tmp_path) is None
    monkeypatch.setenv(scope_file.SCOPE_FILE_ENV, "")
    assert scope_file.resolve_scope_path(tmp_path) is None


def test_resolve_prefers_env_over_project_file(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text("{}", encoding="utf-8")
    assert scope_file.resolve_scope_path(tmp_path) == tmp_path / "scope.json"
    explicit = tmp_path / "elsewhere.json"
    monkeypatch.setenv(scope_file.SCOPE_FILE_ENV, str(explicit))
    assert scope_file.resolve_scope_path(tmp_path) == explicit


# -- replacement semantics --------------------------------------------------


def test_file_replaces_rather_than_merges(tmp_path):
    spec = load(write(tmp_path, {"allowed_targets": ["10.10.10.5/32"]}))
    assert spec.allowed_targets == ("10.10.10.5/32",)
    # the lab range is gone: a scope is the whole truth, not an addition
    assert config.CHALLENGE_CIDR not in spec.allowed_targets


def test_default_hostnames_survive_when_key_absent(tmp_path):
    spec = load(write(tmp_path, {"allowed_targets": ["10.10.10.5/32"]}))
    assert set(spec.allowed_hostnames) == set(config.DEFAULT_ALLOWED_HOSTNAMES)


def test_hostnames_are_lowercased_deduplicated(tmp_path):
    spec = load(
        write(
            tmp_path,
            {
                "allowed_targets": ["10.10.10.5/32"],
                "allowed_hostnames": ["Box.HTB", "portal.box.htb", "box.htb.", "BOX.htb"],
            },
        )
    )
    assert spec.allowed_hostnames == ("box.htb", "portal.box.htb")
    assert spec.allowed_hostname_suffixes == ()


def test_wildcard_entry_becomes_a_suffix_rule(tmp_path):
    spec = load(
        write(
            tmp_path,
            {
                "allowed_targets": ["10.10.10.5/32"],
                "allowed_hostnames": ["*.box.htb", "Bare-Vhost", "*.Box.HTB"],
            },
        )
    )
    assert spec.allowed_hostname_suffixes == ("box.htb",)
    assert spec.allowed_hostnames == ("bare-vhost",)
    assert "*.box.htb" in spec.describe()


def test_suffix_matches_children_not_lookalikes(tmp_path):
    spec = load(
        write(tmp_path, {"allowed_targets": ["10.10.10.5/32"], "allowed_hostnames": ["*.box.htb"]})
    )
    for name in ("box.htb", "portal.box.htb", "a.b.box.htb", "BOX.HTB"):
        assert spec.matches_hostname(name), name
    # the classic suffix bypasses must not match
    for name in ("box.htb.evil.net", "notbox.htb", "evilbox.htb", "other.htb", ""):
        assert not spec.matches_hostname(name), name


def test_wildcard_loopback_domain_is_refused(tmp_path):
    path = write(
        tmp_path,
        {"allowed_targets": ["10.10.10.5/32"], "allowed_hostnames": ["*.localhost"]},
    )
    with pytest.raises(ScopeFileError, match="loopback"):
        load(path)


def test_blocked_targets_adds_to_the_floor(tmp_path):
    spec = load(
        write(
            tmp_path,
            {
                "allowed_targets": ["10.10.10.20/32"],
                "blocked_targets": ["10.10.10.0/28", "127.0.0.1/32"],
            },
        )
    )
    # the redundant loopback entry is not repeated; the real extra survives
    assert spec.blocked_targets == ("10.10.10.0/28",)


def test_extra_block_cannot_shadow_allow(tmp_path):
    path = write(
        tmp_path,
        {"allowed_targets": ["10.10.10.5/32"], "blocked_targets": ["10.10.10.0/24"]},
    )
    with pytest.raises(ScopeFileError, match="overlaps blocked_targets"):
        load(path)


# -- fail-closed validation -------------------------------------------------


@pytest.mark.parametrize("payload", ["", "not json", "[]", '"10.10.10.5"'])
def test_malformed_files_raise(tmp_path, payload):
    with pytest.raises(ScopeFileError):
        load(write(tmp_path, payload))


def test_missing_explicit_file_raises(tmp_path):
    with pytest.raises(ScopeFileError, match="does not exist"):
        load(tmp_path / "nope.json")


def test_unknown_key_is_an_error_not_a_shrug(tmp_path):
    path = write(tmp_path, {"allowed_target": ["10.10.10.5/32"]})
    with pytest.raises(ScopeFileError, match="unknown key"):
        load(path)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"allowed_targets": []},
        {"allowed_targets": "10.10.10.5/32"},
        {"allowed_targets": ["10.10.10.5/nope"]},
        {"allowed_targets": [10]},
    ],
)
def test_bad_allowlists_raise(tmp_path, payload):
    with pytest.raises(ScopeFileError):
        load(write(tmp_path, payload))


@pytest.mark.parametrize(
    "cidr",
    ["0.0.0.0/0", "127.0.0.1/32", "169.254.169.254/32", "224.0.0.0/4", "::1/128"],
)
def test_blocked_floor_cannot_be_widened(tmp_path, cidr):
    with pytest.raises(ScopeFileError, match="blocked"):
        load(write(tmp_path, {"allowed_targets": [cidr]}))


@pytest.mark.parametrize("cidr", ["192.168.87.0/24", "192.168.87.10/32", "192.168.87.0/25"])
def test_management_lan_outside_the_target_vm_is_refused(tmp_path, cidr):
    with pytest.raises(ScopeFileError, match="management LAN"):
        load(write(tmp_path, {"allowed_targets": [cidr]}))


def test_target_vm_stays_allowed_on_the_management_lan(tmp_path):
    spec = load(write(tmp_path, {"allowed_targets": ["192.168.87.20/32"]}))
    assert spec.allowed_targets == ("192.168.87.20/32",)


@pytest.mark.parametrize("hostname", ["*", "*.*", "box.*", "a.*.box.htb", "*.", "localhost", "::1", "bad host"])
def test_bad_hostnames_raise(tmp_path, hostname):
    path = write(tmp_path, {"allowed_targets": ["10.10.10.5/32"], "allowed_hostnames": [hostname]})
    with pytest.raises(ScopeFileError):
        load(path)


def test_engagement_must_be_a_string(tmp_path):
    with pytest.raises(ScopeFileError, match="engagement"):
        load(write(tmp_path, {"allowed_targets": ["10.10.10.5/32"], "engagement": 7}))


# -- the validator honours the file ----------------------------------------


def test_validator_accepts_only_the_file_scope(tmp_path):
    spec = load(
        write(
            tmp_path,
            {
                "allowed_targets": ["10.10.10.5/32"],
                "allowed_hostnames": ["box.htb"],
            },
        )
    )
    validator = ScopeValidator(
        allowed_cidrs=spec.allowed_targets,
        blocked_cidrs=config.HARD_BLOCKED_CIDRS + spec.blocked_targets,
        allowed_hostnames=spec.allowed_hostnames,
        allowed_hostname_suffixes=spec.allowed_hostname_suffixes,
    )
    assert validator.validate_host("10.10.10.5") == "10.10.10.5"
    assert validator.validate_host("box.htb") == "box.htb"
    for outside in ("10.10.10.6", "172.16.0.5", "192.168.87.20", "portal.box.htb"):
        with pytest.raises(Exception):
            validator.validate_host(outside)


def test_validator_honours_a_wildcard_scope(tmp_path):
    spec = load(
        write(
            tmp_path,
            {"allowed_targets": ["10.10.10.5/32"], "allowed_hostnames": ["*.box.htb"]},
        )
    )
    validator = ScopeValidator(
        allowed_cidrs=spec.allowed_targets,
        blocked_cidrs=config.HARD_BLOCKED_CIDRS + spec.blocked_targets,
        allowed_hostnames=spec.allowed_hostnames,
        allowed_hostname_suffixes=spec.allowed_hostname_suffixes,
    )
    assert validator.validate_host("portal.box.htb") == "portal.box.htb"
    assert validator.validate_host("a.b.box.htb") == "a.b.box.htb"
    for lookalike in ("box.htb.evil.net", "notbox.htb", "other.htb"):
        with pytest.raises(Exception):
            validator.validate_host(lookalike)


# -- end-to-end: the file reaches the constants ----------------------------


def run_config(env_value: str, scope_path: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env[scope_file.SCOPE_FILE_ENV] = env_value
    return subprocess.run(
        [PYTHON, "-c", PRINT_TARGETS],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_import_time_wiring(tmp_path):
    path = write(tmp_path, {"allowed_targets": ["10.10.10.5/32"]})
    done = run_config(str(path), path)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "10.10.10.5/32"


def test_import_refuses_a_broken_scope(tmp_path):
    path = write(tmp_path, {"allowed_targets": ["10.10.10.0/24"], "allowed_target": ["0.0.0.0/0"]})
    done = run_config(str(path), path)
    assert done.returncode != 0
    assert "ScopeFileError" in done.stderr and "unknown key" in done.stderr


def test_shipped_defaults_without_file():
    em = os.environ.get(scope_file.SCOPE_FILE_ENV)
    try:
        os.environ[scope_file.SCOPE_FILE_ENV] = "none"
        done = subprocess.run(
            [PYTHON, "-c", PRINT_TARGETS],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ},
        )
    finally:
        if em is None:
            os.environ.pop(scope_file.SCOPE_FILE_ENV, None)
        else:
            os.environ[scope_file.SCOPE_FILE_ENV] = em
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == ",".join(config.DEFAULT_ALLOWED_TARGET_CIDRS)
