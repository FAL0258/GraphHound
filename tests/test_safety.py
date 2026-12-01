"""RoE guardrail tests: scope math, the localhost trap, and command hygiene."""

import pytest

from agent.core.safety import (
    CommandViolationError,
    ControlPlaneTargetError,
    DestructiveCommandError,
    FloodRateError,
    LoopbackTargetError,
    ManagementTargetError,
    OutOfScopeTargetError,
    ScopeViolationError,
    WildcardTargetError,
    enforce_scope,
    is_localhost,
    validate_raw_shell_string,
)


@enforce_scope()
def probe(url: str, method: str = "GET") -> dict:
    return {"status": "ok", "url": url, "method": method}


@enforce_scope()
def run(cmd: list[str]) -> list[str]:
    return cmd


# ---------------------------------------------------------------------------
# 1. In-scope targets: challenge bridges + the Target Range VM only
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_ip",
    ["172.16.0.1", "172.20.0.10", "172.31.255.254", "192.168.87.20"],
)
def test_in_scope_ips_allowed(valid_ip):
    assert probe(url=f"http://{valid_ip}:8080/health")["status"] == "ok"


def test_target_vm_ip_is_allowed_with_published_port():
    assert probe(url="http://192.168.87.20:32768/api/challenges", method="HEAD")["method"] == "HEAD"


# ---------------------------------------------------------------------------
# 2. The localhost trap must be rejected with an actionable message
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        "http://localhost:32768/",
        "http://127.0.0.1:8080/",
        "http://127.1.2.3/",
        "http://[::1]:8080/",
        "http://LOCALHOST:32768/flag",
        "http://app.localhost/",
    ],
)
def test_localhost_targets_are_blocked_with_actionable_hint(target):
    with pytest.raises(LoopbackTargetError) as excinfo:
        probe(url=target)
    message = str(excinfo.value)
    assert "loopback" in message.lower()
    assert "192.168.87.20" in message  # explicit remediation
    assert "172.16.0.0/12" in message


def test_wildcard_bind_address_is_blocked():
    with pytest.raises(WildcardTargetError):
        probe(url="http://0.0.0.0:8080/")


def test_is_localhost_helper():
    assert is_localhost("localhost")
    assert is_localhost("127.0.0.1")
    assert is_localhost("127.255.255.254")
    assert not is_localhost("172.16.0.5")
    assert not is_localhost("192.168.87.20")


# ---------------------------------------------------------------------------
# 3. Management LAN / WAN / reserved ranges
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("blocked_ip", ["192.168.87.10", "192.168.87.1", "192.168.87.21"])
def test_management_subnet_hosts_blocked(blocked_ip):
    with pytest.raises(ManagementTargetError) as excinfo:
        probe(url=f"http://{blocked_ip}/")
    assert "192.168.87.20" in str(excinfo.value)


@pytest.mark.parametrize(
    "blocked_ip", ["1.1.1.1", "8.8.8.8", "10.0.0.5", "169.254.169.254", "203.0.113.7"]
)
def test_public_and_reserved_ips_blocked(blocked_ip):
    with pytest.raises(OutOfScopeTargetError):
        probe(url=f"http://{blocked_ip}/")


def test_non_allowlisted_hostname_blocked():
    with pytest.raises(OutOfScopeTargetError, match="cannot be proven in scope"):
        probe(url="https://api.example.com/")


def test_allowlisted_lab_hostname_allowed():
    assert probe(url="http://hunxiang-lab:8088/api/challenges")["status"] == "ok"


# ---------------------------------------------------------------------------
# 4. Control-plane ports and URL hygiene
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("port", [5000, 8888])
def test_control_plane_ports_blocked_on_agent_side(port):
    from agent.core import config as cfg
    from agent.core.safety import DEFAULT_VALIDATOR

    with pytest.raises(ControlPlaneTargetError):
        DEFAULT_VALIDATOR.validate_port(port, "127.0.0.1")
    with pytest.raises(ControlPlaneTargetError):
        DEFAULT_VALIDATOR.validate_port(port, cfg.AGENT_VM_IP)


@pytest.mark.parametrize(
    "url",
    [
        "http://192.168.87.20:32768/api/challenges",  # published challenge port
        "http://192.168.87.20:8088/",
        "http://172.16.0.5:5000/",  # a challenge app may really listen on 5000
        "http://192.168.87.20:8888/",
    ],
)
def test_remote_challenge_ports_are_allowed(url):
    assert probe(url=url)["status"] == "ok"


@pytest.mark.parametrize("url", ["ftp://172.16.0.5/x", "file:///etc/passwd", "gopher://172.16.0.5/"])
def test_non_http_schemes_blocked(url):
    with pytest.raises(ScopeViolationError):
        probe(url=url)


def test_url_credentials_blocked():
    with pytest.raises(ScopeViolationError, match="credentials"):
        probe(url="http://user:pass@172.16.0.5/")


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_readonly_http_methods_allowed(method):
    assert probe(url="http://172.20.0.10/", method=method)["status"] == "ok"


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "TRACE"])
def test_mutating_http_methods_blocked(method):
    with pytest.raises(CommandViolationError):
        probe(url="http://172.20.0.10/login", method=method)


# ---------------------------------------------------------------------------
# 5. Command hygiene: argv only, no destructive binaries, no floods
# ---------------------------------------------------------------------------


def test_valid_nmap_command_array():
    cmd = ["nmap", "-sV", "-Pn", "-T4", "--top-ports", "1000", "172.20.0.10"]
    assert run(cmd=cmd) == cmd


def test_shell_string_rejected():
    with pytest.raises(CommandViolationError, match="List\\[str\\]"):
        run(cmd="nmap -sV 172.20.0.10")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "destructive",
    [
        ["iptables", "-F"],
        ["nmcli", "connection", "down", "Wired connection 1"],
        ["ip", "route", "del", "default"],
        ["shutdown", "-h", "now"],
        ["reboot"],
        ["rm", "-rf", "/"],
        ["docker", "ps"],
        ["systemctl", "stop", "docker"],
    ],
)
def test_destructive_binaries_rejected(destructive):
    with pytest.raises(DestructiveCommandError):
        run(cmd=destructive)


@pytest.mark.parametrize(
    "flags",
    [
        ["nmap", "-T5", "172.20.0.10"],
        ["nmap", "--min-rate", "5000", "172.20.0.10"],
        ["nmap", "--max-rate=20000", "172.20.0.10"],
    ],
)
def test_unbounded_flood_flags_rejected(flags):
    with pytest.raises(FloodRateError):
        run(cmd=flags)


def test_bounded_rate_flags_allowed():
    cmd = ["nmap", "--min-rate", "200", "-T4", "172.20.0.10"]
    assert run(cmd=cmd) == cmd


@pytest.mark.parametrize(
    "bad",
    [
        ["nmap", "-sV", "172.20.0.10; rm -rf /"],
        ["nmap", "-sV", "172.20.0.10 && curl 1.1.1.1"],
        ["nmap", "--script=vuln", "172.20.0.10"],
        ["nmap", "-oN", "scan.txt", "172.20.0.10"],
        ["nmap", "-oX", "/tmp/scan.xml", "172.20.0.10"],
        ["curl", "-X", "POST", "http://172.20.0.10/api"],
        ["curl", "-o", "/tmp/x", "http://172.20.0.10/"],
        ["sqlmap", "--os-shell", "-u", "http://172.20.0.10/x?id=1"],
    ],
)
def test_injection_script_and_mutation_flags_blocked(bad):
    with pytest.raises(ScopeViolationError):
        run(cmd=bad)


def test_command_without_in_scope_target_rejected():
    with pytest.raises(ScopeViolationError, match="no in-scope target"):
        run(cmd=["nmap", "-sV", "localhost"])


def test_loopback_target_inside_command_rejected():
    with pytest.raises(LoopbackTargetError):
        run(cmd=["nmap", "-sV", "-Pn", "127.0.0.1"])


def test_unknown_binary_rejected():
    with pytest.raises(CommandViolationError, match="allowlist"):
        run(cmd=["msfconsole", "-x", "172.20.0.10"])


def test_raw_mcp_string_sanitizer():
    tokens = validate_raw_shell_string(
        "ffuf -w /usr/share/wordlists/dirb/common.txt -u http://172.20.0.10/FUZZ -ac -s"
    )
    assert tokens[0] == "ffuf"


def test_raw_string_with_chaining_rejected():
    with pytest.raises(CommandViolationError):
        validate_raw_shell_string("nmap -sV 172.20.0.10; id")


# ---------------------------------------------------------------------------
# 6. MCP tool-argument surface (used by roe_proxy in Phase 5)
# ---------------------------------------------------------------------------


def test_shell_payload_mode_allows_interpreters():
    from agent.core.safety import DEFAULT_VALIDATOR

    for command in (
        "bash -c 'id; whoami'",
        "python3 -c \"import socket\"",
        "cat /etc/passwd | head",
        "curl -s http://172.16.0.5:8080/flag",
    ):
        assert DEFAULT_VALIDATOR.validate_shell_payload(command) == command


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "bash -c 'iptables -F'",
        "shutdown -h now",
        "nmap -T5 172.16.0.5",
        "nmap --min-rate 5000 172.16.0.5",
        "curl http://127.0.0.1:8080/",
        "ping localhost",
        "curl http://192.168.87.10:5000/mcp",
        "curl http://1.1.1.1/",
    ],
)
def test_shell_payload_mode_blocks_dangerous_content(command):
    from agent.core.safety import DEFAULT_VALIDATOR

    with pytest.raises(ScopeViolationError):
        DEFAULT_VALIDATOR.validate_shell_payload(command)


def test_tool_arguments_valid_targets():
    from agent.core.safety import DEFAULT_VALIDATOR

    found = DEFAULT_VALIDATOR.validate_tool_arguments(
        "nmap_scan",
        {"command": "nmap -sV -Pn -T4 172.16.0.9", "target": "172.16.0.9"},
    )
    assert "172.16.0.9" in found
    assert any("nmap" in item for item in found)


def test_tool_arguments_loopback_blocked():
    from agent.core.safety import DEFAULT_VALIDATOR

    with pytest.raises(LoopbackTargetError):
        DEFAULT_VALIDATOR.validate_tool_arguments(
            "http_probe", {"url": "http://localhost:32768/login"}
        )


def test_tool_arguments_nested_loopback_blocked():
    from agent.core.safety import DEFAULT_VALIDATOR

    with pytest.raises(LoopbackTargetError):
        DEFAULT_VALIDATOR.validate_tool_arguments(
            "ffuf_scan",
            {"options": {"url": "http://127.0.0.1:8080/FUZZ"}},
        )
