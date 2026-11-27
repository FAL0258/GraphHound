import pytest
from agent.core.safety import (
    ScopeViolationError,
    enforce_scope,
    validate_raw_shell_string,
)


@enforce_scope()
def mock_http_probe(url: str, method: str = "GET") -> dict:
    return {"status": "ok", "url": url, "method": method}


@enforce_scope()
def mock_cli_exec(cmd: list[str]) -> list[str]:
    return cmd


# 1. Target Subnet Confinement Tests
@pytest.mark.parametrize("valid_ip", ["172.16.0.1", "172.20.0.10", "172.31.255.254", "127.0.0.1"])
def test_in_scope_ips_allowed(valid_ip):
    res = mock_http_probe(url=f"http://{valid_ip}:8080/health", method="GET")
    assert res["status"] == "ok"


@pytest.mark.parametrize("blocked_ip", ["1.1.1.1", "8.8.8.8", "192.168.87.1", "10.0.0.5", "169.254.169.254"])
def test_out_of_scope_ips_blocked(blocked_ip):
    with pytest.raises(ScopeViolationError):
        mock_http_probe(url=f"http://{blocked_ip}/", method="GET")


# 2. FQDN Whitelisting Tests
@pytest.mark.parametrize("valid_fqdn", ["portal.internal", "api-v2.local", "admin.corp"])
def test_in_scope_fqdns_allowed(valid_fqdn):
    res = mock_http_probe(url=f"http://{valid_fqdn}/", method="HEAD")
    assert res["method"] == "HEAD"


@pytest.mark.parametrize("blocked_fqdn", ["api.deepseek.com", "evil.internal.com", "sub.domain.internal"])
def test_out_of_scope_fqdns_blocked(blocked_fqdn):
    with pytest.raises(ScopeViolationError):
        mock_http_probe(url=f"https://{blocked_fqdn}/", method="GET")


# 3. Read-Only HTTP Method Whitelisting Tests
@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_readonly_http_methods_allowed(method):
    assert mock_http_probe(url="http://172.20.0.10/", method=method)["status"] == "ok"


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
def test_mutating_http_methods_blocked(method):
    with pytest.raises(ScopeViolationError):
        mock_http_probe(url="http://172.20.0.10/login", method=method)


# 4. Subprocess Array & Command Injection Prevention Tests
def test_valid_nmap_command_array():
    cmd = ["nmap", "-sV", "-T4", "--open", "-p", "80,8080", "-oX", "-", "172.20.0.10"]
    assert mock_cli_exec(cmd=cmd) == cmd


def test_shell_string_rejected():
    with pytest.raises(ScopeViolationError):
        mock_cli_exec(cmd="nmap -sV 172.20.0.10")  # type: ignore


@pytest.mark.parametrize("malicious_cmd", [
    ["nmap", "-sV", "172.20.0.10; rm -rf /"],
    ["nmap", "-sV", "172.20.0.10 && curl 1.1.1.1"],
    ["nmap", "--script=vuln", "172.20.0.10"],
    ["curl", "-X", "POST", "http://172.20.0.10/api"],
])
def test_injection_and_mutating_flags_blocked(malicious_cmd):
    with pytest.raises(ScopeViolationError):
        mock_cli_exec(cmd=malicious_cmd)


def test_raw_mcp_string_sanitizer():
    tokens = validate_raw_shell_string("ffuf -w /usr/share/wordlists/dirb/common.txt -u http://portal.internal/FUZZ -ac -s")
    assert tokens[0] == "ffuf"