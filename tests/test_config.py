"""Tests for the static configuration: scope, paths and the timeout hierarchy."""

import ipaddress

import pytest

from agent.core import config


def test_timeout_hierarchy_is_strictly_ordered():
    assert config.KALI_SUBPROCESS_TIMEOUT == 240
    assert config.ROE_PROXY_UPSTREAM_TIMEOUT == 270
    assert config.KALI_MCP_CLIENT_TIMEOUT == 285
    assert config.HERMES_MCP_TIMEOUT == 300
    assert (
        config.KALI_SUBPROCESS_TIMEOUT
        < config.ROE_PROXY_UPSTREAM_TIMEOUT
        < config.KALI_MCP_CLIENT_TIMEOUT
        <= config.HERMES_MCP_TIMEOUT
    )
    # Import-time validation must pass for the shipped constants.
    config.validate_timeout_hierarchy()


def test_timeout_hierarchy_validation_rejects_inversion(monkeypatch):
    monkeypatch.setattr(config, "ROE_PROXY_UPSTREAM_TIMEOUT", 200)
    with pytest.raises(ValueError, match="Timeout hierarchy violated"):
        config.validate_timeout_hierarchy()


def test_allowed_scope_is_challenge_cidr_plus_target_vm():
    allowed = {str(net) for net in config.ALLOWED_NETWORKS}
    assert allowed == {"172.16.0.0/12", "192.168.87.20/32"}
    assert config.TARGET_VM_IP in config.ALLOWED_TARGET_CIDRS[1]
    assert config.TARGET_VM_ADDRESS == ipaddress.ip_address("192.168.87.20")


def test_loopback_and_management_ranges_are_explicitly_blocked():
    blocked = {str(net) for net in config.BLOCKED_NETWORKS}
    assert "127.0.0.0/8" in blocked
    assert "0.0.0.0/8" in blocked
    assert "::1/128" in blocked
    assert config.MGMT_NETWORK == ipaddress.ip_network("192.168.87.0/24")
    assert ipaddress.ip_address(config.AGENT_VM_IP) in config.MGMT_NETWORK
    assert ipaddress.ip_address(config.HOST_BRIDGE_IP) in config.MGMT_NETWORK


def test_control_plane_ports_and_hosts():
    assert config.CONTROL_PLANE_PORTS == {5000, 8888}
    assert config.KALI_MCP_PORT == 5000
    assert config.ROE_PROXY_PORT == 5001
    assert config.ROE_PROXY_MCP_PATH == "/mcp"


def test_paths_point_inside_project_data_dir():
    assert config.DATA_DIR.is_absolute()
    assert config.ASSET_GRAPH_PATH.parent == config.DATA_DIR
    assert config.ASSET_GRAPH_PATH.name == "asset_graph.json"
    assert config.PROJECT_ROOT.name == "GraphHound"


def test_top_k_budgets_are_bounded():
    assert 1 <= config.TOP_K_DELTA <= 20
    assert 1 <= config.FRONTIER_TOP_K <= 20
    assert config.MAX_DELTA_MARKDOWN_CHARS <= 2000
    assert config.MAX_TIMING_TEMPLATE == 4
    assert config.MAX_PACKET_RATE == 1000


def test_project_version_has_a_single_source():
    import tomllib

    from agent.core import config
    from agent.core.roe_proxy import create_app

    pyproject = tomllib.loads(
        (config.PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert config.PROJECT_VERSION == pyproject["project"]["version"]
    assert create_app(graph_path="/tmp/g.json").version == config.PROJECT_VERSION
