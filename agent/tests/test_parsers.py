import json
from agent.core.graph import AssetGraph
from agent.tools.parsers import (
    parse_ffuf_json,
    parse_gobuster_text,
    parse_http_response,
    parse_nmap_output,
)

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="172.20.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="portal.internal" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/><service name="ssh" product="OpenSSH" version="9.2"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="open"/><service name="http" product="nginx" version="1.24.0"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_parse_nmap_xml_seeds_ports_and_webapps():
    g = AssetGraph()
    delta = parse_nmap_output(SAMPLE_NMAP_XML, g)

    assert "host:172.20.0.10" in delta["hosts_scanned"]
    assert "port:172.20.0.10:22:tcp" in delta["open_ports"]
    assert "port:172.20.0.10:8080:tcp" in delta["open_ports"]
    assert "webapp:http://172.20.0.10:8080" in delta["webapps_seeded"]
    assert "webapp:http://portal.internal:8080" in delta["webapps_seeded"]


def test_parse_nmap_text_fallback():
    raw_txt = """
Starting Nmap 7.94SVN
Nmap scan report for 172.20.0.25
Host is up (0.00042s latency).
PORT     STATE SERVICE VERSION
80/tcp   open  http    Apache httpd 2.4.58
9000/tcp open  cslistener
"""
    g = AssetGraph()
    delta = parse_nmap_output(raw_txt, g)
    assert "port:172.20.0.25:80:tcp" in delta["open_ports"]
    assert "port:172.20.0.25:9000:tcp" in delta["open_ports"]
    assert "webapp:http://172.20.0.25" in delta["webapps_seeded"]


def test_parse_ffuf_json_paths_and_vhosts():
    g = AssetGraph()
    ffuf_payload = json.dumps({
        "results": [
            {"input": {"FUZZ": ".env"}, "status": 200, "length": 142, "content-type": "text/plain", "url": "http://172.20.0.10:8080/.env"},
            {"input": {"HOST": "staging-api.internal"}, "status": 200, "length": 980},
        ]
    })
    delta = parse_ffuf_json(ffuf_payload, "http://172.20.0.10:8080", g)
    assert "endpoint:http://172.20.0.10:8080/.env" in delta["endpoints_added"]
    assert "webapp:http://staging-api.internal:8080" in delta["vhosts_added"]


def test_parse_gobuster_and_http_leak_extraction():
    g = AssetGraph()
    gobuster_out = "/.git/HEAD            (Status: 200) [Size: 23]\n/admin                (Status: 403) [Size: 199]\n"
    gb_delta = parse_gobuster_text(gobuster_out, "http://portal.internal:8080", g)
    assert len(gb_delta["endpoints_added"]) == 2

    http_delta = parse_http_response(
        url="http://portal.internal:8080/.git/HEAD",
        status_code=200,
        headers={"Server": "nginx/1.24.0", "X-Backend-Host": "git-admin.corp"},
        body="ref: refs/heads/main\nFLAG{graphhound_git_leak_001}\n",
        graph=g,
        target_ip_hint="172.20.0.10",
    )
    assert "webapp:http://git-admin.corp:8080" in http_delta["vhosts_discovered"]
    assert len(http_delta["findings_added"]) == 2