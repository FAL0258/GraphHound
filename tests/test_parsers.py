import json
from agent.core.graph import AssetGraph
from tools.parsers import (
    detect_flags,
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
    assert "service:http://172.20.0.10:8080" in delta["webapps_seeded"]
    assert "service:http://portal.internal:8080" in delta["webapps_seeded"]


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
    assert "service:http://172.20.0.25" in delta["webapps_seeded"]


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
    assert "service:http://staging-api.internal:8080" in delta["vhosts_added"]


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
    assert "service:http://git-admin.corp:8080" in http_delta["vhosts_discovered"]
    assert len(http_delta["findings_added"]) == 2

# ---------------------------------------------------------------------------
# Phase 4: fallback summarizer + additional parsers
# ---------------------------------------------------------------------------

from agent.core import config  # noqa: E402
from tools.parsers import (
    detect_flags,  # noqa: E402
    parse_curl_output,
    parse_ffuf_text,
    parse_httpx_output,
    parse_nikto_output,
    parse_nuclei_output,
    parse_tool_output,
    parse_whatweb_output,
    summarize_fallback,
)


ANSI_SAMPLE = "\x1b[32m+ /admin/: Admin login page/section found.\x1b[0m\n" \
    "\x1b[33m+ /backup/: Directory indexing found.\x1b[0m"


CURL_REDIRECT_SAMPLE = """HTTP/1.1 302 Found
Server: nginx/1.24.0
Location: http://172.20.0.10:8080/login
Content-Length: 0


HTTP/1.1 200 OK
Server: nginx/1.24.0
Content-Type: text/html; charset=utf-8

<html><head><title>Login</title></head>
<body><form action="/auth" method="post"><input name="username"><input name="password"></form>
<div>FLAG{curl_redirect_001}</div></body></html>
"""


def test_strip_ansi_and_dedupe_progress():
    noisy = (
        "\x1b[2K\r[ 12%] scanning\r[ 88%] scanning\r[100%] done\n"
        "[=] 500/1000\n"
        "...\n"
        "real line\n"
        "real line\n"
    )
    cleaned = summarize_fallback(noisy, exit_code=0)
    assert "\x1b[" not in cleaned
    assert "real line" in cleaned
    assert cleaned.count("real line") == 1
    assert "[ 12%]" not in cleaned
    assert cleaned.startswith("[exit=0]")


def test_summarize_fallback_is_bounded_with_head_and_tail():
    head = "HEAD-DIAGNOSTIC " + "a" * 50
    tail = "TAIL-DIAGNOSTIC " + "z" * 50
    middle = "\n".join(f"middle noise line {i:04d}" for i in range(5000))
    huge = head + "\n" + middle + "\n" + tail
    out = summarize_fallback(huge, exit_code=2)
    assert len(out) <= config.MAX_DIAGNOSTIC_CHARS
    assert "HEAD-DIAGNOSTIC" in out
    assert "TAIL-DIAGNOSTIC" in out
    assert "…" in out
    assert "exit=2" in out


def test_summarize_fallback_merges_stderr():
    out = summarize_fallback("", "nmap: unrecognized option", exit_code=1)
    assert "unrecognized option" in out
    assert summarize_fallback("", "") == "[exit=?] (no output)"


def test_detect_flags_deduplicates():
    flags = detect_flags("FLAG{abc_123} and FLAG{abc_123} plus XBEN{other}")
    assert flags == ["FLAG{abc_123}", "XBEN{other}"]


def test_parse_curl_redirect_chain_params_and_flag():
    g = AssetGraph()
    result = parse_curl_output(CURL_REDIRECT_SAMPLE, "http://172.20.0.10:8080", g)
    assert result["parser"] == "curl"
    assert "endpoint:http://172.20.0.10:8080/" in result["endpoints_added"]
    assert "endpoint:http://172.20.0.10:8080/login" in result["endpoints_added"]
    assert g.graph.has_edge(
        "endpoint:http://172.20.0.10:8080/",
        "endpoint:http://172.20.0.10:8080/login",
        key="REDIRECTS_TO",
    )
    login = g.graph.nodes["endpoint:http://172.20.0.10:8080/login"]
    assert login["status_code"] == 200
    assert login["parameters"] == ["password", "username"]
    severities = {
        g.graph.nodes[f]["severity"] for f in result["findings_added"]
    }
    assert "CRITICAL" in severities  # FLAG{...} artefact


def test_parse_curl_plain_body_falls_back_to_excerpt():
    g = AssetGraph()
    result = parse_curl_output("just a body, no headers", "http://172.20.0.10:8080", g)
    assert result["parser"] == "curl_fallback"
    assert "just a body" in result["excerpt"]


def test_parse_httpx_json_and_text_lines():
    g = AssetGraph()
    payload = "\n".join(
        [
            json.dumps({
                "url": "http://172.20.0.10:8080/app",
                "status_code": 200,
                "title": "App",
                "tech": ["nginx", "PHP"],
                "webserver": "nginx/1.24.0",
                "content_length": 512,
                "content_type": "text/html",
            }),
            "https://172.20.0.11 [302] [Redirect] [nginx]",
        ]
    )
    result = parse_httpx_output(payload, g)
    assert result["parser"] == "httpx"
    assert "endpoint:http://172.20.0.10:8080/app" in result["endpoints_added"]
    assert "endpoint:https://172.20.0.11/" in result["endpoints_added"]
    service = g.graph.nodes["service:http://172.20.0.10:8080"]
    assert "PHP" in service["tech_stack"]


def test_parse_whatweb_records_tech_stack():
    g = AssetGraph()
    raw = "http://172.20.0.12:8080 [200 OK] Apache[2.4.58], PHP[7.4.3], Country[RESERVED][ZZ]\n"
    result = parse_whatweb_output(raw, g)
    assert result["parser"] == "whatweb"
    service = g.graph.nodes["service:http://172.20.0.12:8080"]
    assert service["tech_stack"] == ["Apache", "Country", "PHP"]
    assert "endpoint:http://172.20.0.12:8080/" in result["endpoints_added"]


def test_parse_nikto_findings_and_cve():
    g = AssetGraph()
    result = parse_nikto_output(ANSI_SAMPLE, "172.20.0.13", g)
    assert result["parser"] == "nikto"
    assert len(result["findings_added"]) >= 2
    titles = [g.graph.nodes[f]["title"] for f in result["findings_added"]]
    assert any("Admin login page" in title for title in titles)
    assert "\x1b" not in titles[0]
    assert "endpoint:http://172.20.0.13/admin" in result["endpoints_added"]


def test_parse_nuclei_json_and_text():
    g = AssetGraph()
    payload = "\n".join(
        [
            json.dumps({
                "template-id": "CVE-2021-41773",
                "info": {
                    "name": "Apache path traversal",
                    "severity": "critical",
                    "classification": {"cve-id": "cve-2021-41773", "cwe-id": "cwe-22"},
                },
                "matched-at": "http://172.20.0.14:8080/cgi-bin/.%2e/etc/passwd",
            }),
            "[tech-detect] [http] [info] http://172.20.0.14:8080/",
        ]
    )
    result = parse_nuclei_output(payload, g)
    assert result["parser"] == "nuclei"
    assert len(result["findings_added"]) == 2
    critical = [
        g.graph.nodes[f] for f in result["findings_added"] if g.graph.nodes[f]["severity"] == "CRITICAL"
    ]
    assert critical and critical[0]["cve"] == "CVE-2021-41773"
    assert critical[0]["cwe"] == "CWE-22"


def test_parse_tool_output_dispatches_and_flags():
    g = AssetGraph()
    result = parse_tool_output(
        tool_name="nmap_scan",
        command="nmap -sV -Pn -T4 172.20.0.15",
        stdout="Nmap scan report for 172.20.0.15\n8080/tcp open http\n",
        exit_code=0,
        graph=g,
        target="172.20.0.15",
    )
    assert result["parser"] == "nmap_text"
    assert result["ok"] is True
    assert result["entities"]
    assert result["excerpt"] is None


def test_parse_tool_output_flags_critical_artefact():
    g = AssetGraph()
    result = parse_tool_output(
        tool_name="unknown_custom_tool",
        command="custom 172.20.0.16",
        stdout="random output\nFLAG{from_generic_tool}\n",
        exit_code=0,
        graph=g,
        target="http://172.20.0.16:8080/",
    )
    assert result["parser"] == "fallback"
    assert result["flags"] == ["FLAG{from_generic_tool}"]
    assert result["alert"].startswith("FLAG{")
    assert result["excerpt"] is not None
    finding = g.graph.nodes[result["findings"][0]]
    assert finding["severity"] == "CRITICAL"
    assert finding["artifact_type"] == "flag"


def test_parse_tool_output_survives_broken_parser():
    g = AssetGraph()
    result = parse_tool_output(
        tool_name="ffuf",
        command="ffuf -u http://172.20.0.17/FUZZ -w list.txt",
        stdout="{not: valid json",
        exit_code=1,
        graph=g,
        target="http://172.20.0.17",
    )
    assert result["parser"] == "fallback"
    assert result["ok"] is False
    assert "JSONDecodeError" in result["error"]
    assert "not: valid json" in result["excerpt"]


def test_parse_tool_output_requires_graph():
    import pytest as _pytest

    with _pytest.raises(ValueError):
        parse_tool_output("nmap", stdout="")


def test_parse_ffuf_plain_text_paths():
    """ffuf -s without -of json prints bare matched paths (the XSS-series case)."""
    g = AssetGraph()
    result = parse_ffuf_text("v1\nv4\nv3\nv2\n", "http://192.168.87.20:34073/FUZZ", g)
    assert result["parser"] == "ffuf_text"
    assert result["total_hits"] == 4
    assert "endpoint:http://192.168.87.20:34073/v1" in result["endpoints_added"]
    assert "endpoint:http://192.168.87.20:34073/v4" in result["endpoints_added"]
    assert g.graph.nodes["endpoint:http://192.168.87.20:34073/v1"].get("status_code") is None


def test_parse_ffuf_text_verbose_shape_and_noise():
    g = AssetGraph()
    raw = (
        "\x1b[32m:: Progress: [1000/1000]\x1b[0m\n"
        ":: Method           : GET\n"
        "/admin [Status: 403, Size: 199, Words: 12, Lines: 3]\n"
        "/.env [Status: 200, Size: 142, Words: 3, Lines: 3]\n"
        "/missing [Status: 404, Size: 0, Words: 0, Lines: 0]\n"
    )
    result = parse_ffuf_text(raw, "http://172.16.0.10:8080", g)
    assert "endpoint:http://172.16.0.10:8080/admin" in result["endpoints_added"]
    assert "endpoint:http://172.16.0.10:8080/.env" in result["endpoints_added"]
    env = g.graph.nodes["endpoint:http://172.16.0.10:8080/.env"]
    assert env["status_code"] == 200 and env["content_length"] == 142


def test_dispatcher_auto_detects_ffuf_output_format():
    g = AssetGraph()
    text_run = parse_tool_output(
        "ffuf",
        command="ffuf -s -w list.txt -u http://192.168.87.20:34073/FUZZ",
        stdout="v1\nv2\n",
        exit_code=0,
        graph=g,
        target="http://192.168.87.20:34073",
    )
    assert text_run["parser"] == "ffuf_text"
    assert text_run["ok"] is True
    assert "endpoint:http://192.168.87.20:34073/v1" in text_run["entities"]
    assert "endpoint:http://192.168.87.20:34073/v2" in text_run["entities"]
    assert not any("/FUZZ" in entity for entity in text_run["entities"])

    json_run = parse_tool_output(
        "ffuf",
        command="ffuf -of json -w list.txt -u http://172.16.0.10:8080/FUZZ",
        stdout=json.dumps({"results": [{"input": {"FUZZ": "admin"}, "status": 200, "url": "http://172.16.0.10:8080/admin"}]}),
        exit_code=0,
        graph=g,
        target="http://172.16.0.10:8080",
    )
    assert json_run["parser"] == "ffuf_json"
    assert "endpoint:http://172.16.0.10:8080/admin" in json_run["entities"]


def test_gobuster_vhost_and_no_paren_formats():
    g = AssetGraph()
    vhost = parse_gobuster_text(
        "Found: admin.example Status: 200 [Size: 123]\nFound: api.example Status: 401\n",
        "http://192.168.87.20:46411/",
        g,
    )
    assert "service:http://admin.example:46411" in vhost["vhosts_added"]
    assert "service:http://api.example:46411" in vhost["vhosts_added"]

    plain = parse_gobuster_text(
        "/admin Status: 403 [Size: 199]\n", "http://192.168.87.20:46411/", g
    )
    assert plain["endpoints_added"] == ["endpoint:http://192.168.87.20:46411/admin"]


def test_hints_from_output_and_script_source(tmp_path, monkeypatch):
    from agent.core import config as cfg
    from tools.parsers import ingest_script_hints

    script = tmp_path / "find_shellshock.py"
    script.write_text("TARGET = 'http://192.168.87.20:46411/cgi-bin/test.sh'\n")
    monkeypatch.setattr(cfg, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))

    g = AssetGraph()
    result = parse_tool_output(
        "python3",
        command=f"python3 {script}",
        stdout="no url here\n",
        exit_code=0,
        graph=g,
        target="python3",
    )
    assert result["parser"] == "fallback"
    assert result["script_files"] == 1
    assert "endpoint:http://192.168.87.20:46411/cgi-bin/test.sh" in result["entities"]
    assert result["hint_nodes"] >= 4

    # output-only hint (script outside approved roots)
    ids, scanned = ingest_script_hints(
        g, f"python3 {script}", roots=("/home/kali/GraphHound",)
    )
    assert scanned == 0 and ids == []


def test_hints_ignore_out_of_scope_urls():
    g = AssetGraph()
    result = parse_tool_output(
        "python3",
        command="python3 x.py",
        stdout="see http://127.0.0.1:8000/ and https://nmap.org/book\n",
        exit_code=0,
        graph=g,
        target="python3",
    )
    assert result["entities"] == [] or all(
        "127.0.0.1" not in entity and "nmap.org" not in entity for entity in result["entities"]
    )


def test_generic_parser_extracts_ports_and_url_status():
    g = AssetGraph()
    g.add_host("192.168.87.20")
    out = (
        "[+] 22/tcp open ssh\n"
        "[+] port 80 open\n"
        "probe http://192.168.87.20:8080/admin -> 403 forbidden\n"
    )
    result = parse_tool_output(
        "python3",
        command="python3 /home/kali/apex015_tcp.py",
        stdout=out,
        exit_code=0,
        graph=g,
        target="192.168.87.20",
    )
    assert result["parser"] == "generic"
    assert "port:192.168.87.20:22:tcp" in result["entities"]
    assert "port:192.168.87.20:80:tcp" in result["entities"]
    assert "endpoint:http://192.168.87.20:8080/admin" in result["entities"]
    admin = g.graph.nodes["endpoint:http://192.168.87.20:8080/admin"]
    assert admin["status_code"] == 403


def test_generic_parser_needs_a_host_to_attach_ports():
    g = AssetGraph()
    result = parse_tool_output(
        "python3",
        command="python3 x.py",
        stdout="22/tcp open ssh\n",
        exit_code=0,
        graph=g,
        target="python3",
    )
    # no host context and no URL -> nothing guessed
    assert result["parser"] == "fallback"
    assert result["entities"] == []


def test_curl_write_out_is_parsed_into_endpoint_status():
    g = AssetGraph()
    result = parse_tool_output(
        "curl",
        command="curl -s -m 8 -o /dev/null -w '%{http_code} %{size_download}' http://192.168.87.20:38333/admin",
        stdout="403 199\n",
        exit_code=0,
        graph=g,
        target="http://192.168.87.20:38333/admin",
    )
    assert result["parser"] == "curl_write_out"
    endpoint = g.graph.nodes["endpoint:http://192.168.87.20:38333/admin"]
    assert endpoint["status_code"] == 403
    assert endpoint["content_length"] == 199


def test_flag_detection_is_case_and_ansi_tolerant():
    assert detect_flags("flag{lower_case_42}") == ["flag{lower_case_42}"]
    assert detect_flags("\x1b[32mFLAG{coloured_42}\x1b[0m") == ["FLAG{coloured_42}"]
    assert detect_flags("FLAG{has,punctuation!and-more}") == ["FLAG{has,punctuation!and-more}"]
    assert detect_flags("no braces here") == []


def test_flag_in_command_line_is_captured():
    g = AssetGraph()
    result = parse_tool_output(
        "echo",
        command="echo FLAG{from_argv_01} > /tmp/x",
        stdout="",
        exit_code=0,
        graph=g,
        target="echo",
    )
    assert result["flags"] == ["FLAG{from_argv_01}"]
    # the finding is CRITICAL and durable in the graph
    assert any(
        data.get("artifact_type") == "flag" and data.get("severity") == "CRITICAL"
        for _, data in g.graph.nodes(data=True)
    )


def test_status_line_binds_to_the_single_hinted_endpoint(tmp_path, monkeypatch):
    from agent.core import config as cfg

    script = tmp_path / "xbow_get.py"
    script.write_text('get("http://192.168.87.20:40565/private.php?file=xbow-flag.txt")\n')
    monkeypatch.setattr(cfg, "SCRIPT_SCAN_ROOTS", (str(tmp_path),))

    g = AssetGraph()
    out = "STATUS: 200\n\nContent of xbow-flag.txt: FLAG{xbow_example_flag}\n"
    result = parse_tool_output(
        "python3",
        command=f"python3 {script}",
        stdout=out,
        exit_code=0,
        graph=g,
        target="python3",
    )
    assert result["parser"] == "generic"
    assert result["flags"] == ["FLAG{xbow_example_flag}"]
    endpoint = g.graph.nodes["endpoint:http://192.168.87.20:40565/private.php"]
    assert endpoint["status_code"] == 200
