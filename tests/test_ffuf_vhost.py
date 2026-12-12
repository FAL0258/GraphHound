"""ffuf virtual-host classification.

ffuf keys its JSON ``input`` map by KEYWORD name, not by header name, so
``-H "Host: FUZZ.box"`` reports ``{"FUZZ": "admin"}`` and the vhost is only
recoverable together with the command line. These tests pin both the
command-aware path and the pre-existing narrow shape.
"""

import json

import pytest

from agent.core.graph import AssetGraph
from tools.parsers import (
    _ffuf_vhost_spec,
    parse_ffuf_json,
    parse_ffuf_text,
    parse_tool_output,
)

BASE = "http://172.20.0.10:8080"
HITS = json.dumps(
    {
        "results": [
            {"input": {"FUZZ": "admin"}, "status": 200, "length": 900, "url": "http://172.20.0.10:8080/"},
            {"input": {"FUZZ": "portal"}, "status": 200, "length": 1200, "url": "http://172.20.0.10:8080/"},
        ]
    }
)


# -- command inspection -----------------------------------------------------


def test_spec_detects_default_keyword_host_fuzz():
    template, keywords = _ffuf_vhost_spec(
        "ffuf -u http://172.20.0.10 -H 'Host: FUZZ.box.htb' -w words.txt -of json"
    )
    assert template == "FUZZ.box.htb"
    assert "FUZZ" in keywords


def test_spec_detects_custom_keyword_and_inline_flag_forms():
    template, keywords = _ffuf_vhost_spec(
        "ffuf -u http://172.20.0.10 --header='Host: SUB.box.htb' --wordlist words.txt:SUB"
    )
    assert template == "SUB.box.htb"
    assert "SUB" in keywords


@pytest.mark.parametrize(
    "command",
    [
        "ffuf -u http://172.20.0.10/FUZZ -w words.txt",
        "ffuf -u http://172.20.0.10 -H 'X-Forwarded-For: FUZZ' -w words.txt",
        "gobuster vhost -u http://172.20.0.10 -w words.txt",
    ],
)
def test_spec_ignores_non_host_fuzzing(command):
    assert _ffuf_vhost_spec(command)[0] is None


# -- JSON ingest ------------------------------------------------------------


def test_host_header_fuzz_becomes_vhost_nodes():
    graph = AssetGraph()
    delta = parse_ffuf_json(HITS, BASE, graph, "FUZZ.box.htb", ("FUZZ",))
    assert delta["vhosts_added"] == [
        "service:http://admin.box.htb:8080",
        "service:http://portal.box.htb:8080",
    ]
    assert delta["endpoints_added"] == []
    assert graph.graph.nodes["service:http://admin.box.htb:8080"]["vhost"] == "admin.box.htb"
    # a discovered vhost outranks the bare web root in the frontier
    assert graph.graph.nodes["service:http://admin.box.htb:8080"]["priority"] > 75


def test_custom_keyword_is_composed_with_the_template():
    graph = AssetGraph()
    payload = json.dumps(
        {"results": [{"input": {"SUB": "api"}, "status": 200, "length": 10, "url": BASE}]}
    )
    delta = parse_ffuf_json(payload, BASE, graph, "SUB.box.htb", ("FUZZ", "SUB"))
    assert delta["vhosts_added"] == ["service:http://api.box.htb:8080"]


def test_template_port_suffix_is_stripped_from_the_name():
    graph = AssetGraph()
    payload = json.dumps(
        {"results": [{"input": {"FUZZ": "admin"}, "status": 200, "length": 10, "url": BASE}]}
    )
    delta = parse_ffuf_json(payload, BASE, graph, "FUZZ.box.htb:8080", ("FUZZ",))
    assert delta["vhosts_added"] == ["service:http://admin.box.htb:8080"]


def test_literal_host_input_key_still_works_without_a_command():
    """The documented ``-H 'Host: VHOST.internal'`` shape (no command needed)."""
    graph = AssetGraph()
    payload = json.dumps(
        {"results": [{"input": {"HOST": "staging-api.internal"}, "status": 200, "length": 980}]}
    )
    delta = parse_ffuf_json(payload, BASE, graph)
    assert delta["vhosts_added"] == ["service:http://staging-api.internal:8080"]


def test_path_fuzzing_is_unchanged():
    graph = AssetGraph()
    payload = json.dumps(
        {
            "results": [
                {
                    "input": {"FUZZ": ".env"},
                    "status": 200,
                    "length": 142,
                    "url": f"{BASE}/.env",
                }
            ]
        }
    )
    delta = parse_ffuf_json(payload, BASE, graph)
    assert delta["endpoints_added"] == [f"endpoint:{BASE}/.env"]
    assert delta["vhosts_added"] == []
    assert "unresolved_vhost_hits" not in delta


def test_ip_valued_host_fuzz_is_not_a_vhost():
    graph = AssetGraph()
    payload = json.dumps(
        {"results": [{"input": {"FUZZ": "172.20.0.11"}, "status": 200, "length": 10, "url": BASE}]}
    )
    delta = parse_ffuf_json(payload, BASE, graph, "FUZZ", ("FUZZ",))
    assert delta["vhosts_added"] == []
    assert delta["endpoints_added"] == []
    assert delta["unresolved_vhost_hits"] == 1


# -- text ingest ------------------------------------------------------------


def test_text_output_under_host_fuzzing_is_not_ingested_as_paths():
    graph = AssetGraph()
    delta = parse_ffuf_text("admin\nportal\n", "http://172.20.0.10:8080/FUZZ", graph, "FUZZ.box.htb")
    assert delta["endpoints_added"] == []
    assert delta["vhost_mode_requires_json"] is True
    assert delta["total_hits"] == 2
    assert graph.graph.number_of_nodes() == 0


def test_text_output_without_host_fuzzing_is_unchanged():
    graph = AssetGraph()
    delta = parse_ffuf_text("admin\nlogin\n", "http://172.20.0.10:8080/FUZZ", graph)
    assert delta["endpoints_added"] == [
        "endpoint:http://172.20.0.10:8080/admin",
        "endpoint:http://172.20.0.10:8080/login",
    ]
    assert "vhost_mode_requires_json" not in delta


# -- dispatcher wiring ------------------------------------------------------


def test_dispatcher_resolves_vhosts_from_the_command_line():
    graph = AssetGraph()
    parsed = parse_tool_output(
        "ffuf",
        command="ffuf -u http://172.20.0.10:8080 -H 'Host: FUZZ.box.htb' -w words.txt -of json",
        stdout=HITS,
        graph=graph,
        target=BASE,
    )
    assert parsed["parser"] == "ffuf_json"
    assert "service:http://admin.box.htb:8080" in parsed["entities"]
    assert "service:http://portal.box.htb:8080" in parsed["entities"]


def test_dispatcher_flags_text_output_that_needs_json():
    graph = AssetGraph()
    parsed = parse_tool_output(
        "ffuf",
        command="ffuf -u http://172.20.0.10:8080 -H 'Host: FUZZ.box.htb' -w words.txt",
        stdout="admin\nportal\n",
        graph=graph,
        target=BASE,
    )
    assert parsed["parser"] == "ffuf_text"
    assert parsed["payload"]["vhost_mode_requires_json"] is True
    # nothing is ingested as a path hit; any entities present come from the
    # target hints the command itself names
    assert parsed["payload"]["endpoints_added"] == []
    assert parsed["payload"]["total_hits"] == 2
