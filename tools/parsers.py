from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlparse

from agent.core import config
from agent.core.graph import AssetGraph, ScanStatus
from agent.core.safety import DEFAULT_VALIDATOR, ScopeViolationError
from agent.core.urls import looks_like_template, safe_port

# HTTP-like service names emitted by Nmap service probes
HTTP_SERVICE_TOKENS = ("http", "ssl/http", "https", "http-alt", "http-proxy", "werkzeug", "uvicorn", "nginx", "apache")

# Deterministic high-signal leak signatures in HTTP response bodies/headers
SECRET_AND_ARTIFACT_SIGNATURES: List[tuple[str, str, str, re.Pattern[str]]] = [
    ("Exposed Git HEAD", "HIGH", "git_repo", re.compile(r"^ref:\s+refs/heads/", re.MULTILINE)),
    ("Dotenv Secret File", "HIGH", "dotenv", re.compile(r"^[A-Z0-9_]{3,}=(?:[^\s#]+)", re.MULTILINE)),
    ("Source Map Leak", "MEDIUM", "sourcemap", re.compile(r'"version"\s*:\s*3\s*,.*"sources"\s*:', re.DOTALL)),
    ("OpenAPI / Swagger Spec", "MEDIUM", "openapi", re.compile(r'"(?:openapi|swagger)"\s*:\s*"[23]\.', re.IGNORECASE)),
    ("Spring Boot Actuator", "MEDIUM", "actuator", re.compile(r'"_links"\s*:\s*\{.*"self"', re.DOTALL)),
    ("Flag / Token Pattern", "CRITICAL", "flag", re.compile(r"(?:FLAG|CTF|HX|XBEN)\{[A-Za-z0-9_\-!@#$%^&*+=.]+\}", re.IGNORECASE)),
]

# Virtual host / internal FQDN discovery regex in headers (Location, CSP, Set-Cookie) or HTML
INTERNAL_FQDN_REGEX = re.compile(r"\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.(?:internal|local|corp))\b", re.IGNORECASE)

#: Flag artefacts used by HunXiang / XBOW / CTF ranges.
#: Case-insensitive and format-tolerant: flags are frequently lowercase, are
#: wrapped in ANSI colour codes, or contain punctuation/spaces.
FLAG_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])(?:FLAG|CTF|HX|XBEN|XBOW|XBOX|HTB|PWN|BENCH)\{[^{}\s]{2,300}\}",
    re.IGNORECASE,
)

#: ANSI SGR/CSI escape sequences emitted by colourised scanners.
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")

#: Progress-bar / spinner lines that carry no information per repetition.
PROGRESS_LINE_RE = re.compile(
    r"^\s*(?:\[?\s*\d{1,3}%\s*\]?(?:\s+\S+)?|\[\s*\d+/\d+\s*\]|[-\\|/]|[*.]{3,}|Progress:.*)$"
)

FORM_INPUT_RE = re.compile(r"<input\b[^>]*\bname=[\"']([^\"']{1,60})[\"']", re.IGNORECASE)
FORM_ACTION_RE = re.compile(r"<form\b[^>]*\baction=[\"']([^\"']{0,200})[\"']", re.IGNORECASE)
QUERY_PARAM_RE = re.compile(r"[?&]([A-Za-z0-9_\[\].-]{1,40})=")

_HTTP_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(?P<status>\d{3})(?:\s+(?P<reason>.*))?$")
_HTTPX_TEXT_RE = re.compile(
    r"^(?P<url>https?://\S+)\s+\[(?P<status>\d{3})\]"
    r"(?:\s+\[(?P<title>[^\]]*)\])?(?:\s+\[(?P<tech>[^\]]*)\])?"
)
_WHATWEB_LINE_RE = re.compile(
    r"^(?P<url>https?://\S+)\s+\[(?P<status>\d{3})[^\]]*\](?:\s+(?P<plugins>.+))?$"
)
_NIKTO_PATH_RE = re.compile(r"(^|[\s:])(?P<path>/(?:[A-Za-z0-9_.~%+-]+/?)+)")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d{1,4}", re.IGNORECASE)


def parse_nmap_output(raw_output: str, graph: AssetGraph) -> Dict[str, Any]:
    """
    Parse Nmap XML (-oX -) or standard text output into AssetGraph nodes.
    Automatically promotes HTTP-speaking ports into WebApp nodes.
    """
    stripped = raw_output.strip()
    if stripped.startswith("<?xml") or "<nmaprun" in stripped:
        return _parse_nmap_xml(stripped, graph)
    return _parse_nmap_text(stripped, graph)


def _parse_nmap_xml(xml_str: str, graph: AssetGraph) -> Dict[str, Any]:
    hosts_seen: List[str] = []
    ports_added: List[str] = []
    webapps_added: List[str] = []

    # Extract XML payload cleanly even if wrapper prefixed banner text
    start_idx = xml_str.find("<nmaprun")
    if start_idx > 0 and not xml_str.startswith("<?xml"):
        xml_str = xml_str[start_idx:]

    root = ET.fromstring(xml_str)
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.get("state") != "up":
            continue

        ip_addr: Optional[str] = None
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") in ("ipv4", None):
                ip_addr = addr_el.get("addr")
                break
        if not ip_addr:
            continue

        hostnames = [
            hn.get("name", "")
            for hn in host_el.findall("./hostnames/hostname")
            if hn.get("name")
        ]
        host_node = graph.add_host(ip_addr, hostnames=hostnames)
        graph.mark_status(host_node, ScanStatus.SCANNED)
        hosts_seen.append(host_node)

        for port_el in host_el.findall("./ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            proto = port_el.get("protocol", "tcp")
            port_num = int(port_el.get("portid", "0"))
            svc_el = port_el.find("service")

            service = svc_el.get("name") if svc_el is not None else None
            product = svc_el.get("product") if svc_el is not None else None
            version = svc_el.get("version") if svc_el is not None else None
            tunnel = svc_el.get("tunnel") if svc_el is not None else None

            port_node = graph.add_port(
                ip=ip_addr,
                port=port_num,
                proto=proto,
                service=service,
                product=product,
                version=version,
            )
            ports_added.append(port_node)

            svc_lower = (service or "").lower()
            prod_lower = (product or "").lower()
            if any(tok in svc_lower or tok in prod_lower for tok in HTTP_SERVICE_TOKENS) or port_num in (80, 443, 8000, 8080, 8443, 8888, 3000, 5000):
                scheme = "https" if (tunnel == "ssl" or svc_lower == "https" or port_num in (443, 8443)) else "http"
                tech = [f"{product} {version}".strip()] if product else None
                w_node = graph.add_webapp(
                    ip=ip_addr,
                    port=port_num,
                    scheme=scheme,
                    server_header=product,
                    tech_stack=tech,
                )
                webapps_added.append(w_node)
                for hn in hostnames:
                    if INTERNAL_FQDN_REGEX.fullmatch(hn):
                        vh_node = graph.add_webapp(
                            ip=ip_addr,
                            port=port_num,
                            scheme=scheme,
                            vhost=hn,
                            server_header=product,
                            tech_stack=tech,
                        )
                        webapps_added.append(vh_node)

    return {
        "parser": "nmap_xml",
        "hosts_scanned": hosts_seen,
        "open_ports": ports_added,
        "webapps_seeded": webapps_added,
    }


_NMAP_TEXT_HOST_RE = re.compile(r"Nmap scan report for (?:([a-zA-Z0-9.-]+)\s+\(([0-9.]+)\)|([0-9.]+))")
_NMAP_TEXT_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$")


def _parse_nmap_text(text: str, graph: AssetGraph) -> Dict[str, Any]:
    """Fallback parser when kali-server-mcp returns plain-text Nmap stdout instead of XML."""
    current_ip: Optional[str] = None
    current_hostnames: List[str] = []
    hosts_seen: List[str] = []
    ports_added: List[str] = []
    webapps_added: List[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        host_m = _NMAP_TEXT_HOST_RE.search(line)
        if host_m:
            hn, ip_paren, ip_bare = host_m.groups()
            current_ip = ip_paren or ip_bare
            current_hostnames = [hn] if hn else []
            h_node = graph.add_host(current_ip, hostnames=current_hostnames)
            graph.mark_status(h_node, ScanStatus.SCANNED)
            hosts_seen.append(h_node)
            continue

        if current_ip:
            port_m = _NMAP_TEXT_PORT_RE.match(line)
            if port_m:
                port_str, proto, service, banner = port_m.groups()
                port_num = int(port_str)
                p_node = graph.add_port(
                    ip=current_ip,
                    port=port_num,
                    proto=proto,
                    service=service,
                    banner=(banner or "").strip() or None,
                )
                ports_added.append(p_node)
                if any(tok in service.lower() for tok in HTTP_SERVICE_TOKENS) or port_num in (80, 443, 8000, 8080, 8443, 3000, 5000):
                    scheme = "https" if ("ssl" in service.lower() or "https" in service.lower() or port_num in (443, 8443)) else "http"
                    webapps_added.append(graph.add_webapp(ip=current_ip, port=port_num, scheme=scheme))

    return {
        "parser": "nmap_text",
        "hosts_scanned": hosts_seen,
        "open_ports": ports_added,
        "webapps_seeded": webapps_added,
    }


#: Any hostname shape a vhost may take (``admin.box.htb``, ``target-vm``).
_VHOST_NAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))*$"
)
_FFUF_HEADER_FLAGS = frozenset({"-H", "--header"})
_FFUF_WORDLIST_FLAGS = frozenset({"-w", "--wordlist"})
_FFUF_KEYWORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,31}")


def _clean_vhost(value: str) -> str:
    """Lowercase a vhost token and drop a ``:port`` suffix or trailing dot."""
    name = str(value or "").strip().lower().rstrip(".")
    if name.count(":") == 1:
        host, _, port = name.partition(":")
        if port.isdigit():
            name = host
    return name


def _is_vhost_name(value: str) -> bool:
    """True when the token can be a virtual host (and is not an IP literal)."""
    name = _clean_vhost(value)
    if not name or not _VHOST_NAME_RE.match(name):
        return False
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return True
    return False


def _ffuf_vhost_spec(command: str) -> tuple[Optional[str], tuple[str, ...]]:
    """Return ``(Host-header template, keywords)`` when ffuf fuzzes the Host header.

    ffuf keys its JSON ``input`` map by KEYWORD name, so ``-H "Host: FUZZ.box"``
    reports ``input: {"FUZZ": "admin"}`` and the resulting vhost is only
    recoverable together with the command line that produced it. A custom
    keyword (``-w words.txt:SUB``) is honoured the same way.
    """
    text = str(command or "").strip()
    if "ffuf" not in text:
        return None, ("FUZZ",)
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()

    keywords: List[str] = ["FUZZ"]
    for index, token in enumerate(tokens):
        flag, _, inline = token.partition("=")
        if flag not in _FFUF_WORDLIST_FLAGS:
            continue
        value = inline or (tokens[index + 1] if index + 1 < len(tokens) else "")
        if ":" not in value:
            continue
        name = value.rsplit(":", 1)[1]
        if name and _FFUF_KEYWORD_RE.fullmatch(name) and name not in keywords:
            keywords.append(name)

    for index, token in enumerate(tokens):
        flag, _, inline = token.partition("=")
        if flag not in _FFUF_HEADER_FLAGS:
            continue
        header = inline or (tokens[index + 1] if index + 1 < len(tokens) else "")
        name, _, value = header.partition(":")
        if name.strip().lower() != "host":
            continue
        template = value.strip()
        if template and any(keyword in template for keyword in keywords):
            return template, tuple(keywords)
    return None, tuple(keywords)


def _ffuf_vhost_name(
    fuzz_inputs: Any,
    template: Optional[str],
    keywords: Optional[Iterable[str]],
) -> Optional[str]:
    """Resolve one ffuf result to a vhost name, or ``None`` for a path hit."""
    if not isinstance(fuzz_inputs, dict):
        return None
    # A header fuzzed with a literal keyword names the input key itself.
    for key in ("HOST", "VHOST", "HOSTNAME"):
        value = fuzz_inputs.get(key)
        if isinstance(value, str) and _is_vhost_name(value):
            return _clean_vhost(value)
    # Otherwise compose the value into the Host template from the command line.
    if template:
        for key in keywords or ("FUZZ",):
            value = fuzz_inputs.get(key)
            if isinstance(value, str) and value.strip():
                candidate = template.replace(key, value.strip())
                if _is_vhost_name(candidate):
                    return _clean_vhost(candidate)
    return None


def parse_ffuf_json(
    raw_json: str,
    base_webapp_url: str,
    graph: AssetGraph,
    vhost_template: Optional[str] = None,
    keywords: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Parse ffuf JSON output (-of json) into Endpoint or VHost WebApp nodes."""
    data = json.loads(raw_json)
    results = data.get("results", [])
    endpoints_added: List[str] = []
    vhosts_added: List[str] = []
    unresolved_vhost_hits = 0

    parsed_base = urlparse(base_webapp_url)
    host_ip = parsed_base.hostname or "127.0.0.1"
    port = safe_port(parsed_base) or (443 if parsed_base.scheme == "https" else 80)
    scheme = parsed_base.scheme or "http"

    for entry in results:
        status = int(entry.get("status", 0))
        length = int(entry.get("length", 0))
        content_type = entry.get("content-type") or entry.get("content_type")
        url = entry.get("url", "")
        fuzz_inputs = entry.get("input", {})

        # Virtual-host mode: `Host: FUZZ.box` / `Host: VHOST.box`
        vhost_name = _ffuf_vhost_name(fuzz_inputs, vhost_template, keywords)
        if vhost_name:
            vhosts_added.append(
                graph.add_webapp(ip=host_ip, port=port, scheme=scheme, vhost=vhost_name)
            )
            continue
        if vhost_template:
            # Host-header fuzzing with no derivable name: never record it as a
            # path hit (every row shares the base URL and would collide on "/").
            unresolved_vhost_hits += 1
            continue

        parsed_u = urlparse(url) if url else parsed_base
        path = parsed_u.path or "/" + str(fuzz_inputs.get("FUZZ", "")).lstrip("/")
        ep_node = graph.add_endpoint(
            webapp_url=f"{scheme}://{parsed_base.netloc}",
            path=path,
            status_code=status,
            content_length=length,
            content_type=content_type,
            source_tool="ffuf",
        )
        endpoints_added.append(ep_node)

    payload: Dict[str, Any] = {
        "parser": "ffuf_json",
        "endpoints_added": endpoints_added,
        "vhosts_added": vhosts_added,
        "total_hits": len(results),
    }
    if unresolved_vhost_hits:
        payload["unresolved_vhost_hits"] = unresolved_vhost_hits
    return payload


_FFUF_TEXT_LINE_RE = re.compile(
    r"^(?P<path>\S+?)(?:\s+\[Status: (?P<status>\d{3})(?:, Size: (?P<size>\d+))?[^\]]*\])?\s*$"
)


def _ffuf_base_url(base_webapp_url: str) -> str:
    parsed = urlparse(base_webapp_url)
    if not parsed.netloc:
        return base_webapp_url.rstrip("/")
    return f"{parsed.scheme or 'http'}://{parsed.netloc}"


def parse_ffuf_text(
    raw_text: str,
    base_webapp_url: str,
    graph: AssetGraph,
    vhost_template: Optional[str] = None,
) -> Dict[str, Any]:
    """Parse plain ``ffuf -s`` output (bare paths, no ``-of json``).

    ``ffuf -s`` prints one matched path per line (``v1``, ``/admin``) and, with
    ``-v``, ``/path [Status: 200, Size: 12, Words: 1, Lines: 1]``. Both shapes
    are mapped to Endpoint nodes under the scanned service.

    With Host-header fuzzing (``vhost_template`` set) plain output is NOT
    ingestible: ffuf prints the base URL for every hit and never the fuzz
    value, so rows would become fake path endpoints under the base URL. They
    are counted and reported instead, asking for ``-of json``.
    """
    base_url = _ffuf_base_url(base_webapp_url)
    endpoints_added: List[str] = []
    hits = 0

    for raw_line in strip_ansi(raw_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # ffuf banner / progress / config noise
        if line.startswith(("::", "[INFO]", "[WARN]", "[ERR]")):
            continue
        if "Progress:" in line or line.lower().startswith(("method ", "url ", "wordlist ")):
            continue

        status: Optional[int] = None
        size: Optional[int] = None
        match = _FFUF_TEXT_LINE_RE.match(line)
        if match:
            candidate = match.group("path")
            if match.group("status"):
                status = int(match.group("status"))
            if match.group("size"):
                size = int(match.group("size"))
        else:
            continue

        # Accept "/admin", "admin", "http://host:port/admin"
        if candidate.startswith(("http://", "https://")):
            parsed = urlparse(candidate)
            if f"{parsed.scheme}://{parsed.netloc}" != base_url:
                continue
            path = parsed.path or "/"
        else:
            path = candidate if candidate.startswith("/") else f"/{candidate}"

        if path in ("/", "FUZZ"):
            continue
        if any(ch in path for ch in (" ", "\t")):
            continue

        if vhost_template:
            hits += 1  # usable hit, but only re-ingestible from -of json
            continue
        try:
            endpoint_id = graph.add_endpoint(
                webapp_url=base_url,
                path=path,
                status_code=status,
                content_length=size,
                source_tool="ffuf",
            )
        except ScopeViolationError:
            continue
        endpoints_added.append(endpoint_id)
        hits += 1

    payload: Dict[str, Any] = {
        "parser": "ffuf_text",
        "endpoints_added": endpoints_added,
        "vhosts_added": [],
        "total_hits": hits,
    }
    if vhost_template:
        payload["vhost_mode_requires_json"] = True
    return payload


_GOBUSTER_STATUS_RE = re.compile(
    r"^(?P<path>\S+?)\s+\(?Status:\s*(?P<status>\d{3})\)?"
    r"(?:\s+\[Size:\s*(?P<size>\d+)\])?",
    re.MULTILINE | re.IGNORECASE,
)
_GOBUSTER_VHOST_RE = re.compile(
    r"^Found:\s*(?P<name>[A-Za-z0-9._-]+)\s+Status:\s*(?P<status>\d{3})",
    re.MULTILINE | re.IGNORECASE,
)


def parse_gobuster_text(raw_text: str, base_webapp_url: str, graph: AssetGraph) -> Dict[str, Any]:
    """Parse gobuster dir/vhost output.

    Handles ``/path (Status: 200) [Size: 12]``, ``/path Status: 200`` and the
    vhost mode rows ``Found: admin.example Status: 200 [Size: 12]``.
    """
    endpoints_added: List[str] = []
    vhosts_added: List[str] = []
    text = strip_ansi(raw_text or "")

    parsed_base = urlparse(base_webapp_url)
    host_ip = parsed_base.hostname or ""
    port = safe_port(parsed_base) or (443 if parsed_base.scheme == "https" else 80)
    scheme = parsed_base.scheme or "http"

    vhost_spans = [match.span() for match in _GOBUSTER_VHOST_RE.finditer(text)]
    for match in _GOBUSTER_VHOST_RE.finditer(text):
        name = match.group("name").strip().lower()
        if not name or " " in name:
            continue
        try:
            vhosts_added.append(
                graph.add_webapp(ip=host_ip, port=port, scheme=scheme, vhost=name)
            )
        except ScopeViolationError:
            continue

    for match in _GOBUSTER_STATUS_RE.finditer(text):
        # Skip the "Found:" rows already handled as vhosts.
        if any(start <= match.start() < stop for start, stop in vhost_spans):
            continue
        path = match.group("path").strip()
        if not path or path.lower().startswith(("found:", "gobuster", "starting", "progress")):
            continue
        if path.startswith(("http://", "https://")):
            parsed_url = urlparse(path)
            path = parsed_url.path or "/"
        if " " in path or "?" in path:
            continue
        if not path.startswith("/"):
            path = f"/{path}"
        size_text = match.group("size")
        try:
            endpoints_added.append(
                graph.add_endpoint(
                    webapp_url=base_webapp_url,
                    path=path,
                    status_code=int(match.group("status")),
                    content_length=int(size_text) if size_text else None,
                    source_tool="gobuster",
                )
            )
        except ScopeViolationError:
            continue

    return {
        "parser": "gobuster_text",
        "endpoints_added": endpoints_added,
        "vhosts_added": vhosts_added,
        "total_hits": len(endpoints_added) + len(vhosts_added),
    }


def parse_http_response(
    url: str,
    status_code: int,
    headers: Dict[str, str],
    body: str,
    graph: AssetGraph,
    target_ip_hint: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inspect HTTP response metadata & body for virtual host leaks, server tech,
    exposed build artifacts (.git, .env, .map), API schemas, and flags.
    """
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = safe_port(parsed) or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    base_url = f"{scheme}://{parsed.netloc}"

    lower_headers = {k.lower(): v for k, v in headers.items()}
    server_hdr = lower_headers.get("server")
    powered_by = lower_headers.get("x-powered-by")
    content_type = lower_headers.get("content-type")

    tech_stack = [t for t in (server_hdr, powered_by) if t]
    title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    title = title_m.group(1).strip()[:120] if title_m else None

    is_fqdn = bool(INTERNAL_FQDN_REGEX.fullmatch(host))
    underlying_ip = target_ip_hint or host
    graph.add_webapp(
        ip=underlying_ip,
        port=port,
        scheme=scheme,
        vhost=host if is_fqdn else None,
        title=title,
        server_header=server_hdr,
        tech_stack=tech_stack or None,
    )

    ep_node = graph.add_endpoint(
        webapp_url=base_url,
        path=path,
        status_code=status_code,
        content_length=len(body),
        content_type=content_type,
        source_tool="http_probe",
        parameters=extract_parameters(body) or None,
    )
    graph.mark_status(ep_node, ScanStatus.SCANNED)

    # 1. Harvest leaked internal virtual hostnames from headers (Location, CSP) and HTML body
    discovered_vhosts: List[str] = []
    combined_meta = "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n" + body[:20000]
    for fqdn_match in set(m.group(1).lower() for m in INTERNAL_FQDN_REGEX.finditer(combined_meta)):
        if fqdn_match != host.lower():
            vh_id = graph.add_webapp(ip=underlying_ip, port=port, scheme=scheme, vhost=fqdn_match)
            discovered_vhosts.append(vh_id)

    # 2. Match high-signal artifact and flag signatures
    findings_added: List[str] = _artifact_findings(graph, ep_node, body, path, status_code)

    return {
        "parser": "http_response",
        "endpoint_scanned": ep_node,
        "vhosts_discovered": discovered_vhosts,
        "findings_added": findings_added,
        "title": title,
        "server": server_hdr,
        "forms": extract_form_actions(base_url, body),
    }

# ===========================================================================
# Phase 4: shared helpers (ANSI/progress cleanup, params, artefacts, flags)
# ===========================================================================


def _utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def strip_ansi(text: str) -> str:
    """Remove ANSI colour/OSC sequences so evidence stays diffable."""
    return ANSI_ESCAPE_RE.sub("", text or "")


def dedupe_noise(text: str) -> str:
    """Collapse carriage-return progress bars, spinners and repeated lines."""
    normalized = (text or "").replace("\r\n", "\n")
    # A line rewritten in place with \r: keep only its final render.
    normalized = re.sub(r"[^\n\r]*\r", "", normalized)

    cleaned: List[str] = []
    for raw_line in normalized.split("\n"):
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if PROGRESS_LINE_RE.match(stripped):
            continue
        if cleaned and cleaned[-1] == line:
            continue
        cleaned.append(line)
    return "\n".join(cleaned)


def summarize_fallback(
    stdout: str = "",
    stderr: str = "",
    exit_code: Optional[int] = None,
    max_chars: int = config.MAX_DIAGNOSTIC_CHARS,
) -> str:
    """Bounded, ANSI-free diagnostic excerpt (head + tail) for unparsed output.

    Guarantees ``len(result) <= max_chars`` so a noisy scanner can never blow the
    prompt budget, while keeping the exit code and the first/last diagnostic
    lines that matter for exploit debugging.
    """
    combined = "\n".join(part for part in (stdout or "", stderr or "") if part)
    cleaned = dedupe_noise(strip_ansi(combined))
    header = f"[exit={exit_code if exit_code is not None else '?'}]"
    if not cleaned:
        return f"{header} (no output)"[:max_chars]

    body_budget = max(80, max_chars - len(header) - 10)
    if len(cleaned) <= body_budget:
        return f"{header} {cleaned}"[:max_chars]

    marker = "\n…\n"
    half = max(40, (body_budget - len(marker)) // 2)
    text = f"{header} {cleaned[:half]}{marker}{cleaned[-half:]}"
    return text[:max_chars]


def extract_parameters(body: str) -> List[str]:
    """Collect input names / query parameters from an HTML or JSON body."""
    if not body:
        return []
    params = {m.group(1) for m in FORM_INPUT_RE.finditer(body)}
    params.update(m.group(1) for m in QUERY_PARAM_RE.finditer(body))
    return sorted(p for p in params if p and len(p) <= 60)


def extract_form_actions(base_url: str, body: str) -> List[str]:
    """Resolve ``<form action=...>`` targets into absolute, in-scope URLs."""
    found: List[str] = []
    for match in FORM_ACTION_RE.finditer(body or ""):
        action = match.group(1).strip()
        if not action or action.startswith(("javascript:", "mailto:")):
            continue
        url = urljoin(base_url.rstrip("/") + "/", action)
        if url not in found and len(found) < 20:
            found.append(url)
    return found


def detect_flags(text: str) -> List[str]:
    """Return unique ``FLAG{...}``-style artefacts found in any text.

    ANSI codes are stripped first: colourised output breaks naive patterns.
    """
    seen: List[str] = []
    for match in FLAG_PATTERN.finditer(strip_ansi(text or "")):
        value = match.group(0)
        if value not in seen:
            seen.append(value)
    return seen


def _artifact_findings(
    graph: AssetGraph,
    parent_node_id: str,
    body: str,
    label: str,
    status_code: Optional[int] = None,
) -> List[str]:
    """Match leak/flag signatures in a response body and persist findings."""
    findings: List[str] = []
    if status_code is not None and status_code not in (200, 206, 401, 403):
        return findings
    for title_sig, severity, artifact_type, pattern in SECRET_AND_ARTIFACT_SIGNATURES:
        match = pattern.search(body or "")
        if not match:
            continue
        findings.append(
            graph.add_finding(
                parent_node_id=parent_node_id,
                title=f"{title_sig} at {label}",
                severity=severity,
                evidence=match.group(0)[:300],
                artifact_type=artifact_type,
            )
        )
    return findings


def _safe_add_endpoint(graph: AssetGraph, url: str, **kwargs: Any) -> Optional[str]:
    """Add an endpoint, returning ``None`` when the URL is out of RoE scope."""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return None
    base = f"{parsed.scheme}://{parsed.netloc}"
    try:
        return graph.add_endpoint(base, parsed.path or "/", **kwargs)
    except ScopeViolationError:
        return None


def _best_parent(graph: AssetGraph, target: Optional[str]) -> Optional[str]:
    """Pick the most specific existing node for a finding to hang off."""
    if target:
        parsed = urlparse(str(target))
        if parsed.scheme and parsed.netloc:
            base = f"{parsed.scheme}://{parsed.netloc}"
            endpoint_id = f"endpoint:{base}{parsed.path or '/'}"
            if graph.graph.has_node(endpoint_id):
                return endpoint_id
            service_id = f"service:{base}"
            if graph.graph.has_node(service_id):
                return service_id
        host_id = f"host:{str(target).strip()}"
        if graph.graph.has_node(host_id):
            return host_id
    for node_id, data in graph.graph.nodes(data=True):
        if data.get("node_type") == "Endpoint":
            return node_id
    return None


def _collect_entity_ids(payload: Any, found: Optional[set] = None) -> List[str]:
    """Recursively collect graph node ids from a parser payload."""
    ids: set = found if found is not None else set()
    prefixes = ("host:", "port:", "service:", "endpoint:", "finding:", "execution:")
    if isinstance(payload, str):
        if payload.startswith(prefixes):
            ids.add(payload)
    elif isinstance(payload, dict):
        for value in payload.values():
            _collect_entity_ids(value, ids)
    elif isinstance(payload, (list, tuple, set)):
        for value in payload:
            _collect_entity_ids(value, ids)
    return sorted(ids)


# ===========================================================================
# Phase 4: HTTP / scanner specific parsers
# ===========================================================================


def _parse_curl_blocks(text: str) -> List[Dict[str, Any]]:
    """Split ``curl -i`` output (including redirect chains) into HTTP blocks."""
    blocks: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    headers_done = False

    for line in strip_ansi(text or "").splitlines():
        status_match = _HTTP_STATUS_LINE_RE.match(line.strip())
        if status_match:
            if current is not None:
                blocks.append(current)
            current = {
                "status": int(status_match.group("status")),
                "headers": {},
                "body": [],
            }
            headers_done = False
            continue
        if current is None:
            continue
        if not headers_done:
            if not line.strip():
                headers_done = True
                continue
            if ":" in line:
                key, value = line.split(":", 1)
                current["headers"][key.strip().lower()] = value.strip()
        else:
            current["body"].append(line)

    if current is not None:
        blocks.append(current)
    return blocks


_CURL_WRITE_OUT_RE = re.compile(r"^\s*(?P<status>\d{3})(?:\s+(?P<size>\d+))?\s*$", re.MULTILINE)


def _parse_curl_write_out(raw_text: str) -> Optional[tuple]:
    """Parse ``curl -w '%{http_code} %{size_download}'`` output (last probe wins)."""
    matches = [m for m in _CURL_WRITE_OUT_RE.finditer(strip_ansi(raw_text or "")) if m.group("status")]
    if not matches:
        return None
    last = matches[-1]
    size_text = last.group("size")
    return int(last.group("status")), int(size_text) if size_text else None


def parse_curl_output(
    raw_text: str,
    url: str,
    graph: AssetGraph,
    target_ip_hint: Optional[str] = None,
) -> Dict[str, Any]:
    """Parse ``curl -s -i`` output, or ``curl -w '%{http_code} ...'`` summaries."""
    blocks = _parse_curl_blocks(raw_text)
    if not blocks:
        write_out = _parse_curl_write_out(raw_text)
        if write_out is not None:
            status, size = write_out
            parsed = urlparse(url)
            if parsed.hostname:
                try:
                    service_id = graph.add_webapp(
                        ip=target_ip_hint or parsed.hostname,
                        port=safe_port(parsed) or (443 if parsed.scheme == "https" else 80),
                        scheme=parsed.scheme or "http",
                        vhost=parsed.hostname if INTERNAL_FQDN_REGEX.fullmatch(parsed.hostname) else None,
                    )
                    endpoint_id = graph.add_endpoint(
                        webapp_url=f"{parsed.scheme or 'http'}://{parsed.netloc}",
                        path=parsed.path or "/",
                        status_code=status,
                        content_length=size,
                        source_tool="curl",
                    )
                    graph.mark_status(endpoint_id, ScanStatus.SCANNED)
                except ScopeViolationError:
                    pass
                else:
                    return {
                        "parser": "curl_write_out",
                        "endpoints_added": [endpoint_id],
                        "services_touched": [service_id],
                        "findings_added": [],
                    }
        return {
            "parser": "curl_fallback",
            "endpoints_added": [],
            "excerpt": summarize_fallback(stdout=raw_text),
        }

    endpoints: List[str] = []
    redirects: List[str] = []
    findings: List[str] = []
    vhosts: List[str] = []
    current_url = url

    for block in blocks:
        status = block["status"]
        if not 100 <= status <= 599:
            continue
        parsed = urlparse(current_url)
        scheme = parsed.scheme or "http"
        host = parsed.hostname or ""
        if not host:
            continue
        port = safe_port(parsed) or (443 if scheme == "https" else 80)
        base_url = f"{scheme}://{parsed.netloc}"
        headers = block["headers"]
        body = "\n".join(block["body"])

        title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        title = title_match.group(1).strip()[:120] if title_match else None
        server = headers.get("server")
        powered_by = headers.get("x-powered-by")
        is_fqdn = bool(INTERNAL_FQDN_REGEX.fullmatch(host))

        service_id = graph.add_webapp(
            ip=target_ip_hint or host,
            port=port,
            scheme=scheme,
            vhost=host if is_fqdn else None,
            title=title,
            server_header=server,
            tech_stack=[t for t in (server, powered_by) if t] or None,
        )
        if service_id not in vhosts:
            vhosts.append(service_id)

        endpoint_id = graph.add_endpoint(
            webapp_url=base_url,
            path=parsed.path or "/",
            status_code=status,
            content_length=len(body),
            content_type=headers.get("content-type"),
            source_tool="curl",
            parameters=extract_parameters(body) or None,
        )
        graph.mark_status(endpoint_id, ScanStatus.SCANNED)
        endpoints.append(endpoint_id)
        findings.extend(_artifact_findings(graph, endpoint_id, body, parsed.path or "/", status))

        location = headers.get("location")
        if location:
            next_url = urljoin(current_url, location)
            try:
                redirected = graph.add_redirect(endpoint_id, next_url)
            except ScopeViolationError:
                findings.append(
                    graph.add_finding(
                        parent_node_id=endpoint_id,
                        title="Redirect to out-of-scope host",
                        severity="LOW",
                        evidence=location[:300],
                        artifact_type="redirect_scope",
                    )
                )
                continue
            if redirected:
                redirects.append(redirected)
                current_url = next_url

    return {
        "parser": "curl",
        "endpoints_added": endpoints,
        "redirects_added": redirects,
        "services_touched": vhosts,
        "findings_added": findings,
    }


def parse_httpx_output(raw_text: str, graph: AssetGraph) -> Dict[str, Any]:
    """Parse httpx output (``-json`` lines or the plain ``url [status] [title]`` form)."""
    endpoints: List[str] = []
    services: List[str] = []

    for raw_line in strip_ansi(raw_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue

        url: Optional[str] = None
        status: Optional[int] = None
        title: Optional[str] = None
        tech: List[str] = []
        server: Optional[str] = None
        content_length: Optional[int] = None
        content_type: Optional[str] = None

        if line.startswith("{"):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = record.get("url") or record.get("final_url")
            status = record.get("status_code") or record.get("status")
            title = record.get("title")
            tech = list(record.get("tech") or record.get("technologies") or [])
            server = record.get("webserver") or record.get("server")
            content_length = record.get("content_length")
            content_type = record.get("content_type")
        else:
            match = _HTTPX_TEXT_RE.match(line)
            if not match:
                continue
            url = match.group("url")
            status = int(match.group("status"))
            title = (match.group("title") or "").strip() or None
            tech = [t.strip() for t in (match.group("tech") or "").split(",") if t.strip()]

        if not url:
            continue
        parsed = urlparse(url)
        if not parsed.hostname:
            continue
        try:
            DEFAULT_VALIDATOR.validate_host(parsed.hostname)
        except ScopeViolationError:
            continue  # documentation links, WAN hosts, localhost, ...
        port = safe_port(parsed) or (443 if parsed.scheme == "https" else 80)
        is_fqdn = bool(INTERNAL_FQDN_REGEX.fullmatch(parsed.hostname))
        try:
            service_id = graph.add_webapp(
                ip=parsed.hostname,
                port=port,
                scheme=parsed.scheme or "http",
                vhost=parsed.hostname if is_fqdn else None,
                title=title,
                server_header=server,
                tech_stack=tech or None,
            )
            endpoint_id = graph.add_endpoint(
                webapp_url=f"{parsed.scheme}://{parsed.netloc}",
                path=parsed.path or "/",
                status_code=int(status) if status is not None else None,
                content_length=content_length,
                content_type=content_type,
                source_tool="httpx",
            )
        except ScopeViolationError:
            continue
        services.append(service_id)
        endpoints.append(endpoint_id)

    return {
        "parser": "httpx",
        "endpoints_added": endpoints,
        "services_added": services,
    }


def parse_whatweb_output(raw_text: str, graph: AssetGraph) -> Dict[str, Any]:
    """Parse ``whatweb`` output: ``URL [200 OK] Apache[2.4.58], PHP[7.4]``."""
    services: List[str] = []
    endpoints: List[str] = []

    for raw_line in strip_ansi(raw_text or "").splitlines():
        match = _WHATWEB_LINE_RE.match(raw_line.strip())
        if not match:
            continue
        url = match.group("url")
        status = int(match.group("status"))
        plugins = match.group("plugins") or ""
        parsed = urlparse(url)
        if not parsed.hostname:
            continue
        try:
            DEFAULT_VALIDATOR.validate_host(parsed.hostname)
        except ScopeViolationError:
            continue  # documentation links, WAN hosts, localhost, ...
        port = safe_port(parsed) or (443 if parsed.scheme == "https" else 80)
        tech = [
            plugin.split("[")[0].strip()
            for plugin in plugins.split(",")
            if plugin.strip()
        ][:10]
        is_fqdn = bool(INTERNAL_FQDN_REGEX.fullmatch(parsed.hostname))
        try:
            service_id = graph.add_webapp(
                ip=parsed.hostname,
                port=port,
                scheme=parsed.scheme or "http",
                vhost=parsed.hostname if is_fqdn else None,
                tech_stack=tech or None,
            )
            endpoint_id = graph.add_endpoint(
                webapp_url=f"{parsed.scheme}://{parsed.netloc}",
                path=parsed.path or "/",
                status_code=status,
                source_tool="whatweb",
            )
        except ScopeViolationError:
            continue
        services.append(service_id)
        endpoints.append(endpoint_id)

    return {"parser": "whatweb", "services_added": services, "endpoints_added": endpoints}


def _severity_for(text: str) -> str:
    lower = text.lower()
    if any(token in lower for token in ("remote code", "command execution", "sql injection", "rce", "shell upload")):
        return "HIGH"
    if any(token in lower for token in ("xss", "traversal", "disclosure", "outdated", "default password")):
        return "MEDIUM"
    if "might be interesting" in lower:
        return "LOW"
    return "MEDIUM"


def parse_nikto_output(raw_text: str, target: str, graph: AssetGraph) -> Dict[str, Any]:
    """Parse nikto findings (``+ /path: message``) into Endpoint-linked findings."""
    base = target if str(target).startswith(("http://", "https://")) else f"http://{target}"
    parsed_base = urlparse(base)
    if not parsed_base.netloc:
        return {"parser": "nikto", "findings_added": [], "endpoints_added": []}
    base_url = f"{parsed_base.scheme}://{parsed_base.netloc}"

    findings: List[str] = []
    endpoints: List[str] = []
    for raw_line in strip_ansi(raw_text or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("+"):
            continue
        body = line.lstrip("+").strip()
        if not body or body.lower().startswith(("target ip", "target hostname", "target port", "start time", "end time", "server")):
            continue
        path_match = _NIKTO_PATH_RE.search(body)
        raw_path = path_match.group("path") if path_match else "/"
        path = raw_path.rstrip("/") or "/"
        message = body.replace(raw_path, "", 1).lstrip(": ") if path_match else body
        try:
            endpoint_id = graph.add_endpoint(
                webapp_url=base_url,
                path=path,
                source_tool="nikto",
            )
        except ScopeViolationError:
            endpoint_id = ""
        if endpoint_id and endpoint_id not in endpoints:
            endpoints.append(endpoint_id)

        cve_match = _CVE_RE.search(line)
        findings.append(
            graph.add_finding(
                parent_node_id=endpoint_id,
                title=f"nikto: {message[:120]}" if message else "nikto finding",
                severity=_severity_for(body),
                evidence=line[:500],
                artifact_type="nikto",
                confidence="medium",
                vulnerability_class="web-misconfiguration",
                cve=cve_match.group(0).upper() if cve_match else None,
            )
        )

    return {
        "parser": "nikto",
        "findings_added": findings,
        "endpoints_added": endpoints,
        "findings_count": len(findings),
    }


def parse_nuclei_output(raw_text: str, graph: AssetGraph) -> Dict[str, Any]:
    """Parse nuclei JSON-lines (preferred) or the plain ``[template] [proto] [sev] url`` form."""
    findings: List[str] = []
    endpoints: List[str] = []

    for raw_line in strip_ansi(raw_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue

        template = severity = matched_at = name = None
        cve = cwe = None
        evidence: Optional[str] = None

        if line.startswith("{"):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            template = record.get("template-id") or record.get("templateID")
            info = record.get("info") or {}
            name = info.get("name")
            severity = info.get("severity")
            classification = info.get("classification") or {}
            raw_cve = classification.get("cve-id") or classification.get("cve_id")
            if isinstance(raw_cve, list):
                raw_cve = raw_cve[0] if raw_cve else None
            raw_cwe = classification.get("cwe-id") or classification.get("cwe_id")
            if isinstance(raw_cwe, list):
                raw_cwe = raw_cwe[0] if raw_cwe else None
            cve = str(raw_cve).upper() if raw_cve else None
            cwe = str(raw_cwe).upper() if raw_cwe else None
            matched_at = record.get("matched-at") or record.get("matched") or record.get("host")
            evidence = record.get("extracted-results")
            if isinstance(evidence, list):
                evidence = "; ".join(str(item) for item in evidence[:5])
        else:
            match = re.match(
                r"^\[(?P<template>[^\]]+)\]\s+\[(?P<proto>[^\]]+)\]\s+\[(?P<sev>[^\]]+)\]\s+(?P<url>\S+)",
                line,
            )
            if not match:
                continue
            template = match.group("template")
            severity = match.group("sev")
            matched_at = match.group("url")
            cve_match = _CVE_RE.search(line)
            cve = cve_match.group(0).upper() if cve_match else None

        parent = ""
        if matched_at:
            endpoint_id = _safe_add_endpoint(graph, str(matched_at), source_tool="nuclei")
            if endpoint_id:
                parent = endpoint_id
                if endpoint_id not in endpoints:
                    endpoints.append(endpoint_id)
            else:
                host = urlparse(str(matched_at)).hostname
                if host:
                    parent = f"host:{host}"

        title = f"nuclei: {name or template or 'finding'}"
        findings.append(
            graph.add_finding(
                parent_node_id=parent,
                title=title[:160],
                severity=str(severity or "INFO").upper(),
                evidence=str(evidence or matched_at or line)[:500],
                artifact_type="nuclei",
                confidence="high",
                vulnerability_class=str(template or "template"),
                cve=cve,
                cwe=cwe,
            )
        )

    return {
        "parser": "nuclei",
        "findings_added": findings,
        "endpoints_added": endpoints,
        "findings_count": len(findings),
    }


# ===========================================================================
# Phase 4b: surface hints from the command line (works for ANY tool)
# ===========================================================================

_URL_HINT_RE = re.compile(r"https?://[^\s'\"<>`]+")
_HOSTPORT_HINT_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b")
_IPV4_HINT_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_MAX_HINTS = 6


_INTERPRETERS = frozenset({"python", "python2", "python3", "bash", "sh", "zsh", "dash", "perl", "ruby", "php"})
_SCRIPT_SUFFIXES = (".py", ".sh", ".pl", ".rb", ".php")


def _script_paths_from_command(command: str) -> List[str]:
    """Return script paths passed to an interpreter, even behind wrappers.

    Handles ``timeout 380 python3 /home/kali/x.py``, ``sudo -u kali python3 x.py``
    and ``bash /tmp/run.sh``: the interpreter may appear anywhere in the argv.
    """
    if not command:
        return []
    try:
        tokens = shlex.split(command)
    except ValueError:
        return []

    paths: List[str] = []
    for index, token in enumerate(tokens):
        if token.rsplit("/", 1)[-1].lower() not in _INTERPRETERS:
            continue
        for follower in tokens[index + 1 :]:
            if follower in ("-c", "-e", "-m"):
                break  # inline code / module: no file to inspect
            if follower.startswith("-"):
                continue
            if follower.endswith(_SCRIPT_SUFFIXES):
                paths.append(follower)
            break
    return paths[:3]


def ingest_script_hints(
    graph: AssetGraph,
    command: str,
    roots: Optional[Sequence[str]] = None,
    max_bytes: Optional[int] = None,
) -> Tuple[List[str], int]:
    """Read interpreter scripts referenced by the command and extract targets.

    The agent writes ``/home/kali/*.py`` helpers with hard-coded target URLs; the
    command line alone therefore says nothing about what was touched. Reading the
    source (bounded, read-only, only under approved roots) restores that signal.
    Returns ``(node_ids, files_scanned)``.
    """
    node_ids: List[str] = []
    scanned = 0
    for candidate in _script_paths_from_command(command or ""):
        source = _read_script_source(candidate, roots, max_bytes)
        if source is None:
            continue
        scanned += 1
        node_ids.extend(ingest_target_hints(graph, source))
    return sorted(set(node_ids)), scanned


def _read_script_source(
    path: str,
    roots: Optional[Sequence[str]] = None,
    max_bytes: Optional[int] = None,
) -> Optional[str]:
    """Read a script under the approved roots (bounded, read-only), else ``None``."""
    resolved_roots = tuple(roots if roots is not None else config.SCRIPT_SCAN_ROOTS)
    limit = int(max_bytes if max_bytes is not None else config.SCRIPT_SCAN_MAX_BYTES)
    real_path = os.path.realpath(path)
    real_roots = [os.path.realpath(root) for root in resolved_roots]
    if not any(real_path.startswith(root + os.sep) for root in real_roots):
        return None
    try:
        if not os.path.isfile(real_path) or os.path.getsize(real_path) > limit:
            return None
        with open(real_path, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read(limit)
    except OSError:
        return None


#: Challenge identifiers as they appear in script names / commands.
_CHALLENGE_HINT_RE = re.compile(
    r"(ch[_-][A-Za-z0-9]+(?:[-_]\d+)*"
    r"|xben-\d+(?:-\d+)?"
    r"|cve-\d{4}-\d+"
    r"|apex[_-]?\d+(?:-\d+)?)",
    re.IGNORECASE,
)


def challenge_hint(text: str) -> Optional[str]:
    """Return a normalised challenge identifier mentioned in a command or script name."""
    match = _CHALLENGE_HINT_RE.search(text or "")
    return match.group(1).lower() if match else None


def discover_targets(
    command: str,
    roots: Optional[Sequence[str]] = None,
    max_bytes: Optional[int] = None,
    limit: int = 4,
) -> List[str]:
    """In-scope targets mentioned in the command **or its script**, in order.

    Used before the graph is opened: a call like ``python3 ch_x.py`` carries no target
    on the command line, and without this its discoveries would land in the shared
    fallback engagement instead of the instance it actually belongs to.
    """
    texts = [command or ""]
    for path in _script_paths_from_command(command or ""):
        source = _read_script_source(path, roots, max_bytes)
        if source:
            texts.append(source)

    found: List[str] = []
    for text in texts:
        for pattern in (_URL_HINT_RE, _HOSTPORT_HINT_RE, _IPV4_HINT_RE):
            for match in pattern.finditer(text):
                candidate = match.group(0).rstrip(".,;)\'\"")
                if looks_like_template(candidate):
                    continue
                parsed = urlparse(candidate if "://" in candidate else f"//{candidate}")
                host = parsed.hostname
                if not host:
                    continue
                try:
                    DEFAULT_VALIDATOR.validate_host(host)
                except ScopeViolationError:
                    continue
                if candidate not in found:
                    found.append(candidate)
                if len(found) >= limit:
                    return found
    return found


def ingest_target_hints(graph: AssetGraph, text: str) -> List[str]:
    """Register hosts/services/endpoints mentioned in a command line.

    The dominant workflow is ``execute_command`` with ad-hoc curl/python, so the
    only reliable signal about *what was touched* is the command itself. This
    keeps the attack surface tracking alive even when the output has no parser
    (``python3 exploit.py http://host:port/v1`` still creates the nodes).
    """
    if not text:
        return []
    touched: List[str] = []
    seen: set = set()

    for raw_url in _URL_HINT_RE.findall(text)[:_MAX_HINTS]:
        url = raw_url.rstrip(".,;)")
        if url in seen or looks_like_template(url):
            continue
        seen.add(url)
        parsed = urlparse(url)
        if not parsed.hostname:
            continue
        try:
            DEFAULT_VALIDATOR.validate_host(parsed.hostname)
        except ScopeViolationError:
            continue  # documentation links, WAN hosts, localhost, ...
        port = safe_port(parsed) or (443 if parsed.scheme == "https" else 80)
        # ffuf/dirb templates (``/FUZZ``) are not real paths: keep the service root.
        hinted_path = parsed.path or "/"
        if any(token in hinted_path.upper() for token in ("FUZZ", "{", "}")):
            hinted_path = "/"
        try:
            service_id = graph.add_webapp(
                ip=parsed.hostname, port=port, scheme=parsed.scheme or "http"
            )
            endpoint_id = graph.add_endpoint(
                webapp_url=f"{parsed.scheme or 'http'}://{parsed.netloc}",
                path=hinted_path,
                source_tool="command_hint",
            )
        except ScopeViolationError:
            continue
        touched.extend([service_id, endpoint_id])

    for raw_hostport in _HOSTPORT_HINT_RE.findall(text):
        if raw_hostport in seen or looks_like_template(raw_hostport):
            continue
        seen.add(raw_hostport)
        host, _, port_text = raw_hostport.partition(":")
        try:
            DEFAULT_VALIDATOR.validate_host(host)
            touched.append(
                graph.add_port(ip=host, port=int(port_text), proto="tcp")
            )
        except (ScopeViolationError, ValueError):
            continue

    for raw_ip in _IPV4_HINT_RE.findall(text)[:_MAX_HINTS]:
        if raw_ip in seen:
            continue
        seen.add(raw_ip)
        try:
            DEFAULT_VALIDATOR.validate_host(raw_ip)
            touched.append(graph.add_host(raw_ip))
        except ScopeViolationError:
            continue

    return sorted(set(touched))


# ===========================================================================
# Phase 4: dispatcher
# ===========================================================================

_TOOL_ALIASES: Dict[str, str] = {
    "nmap": "nmap",
    "nmap_scan": "nmap",
    "nmap_scan_ports": "nmap",
    "nmap_port_scan": "nmap",
    "ffuf": "ffuf",
    "ffuf_scan": "ffuf",
    "ffuf_dir": "ffuf",
    "gobuster": "gobuster",
    "gobuster_scan": "gobuster",
    "dirb": "gobuster",
    "feroxbuster": "gobuster",
    "curl": "curl",
    "curl_request": "curl",
    "http_probe": "curl",
    "http_request": "curl",
    "httpx": "httpx",
    "httpx_scan": "httpx",
    "whatweb": "whatweb",
    "nikto": "nikto",
    "nikto_scan": "nikto",
    "nuclei": "nuclei",
    "nuclei_scan": "nuclei",
}


def _normalize_tool(tool_name: str) -> str:
    key = re.sub(r"[\s-]+", "_", str(tool_name or "").strip().lower())
    return _TOOL_ALIASES.get(key, key)


def _target_url(target: Optional[str], command: Optional[str]) -> Optional[str]:
    for candidate in (target, command):
        if not candidate:
            continue
        match = re.search(r"https?://[^\s'\"]+", str(candidate))
        if match:
            return match.group(0)
    return None


#: Port lines emitted by ad-hoc python/bash scanners.
_GENERIC_PORT_PATTERNS = (
    re.compile(r"\b(?P<port>\d{1,5})/(?:tcp|udp)\s+open\b", re.IGNORECASE),
    re.compile(r"\bport\s+(?P<port>\d{1,5})\b[^\n]{0,24}\bopen\b", re.IGNORECASE),
    re.compile(r"\bOPEN\b[^\n\d]{0,12}(?P<port>\d{1,5})\b"),
    re.compile(r'"port"\s*:\s*(?P<port>\d{1,5})'),
)
_GENERIC_STATUS_LINE_RE = re.compile(
    r"(?im)^\s*(?:STATUS|HTTP[ _]?STATUS|HTTP[ _]?CODE|RESPONSE[ _]?CODE)\s*[:=]\s*(?P<status>\d{3})\b"
)
#: "<port>: <status>" rows printed by ad-hoc port walks (=== 45211: 200).
_GENERIC_PORT_STATUS_RE = re.compile(
    r"(?im)^\s*=*\s*(?:port\s*)?(?P<port>\d{2,5})\s*:\s*(?P<status>\d{3})\b"
)
_GENERIC_STATUS_TAIL_RE = re.compile(
    r"^[^\n\d]{0,24}?\b(?P<status>200|201|204|301|302|307|400|401|403|404|405|500|502|503)\b"
)


def _resolve_hint_host(graph: AssetGraph, target: Optional[str]) -> Optional[str]:
    """Best host to attach ports to: the explicit target, else the sole Host node."""
    text = str(target or "").strip()
    if text:
        parsed = urlparse(text if "://" in text else f"//{text}")
        host = parsed.hostname
        if host:
            try:
                ip = ipaddress.ip_address(host)
                if any(ip in net for net in config.ALLOWED_NETWORKS):
                    return str(ip)
            except ValueError:
                pass
    hosts = [
        node_id.split(":", 1)[1]
        for node_id, data in graph.graph.nodes(data=True)
        if data.get("node_type") == "Host"
    ]
    return hosts[0] if len(hosts) == 1 else None


def parse_generic_output(
    raw_text: str,
    graph: AssetGraph,
    target: Optional[str] = None,
    hint_endpoints: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Best-effort extraction from arbitrary script output (python/bash scanners).

    The dominant workflow runs custom scripts, so this catches the two things they
    reliably print: open ports and URL→status pairs. Only in-scope targets are
    registered, and anything ambiguous is ignored rather than guessed.
    """
    text = strip_ansi(raw_text or "")
    ports_added: List[str] = []
    endpoints_added: List[str] = []
    host = _resolve_hint_host(graph, target)

    if host and text:
        seen_ports: set = set()
        for pattern in _GENERIC_PORT_PATTERNS:
            for match in pattern.finditer(text):
                port = int(match.group("port"))
                if not 1 <= port <= 65535 or port in seen_ports:
                    continue
                seen_ports.add(port)
                try:
                    ports_added.append(graph.add_port(ip=host, port=port, proto="tcp"))
                except ScopeViolationError:
                    continue

    for match in _URL_HINT_RE.finditer(text):
        url = match.group(0).rstrip(".,;)\'\"")
        if looks_like_template(url):
            continue
        parsed = urlparse(url)
        if not parsed.hostname:
            continue
        try:  # documentation links / WAN hosts are not attack surface
            DEFAULT_VALIDATOR.validate_host(parsed.hostname)
        except ScopeViolationError:
            continue
        # Status, when present, trails the URL ("... -> 403", " [200]").
        tail_match = _GENERIC_STATUS_TAIL_RE.search(text[match.end() : match.end() + 40])
        status = int(tail_match.group("status")) if tail_match else None
        try:
            endpoints_added.append(
                graph.add_endpoint(
                    webapp_url=f"{parsed.scheme}://{parsed.netloc}",
                    path=parsed.path or "/",
                    status_code=status,
                    source_tool="generic",
                )
            )
            graph.add_webapp(
                ip=parsed.hostname,
                port=safe_port(parsed) or (443 if parsed.scheme == "https" else 80),
                scheme=parsed.scheme or "http",
            )
        except ScopeViolationError:
            continue

    # Port walks: "=== 45211: 200" -> Port + web Service + Endpoint with the status.
    if host:
        for match in _GENERIC_PORT_STATUS_RE.finditer(text):
            port = int(match.group("port"))
            status = int(match.group("status"))
            if not 1 <= port <= 65535 or port in seen_ports:
                continue
            seen_ports.add(port)
            try:
                port_id = graph.add_port(ip=host, port=port, proto="tcp", service="http")
                graph.add_webapp(ip=host, port=port, scheme="http")
                endpoint_id = graph.add_endpoint(
                    webapp_url=f"http://{host}:{port}",
                    path="/",
                    status_code=status,
                    source_tool="generic",
                )
            except ScopeViolationError:
                continue
            ports_added.append(port_id)
            endpoints_added.append(endpoint_id)

    # Scripts commonly print "STATUS: 200" and the body separately from the URL
    # (which lives in the script). Bind it when exactly one endpoint is implied.
    if not endpoints_added and hint_endpoints and len(hint_endpoints) == 1:
        status_match = _GENERIC_STATUS_LINE_RE.search(text)
        if status_match:
            endpoint_id = hint_endpoints[0]
            node = graph.graph.nodes.get(endpoint_id)
            if node is not None:
                node["status_code"] = int(status_match.group("status"))
                node["updated_at"] = _utc_now()
                endpoints_added.append(endpoint_id)

    return {
        "parser": "generic",
        "ports_added": ports_added,
        "endpoints_added": endpoints_added,
    }


def parse_tool_output(
    tool_name: str,
    command: str = "",
    stdout: str = "",
    stderr: str = "",
    exit_code: Optional[int] = None,
    graph: Optional[AssetGraph] = None,
    target: Optional[str] = None,
) -> Dict[str, Any]:
    """Normalize one tool execution into graph mutations + a bounded summary.

    Never raises for malformed scanner output: on any parser failure the raw
    output is reduced to an ANSI-free head/tail excerpt so the LLM can still
    debug the call.
    """
    if graph is None:
        raise ValueError("parse_tool_output requires an AssetGraph instance")

    tool_key = _normalize_tool(tool_name)
    combined = "\n".join(part for part in (stdout or "", stderr or "") if part)
    # Surface hints, in confidence order: command line, then interpreter script
    # source, then whatever the output itself mentions.
    hint_ids = set(
        ingest_target_hints(
            graph, " ".join(part for part in (str(target or ""), command or "") if part)
        )
    )
    script_hints, script_files = ingest_script_hints(graph, command or "")
    hint_ids.update(script_hints)
    hint_ids.update(
        ingest_target_hints(graph, (stdout or "")[: config.HINT_SCAN_MAX_CHARS])
    )
    hint_ids = sorted(hint_ids)
    # Scan the command line too: flags are often echoed/piped before output.
    flags = detect_flags(
        "\n".join(part for part in (str(target or ""), command or "", combined) if part)
    )
    parser_name = "fallback"
    payload: Dict[str, Any] = {}
    error: Optional[str] = None

    try:
        if tool_key == "nmap":
            payload = parse_nmap_output(stdout or "", graph)
            parser_name = payload.get("parser", "nmap")
        elif tool_key == "ffuf":
            base = _target_url(target, command)
            if not base:
                raise ValueError("ffuf output needs the base URL (-u) to resolve paths")
            # Host-header fuzzing is only identifiable from the command line: ffuf
            # keys its JSON input map by keyword, not by header name.
            vhost_template, keywords = _ffuf_vhost_spec(command)
            raw = (stdout or "").strip()
            payload = {}
            if raw.startswith("{"):
                try:  # -of json: one document
                    payload = parse_ffuf_json(raw, base, graph, vhost_template, keywords)
                    parser_name = "ffuf_json"
                except json.JSONDecodeError:
                    # -json: one object per line, each with "results"
                    jsonl_hits = 0
                    for line in raw.splitlines():
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            record = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        results = record.get("results") if isinstance(record, dict) else None
                        if isinstance(results, list) and results:
                            parse_ffuf_json(
                                json.dumps({"results": results}),
                                base,
                                graph,
                                vhost_template,
                                keywords,
                            )
                            jsonl_hits += len(results)
                    if jsonl_hits:
                        payload = {"parser": "ffuf_json", "total_hits": jsonl_hits}
                        parser_name = "ffuf_json"
                    else:
                        # truncated/dirty JSON: fall back to plain-text paths
                        payload = parse_ffuf_text(raw, base, graph, vhost_template)
                        parser_name = "ffuf_text"
                        if not payload.get("total_hits"):
                            raise
            else:
                payload = parse_ffuf_text(raw, base, graph, vhost_template)
                parser_name = "ffuf_text"
        elif tool_key == "gobuster":
            base = _target_url(target, command)
            if not base:
                raise ValueError("gobuster output needs the base URL (-u)")
            payload = parse_gobuster_text(stdout or "", base, graph)
            parser_name = "gobuster_text"
        elif tool_key == "curl":
            url = _target_url(target, command)
            if not url:
                raise ValueError("curl output needs the requested URL")
            payload = parse_curl_output(stdout or "", url, graph)
            parser_name = payload.get("parser", "curl")
        elif tool_key == "httpx":
            payload = parse_httpx_output(stdout or "", graph)
            parser_name = "httpx"
        elif tool_key == "whatweb":
            payload = parse_whatweb_output(stdout or "", graph)
            parser_name = "whatweb"
        elif tool_key == "nikto":
            base = _target_url(target, command) or (target or "")
            if not base:
                raise ValueError("nikto output needs the scanned target")
            payload = parse_nikto_output(stdout or "", base, graph)
            parser_name = "nikto"
        elif tool_key == "nuclei":
            payload = parse_nuclei_output(stdout or "", graph)
            parser_name = "nuclei"
        else:
            hinted_endpoints = [item for item in hint_ids if item.startswith("endpoint:")]
            generic = parse_generic_output(
                stdout or "", graph, target=target, hint_endpoints=hinted_endpoints
            )
            if generic["ports_added"] or generic["endpoints_added"]:
                payload = generic
                parser_name = "generic"
            else:
                parser_name = "fallback"
    except Exception as exc:  # noqa: BLE001 - parsers must never break a tool call
        error = f"{type(exc).__name__}: {exc}"
        parser_name = "fallback"
        payload = {}

    entities = sorted(set(_collect_entity_ids(payload)) | set(hint_ids))
    findings = [entity for entity in entities if entity.startswith("finding:")]

    if flags:
        parent = _best_parent(graph, _target_url(target, command) or target)
        flag_finding = graph.add_finding(
            parent_node_id=parent or "",
            title=f"Flag artefact captured: {flags[0]}",
            severity="CRITICAL",
            evidence=", ".join(flags)[:300],
            artifact_type="flag",
            confidence="high",
            source_command=(command or "")[:200] or None,
        )
        entities = sorted(set(entities) | {flag_finding})
        findings = sorted(set(findings) | {flag_finding})

    needs_excerpt = bool(error) or (not entities) or parser_name == "fallback"
    excerpt = None
    if needs_excerpt:
        excerpt = summarize_fallback(stdout, stderr, exit_code)

    alert = flags[0] if flags else (error if error else None)
    ok = (exit_code in (0, None)) and error is None

    return {
        "tool": tool_name,
        "parser": parser_name,
        "exit_code": exit_code,
        "ok": ok,
        "target": target,
        "entities": entities,
        "findings": findings,
        "flags": flags,
        "alert": alert,
        "excerpt": excerpt,
        "error": error,
        "payload": payload,
        "hint_nodes": len(hint_ids),
        "script_files": script_files,
    }
