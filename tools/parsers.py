from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from agent.core.graph import AssetGraph, ScanStatus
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


def parse_ffuf_json(raw_json: str, base_webapp_url: str, graph: AssetGraph) -> Dict[str, Any]:
    """Parse ffuf JSON output (-of json) into Endpoint or VHost WebApp nodes."""
    data = json.loads(raw_json)
    results = data.get("results", [])
    endpoints_added: List[str] = []
    vhosts_added: List[str] = []

    parsed_base = urlparse(base_webapp_url)
    host_ip = parsed_base.hostname or "127.0.0.1"
    port = parsed_base.port or (443 if parsed_base.scheme == "https" else 80)
    scheme = parsed_base.scheme or "http"

    for entry in results:
        status = int(entry.get("status", 0))
        length = int(entry.get("length", 0))
        content_type = entry.get("content-type") or entry.get("content_type")
        url = entry.get("url", "")
        fuzz_inputs = entry.get("input", {})
        host_fuzz = fuzz_inputs.get("HOST") or fuzz_inputs.get("VHOST")

        # Virtual Host fuzzing mode (Host: FUZZ.internal)
        if host_fuzz and INTERNAL_FQDN_REGEX.fullmatch(str(host_fuzz)):
            vh_node = graph.add_webapp(
                ip=host_ip,
                port=port,
                scheme=scheme,
                vhost=str(host_fuzz),
            )
            vhosts_added.append(vh_node)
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

    return {
        "parser": "ffuf_json",
        "endpoints_added": endpoints_added,
        "vhosts_added": vhosts_added,
        "total_hits": len(results),
    }


_GOBUSTER_LINE_RE = re.compile(
    r"^(?P<path>/\S*)\s+\(Status:\s*(?P<status>\d+)\)(?:\s+\[Size:\s*(?P<size>\d+)\])?",
    re.MULTILINE,
)


def parse_gobuster_text(raw_text: str, base_webapp_url: str, graph: AssetGraph) -> Dict[str, Any]:
    """Parse standard gobuster dir stdout into Endpoint nodes."""
    endpoints_added: List[str] = []
    for match in _GOBUSTER_LINE_RE.finditer(raw_text):
        path = match.group("path")
        status = int(match.group("status"))
        size_str = match.group("size")
        size = int(size_str) if size_str else None
        ep_node = graph.add_endpoint(
            webapp_url=base_webapp_url,
            path=path,
            status_code=status,
            content_length=size,
            source_tool="gobuster",
        )
        endpoints_added.append(ep_node)

    return {
        "parser": "gobuster_text",
        "endpoints_added": endpoints_added,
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
    port = parsed.port or (443 if scheme == "https" else 80)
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
    findings_added: List[str] = []
    if status_code in (200, 206):
        for title_sig, severity, artifact_type, pattern in SECRET_AND_ARTIFACT_SIGNATURES:
            sig_m = pattern.search(body)
            if sig_m:
                f_id = graph.add_finding(
                    parent_node_id=ep_node,
                    title=f"{title_sig} at {path}",
                    severity=severity,
                    evidence=sig_m.group(0)[:300],
                    artifact_type=artifact_type,
                )
                findings_added.append(f_id)

    return {
        "parser": "http_response",
        "endpoint_scanned": ep_node,
        "vhosts_discovered": discovered_vhosts,
        "findings_added": findings_added,
        "title": title,
        "server": server_hdr,
    }
