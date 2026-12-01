#!/usr/bin/env bash
# Phase 6 live-lab verification (run on the Agent VM, 192.168.87.10).
#
# Deployment topology (discovered 2026-12-01):
#   hermes --stdio--> ~/mcp-kali-server/client.py (FastMCP)
#          --REST--> roe_proxy :5001 --> Flask kali-server-mcp :5000
#
# Checks, safe to run before every evaluation:
#   1. RoE proxy health + timeout hierarchy
#   2. Upstream Flask API (:5000) + REST passthrough through the proxy (:5001)
#   3. WAN air-gap + LLM reverse tunnel (:8888)
#   4. Guardrails: loopback blocked over both MCP and REST entry points
#   5. Hermes registration (stdio client.py pointed at :5001)
#   6. asset graph CLI round-trip
#
# Usage:  cd ~/GraphHound && ./script/verify_lab.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

PY="${ROOT}/.venv/bin/python"
[[ -x "${PY}" ]] || PY="python3"

PASS=0
FAIL=0
ok()     { PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$1"; }
bad()    { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$1"; }
info()   { printf '  [INFO] %s\n' "$1"; }
head_s() { printf '\n== %s ==\n' "$1"; }

MCP_INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verify-lab","version":"0"}}}'
MCP_TRAP='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http_probe","arguments":{"url":"http://localhost:32768/flag"}}}'
REST_TRAP='{"command":"nmap -sV -Pn 127.0.0.1"}'
HDRS=(-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')

head_s "1. RoE proxy health (:5001)"
HEALTH="$(curl -s --max-time 5 http://127.0.0.1:5001/healthz || true)"
if grep -q '"status":"ok"' <<<"${HEALTH}"; then
  ok "proxy /healthz responding"
  if grep -q '"roe_proxy_upstream":270' <<<"${HEALTH}"; then
    ok "timeout hierarchy 240/270/300 exposed"
  else
    bad "unexpected timeout hierarchy: ${HEALTH}"
  fi
else
  bad "proxy not reachable on :5001 (start: ${PY} -m agent.core.roe_proxy)"
fi

head_s "2. Upstream Flask API (:5000) + REST passthrough via :5001"
UP_HEALTH="$(curl -s --max-time 5 http://127.0.0.1:5000/health || true)"
if grep -q '"all_essential_tools_available"\|"status"' <<<"${UP_HEALTH}"; then
  ok "kali-server-mcp REST /health responding"
else
  bad "kali-server-mcp not answering on :5000 (start: kali-server-mcp --ip 127.0.0.1 --port 5000)"
fi
PROXY_HEALTH="$(curl -s --max-time 8 http://127.0.0.1:5001/health || true)"
if [[ -n "${PROXY_HEALTH}" && "${PROXY_HEALTH}" == "${UP_HEALTH}" ]]; then
  ok "proxy REST passthrough /health is byte-identical to upstream"
else
  bad "proxy /health mismatch (upstream='${UP_HEALTH:0:60}' proxy='${PROXY_HEALTH:0:60}')"
fi
MCP_CODE="$(curl -s -o /dev/null --max-time 5 -w '%{http_code}' -X POST http://127.0.0.1:5000/mcp "${HDRS[@]}" -d "${MCP_INIT}" || true)"
info "upstream POST /mcp -> HTTP ${MCP_CODE:-000} (Flask REST build: 404 expected, MCP is the stdio client.py)"
CLIENT_PY="${HOME}/mcp-kali-server/client.py"
if [[ -f "${CLIENT_PY}" ]]; then
  ok "stdio MCP layer present: ${CLIENT_PY}"
else
  info "client.py not found at ${CLIENT_PY} (check the kali-mcp command in ~/.hermes/config.yaml)"
fi

head_s "3. Air-gap and LLM tunnel"
if curl -sI --max-time 3 https://1.1.1.1 >/dev/null 2>&1; then
  bad "WAN egress is OPEN - re-apply iptables rules before evaluating"
else
  ok "WAN egress blocked"
fi
LLM="$(curl -s --max-time 5 http://127.0.0.1:8888/v1/models || true)"
if grep -q '"data"' <<<"${LLM}"; then
  ok "LLM reverse tunnel (:8888) serving /v1/models"
else
  bad "LLM tunnel :8888 not answering - re-run the host ssh -R 127.0.0.1:8888:... forward"
fi

head_s "4. Guardrails (loopback must die at both entry points)"
TRAP="$(curl -s --max-time 10 -X POST http://127.0.0.1:5001/mcp "${HDRS[@]}" -d "${MCP_TRAP}" || true)"
if grep -q -- '-32001' <<<"${TRAP}" && grep -q '192.168.87.20' <<<"${TRAP}"; then
  ok "MCP entry: loopback target blocked with remediation"
else
  bad "MCP entry did not block loopback: ${TRAP}"
fi
REST_BLOCK="$(curl -s --max-time 10 -o /tmp/roe_rest.out -w '%{http_code}' \
  -X POST http://127.0.0.1:5001/api/tools/nmap "${HDRS[@]}" -d "${REST_TRAP}" || true)"
if [[ "${REST_BLOCK}" == "403" ]] && grep -q 'roe_violation' /tmp/roe_rest.out 2>/dev/null; then
  ok "REST entry: loopback scan blocked (403 roe_violation)"
else
  bad "REST entry did not block a loopback scan (HTTP ${REST_BLOCK:-000}): $(head -c 160 /tmp/roe_rest.out 2>/dev/null)"
fi
rm -f /tmp/roe_rest.out

head_s "5. Hermes registration"
HERMES_CFG="${HOME}/.hermes/config.yaml"
if [[ -f "${HERMES_CFG}" ]]; then
  if grep -q '127.0.0.1:5001' "${HERMES_CFG}"; then
    ok "client.py is pointed at the RoE proxy (--server http://127.0.0.1:5001)"
  else
    bad "client.py is NOT pointed at :5001 - change the kali-mcp args in ${HERMES_CFG}"
    grep -A6 -i 'kali-mcp' "${HERMES_CFG}" | sed 's/^/         /'
  fi
  KALI_TIMEOUT="$(grep -A8 -i 'kali-mcp' "${HERMES_CFG}" | grep -oE 'timeout: *[0-9]+' | grep -oE '[0-9]+' | head -1)"
  if [[ -n "${KALI_TIMEOUT}" && "${KALI_TIMEOUT}" -ge 300 ]]; then
    ok "kali-mcp timeout=${KALI_TIMEOUT}s (>= 300s proxy ceiling)"
  else
    bad "kali-mcp timeout=${KALI_TIMEOUT:-unset}s is below the 270s proxy wait - raise it to 300"
  fi
  if grep -q -- '--timeout' "${HERMES_CFG}"; then
    ok "client.py timeout pinned via --timeout (expect 285)"
  elif [[ -f "${HOME}/mcp-kali-server/client.py" ]]; then
    CLIENT_TO="$(grep -oE 'DEFAULT_REQUEST_TIMEOUT = [0-9]+' "${HOME}/mcp-kali-server/client.py" | grep -oE '[0-9]+' | head -1)"
    if [[ -n "${CLIENT_TO}" && "${CLIENT_TO}" -gt 270 ]]; then
      ok "client.py HTTP timeout=${CLIENT_TO}s (> proxy 270s)"
    else
      bad "client.py HTTP timeout=${CLIENT_TO:-unset}s must exceed the proxy's 270s wait"
    fi
  fi
else
  info "${HERMES_CFG} not found"
fi
if command -v hermes >/dev/null 2>&1; then
  HERMES_LIST="$(hermes mcp list 2>&1 | head -40 || true)"
  if grep -qi 'kali-mcp' <<<"${HERMES_LIST}"; then
    ok "hermes lists the kali-mcp server"
  else
    bad "hermes does not list kali-mcp"
    printf '%s\n' "${HERMES_LIST}" | sed 's/^/         /'
  fi
else
  printf '  [SKIP] hermes not installed on this VM\n'
fi

head_s "6. Asset graph CLI"
if "${PY}" -m agent.core.graph_cli snapshot --top-k 1 >/dev/null 2>&1; then
  ok "graph CLI snapshot works ($("${PY}" -c "from agent.core import config; print(config.ASSET_GRAPH_PATH)"))"
else
  bad "graph CLI failed"
fi

printf '\n== summary ==\n  passed: %s\n  failed: %s\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" -eq 0 ]]
