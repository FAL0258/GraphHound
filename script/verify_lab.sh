#!/usr/bin/env bash
# Phase 6 live-lab verification (run on the Agent VM, 192.168.87.10).
#
# Read-only checks, safe to run before every evaluation:
#   1. RoE proxy health + timeout hierarchy
#   2. Upstream kali-server-mcp reachability AND wire transport detection
#   3. WAN air-gap + LLM reverse tunnel (:8888)
#   4. localhost / loopback targets rejected by the proxy (:5001)
#   5. hermes sees the proxy as an MCP server (when hermes is installed)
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
ok()   { PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$1"; }
info() { printf '  [INFO] %s\n' "$1"; }
head_s() { printf '\n== %s ==\n' "$1"; }

MCP_INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verify-lab","version":"0"}}}'
MCP_TRAP='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http_probe","arguments":{"url":"http://localhost:32768/flag"}}}'
MCP_HEADERS=(-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')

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

head_s "2. Upstream kali-server-mcp (:5000) + transport"
UP_BODY="$(mktemp)"
UP_CODE="$(curl -s --max-time 8 -o "${UP_BODY}" -w '%{http_code}' \
  -X POST http://127.0.0.1:5000/mcp "${MCP_HEADERS[@]}" -d "${MCP_INIT}" || true)"
[[ -z "${UP_CODE}" || "${UP_CODE}" == "000" ]] && UP_CODE="000"
info "POST /mcp -> HTTP ${UP_CODE}"

if [[ "${UP_CODE}" =~ ^2 ]] && grep -q '"jsonrpc"' "${UP_BODY}"; then
  ok "upstream speaks Streamable HTTP on /mcp"
  TRANSPORT="streamable"
else
  # Probe the legacy MCP SSE transport (endpoint announcement + message channel).
  SSE_HEAD="$(timeout 3 curl -sN http://127.0.0.1:5000/sse 2>/dev/null | head -c 400 || true)"
  MSG_CODE="$(curl -s -o /dev/null --max-time 5 -w '%{http_code}' \
    -X POST http://127.0.0.1:5000/messages "${MCP_HEADERS[@]}" -d "${MCP_INIT}" || true)"
  OPENAPI_CODE="$(curl -s -o /dev/null --max-time 5 -w '%{http_code}' http://127.0.0.1:5000/openapi.json || true)"
  [[ -z "${MSG_CODE}" ]] && MSG_CODE="000"
  [[ -z "${OPENAPI_CODE}" ]] && OPENAPI_CODE="000"
  info "POST /messages -> HTTP ${MSG_CODE} | GET /openapi.json -> HTTP ${OPENAPI_CODE}"
  if grep -qE 'event: *endpoint|/messages' <<<"${SSE_HEAD}"; then
    TRANSPORT="sse"
    info "GET /sse announced: $(tr '\n' ' ' <<<"${SSE_HEAD}" | cut -c1-160)"
    bad "upstream is a legacy MCP-SSE server (Flask), but roe_proxy speaks Streamable HTTP on /mcp -> transport mismatch"
  elif [[ "${UP_CODE}" == "000" ]]; then
    TRANSPORT="down"
    bad "nothing listening on :5000 (start: kali-server-mcp --ip 127.0.0.1 --port 5000)"
  else
    TRANSPORT="unknown"
    bad "upstream answered HTTP ${UP_CODE} on /mcp and did not announce SSE on /sse - no standard MCP route"
    [[ -s "${UP_BODY}" ]] && info "body: $(tr -d '\n' < "${UP_BODY}" | cut -c1-160)"
    info "discovering real routes (python script/probe_upstream.py --brief):"
    "${PY}" "${ROOT}/script/probe_upstream.py" --brief 2>/dev/null | sed 's/^/         /' | head -12
    info "if that lists nothing, run on the server host: grep -nE '@app\\.(route|get|post)|add_url_rule' ~/mcp-kali-server/*.py"
  fi
fi
rm -f "${UP_BODY}"
info "transport=${TRANSPORT}"
[[ "${TRANSPORT}" == "streamable" ]] && ok "kali-server-mcp reachable over the expected transport"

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

head_s "4. localhost trap rejected by the proxy"
TRAP="$(curl -s --max-time 10 -X POST http://127.0.0.1:5001/mcp "${MCP_HEADERS[@]}" -d "${MCP_TRAP}" || true)"
if grep -q -- '-32001' <<<"${TRAP}" && grep -q '192.168.87.20' <<<"${TRAP}"; then
  ok "loopback target blocked with actionable remediation"
else
  bad "proxy did not block the localhost probe: ${TRAP}"
fi

head_s "5. Hermes MCP registration"
HERMES_CFG="${HOME}/.hermes/config.yaml"
if [[ -f "${HERMES_CFG}" ]]; then
  info "config.yaml mcp_servers: $(grep -A6 -i 'mcp_servers' "${HERMES_CFG}" | tr '\n' ' ' | tr -s ' ' | cut -c1-260)"
else
  info "${HERMES_CFG} not found"
fi
if command -v hermes >/dev/null 2>&1; then
  HERMES_LIST="$(hermes mcp list 2>&1 | head -40 || true)"
  if grep -qiE 'kali|5001' <<<"${HERMES_LIST}"; then
    ok "hermes lists the RoE proxy"
    info "$(tr '\n' '|' <<<"${HERMES_LIST}" | tr -s ' ' | cut -c1-260)"
  else
    bad "hermes does not list the proxy (expected a kali_roe entry -> http://127.0.0.1:5001/mcp)"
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

printf '\n== summary ==\n  passed: %s\n  failed: %s\n  transport: %s\n' "${PASS}" "${FAIL}" "${TRANSPORT:-unknown}"
[[ "${FAIL}" -eq 0 ]]
