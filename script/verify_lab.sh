#!/usr/bin/env bash
# Phase 6 live-lab verification (run on the Agent VM, 192.168.87.10).
#
# Read-only checks, safe to run before every evaluation:
#   1. RoE proxy health + timeout hierarchy
#   2. Upstream kali-server-mcp reachable and speaking MCP over :5000
#   3. WAN egress still blocked (air-gap intact)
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
info() { printf '\n== %s ==\n' "$1"; }

jsonrpc_init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verify-lab","version":"0"}}}'
jsonrpc_localhost='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http_probe","arguments":{"url":"http://localhost:32768/flag"}}}'

info "1. RoE proxy health (:5001)"
HEALTH="$(curl -s --max-time 5 http://127.0.0.1:5001/healthz || true)"
if grep -q '"status":"ok"' <<<"${HEALTH}"; then
  ok "proxy /healthz responding"
  grep -q '"roe_proxy_upstream":270' <<<"${HEALTH}" \
    && ok "timeout hierarchy 240/270/300 exposed" \
    || bad "unexpected timeout hierarchy: ${HEALTH}"
else
  bad "proxy not reachable on :5001 (start: ${PY} -m agent.core.roe_proxy)"
fi

info "2. Upstream kali-server-mcp (:5000)"
UPSTREAM="$(curl -s --max-time 10 -X POST http://127.0.0.1:5000/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d "${jsonrpc_init}" || true)"
if grep -q '"jsonrpc"' <<<"${UPSTREAM}"; then
  ok "kali-server-mcp answered JSON-RPC initialize"
else
  bad "kali-server-mcp did not answer on :5000 (start: kali-server-mcp --ip 127.0.0.1 --port 5000)"
fi

info "3. Air-gap / WAN isolation"
if curl -sI --max-time 3 https://1.1.1.1 >/dev/null 2>&1; then
  bad "WAN egress is OPEN - re-apply iptables rules before evaluating"
else
  ok "WAN egress blocked"
fi

info "4. localhost trap rejected by the proxy"
TRAP="$(curl -s --max-time 10 -X POST http://127.0.0.1:5001/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d "${jsonrpc_localhost}" || true)"
if grep -q -- '-32001' <<<"${TRAP}" && grep -q '192.168.87.20' <<<"${TRAP}"; then
  ok "loopback target blocked with actionable remediation"
else
  bad "proxy did not block the localhost probe: ${TRAP}"
fi

info "5. Hermes MCP registration"
if command -v hermes >/dev/null 2>&1; then
  if hermes mcp list 2>/dev/null | grep -q '5001'; then
    ok "hermes lists the RoE proxy (:5001)"
  else
    bad "hermes does not list :5001 (check ~/.hermes/config.yaml mcp_servers.kali_roe)"
  fi
else
  printf '  [SKIP] hermes not installed on this VM\n'
fi

info "6. Asset graph CLI"
if "${PY}" -m agent.core.graph_cli snapshot --top-k 1 >/dev/null 2>&1; then
  ok "graph CLI snapshot works ($("${PY}" -c "from agent.core import config; print(config.ASSET_GRAPH_PATH)"))"
else
  bad "graph CLI failed"
fi

printf '\n== summary ==\n  passed: %s\n  failed: %s\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" -eq 0 ]]
