#!/usr/bin/env bash
# Is this challenge instance reachable, and in which form?
#
#   ./script/reach_target.sh [host] [port] [path]
#   ./script/reach_target.sh 192.168.87.20 32768 /
#
# Run on the Agent VM. Read-only. Tells you whether to use the published-port
# form (192.168.87.20:<port>) or the routed container form (172.16.x.y:<cport>).
set -uo pipefail
HOST="${1:-192.168.87.20}"
PORT="${2:?usage: reach_target.sh <host> <port> [path]}"
REQ="${3:-/}"
BASE="http://${HOST}:${PORT}"

echo "== target ${BASE}${REQ}"
CODE="$(curl -s -o /tmp/reach.out -w '%{http_code}' --max-time 5 "${BASE}${REQ}" || true)"
echo "   HTTP ${CODE:-000}"
[[ -s /tmp/reach.out ]] && head -c 200 /tmp/reach.out | tr -d '\r' | sed 's/^/   /'
echo

echo "== routed container path (172.16.0.0/12)"
ROUTE="$(ip route get 172.16.0.5 2>&1 | head -2)"
echo "${ROUTE}" | sed 's/^/   /'
if grep -q 'unreachable\|Network is unreachable' <<<"${ROUTE}"; then
  echo "   -> no route to the docker bridges: published ports are your only path."
  echo "      To enable it:  sudo ip route add 172.16.0.0/12 via 192.168.87.20"
elif grep -q 'via 192.168.87.20' <<<"${ROUTE}"; then
  echo "   -> container IPs are routable via the Target VM; try:"
  echo "      curl -sI --max-time 5 http://<container_ip>:<container_port>/"
else
  echo "   -> WARNING: a route exists but NOT via 192.168.87.20 (see the 'via' above)."
  echo "      Container IPs will disappear into the default gateway. Use published ports,"
  echo "      or add the explicit route: sudo ip route add 172.16.0.0/12 via 192.168.87.20"
fi
echo

echo "== local listeners on :${PORT} (meaningful when run on the Target VM)"
if command -v ss >/dev/null 2>&1; then
  ss -ltn 2>/dev/null | awk -v p=":${PORT}" 'NR == 1 || $4 ~ p' | sed 's/^/   /'
  echo "   (0.0.0.0:${PORT} = agent-reachable, 127.0.0.1:${PORT} = target-VM-only)"
else
  echo "   ss not available"
fi
echo

case "${CODE:-000}" in
  2*|3*|401|403) echo "RESULT: reachable at ${BASE}${REQ}" ;;
  000)           echo "RESULT: not reachable at ${BASE} - challenge stopped, wrong port, or bound to 127.0.0.1 on the Target VM" ;;
  404)           echo "RESULT: service is up at ${BASE} (404 on ${REQ} is fine; probe a real path)" ;;
  5*)            echo "RESULT: service is up but erroring (HTTP ${CODE}) - check the container" ;;
  *)             echo "RESULT: HTTP ${CODE} - investigate" ;;
esac
