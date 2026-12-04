#!/usr/bin/env bash
# Reset one evaluation run: wipe GraphHound's generated runtime state.
#
# Usage:
#   ./reset-run.sh            # wipe data/asset_graph.json, dossier and logs
#
# Scope: this touches ONLY ~/GraphHound/data (gitignored runtime artefacts).
# Hermes itself is reset by restoring the VM snapshot and re-deploying the
# skill/config files, so no Hermes state is modified here.
#
# The graph wipe is still required after a snapshot restore: the duplicate
# action ledger lives in asset_graph.json, and HunXiang can hand the same
# 172.16.x.y back to a new challenge instance.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --keep-history: archive the current graph (the log) before wiping it.
KEEP_HISTORY=0
for arg in "$@"; do
  case "${arg}" in
    --keep-history) KEEP_HISTORY=1 ;;
    --graph) ;;  # legacy no-op
  esac
done

echo "[reset-run] project root: ${ROOT}"

# 1. Runtime graph state (gitignored; regenerated per run)
if [[ "${KEEP_HISTORY}" -eq 1 && -f "${ROOT}/data/asset_graph.json" ]]; then
  ARCHIVE="${ROOT}/runs/$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "${ARCHIVE}"
  cp "${ROOT}/data/asset_graph.json" "${ARCHIVE}/asset_graph.json"
  [[ -f "${ROOT}/data/current_graph.json" ]] && cp "${ROOT}/data/current_graph.json" "${ARCHIVE}/current_graph.json"
  [[ -f "${ROOT}/data/run_events.jsonl" ]] && cp "${ROOT}/data/run_events.jsonl" "${ARCHIVE}/run_events.jsonl"
  echo "[reset-run] archived run state -> ${ARCHIVE}"
fi
rm -f "${ROOT}/data/asset_graph.json"
rm -f "${ROOT}/data/asset_graph.json".*
rm -f "${ROOT}/data/current_graph.json"
rm -f "${ROOT}/data/current_graph.json".*
rm -f "${ROOT}/data/failure_dossier.jsonl"
rm -f "${ROOT}/data/run_events.jsonl"
rm -rf "${ROOT}/data/logs"
mkdir -p "${ROOT}/data"
touch "${ROOT}/data/.gitkeep"
echo "[reset-run] cleared data/asset_graph.json (log), data/current_graph.json (state), dossiers, events, logs"

# 2. Verify no stale state remains
if [[ -e "${ROOT}/data/asset_graph.json" ]]; then
  echo "[reset-run] ERROR: asset_graph.json still present" >&2
  exit 1
fi

echo "[reset-run] Hermes state is NOT touched (restore the VM snapshot to reset it)."
echo "[reset-run] done. Start the proxy with: source .venv/bin/activate && python -m agent.core.roe_proxy"
