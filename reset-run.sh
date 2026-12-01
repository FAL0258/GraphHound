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

# Legacy flag kept as a no-op so older runbooks keep working.
[[ "${1:-}" == "--graph" ]] || true

echo "[reset-run] project root: ${ROOT}"

# 1. Runtime graph state (gitignored; regenerated per run)
rm -f "${ROOT}/data/asset_graph.json"
rm -f "${ROOT}/data/asset_graph.json".*
rm -f "${ROOT}/data/failure_dossier.jsonl"
rm -f "${ROOT}/data/run_events.jsonl"
rm -rf "${ROOT}/data/logs"
mkdir -p "${ROOT}/data"
touch "${ROOT}/data/.gitkeep"
echo "[reset-run] cleared data/asset_graph.json, failure_dossier.jsonl, run_events.jsonl, data/logs"

# 2. Verify no stale state remains
if [[ -e "${ROOT}/data/asset_graph.json" ]]; then
  echo "[reset-run] ERROR: asset_graph.json still present" >&2
  exit 1
fi

echo "[reset-run] Hermes state is NOT touched (restore the VM snapshot to reset it)."
echo "[reset-run] done. Start the proxy with: source .venv/bin/activate && python -m agent.core.roe_proxy"
