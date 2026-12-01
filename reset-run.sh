#!/usr/bin/env bash
# Reset one evaluation run: wipe graph state, dossiers and Hermes session data.
#
# Usage:
#   ./reset-run.sh            # wipe GraphHound runtime state + Hermes state
#   ./reset-run.sh --graph    # wipe only ~/GraphHound/data runtime state
#
# Safe by design: it only deletes generated artefacts (asset_graph.json,
# failure_dossier.jsonl, logs) and delegates Hermes cleanup to ~/reset-hermes.sh,
# which preserves ~/.hermes/.env and ~/.hermes/config.yaml.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GRAPH_ONLY=0
[[ "${1:-}" == "--graph" ]] && GRAPH_ONLY=1

echo "[reset-run] project root: ${ROOT}"

# 1. Runtime graph state (gitignored; regenerated per run)
rm -f "${ROOT}/data/asset_graph.json"
rm -f "${ROOT}/data/asset_graph.json".*
rm -f "${ROOT}/data/failure_dossier.jsonl"
rm -rf "${ROOT}/data/logs"
mkdir -p "${ROOT}/data"
touch "${ROOT}/data/.gitkeep"
echo "[reset-run] cleared data/asset_graph.json, failure_dossier.jsonl, data/logs"

# 2. Hermes agent session state (kept separate so it can be skipped)
if [[ "${GRAPH_ONLY}" -eq 0 ]]; then
  if [[ -x "${HOME}/reset-hermes.sh" ]]; then
    echo "[reset-run] delegating to ~/reset-hermes.sh"
    "${HOME}/reset-hermes.sh"
  else
    echo "[reset-run] WARNING: ~/reset-hermes.sh not found (skipped Hermes wipe)"
  fi
fi

# 3. Verify no stale state remains
if [[ -e "${ROOT}/data/asset_graph.json" ]]; then
  echo "[reset-run] ERROR: asset_graph.json still present" >&2
  exit 1
fi

echo "[reset-run] done. Start the proxy with: source .venv/bin/activate && python -m agent.core.roe_proxy"
