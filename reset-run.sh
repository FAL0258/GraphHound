#!/usr/bin/env bash
# Reset one evaluation run: optionally archive the run state, then wipe it.
#
# Usage:
#   ./reset-run.sh                 # ask whether to archive (interactive terminal)
#   ./reset-run.sh --keep-history  # archive without asking
#   ./reset-run.sh --no-archive    # wipe without asking
#   ./reset-run.sh --yes           # accept the default answer (archive when state exists)
#   ./reset-run.sh --help
#
# What is archived (when enabled) into runs/<UTC-DATE-TIME>/:
#   asset_graph.json     the log (v3: one subgraph per engagement)
#   current_graph.json   the active state
#   run_events.jsonl     per-call telemetry
#   failure_dossier.jsonl (if present)
#   report.txt           run_report.py summary, when the venv is available
#   manifest.txt         timestamps, storage mode, file sizes
#
# Scope: this touches ONLY <project>/data. Hermes itself is reset by restoring the VM
# snapshot and re-deploying the skill/config files, so no Hermes state is modified here.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA="${ROOT}/data"

ARCHIVE_MODE="ask"   # ask | yes | no
ASSUME_YES=0

usage() {
  sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
  case "${arg}" in
    --keep-history|-k) ARCHIVE_MODE="yes" ;;
    --no-archive|-n)   ARCHIVE_MODE="no" ;;
    --yes|-y)          ASSUME_YES=1 ;;
    --graph)           : ;;  # legacy no-op
    --help|-h)         usage; exit 0 ;;
    *)
      echo "[reset-run] unknown argument: ${arg}" >&2
      echo "[reset-run] try --help" >&2
      exit 2
      ;;
  esac
done

echo "[reset-run] project root: ${ROOT}"

# ---------------------------------------------------------------------------
# 1. Decide whether to archive
# ---------------------------------------------------------------------------
has_state() {
  [[ -s "${DATA}/asset_graph.json" || -s "${DATA}/current_graph.json" || -s "${DATA}/run_events.jsonl" ]]
}

archive="no"
if has_state; then
  case "${ARCHIVE_MODE}" in
    yes) archive="yes" ;;
    no)  archive="no" ;;
    ask)
      if [[ -t 0 ]]; then
        printf '[reset-run] archive the current run state before wiping? [y/N] '
        read -r answer || answer=""
        case "${answer}" in
          [yY]|[yY][eE][sS]) archive="yes" ;;
          *) archive="no" ;;
        esac
      elif [[ "${ASSUME_YES}" -eq 1 ]]; then
        archive="yes"
      else
        echo "[reset-run] non-interactive shell: not archiving (use --keep-history to archive)"
        archive="no"
      fi
      ;;
  esac
else
  echo "[reset-run] no run state found; nothing to archive"
fi

# ---------------------------------------------------------------------------
# 2. Archive (copy, never move — the wipe below stays the single source of deletion)
# ---------------------------------------------------------------------------
if [[ "${archive}" == "yes" ]]; then
  STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
  ARCHIVE="${ROOT}/runs/${STAMP}"
  suffix=1
  while [[ -e "${ARCHIVE}" ]]; do
    suffix=$((suffix + 1))
    ARCHIVE="${ROOT}/runs/${STAMP}-${suffix}"
  done
  mkdir -p "${ARCHIVE}"

  copied=()
  for file in asset_graph.json current_graph.json run_events.jsonl failure_dossier.jsonl; do
    if [[ -s "${DATA}/${file}" ]]; then
      cp "${DATA}/${file}" "${ARCHIVE}/${file}"
      copied+=("${file}")
    fi
  done

  # Human-readable summary, produced before the wipe.
  PY="${ROOT}/.venv/bin/python"
  if [[ -x "${PY}" && -f "${ROOT}/script/run_report.py" ]]; then
    if "${PY}" "${ROOT}/script/run_report.py" --tail 30 >"${ARCHIVE}/report.txt" 2>&1; then
      copied+=("report.txt")
    else
      echo "[reset-run] warning: run_report failed; see ${ARCHIVE}/report.txt"
    fi
  fi

  {
    echo "archived_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "host: $(hostname 2>/dev/null || echo unknown)"
    echo "project_root: ${ROOT}"
    if [[ -f "${DATA}/asset_graph.json" ]]; then
      if grep -q '"engagements"' "${DATA}/asset_graph.json" 2>/dev/null; then
        echo "storage: challenge (v3, per-engagement)"
      else
        echo "storage: engagement (single graph)"
      fi
    fi
    echo "files: ${copied[*]:-none}"
    for file in "${copied[@]}"; do
      [[ -f "${ARCHIVE}/${file}" ]] && echo "  ${file} $(wc -c <"${ARCHIVE}/${file}") bytes"
    done
  } >"${ARCHIVE}/manifest.txt"

  echo "[reset-run] archived ${copied[*]:-no data files} -> ${ARCHIVE}"
else
  echo "[reset-run] archive skipped"
fi

# ---------------------------------------------------------------------------
# 3. Wipe
# ---------------------------------------------------------------------------
rm -f "${DATA}/asset_graph.json" "${DATA}/asset_graph.json".*
rm -f "${DATA}/current_graph.json" "${DATA}/current_graph.json".*
rm -f "${DATA}/failure_dossier.jsonl"
rm -f "${DATA}/run_events.jsonl"
rm -rf "${DATA}/logs"
mkdir -p "${DATA}"
touch "${DATA}/.gitkeep"
echo "[reset-run] cleared data/asset_graph.json (log), data/current_graph.json (state), dossiers, events, logs"

# ---------------------------------------------------------------------------
# 4. Verify
# ---------------------------------------------------------------------------
if [[ -e "${DATA}/asset_graph.json" || -e "${DATA}/current_graph.json" ]]; then
  echo "[reset-run] ERROR: graph files still present after reset" >&2
  exit 1
fi

echo "[reset-run] Hermes state is NOT touched (restore the VM snapshot to reset it)."
echo "[reset-run] done. Start the proxy with: source .venv/bin/activate && python -m agent.core.roe_proxy"
