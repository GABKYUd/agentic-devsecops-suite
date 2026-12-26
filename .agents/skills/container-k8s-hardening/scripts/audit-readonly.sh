#!/usr/bin/env bash
# Read-Only A0 Observe Audit Script for Layers L1-L7 + AI (POSIX)
# Usage: ./audit-readonly.sh [repo_path] [namespace] [layer]
set -euo pipefail

REPO_PATH="${1:-.}"
NAMESPACE="${2:-}"
LAYER="${3:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NODE_AUDITOR="${SCRIPT_DIR}/audit-l1-l7.mjs"

echo "=== A0 READ-ONLY DEVSECOPS L1-L7 + AI AUDIT ($(date -u +%Y-%m-%dT%H:%M:%SZ)) ==="

if [[ -e "${REPO_PATH}" && -f "${NODE_AUDITOR}" ]] && command -v node >/dev/null 2>&1; then
  NODE_ARGS=("${NODE_AUDITOR}" "${REPO_PATH}")
  if [[ -n "${LAYER}" ]]; then
    NODE_ARGS+=("--layer" "${LAYER}")
  fi
  node "${NODE_ARGS[@]}"
elif [[ -d "${REPO_PATH}/.github/workflows" ]]; then
  echo "[Fallback] Unpinned GitHub Actions check:"
  grep -rlE 'uses:\s*[^@]+@(v[0-9]|main|master)' "${REPO_PATH}/.github/workflows/" || echo "  OK: none found"
fi

# Live cluster access belongs to a separately authorized host process.
echo '[Live Cluster A0 Check] Skipped: external operator-controlled assurance required.'
