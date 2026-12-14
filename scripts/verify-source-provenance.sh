#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

SOURCE_REPO_URL=""
SOURCE_COMMIT=""
PLUGIN_TREE=""
PLUGIN_PREFIX="src/plugins/pppoeclient"
LOCAL_SOURCE_REPO=""

usage() {
  cat <<'EOF'
Usage:
  scripts/verify-source-provenance.sh --source-repo-url <url> --source-commit <sha40> --expected-tree <sha40> [--plugin-prefix <path>]
  scripts/verify-source-provenance.sh --local-source-repo <dir> --source-commit <sha40> --expected-tree <sha40> [--plugin-prefix <path>]

Verifies source provenance closure for formal releases (P0-B):
  - Confirms upstream source VPP commit S is a valid 40-char commit object
  - Confirms S:<plugin-prefix> is a git tree object whose SHA equals M^{tree} (T)
EOF
}

require_arg() {
  if [[ $# -lt 2 || -z "${2:-}" ]]; then
    echo "Option $1 requires a non-empty value" >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source-repo-url) require_arg "$@"; SOURCE_REPO_URL="$2"; shift 2 ;;
    --local-source-repo) require_arg "$@"; LOCAL_SOURCE_REPO="$2"; shift 2 ;;
    --source-commit) require_arg "$@"; SOURCE_COMMIT="$2"; shift 2 ;;
    --expected-tree) require_arg "$@"; PLUGIN_TREE="$2"; shift 2 ;;
    --plugin-prefix) require_arg "$@"; PLUGIN_PREFIX="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "${SOURCE_COMMIT}" || -z "${PLUGIN_TREE}" ]]; then
  echo "ERROR: --source-commit (S) and --expected-tree (T) are required" >&2
  exit 1
fi

if [[ -n "${SOURCE_REPO_URL}" && -n "${LOCAL_SOURCE_REPO}" ]]; then
  echo "ERROR: Specify either --source-repo-url or --local-source-repo, not both" >&2
  exit 1
fi

if [[ -z "${SOURCE_REPO_URL}" && -z "${LOCAL_SOURCE_REPO}" ]]; then
  echo "ERROR: One of --source-repo-url or --local-source-repo is required" >&2
  exit 1
fi

SOURCE_COMMIT="$(echo "${SOURCE_COMMIT}" | tr '[:upper:]' '[:lower:]')"
PLUGIN_TREE="$(echo "${PLUGIN_TREE}" | tr '[:upper:]' '[:lower:]')"

if [[ ! "${SOURCE_COMMIT}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "ERROR: source-commit (S) must be a 40-char hex SHA, got '${SOURCE_COMMIT}'" >&2
  exit 1
fi

if [[ ! "${PLUGIN_TREE}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "ERROR: expected-tree (T) must be a 40-char hex SHA, got '${PLUGIN_TREE}'" >&2
  exit 1
fi

command -v git >/dev/null 2>&1 || { echo "ERROR: git is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 1; }

verify_in_repo() {
  local repo="$1"
  local actual_commit
  actual_commit="$(git -C "${repo}" rev-parse --verify "${SOURCE_COMMIT}^{commit}" 2>/dev/null || true)"
  if [[ "${actual_commit}" != "${SOURCE_COMMIT}" ]]; then
    echo "ERROR: Upstream source commit S=${SOURCE_COMMIT} could not be verified in repository" >&2
    exit 1
  fi

  local obj_type
  obj_type="$(git -C "${repo}" cat-file -t "${SOURCE_COMMIT}:${PLUGIN_PREFIX}" 2>/dev/null || true)"
  if [[ "${obj_type}" != "tree" ]]; then
    echo "ERROR: Subtree '${PLUGIN_PREFIX}' not found in S=${SOURCE_COMMIT}" >&2
    exit 1
  fi

  local actual_tree
  actual_tree="$(git -C "${repo}" rev-parse --verify "${SOURCE_COMMIT}:${PLUGIN_PREFIX}")"
  if [[ "${actual_tree}" != "${PLUGIN_TREE}" ]]; then
    echo "ERROR: Provenance tree mismatch: S:${PLUGIN_PREFIX} (${actual_tree}) != M^{tree} (${PLUGIN_TREE})" >&2
    exit 1
  fi

  echo "Provenance closure OK: S=${SOURCE_COMMIT}:${PLUGIN_PREFIX} == M^{tree}=${PLUGIN_TREE}"
}

if [[ -n "${LOCAL_SOURCE_REPO}" ]]; then
  verify_in_repo "${LOCAL_SOURCE_REPO}"
  exit 0
fi

TMP_BASE="${RUNNER_TEMP:-${TMPDIR:-${HOME}/.cache/dsh-tmp}}"
mkdir -p "${TMP_BASE}"
PROBE_DIR="$(mktemp -d "${TMP_BASE}/prov-verify.XXXXXX")"
cleanup() {
  if [[ -n "${PROBE_DIR}" && -d "${PROBE_DIR}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${PROBE_DIR}"
  fi
}
trap cleanup EXIT

git init -q "${PROBE_DIR}"
git -C "${PROBE_DIR}" remote add origin "${SOURCE_REPO_URL}"
if ! git -C "${PROBE_DIR}" fetch -q --depth=1 --filter=blob:none origin "${SOURCE_COMMIT}" 2>/dev/null; then
  git -C "${PROBE_DIR}" fetch -q --depth=1 origin "${SOURCE_COMMIT}"
fi

verify_in_repo "${PROBE_DIR}"
