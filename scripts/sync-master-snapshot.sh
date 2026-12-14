#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

UPSTREAM_URL=""
UPSTREAM_REF=""
MIRROR_URL=""
MIRROR_BRANCH="master"
PLUGIN_PREFIX="src/plugins/pppoeclient"
DRY_RUN=0
SKIP_LICENSE_GATE=0
OUTPUT_FILE=""

usage() {
  cat <<'EOF'
Usage: scripts/sync-master-snapshot.sh [options]

Synchronizes a plugin subtree from an upstream VPP repository into the mirror
master branch safely:
  1. Resolves the exact 40-char upstream commit SHA (S) and subtree root tree
     ID (T = git rev-parse <S>:<prefix>).
  2. Compares T against the current mirror master root tree ID (origin/master^{tree}).
     If identical, exits cleanly without rewriting history or pushing.
  3. When T differs, validates the exported plugin tree with
     scripts/check-plugin-license.sh (unless --skip-license-gate is given),
     verifies bit-for-bit tree hash equality, creates a fast-forward snapshot
     commit via `git commit-tree` with current master as parent (recording S,
     URL, ref, and T in the commit body), and performs a non-force fast-forward
     push (never --force / --force-with-lease).

Options:
  --upstream-url <url-or-path>   Upstream VPP repository URL or local path
  --upstream-ref <ref>           Upstream branch, tag, or commit SHA
  --mirror-url <url-or-path>     Mirror repository URL or local path
  --mirror-branch <name>         Target mirror branch (default: master)
  --plugin-prefix <path>         Subtree prefix inside upstream repo (default: src/plugins/pppoeclient)
  --dry-run                      Compute and verify new commit locally without pushing
  --skip-license-gate            Skip pure Apache-2.0 gate (diagnostic use only)
  --github-output <path>         Optional key=value output file (e.g. $GITHUB_OUTPUT)
  -h, --help                     Show this help text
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
    --upstream-url) require_arg "$@"; UPSTREAM_URL="$2"; shift 2 ;;
    --upstream-ref) require_arg "$@"; UPSTREAM_REF="$2"; shift 2 ;;
    --mirror-url) require_arg "$@"; MIRROR_URL="$2"; shift 2 ;;
    --mirror-branch) require_arg "$@"; MIRROR_BRANCH="$2"; shift 2 ;;
    --plugin-prefix) require_arg "$@"; PLUGIN_PREFIX="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-license-gate) SKIP_LICENSE_GATE=1; shift ;;
    --github-output) require_arg "$@"; OUTPUT_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "${UPSTREAM_URL}" || -z "${UPSTREAM_REF}" || -z "${MIRROR_URL}" ]]; then
  echo "ERROR: --upstream-url, --upstream-ref, and --mirror-url are required" >&2
  usage >&2
  exit 1
fi

for cmd in git tar python3; do
  command -v "${cmd}" >/dev/null 2>&1 || {
    echo "ERROR: Required command not found: ${cmd}" >&2
    exit 1
  }
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

write_output() {
  local key="$1"
  local val="$2"
  if [[ ! "${key}" =~ ^[A-Za-z0-9_]+$ ]]; then
    echo "ERROR: Invalid output key '${key}'" >&2
    exit 1
  fi
  if [[ "${val}" == *$'\n'* || "${val}" == *$'\r'* ]]; then
    echo "ERROR: Multiline value not allowed for output key '${key}'" >&2
    exit 1
  fi
  echo "${key}=${val}"
  if [[ -n "${OUTPUT_FILE}" ]]; then
    echo "${key}=${val}" >> "${OUTPUT_FILE}"
  fi
}

TMP_BASE="${TMPDIR:-${HOME}/.cache/dsh-tmp}"
mkdir -p "${TMP_BASE}"
WORK_ROOT="$(mktemp -d "${TMP_BASE}/mirror-sync.XXXXXX")"
cleanup() {
  if [[ -n "${WORK_ROOT}" && -d "${WORK_ROOT}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${WORK_ROOT}"
  fi
}
trap cleanup EXIT

UPSTREAM_REPO="${WORK_ROOT}/upstream"
MIRROR_REPO="${WORK_ROOT}/mirror"
EXPORT_DIR="${WORK_ROOT}/exported-plugin"
TEMP_INDEX="${WORK_ROOT}/mirror.index"

# 1. Resolve immutable 40-char upstream commit SHA (S).
SRC_COMMIT="$("${SCRIPT_DIR}/resolve-git-commit.sh" --repo-url "${UPSTREAM_URL}" --ref "${UPSTREAM_REF}")"
SRC_COMMIT_SHORT="${SRC_COMMIT:0:12}"

git init -q "${UPSTREAM_REPO}"
git -C "${UPSTREAM_REPO}" remote add origin "${UPSTREAM_URL}"
if ! git -C "${UPSTREAM_REPO}" fetch -q --depth=1 origin "${SRC_COMMIT}" 2>/dev/null; then
  git -C "${UPSTREAM_REPO}" fetch -q --depth=1 origin "${UPSTREAM_REF}"
fi
FETCHED_SRC_COMMIT="$(git -C "${UPSTREAM_REPO}" rev-parse --verify "FETCH_HEAD^{commit}")"
if [[ "${FETCHED_SRC_COMMIT}" != "${SRC_COMMIT}" ]]; then
  echo "ERROR: Upstream fetch commit mismatch: expected ${SRC_COMMIT}, got ${FETCHED_SRC_COMMIT}" >&2
  exit 1
fi

if [[ "$(git -C "${UPSTREAM_REPO}" cat-file -t "${SRC_COMMIT}:${PLUGIN_PREFIX}" 2>/dev/null || true)" != "tree" ]]; then
  echo "ERROR: Plugin subtree '${PLUGIN_PREFIX}' not found in ${UPSTREAM_URL}@${SRC_COMMIT}" >&2
  exit 1
fi

SRC_TREE="$(git -C "${UPSTREAM_REPO}" rev-parse --verify "${SRC_COMMIT}:${PLUGIN_PREFIX}")"

# 2. Fetch current mirror master tip and root tree ID (without shallow boundary).
# Strictly distinguish non-existent branch (rc=0, empty output) from network/auth error (rc!=0) (P2-A).
git init -q "${MIRROR_REPO}"
git -C "${MIRROR_REPO}" config core.autocrlf false
git -C "${MIRROR_REPO}" config core.filemode true
git -C "${MIRROR_REPO}" remote add mirror "${MIRROR_URL}"

MIRROR_TIP=""
MIRROR_TREE=""
MIRROR_LS_STDOUT="${WORK_ROOT}/mirror-ls.stdout"
MIRROR_LS_STDERR="${WORK_ROOT}/mirror-ls.stderr"
set +e
git -C "${MIRROR_REPO}" ls-remote --heads mirror "refs/heads/${MIRROR_BRANCH}" >"${MIRROR_LS_STDOUT}" 2>"${MIRROR_LS_STDERR}"
MIRROR_LS_RC=$?
set -e
if [[ "${MIRROR_LS_RC}" -ne 0 ]]; then
  echo "ERROR: Failed to query mirror remote '${MIRROR_BRANCH}' via git ls-remote (rc=${MIRROR_LS_RC}): $(cat "${MIRROR_LS_STDERR}")" >&2
  exit 1
fi
MIRROR_LS_OUT="$(cat "${MIRROR_LS_STDOUT}")"
if [[ -n "${MIRROR_LS_OUT}" ]]; then
  git -C "${MIRROR_REPO}" fetch -q --no-tags mirror "refs/heads/${MIRROR_BRANCH}:refs/remotes/mirror/${MIRROR_BRANCH}"
  MIRROR_TIP="$(git -C "${MIRROR_REPO}" rev-parse --verify "refs/remotes/mirror/${MIRROR_BRANCH}^{commit}")"
  MIRROR_TREE="$(git -C "${MIRROR_REPO}" rev-parse --verify "refs/remotes/mirror/${MIRROR_BRANCH}^{tree}")"
fi

echo "Upstream commit (S): ${SRC_COMMIT}"
echo "Upstream subtree tree (T): ${SRC_TREE}"
echo "Mirror ${MIRROR_BRANCH} tip: ${MIRROR_TIP:-<empty>}"
echo "Mirror ${MIRROR_BRANCH} tree: ${MIRROR_TREE:-<empty>}"

# 3. Tree-hash equality check: skip sync & push if plugin tree is identical.
if [[ -n "${MIRROR_TREE}" && "${SRC_TREE}" == "${MIRROR_TREE}" ]]; then
  echo "Plugin source tree unchanged (${SRC_TREE}); skipping snapshot commit and push."
  write_output "changed" "false"
  write_output "pushed" "false"
  write_output "upstream_commit" "${SRC_COMMIT}"
  write_output "plugin_tree" "${SRC_TREE}"
  write_output "master_commit" "${MIRROR_TIP}"
  exit 0
fi

# 4. Export upstream plugin subtree cleanly into a staging directory.
mkdir -p "${EXPORT_DIR}"
(
  umask 022
  git -C "${UPSTREAM_REPO}" archive --format=tar "${SRC_COMMIT}:${PLUGIN_PREFIX}" | tar -xpf - -C "${EXPORT_DIR}"
)

if [[ "${SKIP_LICENSE_GATE}" -eq 0 ]]; then
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${EXPORT_DIR}"
fi

# 5. Reconstruct exact git tree inside mirror repository and assert bit-for-bit equality.
GIT_DIR="${MIRROR_REPO}/.git" \
GIT_WORK_TREE="${EXPORT_DIR}" \
GIT_INDEX_FILE="${TEMP_INDEX}" \
  git -c core.autocrlf=false -c core.filemode=true add -- .

NEW_TREE="$(
  GIT_DIR="${MIRROR_REPO}/.git" \
  GIT_INDEX_FILE="${TEMP_INDEX}" \
    git write-tree
)"

if [[ "${NEW_TREE}" != "${SRC_TREE}" ]]; then
  echo "ERROR: Reconstructed plugin tree '${NEW_TREE}' does not match upstream tree '${SRC_TREE}'" >&2
  exit 1
fi

# Strip any embedded credentials from upstream URL before writing commit metadata.
SAFE_UPSTREAM_URL="$(echo "${UPSTREAM_URL}" | sed -E 's#(https?://)[^/@]+@#\1#')"

# Preserve upstream commit author metadata when available, while committer uses
# configured git identity with a clean fallback for isolated environments.
AUTHOR_NAME="$(git -C "${UPSTREAM_REPO}" show -s --format=%an "${SRC_COMMIT}" 2>/dev/null || echo "github-actions[bot]")"
AUTHOR_EMAIL="$(git -C "${UPSTREAM_REPO}" show -s --format=%ae "${SRC_COMMIT}" 2>/dev/null || echo "actions@github.com")"
AUTHOR_DATE="$(git -C "${UPSTREAM_REPO}" show -s --format=%aI "${SRC_COMMIT}" 2>/dev/null || true)"
COMMITTER_NAME="$(git config user.name 2>/dev/null || echo "github-actions[bot]")"
COMMITTER_EMAIL="$(git config user.email 2>/dev/null || echo "actions@github.com")"

COMMIT_MSG="$(cat <<EOF
pppoeclient: sync plugin snapshot from upstream (${SRC_COMMIT_SHORT})

Fast-forward snapshot synced only on subtree tree-hash change (no history rewrite).

Upstream-VPP-Repo: ${SAFE_UPSTREAM_URL}
Upstream-VPP-Ref: ${UPSTREAM_REF}
Upstream-VPP-Commit: ${SRC_COMMIT}
Upstream-Plugin-Prefix: ${PLUGIN_PREFIX}
Plugin-Tree: ${SRC_TREE}
EOF
)"

commit_tree_args=("${NEW_TREE}")
if [[ -n "${MIRROR_TIP}" ]]; then
  commit_tree_args+=(-p "${MIRROR_TIP}")
fi

NEW_COMMIT="$(
  GIT_AUTHOR_NAME="${AUTHOR_NAME}" \
  GIT_AUTHOR_EMAIL="${AUTHOR_EMAIL}" \
  GIT_AUTHOR_DATE="${AUTHOR_DATE}" \
  GIT_COMMITTER_NAME="${COMMITTER_NAME}" \
  GIT_COMMITTER_EMAIL="${COMMITTER_EMAIL}" \
  git -C "${MIRROR_REPO}" commit-tree "${commit_tree_args[@]}" -m "${COMMIT_MSG}"
)"

echo "Created fast-forward snapshot commit (M): ${NEW_COMMIT} (parent: ${MIRROR_TIP:-<root>})"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "Dry-run enabled; skipping git push."
  write_output "changed" "true"
  write_output "pushed" "false"
  write_output "upstream_commit" "${SRC_COMMIT}"
  write_output "plugin_tree" "${SRC_TREE}"
  write_output "master_commit" "${NEW_COMMIT}"
  exit 0
fi

# Strictly non-force fast-forward push; refuses any history rewrite.
git -C "${MIRROR_REPO}" push mirror "${NEW_COMMIT}:refs/heads/${MIRROR_BRANCH}"

write_output "changed" "true"
write_output "pushed" "true"
write_output "upstream_commit" "${SRC_COMMIT}"
write_output "plugin_tree" "${SRC_TREE}"
write_output "master_commit" "${NEW_COMMIT}"
