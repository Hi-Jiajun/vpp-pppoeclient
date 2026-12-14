#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

PLUGIN_SOURCE_DIR=""
PACKAGING_DIR=""
OUTPUT_DIR=""
RELEASE_TAG=""
PLUGIN_COMMIT=""
PLUGIN_TREE=""
PACKAGING_COMMIT=""
HOST_VPP_COMMIT=""
HOST_VPP_URL=""
HOST_VPP_REF=""
UPSTREAM_SOURCE_COMMIT=""
SOURCE_DATE_EPOCH_OVERRIDE=""

usage() {
  cat <<'EOF'
Usage: scripts/package-source-archive.sh [options]

Builds a reproducible, Apache-2.0 compliant source release archive bundling:
  - LICENSE, NOTICE, THIRD_PARTY_LICENSES.md from the main packaging branch
  - PROVENANCE-MANIFEST.txt with full S/M/P/H commit SHAs, tree ID, and file SHA-256s
  - src/plugins/pppoeclient/ verified against scripts/check-plugin-license.sh

Also emits standalone PROVENANCE-MANIFEST.txt and SOURCE-SHA256SUMS in --output-dir.

Options:
  --plugin-source-dir <dir>       Checked-out master plugin source tree
  --packaging-dir <dir>           Checked-out main packaging directory
  --output-dir <dir>              Destination directory for generated assets
  --release-tag <tag>             Immutable release tag name
  --plugin-commit <sha40>         Plugin snapshot commit SHA (M)
  --plugin-tree <sha40>           Plugin snapshot root tree ID (T)
  --packaging-commit <sha40>      Packaging main commit SHA (P)
  --host-vpp-commit <sha40>       Host VPP build commit SHA (H)
  --host-vpp-url <url>            Host VPP repository URL
  --host-vpp-ref <ref>            Host VPP requested ref label
  --upstream-source-commit <sha40> Upstream source VPP commit SHA (S, required)
  --source-date-epoch <epoch>     Optional reproducible timestamp (defaults to commit timestamp or 0)
  -h, --help                      Show this help text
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
    --plugin-source-dir) require_arg "$@"; PLUGIN_SOURCE_DIR="$2"; shift 2 ;;
    --packaging-dir) require_arg "$@"; PACKAGING_DIR="$2"; shift 2 ;;
    --output-dir) require_arg "$@"; OUTPUT_DIR="$2"; shift 2 ;;
    --release-tag) require_arg "$@"; RELEASE_TAG="$2"; shift 2 ;;
    --plugin-commit) require_arg "$@"; PLUGIN_COMMIT="$2"; shift 2 ;;
    --plugin-tree) require_arg "$@"; PLUGIN_TREE="$2"; shift 2 ;;
    --packaging-commit) require_arg "$@"; PACKAGING_COMMIT="$2"; shift 2 ;;
    --host-vpp-commit) require_arg "$@"; HOST_VPP_COMMIT="$2"; shift 2 ;;
    --host-vpp-url) require_arg "$@"; HOST_VPP_URL="$2"; shift 2 ;;
    --host-vpp-ref) require_arg "$@"; HOST_VPP_REF="$2"; shift 2 ;;
    --upstream-source-commit) require_arg "$@"; UPSTREAM_SOURCE_COMMIT="$2"; shift 2 ;;
    --source-date-epoch) require_arg "$@"; SOURCE_DATE_EPOCH_OVERRIDE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

for cmd in git tar gzip sha256sum python3; do
  command -v "${cmd}" >/dev/null 2>&1 || {
    echo "ERROR: Required command not found: ${cmd}" >&2
    exit 1
  }
done

for required_var in \
  PLUGIN_SOURCE_DIR PACKAGING_DIR OUTPUT_DIR RELEASE_TAG \
  UPSTREAM_SOURCE_COMMIT PLUGIN_COMMIT PLUGIN_TREE PACKAGING_COMMIT HOST_VPP_COMMIT \
  HOST_VPP_URL HOST_VPP_REF; do
  if [[ -z "${!required_var}" ]]; then
    echo "ERROR: Missing required option for ${required_var}" >&2
    exit 1
  fi
done

for sha_label in UPSTREAM_SOURCE_COMMIT PLUGIN_COMMIT PLUGIN_TREE PACKAGING_COMMIT HOST_VPP_COMMIT; do
  val="$(echo "${!sha_label}" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "${val}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: ${sha_label} must be a 40-char hex SHA, got '${!sha_label}'" >&2
    exit 1
  fi
  printf -v "${sha_label}" '%s' "${val}"
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Mandatory pure Apache-2.0 source tree gate before bundling.
"${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${PLUGIN_SOURCE_DIR}"

for lic in LICENSE NOTICE THIRD_PARTY_LICENSES.md; do
  if [[ ! -s "${PACKAGING_DIR}/${lic}" ]]; then
    echo "ERROR: Required license/notice file missing or empty: ${PACKAGING_DIR}/${lic}" >&2
    exit 1
  fi
done

mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR="$(cd "${OUTPUT_DIR}" && pwd)"

TMP_BASE="${TMPDIR:-${HOME}/.cache/dsh-tmp}"
mkdir -p "${TMP_BASE}"
STAGE_ROOT="$(mktemp -d "${TMP_BASE}/source-archive.XXXXXX")"
cleanup() {
  if [[ -n "${STAGE_ROOT}" && -d "${STAGE_ROOT}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${STAGE_ROOT}"
  fi
}
trap cleanup EXIT

ARCHIVE_BASENAME="vpp-pppoeclient-source-${RELEASE_TAG}"
BUNDLE_DIR="${STAGE_ROOT}/${ARCHIVE_BASENAME}"
PLUGIN_DEST="${BUNDLE_DIR}/src/plugins/pppoeclient"
mkdir -p "${PLUGIN_DEST}"

cp "${PACKAGING_DIR}/LICENSE" "${BUNDLE_DIR}/LICENSE"
cp "${PACKAGING_DIR}/NOTICE" "${BUNDLE_DIR}/NOTICE"
cp "${PACKAGING_DIR}/THIRD_PARTY_LICENSES.md" "${BUNDLE_DIR}/THIRD_PARTY_LICENSES.md"

# Copy plugin source tree excluding .git metadata and normalize permissions
# deterministically (0755 dirs, 0644 files) so archive bytes never drift with umask (P2-B).
python3 - "${PLUGIN_SOURCE_DIR}" "${PLUGIN_DEST}" <<'PY'
import os
import shutil
import sys

src_root = os.path.abspath(sys.argv[1])
dst_root = os.path.abspath(sys.argv[2])
for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
    dirnames[:] = sorted(d for d in dirnames if d != ".git")
    rel = os.path.relpath(dirpath, src_root)
    target_dir = dst_root if rel == "." else os.path.join(dst_root, rel)
    os.makedirs(target_dir, exist_ok=True)
    os.chmod(target_dir, 0o755)
    for fn in sorted(filenames):
        src_f = os.path.join(dirpath, fn)
        dst_f = os.path.join(target_dir, fn)
        shutil.copyfile(src_f, dst_f)
        # Preserve executable bit only if explicitly set on source; regular source files are 0644.
        src_mode = os.stat(src_f).st_mode
        os.chmod(dst_f, 0o755 if (src_mode & 0o111) else 0o644)
PY

# Verify that the staged plugin subtree hashes to the exact declared root tree ID (T) (P2-B).
VERIFY_GIT_DIR="${STAGE_ROOT}/tree-verify.git"
VERIFY_INDEX="${STAGE_ROOT}/tree-verify.index"
git init -q --bare "${VERIFY_GIT_DIR}"
GIT_DIR="${VERIFY_GIT_DIR}" \
GIT_WORK_TREE="${PLUGIN_DEST}" \
GIT_INDEX_FILE="${VERIFY_INDEX}" \
  git -c core.autocrlf=false -c core.filemode=true add -- .
STAGED_TREE="$(
  GIT_DIR="${VERIFY_GIT_DIR}" \
  GIT_INDEX_FILE="${VERIFY_INDEX}" \
    git write-tree
)"
if [[ "${STAGED_TREE}" != "${PLUGIN_TREE}" ]]; then
  echo "ERROR: Staged plugin subtree tree ID (${STAGED_TREE}) does not match declared PLUGIN_TREE (${PLUGIN_TREE})" >&2
  exit 1
fi

PLUGIN_FILE_COUNT="$(find "${PLUGIN_DEST}" -type f | wc -l | tr -d ' ')"

MANIFEST_PATH="${BUNDLE_DIR}/PROVENANCE-MANIFEST.txt"
cat > "${MANIFEST_PATH}" <<EOF
# VPP PPPoE Client Release Provenance Manifest
# SPDX-License-Identifier: Apache-2.0
FORMAT_VERSION=1
RELEASE_TAG=${RELEASE_TAG}
LICENSE=Apache-2.0
UPSTREAM_SOURCE_VPP_COMMIT=${UPSTREAM_SOURCE_COMMIT}
PLUGIN_SNAPSHOT_COMMIT=${PLUGIN_COMMIT}
PLUGIN_SNAPSHOT_TREE=${PLUGIN_TREE}
PLUGIN_SOURCE_FILE_COUNT=${PLUGIN_FILE_COUNT}
PACKAGING_MAIN_COMMIT=${PACKAGING_COMMIT}
HOST_VPP_COMMIT=${HOST_VPP_COMMIT}
HOST_VPP_REPO_URL=${HOST_VPP_URL}
HOST_VPP_REF=${HOST_VPP_REF}
COMPLIANT_SOURCE_ARCHIVE=${ARCHIVE_BASENAME}.tar.gz

# File SHA-256 Checksums inside ${ARCHIVE_BASENAME}/
EOF

(
  cd "${BUNDLE_DIR}" || exit 1
  find LICENSE NOTICE THIRD_PARTY_LICENSES.md src -type f -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum
) >> "${MANIFEST_PATH}"

# Normalize top-level bundle directory and license/manifest permissions independently of umask.
chmod 0755 "${BUNDLE_DIR}" "${BUNDLE_DIR}/src" "${BUNDLE_DIR}/src/plugins" "${PLUGIN_DEST}"
chmod 0644 "${BUNDLE_DIR}/LICENSE" "${BUNDLE_DIR}/NOTICE" "${BUNDLE_DIR}/THIRD_PARTY_LICENSES.md" "${MANIFEST_PATH}"

# Determine deterministic archive timestamp.
MTIME_EPOCH="${SOURCE_DATE_EPOCH_OVERRIDE}"
if [[ -z "${MTIME_EPOCH}" ]]; then
  if git -C "${PLUGIN_SOURCE_DIR}" rev-parse --git-dir >/dev/null 2>&1; then
    MTIME_EPOCH="$(git -C "${PLUGIN_SOURCE_DIR}" show -s --format=%ct HEAD 2>/dev/null || echo 0)"
  else
    MTIME_EPOCH="0"
  fi
fi

ARCHIVE_PATH="${OUTPUT_DIR}/${ARCHIVE_BASENAME}.tar.gz"
tar \
  --sort=name \
  --owner=0 \
  --group=0 \
  --numeric-owner \
  --mtime="@${MTIME_EPOCH}" \
  -C "${STAGE_ROOT}" \
  -cf - "${ARCHIVE_BASENAME}" \
  | gzip -n -9 > "${ARCHIVE_PATH}"

cp "${MANIFEST_PATH}" "${OUTPUT_DIR}/PROVENANCE-MANIFEST.txt"

(
  cd "${OUTPUT_DIR}" || exit 1
  sha256sum -- "${ARCHIVE_BASENAME}.tar.gz" "PROVENANCE-MANIFEST.txt" | LC_ALL=C sort -k2 > SOURCE-SHA256SUMS
)

echo "Generated compliant source archive: ${ARCHIVE_PATH}"
echo "Generated standalone provenance manifest: ${OUTPUT_DIR}/PROVENANCE-MANIFEST.txt"
echo "Generated standalone source checksum list: ${OUTPUT_DIR}/SOURCE-SHA256SUMS"
