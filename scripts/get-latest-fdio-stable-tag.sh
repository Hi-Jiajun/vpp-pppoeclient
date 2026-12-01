#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

INCLUDE_RC=0
REPO_URL="https://github.com/FDio/vpp.git"

usage() {
  cat <<'EOF'
Usage: scripts/get-latest-fdio-stable-tag.sh [--include-rc] [repo_url]

Options:
  --include-rc   Also consider release-candidate tags (vX.Y-rcN), sorted
                 properly before final vX.Y releases
  -h, --help     Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --include-rc)
      INCLUDE_RC=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      REPO_URL="$1"
      shift
      ;;
  esac
done

if ! command -v git >/dev/null 2>&1; then
  echo "git is required" >&2
  exit 1
fi

if [[ "${INCLUDE_RC}" -eq 1 ]]; then
  tag_regex='^v[0-9]+\.[0-9]+(\.[0-9]+)?(-rc[0-9]+)?$'
else
  tag_regex='^v[0-9]+\.[0-9]+(\.[0-9]+)?$'
fi

latest_tag="$(
  git ls-remote --tags "${REPO_URL}" \
    | awk '{print $2}' \
    | sed 's#refs/tags/##' \
    | sed 's/\^{}//' \
    | grep -E "${tag_regex}" \
    | sed 's/-rc/~rc/' \
    | sort -uV \
    | sed 's/~rc/-rc/' \
    | tail -n 1
)"

if [[ -z "${latest_tag}" ]]; then
  echo "failed to detect latest tag from ${REPO_URL}" >&2
  exit 1
fi

echo "${latest_tag}"
