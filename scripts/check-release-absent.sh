#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

REPO=""
TAG=""
GH_BIN="gh"

usage() {
  cat <<'EOF'
Usage: scripts/check-release-absent.sh --repo <owner/repo> --tag <tag> [--gh-bin <path>]

Verifies that a GitHub Release for <tag> does NOT exist, failing closed on any
error other than an explicit HTTP 404 status code:
  - Exit 0 ONLY when `gh api -i` fails AND reports an explicit HTTP 404 status
    code (e.g. `HTTP/2 404`, `HTTP/1.1 404`, or `HTTP 404`).
  - Exit 1 when the release exists (rc=0), or when any non-404 status (401/403/
    500/503) or statusless error (including bare "Not Found" without an HTTP
    status code) is returned.
EOF
}

require_arg() {
  if [[ $# -lt 2 || -z "${2:-}" ]]; then
    echo "Option $1 requires a non-empty value" >&2
    usage >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) require_arg "$@"; REPO="$2"; shift 2 ;;
    --tag) require_arg "$@"; TAG="$2"; shift 2 ;;
    --gh-bin) require_arg "$@"; GH_BIN="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "${REPO}" || -z "${TAG}" ]]; then
  echo "ERROR: --repo and --tag are required" >&2
  usage >&2
  exit 1
fi

command -v "${GH_BIN}" >/dev/null 2>&1 || {
  echo "ERROR: Required GitHub CLI command not found: ${GH_BIN}" >&2
  exit 1
}
command -v python3 >/dev/null 2>&1 || {
  echo "ERROR: python3 is required" >&2
  exit 1
}

set +e
api_out="$("${GH_BIN}" api -i "repos/${REPO}/releases/tags/${TAG}" 2>&1)"
api_rc=$?
set -e

if [[ "${api_rc}" -eq 0 ]]; then
  echo "ERROR: Release '${TAG}' already exists in ${REPO}. Refusing to overwrite existing assets." >&2
  exit 1
fi

python3 - "${REPO}" "${TAG}" "${api_rc}" "${api_out}" <<'PY'
import re
import sys

repo, tag, rc_s, out = sys.argv[1:5]

# Extract explicit HTTP status codes ONLY from standard HTTP response status lines
# or canonical `gh: ... (HTTP <code>)` error lines (never free-form prose).
codes = []
for line in out.splitlines():
    # Standard HTTP status line, e.g. "HTTP/2 404", "HTTP/1.1 404 Not Found"
    m_proto = re.match(r"^\s*HTTP/[0-9]+(?:\.[0-9]+)?\s+([0-9]{3})(?:\s|$)", line)
    if m_proto:
        codes.append(int(m_proto.group(1)))
        continue
    # Canonical gh CLI error line, e.g. "gh: Not Found (HTTP 404)"
    m_gh = re.match(r"^gh:\s+.*\(HTTP\s+([0-9]{3})\)\s*$", line)
    if m_gh:
        codes.append(int(m_gh.group(1)))

if not codes:
    print(
        f"ERROR: Release absence check for '{tag}' in {repo} failed without an explicit HTTP status code (rc={rc_s}): {out}",
        file=sys.stderr,
    )
    sys.exit(1)

if set(codes) != {404}:
    print(
        f"ERROR: Release absence check for '{tag}' in {repo} received non-404 HTTP status {codes} (rc={rc_s}); refusing to proceed: {out}",
        file=sys.stderr,
    )
    sys.exit(1)

print(f"Verified release '{tag}' does not exist in {repo} (explicit HTTP 404).")
PY
