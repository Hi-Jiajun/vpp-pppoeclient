#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

VPP_UPSTREAM_URL=""
VPP_REF=""
HOST_VPP_COMMIT=""
PLUGIN_COMMIT=""
PACKAGING_COMMIT=""
UPSTREAM_SOURCE_COMMIT=""
RELEASE_REV=""
FORMAT="kv"

usage() {
  cat <<'EOF'
Usage: scripts/compute-release-identity.sh [options]

Computes an immutable, collision-free release tag and title from the complete
release provenance tuple (S, M, P, H, optional release_rev):
  - H (--host-vpp-commit):        40-char host VPP commit SHA
  - M (--plugin-commit):          40-char plugin snapshot commit SHA on master
  - P (--packaging-commit):       40-char packaging commit SHA on main
  - S (--upstream-source-commit): 40-char upstream source VPP commit SHA (required)
  - --release-rev <rev>:          optional immutable revision suffix (encoded as -rev-<rev>)

Every tag explicitly encodes h<H9>-m<M9>-p<P9>-s<S9> (and -rev-<rev> when
supplied), preventing cross-field collisions between S and release_rev, and
validates the final tag with `git check-ref-format`.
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
    --vpp-upstream-url) require_arg "$@"; VPP_UPSTREAM_URL="$2"; shift 2 ;;
    --vpp-ref) require_arg "$@"; VPP_REF="$2"; shift 2 ;;
    --host-vpp-commit) require_arg "$@"; HOST_VPP_COMMIT="$2"; shift 2 ;;
    --plugin-commit) require_arg "$@"; PLUGIN_COMMIT="$2"; shift 2 ;;
    --packaging-commit) require_arg "$@"; PACKAGING_COMMIT="$2"; shift 2 ;;
    --upstream-source-commit) require_arg "$@"; UPSTREAM_SOURCE_COMMIT="$2"; shift 2 ;;
    --release-rev)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      RELEASE_REV="$2"
      shift 2
      ;;
    --format) require_arg "$@"; FORMAT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

validate_sha40() {
  local label="$1"
  local val="$2"
  if [[ ! "${val}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: ${label} must be a 40-character lowercase hex SHA, got '${val}'" >&2
    exit 1
  fi
}

if [[ -z "${VPP_UPSTREAM_URL}" || -z "${VPP_REF}" ]]; then
  echo "ERROR: --vpp-upstream-url and --vpp-ref are required" >&2
  exit 1
fi

HOST_VPP_COMMIT="$(echo "${HOST_VPP_COMMIT}" | tr '[:upper:]' '[:lower:]')"
PLUGIN_COMMIT="$(echo "${PLUGIN_COMMIT}" | tr '[:upper:]' '[:lower:]')"
PACKAGING_COMMIT="$(echo "${PACKAGING_COMMIT}" | tr '[:upper:]' '[:lower:]')"
UPSTREAM_SOURCE_COMMIT="$(echo "${UPSTREAM_SOURCE_COMMIT}" | tr '[:upper:]' '[:lower:]')"

validate_sha40 "host-vpp-commit (H)" "${HOST_VPP_COMMIT}"
validate_sha40 "plugin-commit (M)" "${PLUGIN_COMMIT}"
validate_sha40 "packaging-commit (P)" "${PACKAGING_COMMIT}"
validate_sha40 "upstream-source-commit (S)" "${UPSTREAM_SOURCE_COMMIT}"

if [[ -n "${RELEASE_REV}" ]]; then
  if [[ ! "${RELEASE_REV}" =~ ^[A-Za-z0-9]([A-Za-z0-9._-]{0,30}[A-Za-z0-9])?$ ]]; then
    echo "ERROR: Invalid --release-rev '${RELEASE_REV}' (must start/end with alphanumeric and use only A-Za-z0-9._-)" >&2
    exit 1
  fi
  if [[ "${RELEASE_REV}" == *".."* || "${RELEASE_REV}" == *.lock ]]; then
    echo "ERROR: Invalid --release-rev '${RELEASE_REV}' (forbidden git ref sequence)" >&2
    exit 1
  fi
fi

VPP_REF_SANITIZED="$(echo "${VPP_REF}" | sed 's/[^A-Za-z0-9._-]/-/g; s/-\+/-/g; s/\.\+/./g; s/^[.-]\+//; s/[.-]\+$//')"
if [[ -z "${VPP_REF_SANITIZED}" ]]; then
  VPP_REF_SANITIZED="ref"
fi

H_SHORT="${HOST_VPP_COMMIT:0:9}"
M_SHORT="${PLUGIN_COMMIT:0:9}"
P_SHORT="${PACKAGING_COMMIT:0:9}"
S_SHORT="${UPSTREAM_SOURCE_COMMIT:0:9}"

VPP_REF_LOWER="$(echo "${VPP_REF}" | tr '[:upper:]' '[:lower:]')"
if [[ "${VPP_REF_LOWER}" =~ ^[0-9a-f]{7,40}$ && "${HOST_VPP_COMMIT}" == "${VPP_REF_LOWER}"* ]]; then
  RELEASE_TAG="vpp-h${H_SHORT}-m${M_SHORT}-p${P_SHORT}-s${S_SHORT}"
else
  RELEASE_TAG="vpp-${VPP_REF_SANITIZED}-h${H_SHORT}-m${M_SHORT}-p${P_SHORT}-s${S_SHORT}"
fi

if [[ -n "${RELEASE_REV}" ]]; then
  RELEASE_TAG="${RELEASE_TAG}-rev-${RELEASE_REV}"
fi

# Authoritative Git ref validation on the assembled release tag.
if command -v git >/dev/null 2>&1; then
  if ! git check-ref-format "refs/tags/${RELEASE_TAG}" >/dev/null 2>&1; then
    echo "ERROR: Assembled release tag '${RELEASE_TAG}' failed git check-ref-format" >&2
    exit 1
  fi
fi

VPP_REPO_LABEL="$(echo "${VPP_UPSTREAM_URL}" | sed -E 's#^https?://(www\.)?github\.com/##; s#\.git$##')"
RELEASE_TITLE="${VPP_REPO_LABEL}@${VPP_REF} Prebuilt Packages (h${H_SHORT}, m${M_SHORT}, p${P_SHORT}, s${S_SHORT})"
if [[ -n "${RELEASE_REV}" ]]; then
  RELEASE_TITLE="${RELEASE_TITLE} [rev-${RELEASE_REV}]"
fi

case "${FORMAT}" in
  tag)
    echo "${RELEASE_TAG}"
    ;;
  kv)
    echo "release_tag=${RELEASE_TAG}"
    echo "release_title=${RELEASE_TITLE}"
    echo "vpp_ref_sanitized=${VPP_REF_SANITIZED}"
    echo "host_short=${H_SHORT}"
    echo "plugin_short=${M_SHORT}"
    echo "packaging_short=${P_SHORT}"
    echo "source_short=${S_SHORT}"
    echo "upstream_source_commit=${UPSTREAM_SOURCE_COMMIT}"
    ;;
  *)
    echo "ERROR: Unsupported --format '${FORMAT}' (expected kv or tag)" >&2
    exit 1
    ;;
esac
