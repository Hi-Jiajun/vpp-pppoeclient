#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

VPP_DIR=""
VPP_REPO_URL=""
VPP_REF_LABEL=""
FALLBACK_TAGS_URL="https://github.com/FDio/vpp.git"
WRITE_DOT_VERSION=0
NO_REMOTE_FETCH=0
ALLOW_TAGLESS_FALLBACK=0

usage() {
  cat <<'EOF'
Usage: scripts/detect-vpp-version.sh [options]

Detects and verifies the host VPP release tag and native DEB/RPM version strings
for a checked-out VPP worktree, including single-commit shallow clones or forks
missing newer upstream v* tags.

Default strict mode (formal release builds):
  1. Fetches refs/tags/v* from --vpp-repo-url AND --fallback-tags-url
     (default: https://github.com/FDio/vpp.git), falling back from blobless to
     standard git fetch on older Git versions.
  2. When on a shallow clone without a reachable v* tag, unshallows commit
     history and re-fetches v* tags so `git describe --long --tags --match 'v[0-9]*'`
     resolves the true ancestor release tag and commit distance.
  3. Fails immediately if no reachable v* tag exists (never fabricates an
     unverified version in formal strict mode).
  4. Runs VPP's native `src/scripts/version` (default DEB string, `rpm-string`,
     `rpm-version`, `rpm-release`), verifies exact consistency and HEAD commit
     identity, and emits those exact native strings.

Diagnostic fallback mode (--allow-tagless-fallback):
  Allows non-release offline fixtures without reachable v* tags to fall back to
  src/scripts/.version, --vpp-ref-label, remote ls-remote, or
  docs/aboutvpp/releasenotes/vX.Y.rst, writing src/scripts/.version when
  --write-dot-version is set and returning the exact output of native
  `src/scripts/version` so declared and native strings never diverge.

Options:
  --vpp-dir <path>              Checked-out VPP repository directory (required)
  --vpp-repo-url <url>          Primary VPP remote URL (optional; defaults to origin)
  --vpp-ref-label <label>       Requested VPP ref label (optional)
  --fallback-tags-url <url>     Secondary upstream URL for v* tags (empty to disable)
  --write-dot-version           Write src/scripts/.version in --allow-tagless-fallback mode
  --allow-tagless-fallback      Permit offline/tagless fallback (non-release diagnostics only)
  --no-remote-fetch             Disable network/remote fetches (offline fixture mode)
  -h, --help                    Show this help text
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
    --vpp-dir) require_arg "$@"; VPP_DIR="$2"; shift 2 ;;
    --vpp-repo-url)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      VPP_REPO_URL="$2"
      shift 2
      ;;
    --vpp-ref-label)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      VPP_REF_LABEL="$2"
      shift 2
      ;;
    --fallback-tags-url)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      FALLBACK_TAGS_URL="$2"
      shift 2
      ;;
    --write-dot-version) WRITE_DOT_VERSION=1; shift ;;
    --allow-tagless-fallback) ALLOW_TAGLESS_FALLBACK=1; shift ;;
    --no-remote-fetch) NO_REMOTE_FETCH=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "${VPP_DIR}" || ! -d "${VPP_DIR}" ]]; then
  echo "ERROR: --vpp-dir must point to an existing directory" >&2
  exit 1
fi

command -v git >/dev/null 2>&1 || { echo "ERROR: git is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "${VPP_REPO_URL}" ]]; then
  VPP_REPO_URL="$(git -C "${VPP_DIR}" remote get-url origin 2>/dev/null || true)"
fi

HEAD_FULL="$(git -C "${VPP_DIR}" rev-parse --verify "HEAD^{commit}" 2>/dev/null || true)"
if [[ ! "${HEAD_FULL}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "ERROR: Cannot resolve HEAD commit in ${VPP_DIR}" >&2
  exit 1
fi
HEAD_SHORT="${HEAD_FULL:0:9}"

try_describe_tag() {
  git -C "${VPP_DIR}" describe --tags --abbrev=0 --match 'v[0-9]*' HEAD 2>/dev/null || true
}

try_describe_long() {
  git -C "${VPP_DIR}" describe --long --tags --match 'v[0-9]*' HEAD 2>/dev/null || true
}

fetch_v_tags_from() {
  local url="$1"
  [[ -n "${url}" ]] || return 0
  git -C "${VPP_DIR}" fetch -q --filter=blob:none --no-recurse-submodules "${url}" 'refs/tags/v*:refs/tags/v*' 2>/dev/null \
    || git -C "${VPP_DIR}" fetch -q --no-recurse-submodules "${url}" 'refs/tags/v*:refs/tags/v*' 2>/dev/null \
    || true
}

# Stage 1 & 2: Fetch v* tags from origin AND upstream fallback when distinct
# (so stale fork tags cannot mask newer official release tags like v27.02-rc0),
# and unshallow when on a shallow clone without a reachable v* tag.
if [[ "${NO_REMOTE_FETCH}" -eq 0 ]]; then
  if [[ -n "${VPP_REPO_URL}" ]]; then
    fetch_v_tags_from "${VPP_REPO_URL}"
  fi
  if [[ -n "${FALLBACK_TAGS_URL}" && "${FALLBACK_TAGS_URL}" != "${VPP_REPO_URL}" ]]; then
    fetch_v_tags_from "${FALLBACK_TAGS_URL}"
  fi
fi

VPP_TAG="$(try_describe_tag)"
VPP_DESCRIBE_LONG="$(try_describe_long)"

if [[ -z "${VPP_TAG}" && "${NO_REMOTE_FETCH}" -eq 0 && "$(git -C "${VPP_DIR}" rev-parse --is-shallow-repository 2>/dev/null || echo false)" == "true" ]]; then
  git -C "${VPP_DIR}" fetch -q --filter=blob:none --unshallow origin 2>/dev/null \
    || git -C "${VPP_DIR}" fetch -q --unshallow origin 2>/dev/null \
    || true
  if [[ -n "${VPP_REPO_URL}" ]]; then
    fetch_v_tags_from "${VPP_REPO_URL}"
  fi
  if [[ -n "${FALLBACK_TAGS_URL}" && "${FALLBACK_TAGS_URL}" != "${VPP_REPO_URL}" ]]; then
    fetch_v_tags_from "${FALLBACK_TAGS_URL}"
  fi
  VPP_TAG="$(try_describe_tag)"
  VPP_DESCRIBE_LONG="$(try_describe_long)"
fi

VPP_VERSION_SOURCE=""
VPP_VERSION_FALLBACK="false"

if [[ -n "${VPP_TAG}" && -n "${VPP_DESCRIBE_LONG}" ]]; then
  VPP_VERSION_SOURCE="git-describe"
else
  if [[ "${ALLOW_TAGLESS_FALLBACK}" -ne 1 ]]; then
    echo "ERROR: Strict mode could not resolve a reachable VPP v* tag from git history (even after fetching tags and unshallowing). Pass --allow-tagless-fallback only for non-release offline diagnostics." >&2
    exit 1
  fi
  VPP_VERSION_FALLBACK="true"

  # Stage 3 (diagnostic/offline fallback only):
  # 3a: Existing src/scripts/.version
  if [[ -s "${VPP_DIR}/src/scripts/.version" ]]; then
    dot_ver="$(tr -d ' \t\r\n' < "${VPP_DIR}/src/scripts/.version")"
    if [[ "${dot_ver}" =~ ^v?([0-9]+\.[0-9]+(\.[0-9]+)?(-rc[0-9]+)?) ]]; then
      VPP_TAG="v${BASH_REMATCH[1]}"
      VPP_VERSION_SOURCE="dot-version"
    fi
  fi

  # 3b: Explicit --vpp-ref-label formatted as a vX.Y tag
  if [[ -z "${VPP_TAG}" && -n "${VPP_REF_LABEL}" ]]; then
    if [[ "${VPP_REF_LABEL}" =~ ^v[0-9]+\.[0-9]+(\.[0-9]+)?(-rc[0-9]+)?$ ]]; then
      VPP_TAG="${VPP_REF_LABEL}"
      VPP_VERSION_SOURCE="ref-label"
    fi
  fi

  # 3c: Remote latest v* tag via ls-remote (--include-rc)
  if [[ -z "${VPP_TAG}" && "${NO_REMOTE_FETCH}" -eq 0 ]]; then
    for remote_cand in "${VPP_REPO_URL}" "${FALLBACK_TAGS_URL}"; do
      [[ -n "${remote_cand}" ]] || continue
      cand_tag="$("${SCRIPT_DIR}/get-latest-fdio-stable-tag.sh" --include-rc "${remote_cand}" 2>/dev/null || true)"
      if [[ "${cand_tag}" =~ ^v[0-9]+\.[0-9]+ ]]; then
        VPP_TAG="${cand_tag}"
        VPP_VERSION_SOURCE="remote-latest-tag"
        break
      fi
    done
  fi

  # 3d: Derive next development cycle (-rc0) from latest docs/aboutvpp/releasenotes/vX.Y.rst
  if [[ -z "${VPP_TAG}" && -d "${VPP_DIR}/docs/aboutvpp/releasenotes" ]]; then
    derived_tag="$(python3 - "${VPP_DIR}/docs/aboutvpp/releasenotes" <<'PY'
import os
import re
import sys

rn_dir = sys.argv[1]
vers = []
for fn in os.listdir(rn_dir):
    m = re.match(r"^v(\d+)\.(\d+)\.rst$", fn)
    if m:
        vers.append((int(m.group(1)), int(m.group(2))))

if not vers:
    sys.exit(0)

year, month = max(vers)
if month == 2:
    next_y, next_m = year, 6
elif month == 6:
    next_y, next_m = year, 10
elif month == 10:
    next_y, next_m = year + 1, 2
else:
    next_y, next_m = year + 1, 2

print(f"v{next_y:02d}.{next_m:02d}-rc0")
PY
)"
    if [[ -n "${derived_tag}" ]]; then
      VPP_TAG="${derived_tag}"
      VPP_VERSION_SOURCE="releasenotes-fallback"
    fi
  fi

  if [[ -z "${VPP_TAG}" ]]; then
    echo "ERROR: Could not detect VPP v* tag from git history, remotes, .version, or release notes" >&2
    exit 1
  fi
fi

VPP_VERSION_RAW="${VPP_TAG#v}"
VPP_VERSION_SCRIPT="${VPP_DIR}/src/scripts/version"

if [[ "${VPP_VERSION_FALLBACK}" == "true" && "${WRITE_DOT_VERSION}" -eq 1 && -d "${VPP_DIR}/src/scripts" ]]; then
  echo "${VPP_VERSION_RAW}-0-g${HEAD_SHORT}" > "${VPP_DIR}/src/scripts/.version"
fi

if [[ ! -x "${VPP_VERSION_SCRIPT}" ]]; then
  echo "ERROR: Native VPP version script not found or not executable: ${VPP_VERSION_SCRIPT}" >&2
  exit 1
fi

VPP_DEB_VERSION="$("${VPP_VERSION_SCRIPT}" 2>/dev/null)"
VPP_RPM_VERSION="$("${VPP_VERSION_SCRIPT}" rpm-string 2>/dev/null)"
VPP_RPM_VER_PART="$("${VPP_VERSION_SCRIPT}" rpm-version 2>/dev/null)"
VPP_RPM_REL_PART="$("${VPP_VERSION_SCRIPT}" rpm-release 2>/dev/null)"

if [[ -z "${VPP_DEB_VERSION}" || -z "${VPP_RPM_VERSION}" || -z "${VPP_RPM_VER_PART}" || -z "${VPP_RPM_REL_PART}" ]]; then
  echo "ERROR: Native src/scripts/version returned empty version output in ${VPP_DIR}" >&2
  exit 1
fi

if [[ "${VPP_DEB_VERSION}" == *-dirty || "${VPP_RPM_VERSION}" == *-dirty ]]; then
  echo "ERROR: Host VPP worktree reported '-dirty' version string (${VPP_DEB_VERSION}); clean checkout required before plugin overlay" >&2
  exit 1
fi

if [[ "${VPP_RPM_VERSION}" != "${VPP_RPM_VER_PART}-${VPP_RPM_REL_PART}" ]]; then
  echo "ERROR: Inconsistent native src/scripts/version outputs: rpm-string='${VPP_RPM_VERSION}' != '${VPP_RPM_VER_PART}-${VPP_RPM_REL_PART}'" >&2
  exit 1
fi

# In strict mode, verify all 4 native VPP version layouts against src/scripts/version:
#   1) Exact release tag (v26.10 or v26.10.1, dist=0, no rc): 26.10-release / 26.10.1-release
#   2) Post-release commits (v26.10-3-g<h> or v26.10.1-1-g<h>): 26.10.0-3~g<h> / 26.10.1-1~g<h>
#   3) Exact RC tag (v27.02-rc0-0-g<h>): DEB 27.02-rc0~0-g<h>, RPM 27.02-rc0~0_g<h>
#   4) Post-RC commits (v27.02-rc0-2-g<h>): DEB 27.02-rc0~2-g<h>, RPM 27.02-rc0~2_g<h>
if [[ "${VPP_VERSION_FALLBACK}" == "false" ]]; then
  python3 - "${VPP_DESCRIBE_LONG}" "${HEAD_FULL}" "${VPP_DEB_VERSION}" "${VPP_RPM_VERSION}" "${VPP_RPM_VER_PART}" <<'PY'
import re
import sys

desc_long, head_full, deb_v, rpm_v, rpm_ver_part = sys.argv[1:6]
m = re.match(r"^v([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:-(rc[0-9]+))?-([0-9]+)-g([0-9a-f]+)$", desc_long)
if not m:
    raise SystemExit(f"Unexpected git describe --long output: {desc_long!r}")

tag_ver, rc_part, dist_s, hash_part = m.groups()
dist = int(dist_s)
if not head_full.startswith(hash_part):
    raise SystemExit(f"git describe hash '{hash_part}' does not match HEAD '{head_full}'")

has_point = tag_ver.count(".") >= 2
bld_re = r"(?:~b[0-9]+)?"

if not rc_part and dist == 0:
    # 1) Exact release tag (e.g. v26.10 -> 26.10-release, v26.10.1 -> 26.10.1-release)
    expected_ver = tag_ver
    expected_deb_re = rf"^{re.escape(expected_ver)}-release$"
    expected_rpm_re = rf"^{re.escape(expected_ver)}-release$"
elif not rc_part and dist > 0:
    # 2) Post-release commits: implicit .0 added by VPP src/scripts/version for 2-part tags
    # (e.g. v26.10-3-g<h> -> 26.10.0-3~g<h>; v26.10.1-1-g<h> -> 26.10.1-1~g<h>)
    expected_ver = tag_ver if has_point else f"{tag_ver}.0"
    expected_deb_re = rf"^{re.escape(expected_ver)}-{dist}~g{re.escape(hash_part)}{bld_re}$"
    expected_rpm_re = rf"^{re.escape(expected_ver)}-{dist}~g{re.escape(hash_part)}{bld_re}$"
else:
    # 3 & 4) RC tag (exact dist=0 or post-RC dist>0): rc0..rc4 keep 2-part tag_ver
    expected_ver = tag_ver if (has_point or rc_part in ("rc0", "rc1", "rc2", "rc3", "rc4")) else f"{tag_ver}.0"
    expected_deb_re = rf"^{re.escape(expected_ver)}-{re.escape(rc_part)}~{dist}-g{re.escape(hash_part)}{bld_re}$"
    expected_rpm_re = rf"^{re.escape(expected_ver)}-{re.escape(rc_part)}~{dist}_g{re.escape(hash_part)}{bld_re}$"

if rpm_ver_part != expected_ver:
    raise SystemExit(
        f"Native rpm-version '{rpm_ver_part}' does not match expected '{expected_ver}' for describe '{desc_long}'"
    )
if not re.match(expected_deb_re, deb_v):
    raise SystemExit(
        f"Native DEB version '{deb_v}' does not match expected pattern /{expected_deb_re}/ for describe '{desc_long}'"
    )
if not re.match(expected_rpm_re, rpm_v):
    raise SystemExit(
        f"Native RPM version '{rpm_v}' does not match expected pattern /{expected_rpm_re}/ for describe '{desc_long}'"
    )
PY
fi

VPP_VERSION="${VPP_RPM_VER_PART}"
if [[ ! "${VPP_VERSION}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
  echo "ERROR: Invalid VPP_VERSION parsed from native src/scripts/version: '${VPP_VERSION}'" >&2
  exit 1
fi

echo "VPP_TAG=${VPP_TAG}"
echo "VPP_VERSION=${VPP_VERSION}"
echo "VPP_DEB_VERSION=${VPP_DEB_VERSION}"
echo "VPP_RPM_VERSION=${VPP_RPM_VERSION}"
echo "VPP_RPM_RELEASE=${VPP_RPM_REL_PART}"
echo "VPP_VERSION_SOURCE=${VPP_VERSION_SOURCE}"
echo "VPP_VERSION_FALLBACK=${VPP_VERSION_FALLBACK}"
