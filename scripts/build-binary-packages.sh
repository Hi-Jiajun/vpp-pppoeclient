#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

VPP_REPO_URL="https://github.com/FDio/vpp.git"
VPP_FALLBACK_TAGS_URL="https://github.com/FDio/vpp.git"
VPP_REF=""
VPP_REF_LABEL=""
PACKAGE_TYPE=""
PACKAGE_ARCH=""
DISTRO_ID=""
PLUGIN_LIB_DIR=""
MAKE_OS_ID=""
MAKE_OS_VERSION_ID=""
CC_OVERRIDE=""
SKIP_INSTALL_DEP=0
LOOSE_VPP_DEP=0
ALLOW_INCOMPLETE_HOST_CONTRACT=0
ALLOW_UNPINNED_PROVENANCE=0
ALLOW_TAGLESS_VPP_FALLBACK=0
OUTPUT_DIR="dist"
SHORT_SHA=""
FULL_SHA=""
PLUGIN_TREE=""
PACKAGING_SHA=""
UPSTREAM_VPP_COMMIT=""
EXPECTED_VPP_COMMIT=""
EXPECTED_PLUGIN_SHA=""
EXPECTED_PLUGIN_TREE=""
EXPECTED_PACKAGING_SHA=""
PLUGIN_SOURCE_DIR=""
STAGE_VPP_RUNTIME_DIR=""
METADATA_OUT=""
PACKAGE_NAME="vpp-pppoeclient-plugins"

usage() {
  cat <<'EOF'
Usage: scripts/build-binary-packages.sh [options]

Options:
  --vpp-repo-url <url>               Upstream VPP repository URL
  --vpp-fallback-tags-url <url>      Fallback VPP repository URL for v* tags (default: FDio/vpp.git; empty disables)
  --vpp-ref <ref>                    VPP tag, branch, or commit SHA to build against
  --vpp-ref-label <label>            Human-readable VPP ref label recorded in docs (defaults to --vpp-ref)
  --package-type <type>              deb or rpm
  --package-arch <arch>              Package architecture, for example amd64 or x86_64
  --distro-id <id>                   Distro identifier used in asset names
  --plugin-lib-dir <path>            Final plugin install directory inside the package
  --make-os-id <id>                  Optional OS_ID override passed into VPP install-dep
  --make-os-version-id <v>           Optional OS_VERSION_ID override passed into VPP install-dep
  --cc <compiler>                    Optional C compiler override (for example gcc or clang)
  --skip-install-dep                 Skip VPP's top-level make install-dep step
  --loose-vpp-dep                    Use series-wide vpp version range instead of strict host version lock
  --allow-incomplete-host-contract   Downgrade host VPP contract gate failures to warnings (local debug only)
  --allow-unpinned-provenance        Allow missing S/T provenance on non-release local diagnostic builds only
  --allow-tagless-vpp-fallback       Allow detect-vpp-version.sh offline fallback on non-release builds only
  --output-dir <dir>                 Output directory for built assets (default: dist)
  --short-sha <sha>                  Short plugin commit SHA for naming
  --full-sha <sha40>                 Full 40-char plugin snapshot commit SHA (M)
  --plugin-tree <sha40>              Full 40-char plugin snapshot root tree ID (T)
  --packaging-sha <sha40>            Full 40-char packaging main commit SHA (P)
  --upstream-vpp-commit <sha40>      Upstream source VPP commit SHA (S, required unless --allow-unpinned-provenance)
  --expected-vpp-commit <sha40>      Require fetched host VPP HEAD^{commit} to equal this 40-char SHA (H)
  --expected-plugin-sha <sha40>      Require plugin checkout HEAD^{commit} to equal this 40-char SHA (M)
  --expected-plugin-tree <sha40>     Require plugin checkout HEAD^{tree} to equal this 40-char SHA (T)
  --expected-packaging-sha <sha40>   Require packaging checkout HEAD^{commit} to equal this 40-char SHA (P)
  --plugin-source-dir <d>            Path to the pppoeclient source tree (default: <repo>/src/plugins/pppoeclient)
  --stage-vpp-runtime-dir <d>        Optional directory to export built vpp runtime for post-package load smoke test
  --metadata-out <file>              Optional file to write key=value build metadata
  -h, --help                         Show this help text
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
    --vpp-repo-url) require_arg "$@"; VPP_REPO_URL="$2"; shift 2 ;;
    --vpp-fallback-tags-url)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      VPP_FALLBACK_TAGS_URL="$2"
      shift 2
      ;;
    --vpp-ref) require_arg "$@"; VPP_REF="$2"; shift 2 ;;
    --vpp-ref-label) require_arg "$@"; VPP_REF_LABEL="$2"; shift 2 ;;
    --package-type) require_arg "$@"; PACKAGE_TYPE="$2"; shift 2 ;;
    --package-arch) require_arg "$@"; PACKAGE_ARCH="$2"; shift 2 ;;
    --distro-id) require_arg "$@"; DISTRO_ID="$2"; shift 2 ;;
    --plugin-lib-dir) require_arg "$@"; PLUGIN_LIB_DIR="$2"; shift 2 ;;
    --make-os-id)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      MAKE_OS_ID="$2"
      shift 2
      ;;
    --make-os-version-id)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      MAKE_OS_VERSION_ID="$2"
      shift 2
      ;;
    --cc)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      CC_OVERRIDE="$2"
      shift 2
      ;;
    --skip-install-dep) SKIP_INSTALL_DEP=1; shift ;;
    --loose-vpp-dep) LOOSE_VPP_DEP=1; shift ;;
    --allow-incomplete-host-contract) ALLOW_INCOMPLETE_HOST_CONTRACT=1; shift ;;
    --allow-unpinned-provenance) ALLOW_UNPINNED_PROVENANCE=1; shift ;;
    --allow-tagless-vpp-fallback) ALLOW_TAGLESS_VPP_FALLBACK=1; shift ;;
    --output-dir) require_arg "$@"; OUTPUT_DIR="$2"; shift 2 ;;
    --short-sha) require_arg "$@"; SHORT_SHA="$2"; shift 2 ;;
    --full-sha) require_arg "$@"; FULL_SHA="$2"; shift 2 ;;
    --plugin-tree) require_arg "$@"; PLUGIN_TREE="$2"; shift 2 ;;
    --packaging-sha) require_arg "$@"; PACKAGING_SHA="$2"; shift 2 ;;
    --upstream-vpp-commit)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      UPSTREAM_VPP_COMMIT="$2"
      shift 2
      ;;
    --expected-vpp-commit) require_arg "$@"; EXPECTED_VPP_COMMIT="$2"; shift 2 ;;
    --expected-plugin-sha) require_arg "$@"; EXPECTED_PLUGIN_SHA="$2"; shift 2 ;;
    --expected-plugin-tree) require_arg "$@"; EXPECTED_PLUGIN_TREE="$2"; shift 2 ;;
    --expected-packaging-sha) require_arg "$@"; EXPECTED_PACKAGING_SHA="$2"; shift 2 ;;
    --plugin-source-dir) require_arg "$@"; PLUGIN_SOURCE_DIR="$2"; shift 2 ;;
    --stage-vpp-runtime-dir) require_arg "$@"; STAGE_VPP_RUNTIME_DIR="$2"; shift 2 ;;
    --metadata-out) require_arg "$@"; METADATA_OUT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Required command not found: $1" >&2
    exit 1
  fi
}

validate_sha40() {
  local label="$1"
  local val="$2"
  if [[ ! "${val}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: ${label} must be a 40-char lowercase hex SHA, got '${val}'" >&2
    exit 1
  fi
}

for cmd in git fpm find rsync make python3 readelf; do
  require_cmd "$cmd"
done

if [[ -z "${PACKAGE_TYPE}" || -z "${PACKAGE_ARCH}" || -z "${DISTRO_ID}" || -z "${PLUGIN_LIB_DIR}" ]]; then
  echo "Missing required packaging arguments" >&2
  usage >&2
  exit 1
fi

if [[ "${PACKAGE_TYPE}" != "deb" && "${PACKAGE_TYPE}" != "rpm" ]]; then
  echo "Unsupported --package-type '${PACKAGE_TYPE}' (expected deb or rpm)" >&2
  exit 1
fi

if [[ -z "${VPP_REF}" ]]; then
  echo "Missing required argument: --vpp-ref" >&2
  usage >&2
  exit 1
fi

if [[ -z "${VPP_REF_LABEL}" ]]; then
  VPP_REF_LABEL="${VPP_REF}"
fi

MAKE_ARGS=()
if [[ -n "${MAKE_OS_ID}" ]]; then
  MAKE_ARGS+=("OS_ID=${MAKE_OS_ID}")
fi
if [[ -n "${MAKE_OS_VERSION_ID}" ]]; then
  MAKE_ARGS+=("OS_VERSION_ID=${MAKE_OS_VERSION_ID}")
fi
if [[ -n "${CC_OVERRIDE}" ]]; then
  MAKE_ARGS+=("CC=${CC_OVERRIDE}")
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -z "${PLUGIN_SOURCE_DIR}" ]]; then
  PLUGIN_SOURCE_DIR="${REPO_ROOT}/src/plugins/pppoeclient"
fi
if [[ ! -d "${PLUGIN_SOURCE_DIR}" ]]; then
  echo "Plugin source directory not found: ${PLUGIN_SOURCE_DIR}" >&2
  exit 1
fi

# Verify and pin packaging (P) and plugin snapshot (M, T) identities before doing work.
ACTUAL_PACKAGING_SHA=""
if git -C "${REPO_ROOT}" rev-parse --verify "HEAD^{commit}" >/dev/null 2>&1; then
  ACTUAL_PACKAGING_SHA="$(git -C "${REPO_ROOT}" rev-parse --verify "HEAD^{commit}")"
fi
if [[ -z "${PACKAGING_SHA}" ]]; then
  PACKAGING_SHA="${ACTUAL_PACKAGING_SHA}"
fi
PACKAGING_SHA="$(echo "${PACKAGING_SHA}" | tr '[:upper:]' '[:lower:]')"
validate_sha40 "packaging commit (P)" "${PACKAGING_SHA}"

if [[ -n "${EXPECTED_PACKAGING_SHA}" ]]; then
  EXPECTED_PACKAGING_SHA="$(echo "${EXPECTED_PACKAGING_SHA}" | tr '[:upper:]' '[:lower:]')"
  validate_sha40 "expected-packaging-sha (P)" "${EXPECTED_PACKAGING_SHA}"
  if [[ -z "${ACTUAL_PACKAGING_SHA}" || "${ACTUAL_PACKAGING_SHA}" != "${EXPECTED_PACKAGING_SHA}" ]]; then
    echo "ERROR: Packaging checkout HEAD mismatch: expected ${EXPECTED_PACKAGING_SHA}, got ${ACTUAL_PACKAGING_SHA:-<non-git>}" >&2
    exit 1
  fi
  if [[ "${PACKAGING_SHA}" != "${EXPECTED_PACKAGING_SHA}" ]]; then
    echo "ERROR: --packaging-sha (${PACKAGING_SHA}) disagrees with --expected-packaging-sha (${EXPECTED_PACKAGING_SHA})" >&2
    exit 1
  fi
fi
PACKAGING_SHORT_SHA="${PACKAGING_SHA:0:9}"

ACTUAL_PLUGIN_SHA=""
ACTUAL_PLUGIN_TREE=""
if git -C "${PLUGIN_SOURCE_DIR}" rev-parse --verify "HEAD^{commit}" >/dev/null 2>&1; then
  ACTUAL_PLUGIN_SHA="$(git -C "${PLUGIN_SOURCE_DIR}" rev-parse --verify "HEAD^{commit}")"
  ACTUAL_PLUGIN_TREE="$(git -C "${PLUGIN_SOURCE_DIR}" rev-parse --verify "HEAD^{tree}")"
fi

if [[ -z "${FULL_SHA}" ]]; then
  FULL_SHA="${ACTUAL_PLUGIN_SHA}"
fi
FULL_SHA="$(echo "${FULL_SHA}" | tr '[:upper:]' '[:lower:]')"
validate_sha40 "plugin commit (M)" "${FULL_SHA}"

if [[ -n "${EXPECTED_PLUGIN_SHA}" ]]; then
  EXPECTED_PLUGIN_SHA="$(echo "${EXPECTED_PLUGIN_SHA}" | tr '[:upper:]' '[:lower:]')"
  validate_sha40 "expected-plugin-sha (M)" "${EXPECTED_PLUGIN_SHA}"
  if [[ -z "${ACTUAL_PLUGIN_SHA}" || "${ACTUAL_PLUGIN_SHA}" != "${EXPECTED_PLUGIN_SHA}" ]]; then
    echo "ERROR: Plugin checkout HEAD mismatch: expected ${EXPECTED_PLUGIN_SHA}, got ${ACTUAL_PLUGIN_SHA:-<non-git>}" >&2
    exit 1
  fi
  if [[ "${FULL_SHA}" != "${EXPECTED_PLUGIN_SHA}" ]]; then
    echo "ERROR: --full-sha (${FULL_SHA}) disagrees with --expected-plugin-sha (${EXPECTED_PLUGIN_SHA})" >&2
    exit 1
  fi
fi

if [[ -z "${PLUGIN_TREE}" ]]; then
  PLUGIN_TREE="${ACTUAL_PLUGIN_TREE}"
fi
if [[ -n "${PLUGIN_TREE}" ]]; then
  PLUGIN_TREE="$(echo "${PLUGIN_TREE}" | tr '[:upper:]' '[:lower:]')"
  validate_sha40 "plugin root tree (T)" "${PLUGIN_TREE}"
fi
if [[ -n "${EXPECTED_PLUGIN_TREE}" ]]; then
  EXPECTED_PLUGIN_TREE="$(echo "${EXPECTED_PLUGIN_TREE}" | tr '[:upper:]' '[:lower:]')"
  validate_sha40 "expected-plugin-tree (T)" "${EXPECTED_PLUGIN_TREE}"
  if [[ -z "${ACTUAL_PLUGIN_TREE}" || "${ACTUAL_PLUGIN_TREE}" != "${EXPECTED_PLUGIN_TREE}" ]]; then
    echo "ERROR: Plugin checkout tree mismatch: expected ${EXPECTED_PLUGIN_TREE}, got ${ACTUAL_PLUGIN_TREE:-<non-git>}" >&2
    exit 1
  fi
  PLUGIN_TREE="${ACTUAL_PLUGIN_TREE}"
fi
if [[ -z "${PLUGIN_TREE}" ]]; then
  if [[ "${ALLOW_UNPINNED_PROVENANCE}" -eq 1 ]]; then
    PLUGIN_TREE="unavailable"
  else
    echo "ERROR: Plugin root tree ID (T) is required for formal builds (pass --plugin-tree or a git checkout)" >&2
    exit 1
  fi
fi

if [[ -z "${SHORT_SHA}" ]]; then
  SHORT_SHA="${FULL_SHA:0:9}"
fi

# Extract Upstream-VPP-Commit (S) from plugin commit body when not explicitly supplied.
if [[ -z "${UPSTREAM_VPP_COMMIT}" && -n "${ACTUAL_PLUGIN_SHA}" ]]; then
  UPSTREAM_VPP_COMMIT="$(
    git -C "${PLUGIN_SOURCE_DIR}" log -1 --format=%B "${ACTUAL_PLUGIN_SHA}" 2>/dev/null \
      | sed -n 's/^Upstream-VPP-Commit:[[:space:]]*//p' \
      | head -n 1 | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]'
  )"
fi
if [[ -z "${UPSTREAM_VPP_COMMIT}" || "${UPSTREAM_VPP_COMMIT}" == "N/A" || "${UPSTREAM_VPP_COMMIT}" == "unavailable" ]]; then
  if [[ "${ALLOW_UNPINNED_PROVENANCE}" -eq 1 ]]; then
    UPSTREAM_VPP_COMMIT="unavailable"
  else
    echo "ERROR: Upstream source VPP commit (S) is required for formal builds (pass --upstream-vpp-commit or record Upstream-VPP-Commit in M)" >&2
    exit 1
  fi
else
  UPSTREAM_VPP_COMMIT="$(echo "${UPSTREAM_VPP_COMMIT}" | tr '[:upper:]' '[:lower:]')"
  validate_sha40 "upstream-vpp-commit (S)" "${UPSTREAM_VPP_COMMIT}"
fi

# Mandatory P1-01 pure Apache-2.0 source tree gate on the actual checked-out plugin tree.
"${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${PLUGIN_SOURCE_DIR}"

mkdir -p "${OUTPUT_DIR}"

cleanup_dir() {
  local d="$1"
  if [[ -n "${d}" && -d "${d}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${d}"
  fi
}

TMP_BASE="${RUNNER_TEMP:-${TMPDIR:-${HOME}/.cache/dsh-tmp}}"
mkdir -p "${TMP_BASE}"
WORK_ROOT="$(mktemp -d "${TMP_BASE}/vpp-prebuilt.XXXXXX")"
trap 'cleanup_dir "${WORK_ROOT}"' EXIT

TOOLBIN="${WORK_ROOT}/toolbin"
VPP_WORKTREE="${WORK_ROOT}/vpp"
CMAKE_BUILD_DIR="${VPP_WORKTREE}/build-plugin"
CMAKE_INSTALL_DIR="${WORK_ROOT}/vpp-install"
PKGROOT="${WORK_ROOT}/pkgroot"
DOCROOT="${PKGROOT}/usr/share/doc/${PACKAGE_NAME}"
APIDIR="${PKGROOT}/usr/share/vpp/api/plugins"
LIBROOT="${PKGROOT}${PLUGIN_LIB_DIR}"

mkdir -p "${TOOLBIN}"

cat > "${TOOLBIN}/sudo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

toolbin="__TOOLBIN__"
args=("$@")
idx=0

while [[ ${idx} -lt ${#args[@]} ]]; do
  case "${args[$idx]}" in
    -E|-H|-n|-S|-k)
      idx=$((idx + 1))
      ;;
    --)
      idx=$((idx + 1))
      break
      ;;
    -*)
      idx=$((idx + 1))
      ;;
    *)
      break
      ;;
  esac
done

cmd=("${args[@]:$idx}")

if [[ ${#cmd[@]} -eq 0 ]]; then
  exit 0
fi

if [[ -x "${toolbin}/${cmd[0]}" ]]; then
  exec "${toolbin}/${cmd[0]}" "${cmd[@]:1}"
fi

resolved_cmd="$(command -v "${cmd[0]}" || true)"
if [[ -n "${resolved_cmd}" ]]; then
  exec "${resolved_cmd}" "${cmd[@]:1}"
fi

exec "${cmd[@]}"
EOF
sed -i "s|__TOOLBIN__|${TOOLBIN}|g" "${TOOLBIN}/sudo"
chmod +x "${TOOLBIN}/sudo"
export PATH="${TOOLBIN}:${PATH}"

REAL_DNF="$(command -v dnf || true)"
if [[ -n "${REAL_DNF}" ]]; then
  cat > "${TOOLBIN}/dnf" <<EOF
#!/usr/bin/env bash
set -euo pipefail

rewrite_group_args() {
  local rewritten=()
  local arg
  for arg in "\$@"; do
    if [[ "\${arg}" == "C Development Tools and Libraries" ]]; then
      rewritten+=("@c-development")
    elif [[ "\${arg}" == "Development Tools" ]]; then
      rewritten+=("@development-tools")
    else
      rewritten+=("\${arg}")
    fi
  done
  printf '%s\n' "\${rewritten[@]}"
}

if [[ "\${1:-}" == "groupinstall" ]]; then
  shift
  mapfile -t _group_args < <(rewrite_group_args "\$@")
  exec "${REAL_DNF}" install "\${_group_args[@]}"
fi

if [[ "\${1:-}" == "group" && "\${2:-}" == "install" ]]; then
  shift 2
  mapfile -t _group_args < <(rewrite_group_args "\$@")
  exec "${REAL_DNF}" install "\${_group_args[@]}"
fi

exec "${REAL_DNF}" "\$@"
EOF
  chmod +x "${TOOLBIN}/dnf"
  export PATH="${TOOLBIN}:${PATH}"
fi

if ! command -v debuginfo-install >/dev/null 2>&1; then
  cat > "${TOOLBIN}/debuginfo-install" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exit 0
EOF
  chmod +x "${TOOLBIN}/debuginfo-install"
  export PATH="${TOOLBIN}:${PATH}"
fi

VPP_REF_REQUESTED="${VPP_REF}"
if [[ -z "${EXPECTED_VPP_COMMIT}" ]]; then
  if [[ "${VPP_REF_REQUESTED}" =~ ^[0-9a-fA-F]{40}$ ]]; then
    EXPECTED_VPP_COMMIT="$(echo "${VPP_REF_REQUESTED}" | tr '[:upper:]' '[:lower:]')"
  else
    EXPECTED_VPP_COMMIT="$("${SCRIPT_DIR}/resolve-git-commit.sh" --repo-url "${VPP_REPO_URL}" --ref "${VPP_REF_REQUESTED}")"
  fi
else
  EXPECTED_VPP_COMMIT="$(echo "${EXPECTED_VPP_COMMIT}" | tr '[:upper:]' '[:lower:]')"
  validate_sha40 "expected-vpp-commit (H)" "${EXPECTED_VPP_COMMIT}"
fi

echo "Fetching ${VPP_REPO_URL} at ${EXPECTED_VPP_COMMIT} (requested: ${VPP_REF_REQUESTED}, label: ${VPP_REF_LABEL})"
git init -q "${VPP_WORKTREE}"
git -C "${VPP_WORKTREE}" remote add origin "${VPP_REPO_URL}"
if ! git -C "${VPP_WORKTREE}" fetch -q --filter=blob:none origin "${EXPECTED_VPP_COMMIT}" 2>/dev/null; then
  if ! git -C "${VPP_WORKTREE}" fetch -q origin "${EXPECTED_VPP_COMMIT}" 2>/dev/null; then
    if ! git -C "${VPP_WORKTREE}" fetch -q --filter=blob:none origin "${VPP_REF_REQUESTED}" 2>/dev/null; then
      git -C "${VPP_WORKTREE}" fetch -q origin "${VPP_REF_REQUESTED}"
    fi
  fi
fi
git -C "${VPP_WORKTREE}" checkout -q "FETCH_HEAD^{commit}"

# Mandatory P1-03 post-checkout HEAD commit assertion.
VPP_COMMIT_FULL="$(git -C "${VPP_WORKTREE}" rev-parse --verify "HEAD^{commit}")"
validate_sha40 "checked-out host VPP HEAD (H)" "${VPP_COMMIT_FULL}"
if [[ "${VPP_COMMIT_FULL}" != "${EXPECTED_VPP_COMMIT}" ]]; then
  echo "ERROR: Host VPP checkout HEAD mismatch: expected ${EXPECTED_VPP_COMMIT}, got ${VPP_COMMIT_FULL}" >&2
  exit 1
fi
VPP_COMMIT_SHORT="${VPP_COMMIT_FULL:0:9}"
echo "Verified host VPP commit (H): ${VPP_COMMIT_FULL}"

# Pre-build host contract checks (P0-A & P1-05):
# - Verify VNET_LINK_ENCAP_PPP via macro expansion of foreach_vnet_link_encap in src/vnet/interface.h
# - Verify vnet_rename_interface() positive guard in src/vnet/interface.c (#46749)
HOST_CONTRACT_FLAGS=()
if [[ "${ALLOW_INCOMPLETE_HOST_CONTRACT}" -eq 1 ]]; then
  HOST_CONTRACT_FLAGS+=(--warn-only)
fi

"${SCRIPT_DIR}/check-host-vpp-contract.sh" \
  --interface-c "${VPP_WORKTREE}/src/vnet/interface.c" \
  --interface-h "${VPP_WORKTREE}/src/vnet/interface.h" \
  "${HOST_CONTRACT_FLAGS[@]}"

# Detect VPP release tag and exact native DEB/RPM version strings BEFORE overlaying plugin sources.
# Write output to a file instead of process substitution so child failures are never masked (P1-A).
DETECT_VER_ARGS=(
  --vpp-dir "${VPP_WORKTREE}"
  --vpp-repo-url "${VPP_REPO_URL}"
  --vpp-ref-label "${VPP_REF_LABEL}"
  --fallback-tags-url "${VPP_FALLBACK_TAGS_URL}"
)
if [[ "${ALLOW_TAGLESS_VPP_FALLBACK}" -eq 1 ]]; then
  DETECT_VER_ARGS+=(--allow-tagless-fallback --write-dot-version)
fi

VPP_VER_FILE="${WORK_ROOT}/vpp-version.env"
"${SCRIPT_DIR}/detect-vpp-version.sh" "${DETECT_VER_ARGS[@]}" > "${VPP_VER_FILE}"

VPP_TAG=""
VPP_VERSION=""
VPP_DEB_VERSION=""
VPP_RPM_VERSION=""
VPP_VERSION_SOURCE=""

while IFS='=' read -r k v; do
  case "${k}" in
    VPP_TAG) VPP_TAG="${v}" ;;
    VPP_VERSION) VPP_VERSION="${v}" ;;
    VPP_DEB_VERSION) VPP_DEB_VERSION="${v}" ;;
    VPP_RPM_VERSION) VPP_RPM_VERSION="${v}" ;;
    VPP_VERSION_SOURCE) VPP_VERSION_SOURCE="${v}" ;;
  esac
done < "${VPP_VER_FILE}"

if [[ -z "${VPP_TAG}" || -z "${VPP_VERSION}" || -z "${VPP_DEB_VERSION}" || -z "${VPP_RPM_VERSION}" ]]; then
  echo "ERROR: detect-vpp-version.sh returned incomplete version metadata" >&2
  exit 1
fi

VPP_REF="${VPP_TAG}"
VPP_VERSION_RAW="${VPP_REF#v}"
if [[ "${PACKAGE_TYPE}" == "rpm" ]]; then
  VPP_EXACT_DEP_VERSION="${VPP_RPM_VERSION}"
else
  VPP_EXACT_DEP_VERSION="${VPP_DEB_VERSION}"
fi
echo "Detected VPP version (${VPP_VERSION_SOURCE}): tag=${VPP_REF} series=${VPP_VERSION} deb=${VPP_DEB_VERSION} rpm=${VPP_RPM_VERSION}"

VPP_REF_SANITIZED="$(echo "${VPP_REF}" | sed 's/[^A-Za-z0-9._-]/-/g; s/-\+/-/g; s/^-//; s/-$//')"
ITERATION_SUFFIX="$(echo "${VPP_VERSION_RAW#"${VPP_VERSION}"}" | sed 's/^[.-]*//' | sed 's/[^A-Za-z0-9]/./g' | sed -E 's/\.+/./g' | sed 's/^\.//; s/\.$//')"
SOURCE_TAG_SEG=""
if [[ "${UPSTREAM_VPP_COMMIT}" != "unavailable" ]]; then
  SOURCE_TAG_SEG=".src${UPSTREAM_VPP_COMMIT:0:9}"
fi
if [[ -n "${ITERATION_SUFFIX}" ]]; then
  PACKAGE_ITERATION="${ITERATION_SUFFIX}.vpp${VPP_COMMIT_SHORT}.git${SHORT_SHA}.pkg${PACKAGING_SHORT_SHA}${SOURCE_TAG_SEG}.${DISTRO_ID}"
else
  PACKAGE_ITERATION="vpp${VPP_COMMIT_SHORT}.git${SHORT_SHA}.pkg${PACKAGING_SHORT_SHA}${SOURCE_TAG_SEG}.${DISTRO_ID}"
fi

ASSET_SOURCE_SEG=""
if [[ "${UPSTREAM_VPP_COMMIT}" != "unavailable" ]]; then
  ASSET_SOURCE_SEG="-s${UPSTREAM_VPP_COMMIT:0:9}"
fi
ASSET_NAME="${PACKAGE_NAME}-${VPP_REF_SANITIZED}-h${VPP_COMMIT_SHORT}-m${SHORT_SHA}-p${PACKAGING_SHORT_SHA}${ASSET_SOURCE_SEG}-${DISTRO_ID}.${PACKAGE_ARCH}.${PACKAGE_TYPE}"

echo "Overlaying verified pure Apache-2.0 plugin sources"
mkdir -p "${VPP_WORKTREE}/src/plugins/pppoeclient"
rsync -a --delete --exclude='.git' "${PLUGIN_SOURCE_DIR}/" "${VPP_WORKTREE}/src/plugins/pppoeclient/"

if [[ "${SKIP_INSTALL_DEP}" -eq 0 ]]; then
  echo "Installing VPP build dependencies"
  export DEBIAN_FRONTEND=noninteractive
  make -C "${VPP_WORKTREE}" UNATTENDED=y SUDO= "${MAKE_ARGS[@]}" install-dep
fi

CMAKE_BIN="cmake"
if ! command -v cmake >/dev/null 2>&1 && command -v cmake3 >/dev/null 2>&1; then
  CMAKE_BIN="cmake3"
fi
require_cmd "${CMAKE_BIN}"
require_cmd ninja

# Build only core VPP libraries + ppp/dhcp/pppoeclient directly via CMake+Ninja:
# - Skips VPP's top-level external-install (DPDK, rdma-core, ipsec-mb, xdp-tools,
#   quicly, daq) which pppoeclient does not link against, cutting build time ~10x.
# - Sets CMAKE_SKIP_RPATH=ON so no build-time DT_RUNPATH leaks into the
#   installed shared object.
CMAKE_CONFIGURE_ARGS=(
  -G Ninja
  -S "${VPP_WORKTREE}/src"
  -B "${CMAKE_BUILD_DIR}"
  -DCMAKE_BUILD_TYPE=Release
  -DCMAKE_INSTALL_PREFIX="${CMAKE_INSTALL_DIR}"
  -DCMAKE_SKIP_RPATH=ON
  -DVPP_PLUGINS="ppp;dhcp;pppoeclient"
  -DVPP_DRIVERS=none
  -DVPP_CRYPTO_ENGINES=none
  -DVPP_TOOLS=none
  -DVPP_TESTS=none
)
if [[ -n "${CC_OVERRIDE}" ]]; then
  CMAKE_CONFIGURE_ARGS+=(-DCMAKE_C_COMPILER="${CC_OVERRIDE}")
fi

echo "Configuring minimal VPP plugin build against ${VPP_REF} (${VPP_COMMIT_SHORT})"
"${CMAKE_BIN}" "${CMAKE_CONFIGURE_ARGS[@]}"
echo "Compiling plugin binaries"
"${CMAKE_BIN}" --build "${CMAKE_BUILD_DIR}"
"${CMAKE_BIN}" --install "${CMAKE_BUILD_DIR}" >/dev/null

# Post-build host contract gate: verify all 4 DHCPv6 runtime getter FUNC symbols
# are exported by dhcp_plugin.so (#47868).
DHCP_PLUGIN_SO="$(find "${CMAKE_INSTALL_DIR}" -type f -path '*vpp_plugins/dhcp_plugin.so' | head -n 1 || true)"
if [[ -z "${DHCP_PLUGIN_SO}" ]]; then
  DHCP_PLUGIN_SO="$(find "${CMAKE_INSTALL_DIR}" -type f -name 'dhcp_plugin.so' | head -n 1 || true)"
fi

"${SCRIPT_DIR}/check-host-vpp-contract.sh" \
  --dhcp-plugin-so "${DHCP_PLUGIN_SO}" \
  --require-dhcp-so \
  "${HOST_CONTRACT_FLAGS[@]}"

PPPOECLIENT_SO="$(find "${CMAKE_INSTALL_DIR}" -type f -name 'pppoeclient_plugin.so' | head -n 1 || true)"
PPPOECLIENT_API_JSON="$(find "${CMAKE_INSTALL_DIR}" -type f -path '*/share/vpp/api/plugins/pppoeclient.api.json' | head -n 1 || true)"

for path in "${PPPOECLIENT_SO}" "${PPPOECLIENT_API_JSON}"; do
  if [[ -z "${path}" || ! -f "${path}" ]]; then
    echo "Failed to locate expected build artifact: ${path:-<empty>}" >&2
    exit 1
  fi
done

if command -v chrpath >/dev/null 2>&1; then
  chrpath -d "${PPPOECLIENT_SO}" >/dev/null 2>&1 || true
fi

# Optionally stage built host VPP runtime for post-package load smoke testing.
if [[ -n "${STAGE_VPP_RUNTIME_DIR}" ]]; then
  mkdir -p "${STAGE_VPP_RUNTIME_DIR}/bin" "${STAGE_VPP_RUNTIME_DIR}/lib" "${STAGE_VPP_RUNTIME_DIR}/vpp_plugins"
  VPP_BUILT_BIN="$(find "${CMAKE_INSTALL_DIR}" -type f -path '*/bin/vpp' | head -n 1 || true)"
  if [[ -z "${VPP_BUILT_BIN}" ]]; then
    echo "ERROR: Cannot stage VPP runtime: built vpp binary not found under ${CMAKE_INSTALL_DIR}" >&2
    exit 1
  fi
  install -m 755 "${VPP_BUILT_BIN}" "${STAGE_VPP_RUNTIME_DIR}/bin/vpp"
  find "${CMAKE_INSTALL_DIR}" -maxdepth 3 \( -type f -o -type l \) -name 'lib*.so*' \
    -not -path '*/vpp_plugins/*' -exec cp -a {} "${STAGE_VPP_RUNTIME_DIR}/lib/" \;
  for companion in ppp_plugin.so dhcp_plugin.so; do
    comp_so="$(find "${CMAKE_INSTALL_DIR}" -type f -path "*vpp_plugins/${companion}" | head -n 1 || true)"
    if [[ -n "${comp_so}" ]]; then
      install -m 755 "${comp_so}" "${STAGE_VPP_RUNTIME_DIR}/vpp_plugins/${companion}"
    fi
  done
fi

# Compute DEB/RPM dependency constraints via scripts/compute-vpp-depends.sh (P1-04 & P1-A).
VPP_DEP_MODE="strict"
DEP_CMD=(
  "${SCRIPT_DIR}/compute-vpp-depends.sh"
  --package-type "${PACKAGE_TYPE}"
  --vpp-version "${VPP_VERSION}"
  --vpp-exact-version "${VPP_EXACT_DEP_VERSION}"
)
if [[ "${LOOSE_VPP_DEP}" -eq 1 ]]; then
  VPP_DEP_MODE="loose"
  DEP_CMD+=(--loose-vpp-dep)
fi

VPP_DEP_FILE="${WORK_ROOT}/vpp-depends.txt"
"${DEP_CMD[@]}" > "${VPP_DEP_FILE}"
mapfile -t VPP_DEP_SPECS < "${VPP_DEP_FILE}"
if [[ ${#VPP_DEP_SPECS[@]} -eq 0 ]]; then
  echo "ERROR: compute-vpp-depends.sh returned no dependencies" >&2
  exit 1
fi

VPP_DEPENDS_ARGS=()
for dep in "${VPP_DEP_SPECS[@]}"; do
  VPP_DEPENDS_ARGS+=(-d "${dep}")
done
echo "Package vpp dependencies (${VPP_DEP_MODE}): ${VPP_DEP_SPECS[*]}"

mkdir -p "${LIBROOT}" "${APIDIR}" "${DOCROOT}"

install -m 755 "${PPPOECLIENT_SO}" "${LIBROOT}/pppoeclient_plugin.so"
install -m 644 "${PPPOECLIENT_API_JSON}" "${APIDIR}/pppoeclient.api.json"
install -m 644 "${REPO_ROOT}/LICENSE" "${DOCROOT}/LICENSE"
install -m 644 "${REPO_ROOT}/NOTICE" "${DOCROOT}/NOTICE"
install -m 644 "${REPO_ROOT}/THIRD_PARTY_LICENSES.md" "${DOCROOT}/THIRD_PARTY_LICENSES.md"

cat > "${DOCROOT}/PROVENANCE-MANIFEST.txt" <<EOF
# VPP PPPoE Client Prebuilt Package Provenance Manifest
# SPDX-License-Identifier: Apache-2.0
FORMAT_VERSION=1
LICENSE=Apache-2.0
PACKAGE_NAME=${PACKAGE_NAME}
PACKAGE_TYPE=${PACKAGE_TYPE}
PACKAGE_ARCH=${PACKAGE_ARCH}
DISTRO_ID=${DISTRO_ID}
ASSET_NAME=${ASSET_NAME}
UPSTREAM_SOURCE_VPP_COMMIT=${UPSTREAM_VPP_COMMIT}
PLUGIN_SNAPSHOT_COMMIT=${FULL_SHA}
PLUGIN_SNAPSHOT_TREE=${PLUGIN_TREE}
PACKAGING_MAIN_COMMIT=${PACKAGING_SHA}
HOST_VPP_COMMIT=${VPP_COMMIT_FULL}
HOST_VPP_REPO_URL=${VPP_REPO_URL}
HOST_VPP_REF=${VPP_REF_LABEL}
HOST_VPP_TAG=${VPP_REF}
HOST_VPP_VERSION=${VPP_VERSION}
HOST_VPP_DEB_VERSION=${VPP_DEB_VERSION}
HOST_VPP_RPM_VERSION=${VPP_RPM_VERSION}
VPP_DEPENDENCY_MODE=${VPP_DEP_MODE}
VPP_DEPENDENCY_EXACT=${VPP_EXACT_DEP_VERSION}
EOF

cat > "${DOCROOT}/README.md" <<EOF
# VPP PPPoE Client Prebuilt Plugin Package

This package contains the prebuilt VPP plugin binary:

- pppoeclient_plugin.so  (pure Apache-2.0 PPPoE client and native PPPoX control plane)

It also includes the API JSON descriptor:

- pppoeclient.api.json

Provenance (S / M / P / H):
- Upstream source VPP commit (S): ${UPSTREAM_VPP_COMMIT}
- Plugin snapshot commit on master (M): ${FULL_SHA}
- Plugin snapshot root tree ID (T): ${PLUGIN_TREE}
- Packaging release commit on main (P): ${PACKAGING_SHA}
- Host VPP build commit (H): ${VPP_COMMIT_FULL}

Host VPP target metadata:
- repository: ${VPP_REPO_URL}
- requested ref: ${VPP_REF_LABEL}
- version tag: ${VPP_REF}
- series version: ${VPP_VERSION}
- deb version string: ${VPP_DEB_VERSION}
- rpm version string: ${VPP_RPM_VERSION}
- vpp dependency mode: ${VPP_DEP_MODE} (${VPP_DEP_SPECS[*]})

Installed locations:
- Plugin binaries: ${PLUGIN_LIB_DIR}
- API JSON files: /usr/share/vpp/api/plugins
- Provenance manifest: /usr/share/doc/${PACKAGE_NAME}/PROVENANCE-MANIFEST.txt

Usage:
1. Install a matching VPP runtime built from the same VPP commit (${VPP_COMMIT_SHORT})
2. Install this package
3. Enable pppoeclient_plugin.so (and optionally dhcp_plugin.so) in /etc/vpp/startup.conf

Notes:
- VPP does not guarantee plugin ABI stability across development snapshots; match the host VPP commit on non-release builds
- Source-based integration is documented in the repository README
- Pure Apache-2.0 plugin with zero bundled third-party pppd code and zero direct OpenSSL (libssl/libcrypto) link or runtime dependency in pppoeclient_plugin.so
- See LICENSE, NOTICE, THIRD_PARTY_LICENSES.md, and PROVENANCE-MANIFEST.txt for license and provenance details
EOF

rm -f "${OUTPUT_DIR}/${ASSET_NAME}"

FPM_ARGS=(
  -s dir
  -t "${PACKAGE_TYPE}"
  -n "${PACKAGE_NAME}"
  -v "${VPP_VERSION}"
  --iteration "${PACKAGE_ITERATION}"
  -a "${PACKAGE_ARCH}"
  --description "Prebuilt VPP PPPoE client plugin for ${VPP_REF} (H=${VPP_COMMIT_SHORT} M=${SHORT_SHA} P=${PACKAGING_SHORT_SHA})"
  --url "https://github.com/Hi-Jiajun/vpp-pppoeclient"
  --license "Apache-2.0"
  --maintainer "Jiajun Liang"
  --package "${OUTPUT_DIR}/${ASSET_NAME}"
  -C "${PKGROOT}"
  "${VPP_DEPENDS_ARGS[@]}"
  .
)

echo "Packaging ${ASSET_NAME}"
fpm "${FPM_ARGS[@]}"

if [[ -n "${METADATA_OUT}" ]]; then
  cat > "${METADATA_OUT}" <<EOF
ASSET_NAME=${ASSET_NAME}
PACKAGE_FILE=${OUTPUT_DIR}/${ASSET_NAME}
PACKAGE_TYPE=${PACKAGE_TYPE}
VPP_DEP_MODE=${VPP_DEP_MODE}
VPP_VERSION=${VPP_VERSION}
VPP_EXACT_DEP_VERSION=${VPP_EXACT_DEP_VERSION}
VPP_DEB_VERSION=${VPP_DEB_VERSION}
VPP_RPM_VERSION=${VPP_RPM_VERSION}
VPP_COMMIT_FULL=${VPP_COMMIT_FULL}
PLUGIN_COMMIT_FULL=${FULL_SHA}
PLUGIN_TREE=${PLUGIN_TREE}
PACKAGING_COMMIT_FULL=${PACKAGING_SHA}
UPSTREAM_VPP_COMMIT=${UPSTREAM_VPP_COMMIT}
EOF
fi

echo "Built asset:"
echo "  ${OUTPUT_DIR}/${ASSET_NAME}"
