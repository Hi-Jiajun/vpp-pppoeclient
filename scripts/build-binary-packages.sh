#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

VPP_REPO_URL="https://github.com/FDio/vpp.git"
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
OUTPUT_DIR="dist"
SHORT_SHA=""
FULL_SHA=""
PLUGIN_SOURCE_DIR=""
PACKAGE_NAME="vpp-pppoeclient-plugins"

usage() {
  cat <<'EOF'
Usage: scripts/build-binary-packages.sh [options]

Options:
  --vpp-repo-url <url>     Upstream VPP repository URL
  --vpp-ref <ref>          VPP tag, branch, or commit SHA to build against
  --vpp-ref-label <label>  Human-readable VPP ref label recorded in docs (defaults to --vpp-ref)
  --package-type <type>    deb or rpm
  --package-arch <arch>    Package architecture, for example amd64 or x86_64
  --distro-id <id>         Distro identifier used in asset names
  --plugin-lib-dir <path>  Final plugin install directory inside the package
  --make-os-id <id>        Optional OS_ID override passed into VPP install-dep
  --make-os-version-id <v> Optional OS_VERSION_ID override passed into VPP install-dep
  --cc <compiler>          Optional C compiler override (for example gcc or clang)
  --skip-install-dep       Skip VPP's top-level make install-dep step
  --loose-vpp-dep          Use series-wide vpp version range even on snapshot builds
  --output-dir <dir>       Output directory for built assets (default: dist)
  --short-sha <sha>        Short commit SHA for naming
  --full-sha <sha>         Full commit SHA recorded in docs
  --plugin-source-dir <d>  Path to the pppoeclient source tree (default: <repo>/src/plugins/pppoeclient)
  -h, --help               Show this help text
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
    --vpp-repo-url)
      require_arg "$@"
      VPP_REPO_URL="$2"
      shift 2
      ;;
    --vpp-ref)
      require_arg "$@"
      VPP_REF="$2"
      shift 2
      ;;
    --vpp-ref-label)
      require_arg "$@"
      VPP_REF_LABEL="$2"
      shift 2
      ;;
    --package-type)
      require_arg "$@"
      PACKAGE_TYPE="$2"
      shift 2
      ;;
    --package-arch)
      require_arg "$@"
      PACKAGE_ARCH="$2"
      shift 2
      ;;
    --distro-id)
      require_arg "$@"
      DISTRO_ID="$2"
      shift 2
      ;;
    --plugin-lib-dir)
      require_arg "$@"
      PLUGIN_LIB_DIR="$2"
      shift 2
      ;;
    --make-os-id)
      if [[ $# -lt 2 ]]; then
        echo "Option $1 requires an argument" >&2
        exit 1
      fi
      MAKE_OS_ID="$2"
      shift 2
      ;;
    --make-os-version-id)
      if [[ $# -lt 2 ]]; then
        echo "Option $1 requires an argument" >&2
        exit 1
      fi
      MAKE_OS_VERSION_ID="$2"
      shift 2
      ;;
    --cc)
      if [[ $# -lt 2 ]]; then
        echo "Option $1 requires an argument" >&2
        exit 1
      fi
      CC_OVERRIDE="$2"
      shift 2
      ;;
    --skip-install-dep)
      SKIP_INSTALL_DEP=1
      shift
      ;;
    --loose-vpp-dep)
      LOOSE_VPP_DEP=1
      shift
      ;;
    --output-dir)
      require_arg "$@"
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --short-sha)
      require_arg "$@"
      SHORT_SHA="$2"
      shift 2
      ;;
    --full-sha)
      require_arg "$@"
      FULL_SHA="$2"
      shift 2
      ;;
    --plugin-source-dir)
      require_arg "$@"
      PLUGIN_SOURCE_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Required command not found: $1" >&2
    exit 1
  fi
}

for cmd in git fpm find rsync make python3; do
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

if [[ -z "${FULL_SHA}" ]]; then
  FULL_SHA="$(git -C "${PLUGIN_SOURCE_DIR}" rev-parse HEAD 2>/dev/null || git -C "${REPO_ROOT}" rev-parse HEAD)"
fi

if [[ -z "${SHORT_SHA}" ]]; then
  SHORT_SHA="$(git -C "${PLUGIN_SOURCE_DIR}" rev-parse --short HEAD 2>/dev/null || git -C "${REPO_ROOT}" rev-parse --short HEAD)"
fi

mkdir -p "${OUTPUT_DIR}"

cleanup_dir() {
  local d="$1"
  if [[ -n "${d}" && -d "${d}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${d}"
  fi
}

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/vpp-prebuilt.XXXXXX")"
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

echo "Fetching ${VPP_REPO_URL} at ${VPP_REF_REQUESTED} (label: ${VPP_REF_LABEL})"
git init -q "${VPP_WORKTREE}"
git -C "${VPP_WORKTREE}" remote add origin "${VPP_REPO_URL}"
git -C "${VPP_WORKTREE}" fetch --filter=blob:none origin "${VPP_REF_REQUESTED}"
git -C "${VPP_WORKTREE}" checkout -q FETCH_HEAD

VPP_COMMIT_FULL="$(git -C "${VPP_WORKTREE}" rev-parse HEAD)"
VPP_COMMIT_SHORT="${VPP_COMMIT_FULL:0:9}"
echo "VPP source commit: ${VPP_COMMIT_FULL}"

# Fetch upstream v* tags so VPP's src/scripts/version and package naming
# always resolve the exact release series (e.g. v27.02-rc0).
if ! [[ "${VPP_REF_LABEL}" =~ ^v[0-9]+\.[0-9]+ ]]; then
  git -C "${VPP_WORKTREE}" fetch --tags "${VPP_REPO_URL}" 2>/dev/null \
    || git -C "${VPP_WORKTREE}" fetch --tags https://github.com/FDio/vpp.git
  VPP_TAG_DETECTED="$(git -C "${VPP_WORKTREE}" describe --tags --abbrev=0 --match 'v[0-9]*' HEAD 2>/dev/null || true)"
  if [[ -z "${VPP_TAG_DETECTED}" ]]; then
    echo "ERROR: Could not detect VPP v* tag from git history" >&2
    exit 1
  fi
  VPP_REF="${VPP_TAG_DETECTED}"
  echo "Detected nearest VPP tag: ${VPP_REF}"
else
  VPP_REF="${VPP_REF_LABEL}"
fi

VPP_SCRIPT_VERSION="$("${VPP_WORKTREE}/src/scripts/version" 2>/dev/null || true)"
if [[ -z "${VPP_SCRIPT_VERSION}" ]]; then
  echo "${VPP_REF#v}" > "${VPP_WORKTREE}/src/scripts/.version"
  VPP_SCRIPT_VERSION="${VPP_REF#v}"
fi
echo "VPP build version string: ${VPP_SCRIPT_VERSION}"

VPP_VERSION_RAW="${VPP_REF#v}"
VPP_VERSION="${VPP_VERSION_RAW%%-*}"
if [[ -z "${VPP_VERSION}" ]]; then
  echo "ERROR: Invalid VPP version parsed from '${VPP_REF}'" >&2
  exit 1
fi

VPP_REF_SANITIZED="$(echo "${VPP_REF}" | sed 's/[^A-Za-z0-9._-]/-/g')"
# The iteration pins both the VPP snapshot and the plugin commit, so packages
# rebuilt from a different VPP source are distinguishable (and sort newer, as
# "vpp..." > "git..." in both dpkg and rpm version ordering).
ITERATION_SUFFIX="$(echo "${VPP_VERSION_RAW#"${VPP_VERSION}"}" | sed 's/^[.-]*//' | sed 's/[^A-Za-z0-9]/./g' | sed -E 's/\.+/./g' | sed 's/^\.//; s/\.$//')"
if [[ -n "${ITERATION_SUFFIX}" ]]; then
  PACKAGE_ITERATION="${ITERATION_SUFFIX}.vpp${VPP_COMMIT_SHORT}.git${SHORT_SHA}.${DISTRO_ID}"
else
  PACKAGE_ITERATION="vpp${VPP_COMMIT_SHORT}.git${SHORT_SHA}.${DISTRO_ID}"
fi

if [[ "${PACKAGE_TYPE}" == "deb" ]]; then
  ASSET_NAME="${PACKAGE_NAME}-${VPP_REF_SANITIZED}-${DISTRO_ID}.${PACKAGE_ARCH}.deb"
else
  ASSET_NAME="${PACKAGE_NAME}-${VPP_REF_SANITIZED}-${DISTRO_ID}.${PACKAGE_ARCH}.rpm"
fi

echo "Overlaying current plugin sources"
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
# - Sets CMAKE_SKIP_RPATH=ON so no build-time /tmp DT_RUNPATH leaks into the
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

# Host-contract gates:
# - Gerrit #46749 (068fd58dc6, vnet_rename_interface no-output guard) and
#   #45674 (0a143dac63, initial DHCPv6 PD runtime exports) are merged in
#   official FDio/vpp@master;
# - Gerrit #47868 (dhcp6_ia_na_client_get_runtime + dhcp6_pd_client_get_runtime
#   __clib_export) is still pending review on Gerrit.
# Fork builds must export all 4 symbols; upstream-only builds warn if #47868
# is not yet merged.
VPP_FORK_BUILD=0
if [[ "${VPP_REPO_URL}" == *"Hi-Jiajun/vpp"* ]]; then
  VPP_FORK_BUILD=1
fi

host_gate_fail() {
  if [[ "${VPP_FORK_BUILD}" -eq 1 ]]; then
    echo "ERROR: $1" >&2
    exit 1
  fi
  echo "WARNING: $1" >&2
}

dynamic_symbol_names() {
  local so="$1"
  if command -v nm >/dev/null 2>&1; then
    nm -D --defined-only "${so}" 2>/dev/null | awk '{print $NF}'
  else
    readelf --dyn-syms -W "${so}" 2>/dev/null | awk '{print $NF}'
  fi
}

DHCP_PLUGIN_SO="$(find "${CMAKE_INSTALL_DIR}" -type f -path '*vpp_plugins/dhcp_plugin.so' | head -n 1)"
if [[ -z "${DHCP_PLUGIN_SO}" ]]; then
  DHCP_PLUGIN_SO="$(find "${CMAKE_INSTALL_DIR}" -type f -name 'dhcp_plugin.so' | head -n 1)"
fi
if [[ -n "${DHCP_PLUGIN_SO}" ]]; then
  for sym in \
    dhcp6_ia_na_client_get_runtime \
    dhcp6_pd_client_get_runtime \
    dhcp6_pd_client_get_active_prefix_runtime \
    dhcp6_pd_client_get_consumer_runtime; do
    if dynamic_symbol_names "${DHCP_PLUGIN_SO}" | grep -qx "${sym}"; then
      echo "Host gate OK: ${sym} exported by dhcp_plugin.so"
    else
      host_gate_fail "host VPP does not export ${sym}; 'show pppoe client detail' DHCPv6 section would report <unavailable>"
    fi
  done
else
  host_gate_fail "dhcp_plugin.so was not produced under ${CMAKE_INSTALL_DIR}"
fi

if grep -q "dev_class->tx_function || dev_class->tx_fn_registrations" "${VPP_WORKTREE}/src/vnet/interface.c"; then
  echo "Host gate OK: vnet_rename_interface guard present (#46749)"
else
  host_gate_fail "host VPP lacks the vnet_rename_interface guard (#46749)"
fi

PPPOECLIENT_SO="$(find "${CMAKE_INSTALL_DIR}" -type f -name 'pppoeclient_plugin.so' | head -n 1)"
PPPOECLIENT_API_JSON="$(find "${CMAKE_INSTALL_DIR}" -type f -path '*/share/vpp/api/plugins/pppoeclient.api.json' | head -n 1)"

for path in "${PPPOECLIENT_SO}" "${PPPOECLIENT_API_JSON}"; do
  if [[ -z "${path}" || ! -f "${path}" ]]; then
    echo "Failed to locate expected build artifact: ${path:-<empty>}" >&2
    exit 1
  fi
done

if command -v chrpath >/dev/null 2>&1; then
  chrpath -d "${PPPOECLIENT_SO}" >/dev/null 2>&1 || true
fi

mkdir -p "${LIBROOT}" "${APIDIR}" "${DOCROOT}"

install -m 755 "${PPPOECLIENT_SO}" "${LIBROOT}/pppoeclient_plugin.so"
install -m 644 "${PPPOECLIENT_API_JSON}" "${APIDIR}/pppoeclient.api.json"
install -m 644 "${REPO_ROOT}/LICENSE" "${DOCROOT}/LICENSE"
install -m 644 "${REPO_ROOT}/NOTICE" "${DOCROOT}/NOTICE"
install -m 644 "${REPO_ROOT}/THIRD_PARTY_LICENSES.md" "${DOCROOT}/THIRD_PARTY_LICENSES.md"

cat > "${DOCROOT}/README.md" <<EOF
# VPP PPPoE Client Prebuilt Plugin Package

This package contains the prebuilt VPP plugin binary:

- pppoeclient_plugin.so  (bundles the PPPoE client and the PPPoX core)

It also includes the API JSON descriptor:

- pppoeclient.api.json

Package target VPP:
- repository: ${VPP_REPO_URL}
- requested ref: ${VPP_REF_LABEL}
- version tag: ${VPP_REF}
- version string: ${VPP_SCRIPT_VERSION}
- commit: ${VPP_COMMIT_FULL}

Plugin source commit:
- ${FULL_SHA}

Installed locations:
- Plugin binaries: ${PLUGIN_LIB_DIR}
- API JSON files: /usr/share/vpp/api/plugins

Usage:
1. Install a matching VPP runtime built from the same VPP commit (${VPP_COMMIT_SHORT})
2. Install this package
3. Enable pppoeclient_plugin.so (and optionally dhcp_plugin.so) in /etc/vpp/startup.conf

Notes:
- VPP does not guarantee plugin ABI stability across development snapshots; match the host VPP commit on non-release builds
- Source-based integration is documented in the repository README
- See NOTICE for the repository attribution notice
- See THIRD_PARTY_LICENSES.md for mixed third-party licensing (including the
  full upstream notices) in the pppd-derived sources
EOF

VPP_DEPENDS_ARGS=(-d "vpp")
if [[ "${VPP_VERSION}" =~ ^([0-9]+)\.([0-9]+) ]]; then
  VPP_SERIES_YEAR="${BASH_REMATCH[1]}"
  VPP_SERIES_MONTH="${BASH_REMATCH[2]}"
  case "${VPP_SERIES_MONTH}" in
    02|2)
      VPP_NEXT_SERIES="${VPP_SERIES_YEAR}.06"
      ;;
    06|6)
      VPP_NEXT_SERIES="${VPP_SERIES_YEAR}.10"
      ;;
    10)
      VPP_NEXT_SERIES="$((10#${VPP_SERIES_YEAR} + 1)).02"
      ;;
    *)
      VPP_NEXT_SERIES="$((10#${VPP_SERIES_YEAR} + 1)).00"
      ;;
  esac
  if [[ "${PACKAGE_TYPE}" == "deb" ]]; then
    VPP_DEPENDS_ARGS=(-d "vpp >= ${VPP_VERSION}" -d "vpp << ${VPP_NEXT_SERIES}~")
    if [[ "${LOOSE_VPP_DEP}" -eq 0 ]] && command -v dpkg >/dev/null 2>&1 && command -v ldd >/dev/null 2>&1; then
      CRYPTO_LIB_PATH="$(ldd "${PPPOECLIENT_SO}" | awk '/libcrypto\.so/{print $3; exit}')"
      if [[ -n "${CRYPTO_LIB_PATH}" && -e "${CRYPTO_LIB_PATH}" ]]; then
        CRYPTO_DEB_PKG="$(dpkg -S "$(readlink -f "${CRYPTO_LIB_PATH}")" 2>/dev/null | head -n 1 | cut -d: -f1 || true)"
        if [[ -n "${CRYPTO_DEB_PKG}" ]]; then
          echo "Detected Debian/Ubuntu OpenSSL runtime package: ${CRYPTO_DEB_PKG}"
          VPP_DEPENDS_ARGS+=(-d "${CRYPTO_DEB_PKG}")
        fi
      fi
    fi
  else
    VPP_DEPENDS_ARGS=(-d "vpp >= ${VPP_VERSION}" -d "vpp < ${VPP_NEXT_SERIES}")
  fi
fi

rm -f "${OUTPUT_DIR}/${ASSET_NAME}"

FPM_ARGS=(
  -s dir
  -t "${PACKAGE_TYPE}"
  -n "${PACKAGE_NAME}"
  -v "${VPP_VERSION}"
  --iteration "${PACKAGE_ITERATION}"
  -a "${PACKAGE_ARCH}"
  --description "Prebuilt VPP PPPoE client plugin for ${VPP_REF} (source ${VPP_REPO_URL}@${VPP_REF_LABEL} ${VPP_COMMIT_SHORT})"
  --url "https://github.com/Hi-Jiajun/vpp-pppoeclient"
  --license "Apache-2.0 AND BSD-Attribution-HPND-disclaimer AND HPND-INRIA-IMAG AND Mackerras-3-Clause AND Mackerras-3-Clause-acknowledgment"
  --maintainer "Jiajun Liang"
  --package "${OUTPUT_DIR}/${ASSET_NAME}"
  -C "${PKGROOT}"
  "${VPP_DEPENDS_ARGS[@]}"
  .
)

echo "Packaging ${ASSET_NAME}"
fpm "${FPM_ARGS[@]}"

echo "Built asset:"
echo "  ${OUTPUT_DIR}/${ASSET_NAME}"
