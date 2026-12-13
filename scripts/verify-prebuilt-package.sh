#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

PACKAGE_TYPE=""
PACKAGE_FILE=""
PLUGIN_LIB_DIR=""

usage() {
  cat <<'EOF'
Usage: scripts/verify-prebuilt-package.sh [options]

Options:
  --package-type <type>    deb or rpm
  --package-file <path>    Built package path
  --plugin-lib-dir <path>  Expected plugin install directory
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
    --package-type)
      require_arg "$@"
      PACKAGE_TYPE="$2"
      shift 2
      ;;
    --package-file)
      require_arg "$@"
      PACKAGE_FILE="$2"
      shift 2
      ;;
    --plugin-lib-dir)
      require_arg "$@"
      PLUGIN_LIB_DIR="$2"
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

if [[ -z "${PACKAGE_TYPE}" || -z "${PACKAGE_FILE}" || -z "${PLUGIN_LIB_DIR}" ]]; then
  echo "Missing required arguments" >&2
  usage >&2
  exit 1
fi

if [[ ! -f "${PACKAGE_FILE}" ]]; then
  echo "Package file not found: ${PACKAGE_FILE}" >&2
  exit 1
fi

PACKAGE_FILE="$(cd "$(dirname "${PACKAGE_FILE}")" && pwd)/$(basename "${PACKAGE_FILE}")"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Required command not found: $1" >&2
    exit 1
  fi
}

expect_file() {
  local path="$1"
  if [[ ! -f "${path}" ]]; then
    echo "Expected file missing: ${path}" >&2
    exit 1
  fi
  if [[ ! -s "${path}" ]]; then
    echo "Expected file is empty: ${path}" >&2
    exit 1
  fi
}

verify_elf() {
  local path="$1"
  local magic
  magic="$(od -An -tx1 -N4 "${path}" | tr -d ' \n')"
  if [[ "${magic}" != "7f454c46" ]]; then
    echo "Expected ELF shared object, got unexpected header for: ${path}" >&2
    exit 1
  fi

  if command -v readelf >/dev/null 2>&1; then
    local dyn_out
    dyn_out="$(readelf -d "${path}")"
    if grep -Eq '\((RPATH|RUNPATH)\)' <<<"${dyn_out}"; then
      echo "Security check failed: unexpected RPATH/RUNPATH found in ${path}:" >&2
      grep -E '\((RPATH|RUNPATH)\)' <<<"${dyn_out}" >&2
      exit 1
    fi
    if grep -Eq 'lib(crypto|ssl)\.so' <<<"${dyn_out}"; then
      echo "Security/dependency check failed: unexpected OpenSSL dependency in ${path}" >&2
      grep -E 'lib(crypto|ssl)\.so' <<<"${dyn_out}" >&2
      exit 1
    fi
    if readelf -lW "${path}" | grep 'GNU_STACK' | grep -q 'RWE'; then
      echo "Security check failed: executable stack (GNU_STACK RWE) in ${path}" >&2
      exit 1
    fi
    if ! readelf --dyn-syms -W "${path}" | grep -q 'vlib_plugin_registration'; then
      echo "Expected exported vlib_plugin_registration symbol in ${path}" >&2
      exit 1
    fi
  fi
}

verify_json() {
  local path="$1"
  python3 - "$path" <<'EOF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)

if "vl_api_version" not in data:
    raise SystemExit("Missing vl_api_version in API JSON")

msg_names = {m[0] for m in data.get("messages", []) if isinstance(m, list) and m}
for required in ("pppoeclient_add_del", "pppoeclient_details", "pppoeclient_set_options"):
    if required not in msg_names:
        raise SystemExit(f"Missing expected API message {required} in API JSON")
EOF
}

cleanup_dir() {
  local d="$1"
  if [[ -n "${d}" && -d "${d}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${d}"
  fi
}

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/pkg-verify.XXXXXX")"
trap 'cleanup_dir "${WORK_ROOT}"' EXIT
ROOTDIR="${WORK_ROOT}/root"
mkdir -p "${ROOTDIR}"

case "${PACKAGE_TYPE}" in
  deb)
    require_cmd dpkg-deb
    require_cmd python3

    package_depends="$(dpkg-deb -f "${PACKAGE_FILE}" Depends || true)"
    if [[ "${package_depends}" != *vpp* ]]; then
      echo "Expected package dependency on vpp, got: ${package_depends}" >&2
      exit 1
    fi

    dpkg-deb --info "${PACKAGE_FILE}" >/dev/null
    dpkg-deb --contents "${PACKAGE_FILE}" >/dev/null
    dpkg-deb --extract "${PACKAGE_FILE}" "${ROOTDIR}"
    ;;
  rpm)
    require_cmd rpm
    require_cmd rpm2cpio
    require_cmd cpio
    require_cmd python3

    package_requires="$(rpm -qpR "${PACKAGE_FILE}")"
    if ! grep -Eq '^vpp([[:space:]]|$)' <<<"${package_requires}"; then
      echo "Expected package dependency on vpp, got:" >&2
      echo "${package_requires}" >&2
      exit 1
    fi

    rpm -qpi "${PACKAGE_FILE}" >/dev/null
    rpm -qpl "${PACKAGE_FILE}" >/dev/null
    rpm2cpio "${PACKAGE_FILE}" | (cd "${ROOTDIR}" && cpio -idmu --quiet)
    ;;
  *)
    echo "Unsupported package type: ${PACKAGE_TYPE}" >&2
    exit 1
    ;;
esac

PPPOECLIENT_SO="${ROOTDIR}${PLUGIN_LIB_DIR}/pppoeclient_plugin.so"
PPPOECLIENT_API="${ROOTDIR}/usr/share/vpp/api/plugins/pppoeclient.api.json"
PACKAGE_README="${ROOTDIR}/usr/share/doc/vpp-pppoeclient-plugins/README.md"
PACKAGE_LICENSE="${ROOTDIR}/usr/share/doc/vpp-pppoeclient-plugins/LICENSE"
PACKAGE_THIRD_PARTY_LICENSES="${ROOTDIR}/usr/share/doc/vpp-pppoeclient-plugins/THIRD_PARTY_LICENSES.md"
PACKAGE_NOTICE="${ROOTDIR}/usr/share/doc/vpp-pppoeclient-plugins/NOTICE"

expect_file "${PPPOECLIENT_SO}"
expect_file "${PPPOECLIENT_API}"
expect_file "${PACKAGE_README}"
expect_file "${PACKAGE_LICENSE}"
expect_file "${PACKAGE_THIRD_PARTY_LICENSES}"
expect_file "${PACKAGE_NOTICE}"

verify_elf "${PPPOECLIENT_SO}"
verify_json "${PPPOECLIENT_API}"

echo "Verified package smoke test: ${PACKAGE_FILE}"
