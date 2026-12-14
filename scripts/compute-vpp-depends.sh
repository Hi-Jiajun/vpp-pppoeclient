#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

PACKAGE_TYPE=""
VPP_VERSION=""
VPP_EXACT_VERSION=""
LOOSE_VPP_DEP=0

usage() {
  cat <<'EOF'
Usage: scripts/compute-vpp-depends.sh [options]

Outputs one fpm -d dependency specification per line for DEB or RPM packages:
  - Strict mode (default): tightly binds the host VPP build version/commit
    using "vpp >= <exact>~" and "vpp <= <exact>" (accepts exact build and
    optional ~b<N> CI build suffixes while rejecting adjacent commits/ABIs).
  - Loose mode (--loose-vpp-dep): uses series-wide range
    ("vpp >= X.Y" and "vpp << X.next~" for DEB, "vpp < X.next" for RPM).

Options:
  --package-type <deb|rpm>        Target package format
  --vpp-version <X.Y[.Z]>         Parsed VPP series version (e.g. 27.02 or 26.10.1)
  --vpp-exact-version <ver>       Exact host VPP package version string
                                  (from VPP src/scripts/version or rpm-string)
  --loose-vpp-dep                 Emit series-wide range instead of strict lock
  -h, --help                      Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --package-type)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Option $1 requires a non-empty value" >&2
        exit 1
      fi
      PACKAGE_TYPE="$2"
      shift 2
      ;;
    --vpp-version)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Option $1 requires a non-empty value" >&2
        exit 1
      fi
      VPP_VERSION="$2"
      shift 2
      ;;
    --vpp-exact-version)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Option $1 requires a non-empty value" >&2
        exit 1
      fi
      VPP_EXACT_VERSION="$2"
      shift 2
      ;;
    --loose-vpp-dep)
      LOOSE_VPP_DEP=1
      shift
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

if [[ "${PACKAGE_TYPE}" != "deb" && "${PACKAGE_TYPE}" != "rpm" ]]; then
  echo "ERROR: --package-type must be 'deb' or 'rpm'" >&2
  exit 1
fi

if [[ -z "${VPP_VERSION}" ]]; then
  echo "ERROR: --vpp-version is required" >&2
  exit 1
fi

if [[ "${LOOSE_VPP_DEP}" -eq 0 ]]; then
  if [[ -z "${VPP_EXACT_VERSION}" ]]; then
    echo "ERROR: --vpp-exact-version is required in strict mode (without --loose-vpp-dep)" >&2
    exit 1
  fi
  # Strip any accidental trailing -dirty suffix and validate syntax.
  exact="${VPP_EXACT_VERSION%-dirty}"
  if [[ ! "${exact}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?-[A-Za-z0-9._~-]+$ ]]; then
    echo "ERROR: Invalid exact VPP version string for strict dependency lock: '${exact}'" >&2
    exit 1
  fi
  if [[ "${PACKAGE_TYPE}" == "rpm" && "${exact}" == *-*~*-* ]]; then
    # Normalize DEB snapshot hyphen before git hash into RPM underscore form if needed.
    exact="$(echo "${exact}" | sed -E 's/(~[0-9]+)-g([0-9a-f]+)/\1_g\2/')"
  fi
  printf 'vpp >= %s~\n' "${exact}"
  printf 'vpp <= %s\n' "${exact}"
  exit 0
fi

# Loose mode: series-wide bounds only when explicitly requested.
# Normalize patch releases (e.g. 26.10.1 -> 26.10) to the series start.
if [[ ! "${VPP_VERSION}" =~ ^([0-9]+)\.([0-9]+)(\.[0-9]+)?$ ]]; then
  echo "ERROR: Cannot compute series-wide range from VPP version '${VPP_VERSION}'" >&2
  exit 1
fi

VPP_SERIES_YEAR="${BASH_REMATCH[1]}"
VPP_SERIES_MONTH="${BASH_REMATCH[2]}"
VPP_SERIES_START="${VPP_SERIES_YEAR}.${VPP_SERIES_MONTH}"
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
  printf 'vpp >= %s\n' "${VPP_SERIES_START}"
  printf 'vpp << %s~\n' "${VPP_NEXT_SERIES}"
else
  printf 'vpp >= %s\n' "${VPP_SERIES_START}"
  printf 'vpp < %s\n' "${VPP_NEXT_SERIES}"
fi
