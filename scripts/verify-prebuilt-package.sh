#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

PACKAGE_TYPE=""
PACKAGE_FILE=""
PLUGIN_LIB_DIR=""
VPP_DEP_MODE="strict"
EXPECTED_VPP_VERSION=""
API_FILE=""
VPP_BIN=""
VPP_LIB_DIR=""
VPP_PLUGIN_DIR=""
REQUIRE_VPP_LOAD_SMOKE=0
EXPECT_SOURCE_SHA=""
EXPECT_MASTER_SHA=""
EXPECT_PACKAGING_SHA=""
EXPECT_HOST_SHA=""
EXPECT_PLUGIN_TREE=""

usage() {
  cat <<'EOF'
Usage: scripts/verify-prebuilt-package.sh [options]

Options:
  --package-type <type>          deb or rpm
  --package-file <path>          Built package path
  --plugin-lib-dir <path>        Expected plugin install directory
  --vpp-dep-mode <strict|loose>  Expected vpp dependency policy (default: strict)
  --expected-vpp-version <ver>   Expected VPP exact version (strict) or series (loose)
  --api-file <path>              Optional pppoeclient.api file to cross-check every RPC definition
  --expect-source-sha <sha40>    Assert PROVENANCE-MANIFEST.txt UPSTREAM_SOURCE_VPP_COMMIT (S) equals this SHA
  --expect-master-sha <sha40>    Assert PROVENANCE-MANIFEST.txt PLUGIN_SNAPSHOT_COMMIT (M) equals this SHA
  --expect-plugin-tree <sha40>   Assert PROVENANCE-MANIFEST.txt PLUGIN_SNAPSHOT_TREE (T) equals this SHA
  --expect-packaging-sha <sha40> Assert PROVENANCE-MANIFEST.txt PACKAGING_MAIN_COMMIT (P) equals this SHA
  --expect-host-sha <sha40>      Assert PROVENANCE-MANIFEST.txt HOST_VPP_COMMIT (H) equals this SHA
  --vpp-bin <path>               Optional host VPP executable for real plugin load smoke test
  --vpp-lib-dir <path>           Optional colon-separated LD_LIBRARY_PATH for --vpp-bin
  --vpp-plugin-dir <path>        Optional directory containing companion ppp/dhcp plugins
  --require-vpp-load-smoke       Fail if --vpp-bin is not provided or smoke load fails
  -h, --help                     Show this help text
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
    --package-type) require_arg "$@"; PACKAGE_TYPE="$2"; shift 2 ;;
    --package-file) require_arg "$@"; PACKAGE_FILE="$2"; shift 2 ;;
    --plugin-lib-dir) require_arg "$@"; PLUGIN_LIB_DIR="$2"; shift 2 ;;
    --vpp-dep-mode) require_arg "$@"; VPP_DEP_MODE="$2"; shift 2 ;;
    --expected-vpp-version) require_arg "$@"; EXPECTED_VPP_VERSION="$2"; shift 2 ;;
    --api-file) require_arg "$@"; API_FILE="$2"; shift 2 ;;
    --expect-source-sha) require_arg "$@"; EXPECT_SOURCE_SHA="$2"; shift 2 ;;
    --expect-master-sha) require_arg "$@"; EXPECT_MASTER_SHA="$2"; shift 2 ;;
    --expect-plugin-tree) require_arg "$@"; EXPECT_PLUGIN_TREE="$2"; shift 2 ;;
    --expect-packaging-sha) require_arg "$@"; EXPECT_PACKAGING_SHA="$2"; shift 2 ;;
    --expect-host-sha) require_arg "$@"; EXPECT_HOST_SHA="$2"; shift 2 ;;
    --vpp-bin) require_arg "$@"; VPP_BIN="$2"; shift 2 ;;
    --vpp-lib-dir) require_arg "$@"; VPP_LIB_DIR="$2"; shift 2 ;;
    --vpp-plugin-dir) require_arg "$@"; VPP_PLUGIN_DIR="$2"; shift 2 ;;
    --require-vpp-load-smoke) REQUIRE_VPP_LOAD_SMOKE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "${PACKAGE_TYPE}" || -z "${PACKAGE_FILE}" || -z "${PLUGIN_LIB_DIR}" ]]; then
  echo "Missing required arguments" >&2
  usage >&2
  exit 1
fi

if [[ "${VPP_DEP_MODE}" != "strict" && "${VPP_DEP_MODE}" != "loose" ]]; then
  echo "Unsupported --vpp-dep-mode '${VPP_DEP_MODE}' (expected strict or loose)" >&2
  exit 1
fi

if [[ ! -f "${PACKAGE_FILE}" ]]; then
  echo "Package file not found: ${PACKAGE_FILE}" >&2
  exit 1
fi

if [[ -n "${API_FILE}" && ! -f "${API_FILE}" ]]; then
  echo "API file not found: ${API_FILE}" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGE_FILE="$(cd "$(dirname "${PACKAGE_FILE}")" && pwd)/$(basename "${PACKAGE_FILE}")"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Required command not found: $1" >&2
    exit 1
  fi
}

# Formal verification mode requires readelf unconditionally (never silently skip ELF checks).
require_cmd readelf
require_cmd python3
require_cmd od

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

verify_vpp_dependencies() {
  local pkg_type="$1"
  local dep_mode="$2"
  local expected_ver="$3"
  local raw_deps="$4"
  local manifest_path="$5"

  python3 - "${pkg_type}" "${dep_mode}" "${expected_ver}" "${raw_deps}" "${manifest_path}" "${SCRIPT_DIR}/compute-vpp-depends.sh" <<'PY'
import re
import subprocess
import sys

pkg_type, dep_mode, expected_ver, raw, manifest_path, compute_script = sys.argv[1:7]

# Parse package-level vpp constraints (strictly capture EVERY vpp / vpp:<arch> entry,
# including architecture-qualified, OR-alternative, unversioned, or malformed vpp entries) (P1-C & P1-04).
actual = []
if pkg_type == "deb":
    for token in raw.split(","):
        tok = token.strip()
        if not tok:
            continue
        # Inspect alternatives separated by '|' as well so "other | vpp:amd64 (...)" cannot slip through.
        alts = [a.strip() for a in tok.split("|")]
        touches_vpp = any(re.match(r"^vpp(?::[^\s(|]+)?(?:$|[\s(])", a) for a in alts)
        if not touches_vpp:
            continue
        if len(alts) > 1:
            actual.append(("INVALID", tok))
            continue
        # Reject architecture-qualified vpp:<arch> entries (e.g. vpp:amd64, vpp:any) or malformed tokens.
        if re.match(r"^vpp:", tok):
            actual.append(("INVALID", tok))
            continue
        m = re.match(r"^vpp\s*\(\s*(>=|<=|<<|>>|=)\s*([^)\s]+)\s*\)$", tok)
        if m:
            actual.append((m.group(1), m.group(2)))
        else:
            actual.append(("INVALID", tok))
elif pkg_type == "rpm":
    for line in raw.splitlines():
        tok = line.strip()
        if not tok:
            continue
        if not re.match(r"^vpp(?:\(|:|$|\s)", tok):
            continue
        m = re.match(r"^vpp\s*(>=|<=|<|>|=)\s*(\S+)$", tok)
        if m:
            actual.append((m.group(1), m.group(2)))
        else:
            actual.append(("INVALID", tok))
else:
    raise SystemExit(f"Unsupported package type: {pkg_type}")

if not actual:
    raise SystemExit(f"Missing vpp dependency in {pkg_type} metadata: {raw!r}")

if any(op == "INVALID" for op, _ in actual):
    raise SystemExit(f"Unversioned, arch-qualified, alternative, or malformed vpp dependency entry: {actual}")

# Load package manifest version fields as fallback reference when --expected-vpp-version is omitted.
kv = {}
with open(manifest_path, "r", encoding="utf-8") as mf:
    for line in mf:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()

# Derive the authoritative reference version for compute-vpp-depends.sh.
if dep_mode == "strict":
    exact_ref = expected_ver or kv.get("VPP_DEPENDENCY_EXACT", "")
    if not exact_ref:
        # Infer from <= constraint only if manifest omitted it, then validate via compute-vpp-depends.sh.
        le_cands = [v for op, v in actual if op == "<="]
        if len(le_cands) != 1:
            raise SystemExit(
                f"Strict mode requires --expected-vpp-version or single '<=' constraint; got {actual}"
            )
        exact_ref = le_cands[0]
    series_m = re.match(r"^([0-9]+\.[0-9]+(?:\.[0-9]+)?)", exact_ref)
    if not series_m:
        raise SystemExit(f"Cannot parse VPP series from strict version '{exact_ref}'")
    series_ref = series_m.group(1)
    cmd = [
        compute_script,
        "--package-type", pkg_type,
        "--vpp-version", series_ref,
        "--vpp-exact-version", exact_ref,
    ]
else:
    series_ref = expected_ver or kv.get("HOST_VPP_VERSION", "")
    if not series_ref:
        ge_cands = [v for op, v in actual if op == ">="]
        if len(ge_cands) != 1:
            raise SystemExit(
                f"Loose mode requires --expected-vpp-version or single '>=' constraint; got {actual}"
            )
        series_ref = ge_cands[0]
    cmd = [
        compute_script,
        "--package-type", pkg_type,
        "--vpp-version", series_ref,
        "--loose-vpp-dep",
    ]

proc = subprocess.run(cmd, text=True, capture_output=True)
if proc.returncode != 0:
    raise SystemExit(f"compute-vpp-depends.sh rejected expected version: {proc.stderr.strip()}")

expected = []
for line in proc.stdout.splitlines():
    line = line.strip()
    if not line:
        continue
    m = re.match(r"^vpp\s*(>=|<=|<<|<|>|=)\s*(\S+)$", line)
    if not m:
        raise SystemExit(f"Unexpected compute-vpp-depends.sh output line: {line!r}")
    expected.append((m.group(1), m.group(2)))

# Exact multiset equality against the sole permitted vpp dependency set (P1-C).
if sorted(actual) != sorted(expected):
    raise SystemExit(
        f"{pkg_type} vpp dependency mismatch ({dep_mode}): "
        f"actual={sorted(actual)} != expected={sorted(expected)}"
    )

print(f"Verified {pkg_type} vpp dependencies ({dep_mode}): exact match {sorted(actual)}")
PY
}

verify_elf() {
  local path="$1"
  local magic
  magic="$(od -An -tx1 -N4 "${path}" | tr -d ' \n')"
  if [[ "${magic}" != "7f454c46" ]]; then
    echo "Expected ELF shared object, got unexpected header for: ${path}" >&2
    exit 1
  fi

  local dyn_out
  dyn_out="$(readelf -dW "${path}")"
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

  # Strictly require an explicit GNU_STACK program header with NO executable 'E' flag (P1-G).
  local phdr_out
  phdr_out="$(readelf -lW "${path}")"
  if ! awk '
    $1 == "GNU_STACK" {
      seen = 1
      for (i = 2; i <= NF; i++) {
        if ($i ~ /^[RWE]+$/) {
          if (index($i, "E") > 0) exec_stack = 1
        }
      }
    }
    END { exit !(seen == 1 && exec_stack == 0) }
  ' <<<"${phdr_out}"; then
    echo "Security check failed: missing GNU_STACK header or executable stack (E flag) in ${path}" >&2
    grep 'GNU_STACK' <<<"${phdr_out}" >&2 || true
    exit 1
  fi

  if ! readelf --dyn-syms -W "${path}" | awk '$1 ~ /^[0-9]+:$/ && $7 != "UND" && $8 ~ /^vlib_plugin_registration(@|$)/ { found=1 } END { exit !found }'; then
    echo "Expected defined exported vlib_plugin_registration symbol in ${path}" >&2
    exit 1
  fi
}

verify_json() {
  local json_path="$1"
  local api_file="$2"
  python3 - "${json_path}" "${api_file}" <<'PY'
import json
import re
import sys

json_path, api_file = sys.argv[1], sys.argv[2]

with open(json_path, "r", encoding="utf-8") as f:
    data = json.load(f)

if "vl_api_version" not in data:
    raise SystemExit("Missing vl_api_version in API JSON")

msg_names = {m[0] for m in data.get("messages", []) if isinstance(m, list) and m}

# Baseline complete set of all RPC messages defined in pppoeclient.api (12 messages).
required_messages = {
    "pppoeclient_add_del",
    "pppoeclient_add_del_reply",
    "pppoeclient_set_options",
    "pppoeclient_set_options_reply",
    "pppoeclient_session_action",
    "pppoeclient_session_action_reply",
    "pppoeclient_dump",
    "pppoeclient_details",
    "pppoeclient_control_history_dump",
    "pppoeclient_control_history_clear",
    "pppoeclient_control_history_clear_reply",
    "pppoeclient_control_history_details",
}

expected_api_version = None
if api_file:
    with open(api_file, "r", encoding="utf-8") as af:
        api_text = af.read()
    api_text = re.sub(r"/\*.*?\*/", "", api_text, flags=re.DOTALL)
    api_text = re.sub(r"//[^\n]*", "", api_text)

    ver_m = re.search(r'\boption\s+version\s*=\s*"([^"]+)"\s*;', api_text)
    if ver_m:
        expected_api_version = ver_m.group(1)

    parsed_msgs = set()
    for dm in re.finditer(r"^\s*((?:[a-z_]+\s+)*)define\s+([a-zA-Z0-9_]+)\b", api_text, re.MULTILINE):
        modifiers = dm.group(1).split()
        name = dm.group(2)
        parsed_msgs.add(name)
        if "autoreply" in modifiers:
            parsed_msgs.add(f"{name}_reply")
    if not parsed_msgs:
        raise SystemExit(f"Failed to parse any define messages from {api_file}")
    required_messages |= parsed_msgs

missing = sorted(required_messages - msg_names)
if missing:
    raise SystemExit(f"Missing expected API messages in API JSON: {', '.join(missing)}")

if expected_api_version is not None:
    actual_ver = data.get("options", {}).get("version")
    if actual_ver != expected_api_version:
        raise SystemExit(
            f"API JSON options.version mismatch: expected {expected_api_version!r}, got {actual_ver!r}"
        )

print(f"Verified API JSON: all {len(required_messages)} expected pppoeclient.api RPC messages present.")
PY
}

verify_provenance_manifest() {
  local manifest="$1"
  local dep_mode="$2"
  python3 - \
    "${manifest}" \
    "${dep_mode}" \
    "${EXPECT_SOURCE_SHA}" \
    "${EXPECT_MASTER_SHA}" \
    "${EXPECT_PLUGIN_TREE}" \
    "${EXPECT_PACKAGING_SHA}" \
    "${EXPECT_HOST_SHA}" <<'PY'
import re
import sys

(
    manifest_path,
    expected_mode,
    exp_s,
    exp_m,
    exp_t,
    exp_p,
    exp_h,
) = sys.argv[1:8]

kv = {}
with open(manifest_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()

if kv.get("LICENSE") != "Apache-2.0":
    raise SystemExit(f"PROVENANCE-MANIFEST.txt LICENSE must be Apache-2.0, got {kv.get('LICENSE')!r}")

sha40_re = re.compile(r"^[0-9a-f]{40}$")
required_sha_fields = [
    ("UPSTREAM_SOURCE_VPP_COMMIT", exp_s),
    ("PLUGIN_SNAPSHOT_COMMIT", exp_m),
    ("PLUGIN_SNAPSHOT_TREE", exp_t),
    ("PACKAGING_MAIN_COMMIT", exp_p),
    ("HOST_VPP_COMMIT", exp_h),
]

for key, expected_val in required_sha_fields:
    actual_val = kv.get(key, "")
    if not sha40_re.match(actual_val):
        raise SystemExit(
            f"PROVENANCE-MANIFEST.txt {key} must be a 40-char lowercase hex SHA (never unavailable), got {actual_val!r}"
        )
    if expected_val:
        norm_exp = expected_val.lower()
        if not sha40_re.match(norm_exp):
            raise SystemExit(f"Expected value for {key} is not a 40-char hex SHA: {expected_val!r}")
        if actual_val != norm_exp:
            raise SystemExit(
                f"PROVENANCE-MANIFEST.txt {key} mismatch: actual={actual_val} != expected={norm_exp}"
            )

actual_mode = kv.get("VPP_DEPENDENCY_MODE", "")
if actual_mode != expected_mode:
    raise SystemExit(
        f"PROVENANCE-MANIFEST.txt VPP_DEPENDENCY_MODE mismatch: expected {expected_mode!r}, got {actual_mode!r}"
    )

print("Verified package PROVENANCE-MANIFEST.txt (strict 40-char S/M/T/P/H + value equality + dependency mode).")
PY
}

run_vpp_load_smoke() {
  local plugin_so="$1"
  local work_dir="$2"

  if [[ -z "${VPP_BIN}" ]]; then
    if [[ "${REQUIRE_VPP_LOAD_SMOKE}" -eq 1 ]]; then
      echo "ERROR: --require-vpp-load-smoke specified, but --vpp-bin was not provided" >&2
      exit 1
    fi
    echo "Optional host VPP plugin load smoke skipped (pass --vpp-bin to enable)."
    return 0
  fi

  if [[ ! -x "${VPP_BIN}" ]]; then
    echo "ERROR: Host VPP binary not executable: ${VPP_BIN}" >&2
    exit 1
  fi

  local smoke_dir="${work_dir}/vpp-load-smoke"
  local smoke_plugins="${smoke_dir}/plugins"
  local smoke_stdout="${smoke_dir}/vpp-stdout.log"
  local smoke_log="${smoke_dir}/vpp.log"
  local smoke_cli_out="${smoke_dir}/vpp-cli.log"
  local smoke_conf="${smoke_dir}/startup.conf"
  local smoke_sock="${smoke_dir}/cli.sock"
  local prefix="vpp-smoke-$$"
  mkdir -p "${smoke_plugins}"

  cp "${plugin_so}" "${smoke_plugins}/pppoeclient_plugin.so"

  local extra_plugin_cfg=""
  if [[ -n "${VPP_PLUGIN_DIR}" && -d "${VPP_PLUGIN_DIR}" ]]; then
    for comp in ppp_plugin.so dhcp_plugin.so; do
      if [[ -f "${VPP_PLUGIN_DIR}/${comp}" ]]; then
        cp "${VPP_PLUGIN_DIR}/${comp}" "${smoke_plugins}/${comp}"
        extra_plugin_cfg+="  plugin ${comp} { enable }"$'\n'
      fi
    done
  fi

  local ld_path="${VPP_LIB_DIR}"
  if [[ -n "${LD_LIBRARY_PATH:-}" ]]; then
    ld_path="${ld_path:+${ld_path}:}${LD_LIBRARY_PATH}"
  fi
  if command -v ldd >/dev/null 2>&1; then
    local ldd_out
    ldd_out="$(LD_LIBRARY_PATH="${ld_path}" ldd "${smoke_plugins}/pppoeclient_plugin.so" 2>&1 || true)"
    if grep -q "not found" <<<"${ldd_out}"; then
      echo "ERROR: Unresolved DT_NEEDED library in pppoeclient_plugin.so:" >&2
      echo "${ldd_out}" >&2
      exit 1
    fi
  fi

  cat > "${smoke_conf}" <<EOF
unix {
  nodaemon
  runtime-dir ${smoke_dir}
  cli-listen ${smoke_sock}
  cli-no-pager
  pidfile ${smoke_dir}/vpp.pid
  log ${smoke_log}
  nosyslog
}
api-segment {
  prefix ${prefix}
}
memory {
  main-heap-size 512M
  main-heap-page-size 4K
}
statseg {
  size 64M
  page-size 4K
  socket-name ${smoke_dir}/stats.sock
}
buffers {
  buffers-per-numa 1024
  page-size 4K
}
plugins {
  path ${smoke_plugins}
  plugin default { disable }
${extra_plugin_cfg}  plugin pppoeclient_plugin.so { enable }
}
EOF

  LD_LIBRARY_PATH="${ld_path}" "${VPP_BIN}" -c "${smoke_conf}" > "${smoke_stdout}" 2>&1 &
  local vpp_pid=$!

  local ready=0
  for _ in $(seq 1 100); do
    if [[ -S "${smoke_sock}" ]]; then
      ready=1
      break
    fi
    if ! kill -0 "${vpp_pid}" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done

  local cli_rc=0
  if [[ "${ready}" -eq 1 ]]; then
    set +e
    python3 - "${smoke_sock}" > "${smoke_cli_out}" 2>&1 <<'PY'
import socket
import sys
import time

sock_path = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5.0)
s.connect(sock_path)

def drain(timeout=0.3):
    chunks = []
    s.settimeout(timeout)
    while True:
        try:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data)
        except socket.timeout:
            break
    return b"".join(chunks).decode("utf-8", errors="replace")

time.sleep(0.15)
drain(0.2)

for cmd in ("show plugins", "show pppoe client"):
    s.sendall((cmd + "\n").encode("utf-8"))
    time.sleep(0.15)
    out = drain(0.4)
    print(f"=== CMD: {cmd} ===")
    print(out)

s.close()
PY
    cli_rc=$?
    set -e
  else
    cli_rc=1
  fi

  if kill -0 "${vpp_pid}" 2>/dev/null; then
    kill -TERM "${vpp_pid}" 2>/dev/null || true
    for _ in $(seq 1 50); do
      if ! kill -0 "${vpp_pid}" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "${vpp_pid}" 2>/dev/null; then
      kill -KILL "${vpp_pid}" 2>/dev/null || true
    fi
  fi
  set +e
  wait "${vpp_pid}"
  local vpp_rc=$?
  set -e

  local combined_log="${smoke_dir}/combined.log"
  cat "${smoke_stdout}" "${smoke_log}" "${smoke_cli_out}" 2>/dev/null > "${combined_log}" || true

  if [[ "${ready}" -ne 1 || "${cli_rc}" -ne 0 ]]; then
    echo "ERROR: Host VPP plugin load smoke failed to initialize CLI socket (ready=${ready} cli_rc=${cli_rc} vpp_rc=${vpp_rc})" >&2
    cat "${combined_log}" >&2
    exit 1
  fi

  if [[ "${vpp_rc}" -ne 0 && "${vpp_rc}" -ne 143 ]]; then
    echo "ERROR: Host VPP exited abnormally during plugin load smoke (exit code ${vpp_rc})" >&2
    cat "${combined_log}" >&2
    exit 1
  fi

  if grep -Eiq 'undefined symbol|load_one_plugin:.*pppoeclient_plugin\.so.*(fail|error|disabl|undefined)' "${combined_log}"; then
    echo "ERROR: Host VPP reported plugin load/symbol error for pppoeclient_plugin.so:" >&2
    cat "${combined_log}" >&2
    exit 1
  fi

  if ! grep -q 'pppoeclient_plugin\.so' "${smoke_cli_out}"; then
    echo "ERROR: Host VPP 'show plugins' did not list pppoeclient_plugin.so:" >&2
    cat "${combined_log}" >&2
    exit 1
  fi

  if grep -Eiq "show pppoe client:.*unknown input|unknown input.*pppoe" "${smoke_cli_out}"; then
    echo "ERROR: Host VPP did not register 'show pppoe client' CLI from pppoeclient_plugin.so:" >&2
    cat "${combined_log}" >&2
    exit 1
  fi

  # Positive functional CLI output assertion (P1-G).
  if ! grep -q 'No pppoe clients configured' "${smoke_cli_out}"; then
    echo "ERROR: Host VPP 'show pppoe client' did not emit expected positive output ('No pppoe clients configured'):" >&2
    cat "${combined_log}" >&2
    exit 1
  fi

  echo "Verified host VPP plugin load smoke: pppoeclient_plugin.so loaded cleanly and 'show pppoe client' responded as expected."
}

cleanup_dir() {
  local d="$1"
  if [[ -n "${d}" && -d "${d}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${d}"
  fi
}

TMP_BASE="${RUNNER_TEMP:-${TMPDIR:-${HOME}/.cache/dsh-tmp}}"
mkdir -p "${TMP_BASE}"
WORK_ROOT="$(mktemp -d "${TMP_BASE}/pkg-verify.XXXXXX")"
trap 'cleanup_dir "${WORK_ROOT}"' EXIT
ROOTDIR="${WORK_ROOT}/root"
mkdir -p "${ROOTDIR}"

RAW_VPP_DEPS=""
case "${PACKAGE_TYPE}" in
  deb)
    require_cmd dpkg-deb

    RAW_VPP_DEPS="$(dpkg-deb -f "${PACKAGE_FILE}" Depends || true)"
    dpkg-deb --info "${PACKAGE_FILE}" >/dev/null
    dpkg-deb --contents "${PACKAGE_FILE}" >/dev/null
    dpkg-deb --extract "${PACKAGE_FILE}" "${ROOTDIR}"
    ;;
  rpm)
    require_cmd rpm
    require_cmd rpm2cpio
    require_cmd cpio

    RAW_VPP_DEPS="$(rpm -qpR "${PACKAGE_FILE}")"
    rpm -qpi "${PACKAGE_FILE}" >/dev/null
    rpm -qpl "${PACKAGE_FILE}" >/dev/null
    rpm2cpio "${PACKAGE_FILE}" > "${WORK_ROOT}/package.cpio"
    (cd "${ROOTDIR}" && cpio -idmu --quiet < "${WORK_ROOT}/package.cpio")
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
PACKAGE_PROVENANCE="${ROOTDIR}/usr/share/doc/vpp-pppoeclient-plugins/PROVENANCE-MANIFEST.txt"

expect_file "${PPPOECLIENT_SO}"
expect_file "${PPPOECLIENT_API}"
expect_file "${PACKAGE_README}"
expect_file "${PACKAGE_LICENSE}"
expect_file "${PACKAGE_THIRD_PARTY_LICENSES}"
expect_file "${PACKAGE_NOTICE}"
expect_file "${PACKAGE_PROVENANCE}"

verify_provenance_manifest "${PACKAGE_PROVENANCE}" "${VPP_DEP_MODE}"
verify_vpp_dependencies "${PACKAGE_TYPE}" "${VPP_DEP_MODE}" "${EXPECTED_VPP_VERSION}" "${RAW_VPP_DEPS}" "${PACKAGE_PROVENANCE}"
verify_elf "${PPPOECLIENT_SO}"
verify_json "${PPPOECLIENT_API}" "${API_FILE}"
run_vpp_load_smoke "${PPPOECLIENT_SO}" "${WORK_ROOT}"

echo "Verified package smoke test: ${PACKAGE_FILE}"
