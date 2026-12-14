#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TMP_BASE="${RUNNER_TEMP:-${TMPDIR:-${HOME}/.cache/dsh-tmp}}"
mkdir -p "${TMP_BASE}"
WORK_ROOT="$(mktemp -d "${TMP_BASE}/vpp-pppoeclient-guards-test.XXXXXX")"
cleanup() {
  if [[ -n "${WORK_ROOT}" && -d "${WORK_ROOT}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${WORK_ROOT}"
  fi
}
trap cleanup EXIT

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  echo "[PASS] $1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  echo "[FAIL] $1" >&2
}

skip() {
  SKIP_COUNT=$((SKIP_COUNT + 1))
  echo "[SKIP] $1"
}

assert_ok() {
  local name="$1"
  shift
  local out
  set +e
  out="$("$@" 2>&1)"
  local rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    pass "${name}"
  else
    fail "${name} (unexpected rc=${rc})"
    echo "${out}" >&2
  fi
}

# P2-D: Negative assertions verify BOTH non-zero exit AND expected error diagnostic regex.
assert_fail_match() {
  local name="$1"
  local expected_re="$2"
  shift 2
  local out
  set +e
  out="$("$@" 2>&1)"
  local rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    fail "${name} (expected failure matching /${expected_re}/, but succeeded)"
    return
  fi
  if grep -Eiq "${expected_re}" <<<"${out}"; then
    pass "${name}"
  else
    fail "${name} (failed with rc=${rc}, but output did not match /${expected_re}/)"
    echo "  actual output: ${out}" >&2
  fi
}

# Helper to compute the exact git tree SHA of an arbitrary directory without polluting caller repos.
compute_dir_tree_sha() {
  local dir="$1"
  local gdir
  gdir="$(mktemp -d "${WORK_ROOT}/tree-hash.XXXXXX")"
  git init -q --bare "${gdir}"
  GIT_DIR="${gdir}" GIT_WORK_TREE="${dir}" GIT_INDEX_FILE="${gdir}/idx" \
    git -c core.autocrlf=false -c core.filemode=true add -- .
  GIT_DIR="${gdir}" GIT_INDEX_FILE="${gdir}/idx" git write-tree
}

# Helper to populate a clean 24-file pure Apache-2.0 plugin source tree.
populate_clean_plugin_tree() {
  local dst="$1"
  mkdir -p "${dst}"
  if git -C "${REPO_ROOT}" rev-parse --verify "origin/master^{tree}" >/dev/null 2>&1; then
    git -C "${REPO_ROOT}" archive --format=tar origin/master | tar -xf - -C "${dst}"
    return 0
  elif git -C "${REPO_ROOT}" rev-parse --verify "master^{tree}" >/dev/null 2>&1; then
    git -C "${REPO_ROOT}" archive --format=tar master | tar -xf - -C "${dst}"
    return 0
  fi

  mkdir -p "${dst}/pppox"
  cat > "${dst}/CMakeLists.txt" <<'EOF'
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Jiajun Liang.
add_vpp_plugin(pppoeclient
  SOURCES
    node.c
    pppoeclient.c
    pppoeclient_api.c
    pppox/cli.c
    pppox/node.c
    pppox/ppp_auth.c
    pppox/ppp_fsm.c
    pppox/ppp_lcp.c
    pppox/ppp_md5.c
    pppox/ppp_ncp.c
    pppox/pppox.c
  API_FILES
    pppoeclient.api
)
EOF
  cat > "${dst}/FEATURE.yaml" <<'EOF'
# SPDX-License-Identifier: Apache-2.0
name: PPPoE Client
EOF
  cat > "${dst}/pppoeclient.api" <<'EOF'
/* SPDX-License-Identifier: Apache-2.0 */
option version = "1.0.0";
manual_print define pppoeclient_add_del { u32 client_index; u32 context; };
define pppoeclient_add_del_reply { u32 context; i32 retval; };
autoreply manual_print define pppoeclient_set_options { u32 client_index; u32 context; };
autoreply define pppoeclient_session_action { u32 client_index; u32 context; };
define pppoeclient_dump { u32 client_index; u32 context; };
define pppoeclient_details { u32 context; };
define pppoeclient_control_history_dump { u32 client_index; u32 context; };
autoreply define pppoeclient_control_history_clear { u32 client_index; u32 context; };
define pppoeclient_control_history_details { u32 context; };
EOF
  for f in \
    node.c pppoeclient.c pppoeclient.h pppoeclient_api.c pppoeclient_error.def \
    pppox/cli.c pppox/node.c pppox/ppp_auth.c pppox/ppp_auth.h \
    pppox/ppp_fsm.c pppox/ppp_fsm.h pppox/ppp_lcp.c pppox/ppp_lcp.h \
    pppox/ppp_md5.c pppox/ppp_md5.h pppox/ppp_ncp.c pppox/ppp_ncp.h \
    pppox/ppp_proto.h pppox/pppox.c pppox/pppox.h pppox/pppox_error.def; do
    printf '/* SPDX-License-Identifier: Apache-2.0 */\n/* Synthetic fixture %s */\n' "${f}" > "${dst}/${f}"
  done
}

echo "=== 1. Per-file bash -n, YAML validation, and workflow policy invariants ==="
shopt -s nullglob
ALL_SCRIPTS=("${REPO_ROOT}"/scripts/*.sh)
if [[ ${#ALL_SCRIPTS[@]} -eq 0 ]]; then
  fail "No scripts found in scripts/"
else
  for s in "${ALL_SCRIPTS[@]}"; do
    assert_ok "bash -n $(basename "${s}")" bash -n "${s}"
  done
fi

if command -v shellcheck >/dev/null 2>&1; then
  assert_ok "shellcheck --severity=warning on all scripts/*.sh" \
    shellcheck --severity=warning "${ALL_SCRIPTS[@]}"
else
  skip "shellcheck not installed locally (runs in GitHub Actions ci.yml)"
fi

assert_ok "YAML syntax & workflow policy invariants (P0-A/P0-B/P1-A/P1-G/P2-C)" \
  python3 - "${REPO_ROOT}" <<'PY'
import os
import sys
import yaml

root = sys.argv[1]
yaml_files = [
    ".github/workflows/auto-release.yml",
    ".github/workflows/mirror-from-upstream.yml",
    ".github/workflows/ci.yml",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
]
docs = {}
for rel in yaml_files:
    p = os.path.join(root, rel)
    with open(p, "r", encoding="utf-8") as fh:
        text = fh.read()
    data = yaml.safe_load(text)
    assert isinstance(data, dict), f"Invalid YAML root in {rel}"
    docs[rel] = (text, data)

auto_txt, _ = docs[".github/workflows/auto-release.yml"]
for forbidden in ("--clobber", "gh release upload", "gh release edit", "< <(", "awk -F': *' '/^Upstream-VPP-Repo:/"):
    assert forbidden not in auto_txt, f"auto-release.yml must not contain {forbidden!r}"
for required in (
    "check-plugin-license.sh",
    "check-release-absent.sh",
    "verify-source-provenance.sh",
    "package-source-archive.sh",
    "--require-vpp-load-smoke",
    "--expect-source-sha",
    "--expect-master-sha",
    "--expect-plugin-tree",
    "--expect-packaging-sha",
    "--expect-host-sha",
    "TARGET_M_SHA: ${{ needs.prepare.outputs.full_sha }}",
    '--target "${TARGET_M_SHA}"',
    "s/^Upstream-VPP-Repo:[[:space:]]*//p",
    "SOURCE-SHA256SUMS",
    "PROVENANCE-MANIFEST.txt",
):
    assert required in auto_txt, f"auto-release.yml missing required token {required!r}"

mirror_txt, mirror_data = docs[".github/workflows/mirror-from-upstream.yml"]
for forbidden in ("--force", "--force-with-lease", "subtree split", '--ref "${{ github.ref_name }}"'):
    assert forbidden not in mirror_txt, f"mirror-from-upstream.yml must not contain {forbidden!r}"
assert "sync-master-snapshot.sh" in mirror_txt
assert "WORKFLOW_REF_NAME: ${{ github.ref_name }}" in mirror_txt
assert "upstream_source_url=" in mirror_txt
assert "upstream_source_commit=" in mirror_txt
on_block = mirror_data.get("on", mirror_data.get(True, {}))
wf_inputs = on_block["workflow_dispatch"]["inputs"]
assert "trigger_release" in wf_inputs and wf_inputs["trigger_release"]["default"] is False
assert "github.event_name == 'workflow_dispatch'" in mirror_txt

ci_txt, _ = docs[".github/workflows/ci.yml"]
assert "bash -n scripts/*.sh" not in ci_txt, "ci.yml still has multi-arg bash -n bug"
assert "test-release-guards.sh" in ci_txt

build_txt = open(os.path.join(root, "scripts/build-binary-packages.sh"), "r", encoding="utf-8").read()
assert 'grep -rq "VNET_LINK_ENCAP_PPP"' not in build_txt, "P0-A literal grep still in build-binary-packages.sh"
assert "--interface-h" in build_txt

verify_txt = open(os.path.join(root, "scripts/verify-prebuilt-package.sh"), "r", encoding="utf-8").read()
assert "require_cmd readelf" in verify_txt
assert "if command -v readelf" not in verify_txt
PY

echo "=== 2. Host VPP contract checks: VNET_LINK_ENCAP_PPP macro expansion, vnet_rename_interface & FUNC symbols (P0-A, P1-05, P1-F) ==="
IFACE_FIXTURES="${WORK_ROOT}/iface-fixtures"
mkdir -p "${IFACE_FIXTURES}"

cat > "${IFACE_FIXTURES}/interface_good.h" <<'EOF'
#define foreach_vnet_link_encap \
  _ (ETHERNET, "ethernet")      \
  _ (RAW_IP, "raw-ip")          \
  _ (PPP, "ppp")                \
  _ (PPPOE, "pppoe")

typedef enum vnet_link_encap_t_
{
  VNET_LINK_ENCAP_UNSPECIFIED = 0,
#define _(n, s) VNET_LINK_ENCAP_##n,
  foreach_vnet_link_encap
#undef _
} vnet_link_encap_t;
EOF

cat > "${IFACE_FIXTURES}/interface_no_ppp.h" <<'EOF'
#define foreach_vnet_link_encap \
  _ (ETHERNET, "ethernet")      \
  _ (RAW_IP, "raw-ip")          \
  _ (PPPOE, "pppoe")

typedef enum vnet_link_encap_t_
{
  VNET_LINK_ENCAP_UNSPECIFIED = 0,
#define _(n, s) VNET_LINK_ENCAP_##n,
  foreach_vnet_link_encap
#undef _
} vnet_link_encap_t;
EOF

cat > "${IFACE_FIXTURES}/interface_comment_ppp.h" <<'EOF'
#define foreach_vnet_link_encap \
  _ (ETHERNET, "ethernet")      \
  /* _ (PPP, "ppp") */          \
  _ (PPPOE, "pppoe")

typedef enum vnet_link_encap_t_
{
  VNET_LINK_ENCAP_UNSPECIFIED = 0,
#define _(n, s) VNET_LINK_ENCAP_##n,
  foreach_vnet_link_encap
#undef _
} vnet_link_encap_t;
EOF

assert_ok "host contract expands foreach_vnet_link_encap to verify VNET_LINK_ENCAP_PPP (P0-A)" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-h "${IFACE_FIXTURES}/interface_good.h"
assert_fail_match "host contract rejects interface.h missing PPP in foreach_vnet_link_encap" \
  "VNET_LINK_ENCAP_PPP" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-h "${IFACE_FIXTURES}/interface_no_ppp.h"
assert_fail_match "host contract rejects commented-out PPP entry in foreach_vnet_link_encap" \
  "VNET_LINK_ENCAP_PPP" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-h "${IFACE_FIXTURES}/interface_comment_ppp.h"

cat > "${IFACE_FIXTURES}/interface_good.c" <<'EOF'
clib_error_t *
vnet_delete_hw_interface (vnet_main_t * vnm, u32 hw_if_index)
{
  if (dev_class->tx_function || dev_class->tx_fn_registrations)
    {
      /* recycle */
    }
  return 0;
}

clib_error_t *
vnet_rename_interface (vnet_main_t * vnm, u32 hw_if_index, char *new_name)
{
  dev_class = vnet_get_device_class (vnm, hw->dev_class_index);
  if (dev_class->tx_function || dev_class->tx_fn_registrations)
    {
      vlib_node_rename (vm, hw->tx_node_index, "%v-tx", hw->name);
      vlib_node_rename (vm, hw->output_node_index, "%v-output", hw->name);
    }
  return 0;
}
EOF

cat > "${IFACE_FIXTURES}/interface_nested_parens.c" <<'EOF'
clib_error_t *
vnet_rename_interface (vnet_main_t * vnm, u32 hw_if_index, char *new_name)
{
  dev_class = vnet_get_device_class (vnm, hw->dev_class_index);
  if (PREDICT_TRUE ((dev_class->tx_function != 0) || (dev_class->tx_fn_registrations != NULL)))
    {
      vlib_node_rename (vm, hw->tx_node_index, "%v-tx", hw->name);
      vlib_node_rename (vm, hw->output_node_index, "%v-output", hw->name);
    }
  return 0;
}
EOF

cat > "${IFACE_FIXTURES}/interface_negated_guard.c" <<'EOF'
clib_error_t *
vnet_rename_interface (vnet_main_t * vnm, u32 hw_if_index, char *new_name)
{
  if (!(dev_class->tx_function || dev_class->tx_fn_registrations))
    {
      vlib_node_rename (vm, hw->tx_node_index, "%v-tx", hw->name);
      vlib_node_rename (vm, hw->output_node_index, "%v-output", hw->name);
    }
  return 0;
}
EOF

cat > "${IFACE_FIXTURES}/interface_missing_rename_guard.c" <<'EOF'
clib_error_t *
vnet_delete_hw_interface (vnet_main_t * vnm, u32 hw_if_index)
{
  /* Line 1116 style false-positive trap for global grep */
  if (dev_class->tx_function || dev_class->tx_fn_registrations)
    {
      /* recycle */
    }
  return 0;
}

clib_error_t *
vnet_rename_interface (vnet_main_t * vnm, u32 hw_if_index, char *new_name)
{
  vlib_node_rename (vm, hw->tx_node_index, "%v-tx", hw->name);
  vlib_node_rename (vm, hw->output_node_index, "%v-output", hw->name);
  return 0;
}
EOF

cat > "${IFACE_FIXTURES}/interface_comment_spoof.c" <<'EOF'
clib_error_t *
vnet_rename_interface (vnet_main_t * vnm, u32 hw_if_index, char *new_name)
{
  /* if (dev_class->tx_function || dev_class->tx_fn_registrations) */
  vlib_node_rename (vm, hw->tx_node_index, "%v-tx", hw->name);
  vlib_node_rename (vm, hw->output_node_index, "%v-output", hw->name);
  return 0;
}
EOF

cat > "${IFACE_FIXTURES}/interface_unguarded_call.c" <<'EOF'
clib_error_t *
vnet_rename_interface (vnet_main_t * vnm, u32 hw_if_index, char *new_name)
{
  if (dev_class->tx_function || dev_class->tx_fn_registrations)
    {
      vlib_node_rename (vm, hw->tx_node_index, "%v-tx", hw->name);
    }
  vlib_node_rename (vm, hw->output_node_index, "%v-output", hw->name);
  return 0;
}
EOF

assert_ok "host contract accepts guarded vnet_rename_interface()" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-c "${IFACE_FIXTURES}/interface_good.c"
assert_ok "host contract accepts nested-parenthesis guard condition (P1-F)" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-c "${IFACE_FIXTURES}/interface_nested_parens.c"
assert_fail_match "host contract rejects negated guard condition (P1-F)" \
  "lacks the positive no-output device class guard" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-c "${IFACE_FIXTURES}/interface_negated_guard.c"
assert_fail_match "host contract rejects delete-only guard trap (line 1116 bug)" \
  "lacks the positive no-output device class guard" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-c "${IFACE_FIXTURES}/interface_missing_rename_guard.c"
assert_fail_match "host contract rejects comment-spoofed guard" \
  "lacks the positive no-output device class guard" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-c "${IFACE_FIXTURES}/interface_comment_spoof.c"
assert_fail_match "host contract rejects partially unguarded vlib_node_rename()" \
  "unguarded vlib_node_rename" \
  "${SCRIPT_DIR}/check-host-vpp-contract.sh" --interface-c "${IFACE_FIXTURES}/interface_unguarded_call.c"

CC_BIN="$(command -v gcc || command -v cc || command -v clang || true)"
if [[ -n "${CC_BIN}" ]]; then
  cat > "${IFACE_FIXTURES}/dhcp_good.c" <<'EOF'
int dhcp6_ia_na_client_get_runtime(void) { return 0; }
int dhcp6_pd_client_get_runtime(void) { return 0; }
int dhcp6_pd_client_get_active_prefix_runtime(void) { return 0; }
int dhcp6_pd_client_get_consumer_runtime(void) { return 0; }
EOF
  cat > "${IFACE_FIXTURES}/dhcp_missing_one.c" <<'EOF'
int dhcp6_ia_na_client_get_runtime(void) { return 0; }
int dhcp6_pd_client_get_runtime(void) { return 0; }
int dhcp6_pd_client_get_active_prefix_runtime(void) { return 0; }
static int dhcp6_pd_client_get_consumer_runtime(void) { return 0; }
int helper_use(void) { return dhcp6_pd_client_get_consumer_runtime(); }
EOF
  cat > "${IFACE_FIXTURES}/dhcp_undef.c" <<'EOF'
extern int dhcp6_ia_na_client_get_runtime(void);
int dhcp6_pd_client_get_runtime(void) { return dhcp6_ia_na_client_get_runtime(); }
int dhcp6_pd_client_get_active_prefix_runtime(void) { return 0; }
int dhcp6_pd_client_get_consumer_runtime(void) { return 0; }
EOF
  cat > "${IFACE_FIXTURES}/dhcp_object_not_func.c" <<'EOF'
int dhcp6_ia_na_client_get_runtime = 42;
int dhcp6_pd_client_get_runtime(void) { return 0; }
int dhcp6_pd_client_get_active_prefix_runtime(void) { return 0; }
int dhcp6_pd_client_get_consumer_runtime(void) { return 0; }
EOF
  "${CC_BIN}" -shared -fPIC -o "${IFACE_FIXTURES}/dhcp_good.so" "${IFACE_FIXTURES}/dhcp_good.c"
  "${CC_BIN}" -shared -fPIC -o "${IFACE_FIXTURES}/dhcp_missing_one.so" "${IFACE_FIXTURES}/dhcp_missing_one.c"
  "${CC_BIN}" -shared -fPIC -o "${IFACE_FIXTURES}/dhcp_undef.so" "${IFACE_FIXTURES}/dhcp_undef.c"
  "${CC_BIN}" -shared -fPIC -o "${IFACE_FIXTURES}/dhcp_object_not_func.so" "${IFACE_FIXTURES}/dhcp_object_not_func.c"

  assert_ok "host contract accepts all 4 exported DHCPv6 runtime FUNC getters" \
    "${SCRIPT_DIR}/check-host-vpp-contract.sh" --dhcp-plugin-so "${IFACE_FIXTURES}/dhcp_good.so" --require-dhcp-so
  assert_fail_match "host contract rejects non-exported (static/missing) DHCPv6 getter" \
    "does not export defined dynamic FUNC symbol dhcp6_pd_client_get_consumer_runtime" \
    "${SCRIPT_DIR}/check-host-vpp-contract.sh" --dhcp-plugin-so "${IFACE_FIXTURES}/dhcp_missing_one.so" --require-dhcp-so
  assert_fail_match "host contract rejects undefined (UND) DHCPv6 symbol" \
    "does not export defined dynamic FUNC symbol dhcp6_ia_na_client_get_runtime" \
    "${SCRIPT_DIR}/check-host-vpp-contract.sh" --dhcp-plugin-so "${IFACE_FIXTURES}/dhcp_undef.so" --require-dhcp-so
  assert_fail_match "host contract rejects non-FUNC OBJECT variable with getter name (P1-F)" \
    "does not export defined dynamic FUNC symbol dhcp6_ia_na_client_get_runtime" \
    "${SCRIPT_DIR}/check-host-vpp-contract.sh" --dhcp-plugin-so "${IFACE_FIXTURES}/dhcp_object_not_func.so" --require-dhcp-so
else
  skip "C compiler not installed; skipping compiled dhcp_plugin.so symbol checks"
fi

# Real local host VPP checkout integration check when present (P0-A).
REAL_VPP_DIR="/home/hiliang/Documents/AntigravityProjects/VPP/vpp"
if [[ -f "${REAL_VPP_DIR}/src/vnet/interface.c" && -f "${REAL_VPP_DIR}/src/vnet/interface.h" ]]; then
  assert_ok "real host VPP checkout passes full interface.c + interface.h contract gate (P0-A)" \
    "${SCRIPT_DIR}/check-host-vpp-contract.sh" --vpp-dir "${REAL_VPP_DIR}"
else
  skip "local VPP checkout not present at ${REAL_VPP_DIR} (CI environment)"
fi

echo "=== 3. Pure Apache-2.0 source tree license gate (P1-01, P1-D, P1-E) ==="
CLEAN_PLUGIN="${WORK_ROOT}/plugin-clean"
populate_clean_plugin_tree "${CLEAN_PLUGIN}"
CLEAN_PLUGIN_TREE="$(compute_dir_tree_sha "${CLEAN_PLUGIN}")"
assert_ok "pure Apache-2.0 gate passes on current 24-file plugin tree" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${CLEAN_PLUGIN}"

# P1-D: Never depend on floating origin/master~1; test only pinned historical commit if in object DB.
PINNED_LEGACY_SHA="c800f54e4c067066dc4d8fb98255a8f7d876b6cb"
if git -C "${REPO_ROOT}" cat-file -e "${PINNED_LEGACY_SHA}^{tree}" 2>/dev/null; then
  LEGACY_PLUGIN="${WORK_ROOT}/plugin-legacy-pinned"
  mkdir -p "${LEGACY_PLUGIN}"
  git -C "${REPO_ROOT}" archive --format=tar "${PINNED_LEGACY_SHA}" | tar -xf - -C "${LEGACY_PLUGIN}"
  assert_fail_match "pure Apache-2.0 gate rejects pinned legacy commit c800f54e (pppox/pppd)" \
    "Forbidden legacy third-party directory|PROVENANCE.md" \
    "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${LEGACY_PLUGIN}"
else
  skip "pinned legacy commit ${PINNED_LEGACY_SHA} not present in shallow CI clone"
fi

BAD_PPPD="${WORK_ROOT}/plugin-bad-pppd"
cp -a "${CLEAN_PLUGIN}" "${BAD_PPPD}"
mkdir -p "${BAD_PPPD}/pppox/pppd"
printf '/* SPDX-License-Identifier: Apache-2.0 */\n' > "${BAD_PPPD}/pppox/pppd/legacy.c"
assert_fail_match "pure Apache-2.0 gate rejects pppox/pppd/ directory" \
  "Forbidden legacy third-party directory" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_PPPD}"

BAD_PROV="${WORK_ROOT}/plugin-bad-provenance"
cp -a "${CLEAN_PLUGIN}" "${BAD_PROV}"
printf '<!-- SPDX-License-Identifier: Apache-2.0 -->\nlegacy\n' > "${BAD_PROV}/PROVENANCE.md"
assert_fail_match "pure Apache-2.0 gate rejects PROVENANCE.md" \
  "Forbidden legacy license/provenance artifact" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_PROV}"

BAD_SPDX="${WORK_ROOT}/plugin-bad-spdx"
cp -a "${CLEAN_PLUGIN}" "${BAD_SPDX}"
printf '/* no license header */\nint x = 1;\n' > "${BAD_SPDX}/node.c"
assert_fail_match "pure Apache-2.0 gate rejects missing SPDX header" \
  "Missing 'SPDX-License-Identifier: Apache-2.0'" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_SPDX}"

BAD_MIXED="${WORK_ROOT}/plugin-bad-mixed"
cp -a "${CLEAN_PLUGIN}" "${BAD_MIXED}"
printf '/* SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause */\n' > "${BAD_MIXED}/node.c"
assert_fail_match "pure Apache-2.0 gate rejects mixed SPDX expression" \
  "Non-Apache-2.0 SPDX" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_MIXED}"

BAD_CMAKE="${WORK_ROOT}/plugin-bad-cmake"
cp -a "${CLEAN_PLUGIN}" "${BAD_CMAKE}"
printf '\nfind_package(OpenSSL REQUIRED)\ntarget_link_libraries(pppoeclient_plugin OpenSSL::Crypto)\n' >> "${BAD_CMAKE}/CMakeLists.txt"
assert_fail_match "pure Apache-2.0 gate rejects OpenSSL linkage in root CMakeLists.txt" \
  "Forbidden OpenSSL reference" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_CMAKE}"

BAD_SUB_CMAKE="${WORK_ROOT}/plugin-bad-sub-cmake"
cp -a "${CLEAN_PLUGIN}" "${BAD_SUB_CMAKE}"
printf '# SPDX-License-Identifier: Apache-2.0\ntarget_link_libraries(x PRIVATE crypto)\n' > "${BAD_SUB_CMAKE}/pppox/extra.cmake"
assert_fail_match "pure Apache-2.0 gate rejects OpenSSL/crypto linkage in subdirectory *.cmake (P1-E)" \
  "Forbidden ssl/crypto library.*in pppox/extra.cmake" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_SUB_CMAKE}"

BAD_QUOTED_LCRYPTO="${WORK_ROOT}/plugin-bad-quoted-lcrypto"
cp -a "${CLEAN_PLUGIN}" "${BAD_QUOTED_LCRYPTO}"
printf '\ntarget_link_libraries(x PRIVATE "-lcrypto")\n' >> "${BAD_QUOTED_LCRYPTO}/CMakeLists.txt"
assert_fail_match "pure Apache-2.0 gate rejects quoted target_link_libraries(\"-lcrypto\") (P1-05)" \
  "Forbidden -lssl/-lcrypto flag|Forbidden ssl/crypto library" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_QUOTED_LCRYPTO}"

BAD_DIR_LINK_LIBS="${WORK_ROOT}/plugin-bad-dir-link-libraries"
cp -a "${CLEAN_PLUGIN}" "${BAD_DIR_LINK_LIBS}"
printf '\nlink_libraries(crypto)\n' >> "${BAD_DIR_LINK_LIBS}/CMakeLists.txt"
assert_fail_match "pure Apache-2.0 gate rejects directory-level link_libraries(crypto) (P1-05)" \
  "Forbidden ssl/crypto library" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_DIR_LINK_LIBS}"

BAD_VPP_LINK_LIBS="${WORK_ROOT}/plugin-bad-vpp-link-libraries"
cp -a "${CLEAN_PLUGIN}" "${BAD_VPP_LINK_LIBS}"
printf '\nadd_vpp_plugin(demo LINK_LIBRARIES foo crypto)\n' >> "${BAD_VPP_LINK_LIBS}/CMakeLists.txt"
assert_fail_match "pure Apache-2.0 gate rejects LINK_LIBRARIES with non-first crypto token (P1-05)" \
  "Forbidden ssl/crypto library" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_VPP_LINK_LIBS}"

BAD_DIR_SYM="${WORK_ROOT}/plugin-bad-dir-symlink"
cp -a "${CLEAN_PLUGIN}" "${BAD_DIR_SYM}"
ln -s "${WORK_ROOT}" "${BAD_DIR_SYM}/pppox/symdir"
assert_fail_match "pure Apache-2.0 gate rejects directory symlinks (P1-E)" \
  "Directory symlink not allowed" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_DIR_SYM}"

BAD_INC="${WORK_ROOT}/plugin-bad-include"
cp -a "${CLEAN_PLUGIN}" "${BAD_INC}"
printf '/* SPDX-License-Identifier: Apache-2.0 */\n#include <openssl/md5.h>\n' > "${BAD_INC}/pppox/ppp_md5.c"
assert_fail_match "pure Apache-2.0 gate rejects #include <openssl/...> in C files" \
  "Forbidden OpenSSL #include" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_INC}"

BAD_INC_TXT="${WORK_ROOT}/plugin-bad-include-txt"
cp -a "${CLEAN_PLUGIN}" "${BAD_INC_TXT}"
printf '# SPDX-License-Identifier: Apache-2.0\n#include "openssl/evp.h"\n' > "${BAD_INC_TXT}/helper.inc"
assert_fail_match "pure Apache-2.0 gate rejects #include \"openssl/...\" in non-C text files (P1-E)" \
  "Forbidden OpenSSL #include" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BAD_INC_TXT}"

echo "=== 4. DEB/RPM strict vs --loose-vpp-dep (incl. patch normalization) & verify guards (P1-04, P1-C, P1-07) ==="
DEB_STRICT="$("${SCRIPT_DIR}/compute-vpp-depends.sh" --package-type deb --vpp-version 27.02 --vpp-exact-version 27.02-rc0~687-gb1fa142b0)"
DEB_LOOSE="$("${SCRIPT_DIR}/compute-vpp-depends.sh" --package-type deb --vpp-version 27.02 --vpp-exact-version 27.02-rc0~687-gb1fa142b0 --loose-vpp-dep)"
DEB_LOOSE_PATCH="$("${SCRIPT_DIR}/compute-vpp-depends.sh" --package-type deb --vpp-version 26.10.1 --loose-vpp-dep)"
RPM_STRICT="$("${SCRIPT_DIR}/compute-vpp-depends.sh" --package-type rpm --vpp-version 27.02 --vpp-exact-version 27.02-rc0~687_gb1fa142b0)"
RPM_LOOSE="$("${SCRIPT_DIR}/compute-vpp-depends.sh" --package-type rpm --vpp-version 27.02 --vpp-exact-version 27.02-rc0~687_gb1fa142b0 --loose-vpp-dep)"
RPM_LOOSE_PATCH="$("${SCRIPT_DIR}/compute-vpp-depends.sh" --package-type rpm --vpp-version 26.10.1 --loose-vpp-dep)"

assert_ok "DEB/RPM strict vs --loose-vpp-dep & patch-version series normalization (P1-C)" \
  python3 - "${DEB_STRICT}" "${DEB_LOOSE}" "${DEB_LOOSE_PATCH}" "${RPM_STRICT}" "${RPM_LOOSE}" "${RPM_LOOSE_PATCH}" <<'PY'
import sys

deb_s, deb_l, deb_lp, rpm_s, rpm_l, rpm_lp = [x.splitlines() for x in sys.argv[1:7]]
assert deb_s != deb_l, f"DEB strict == loose: {deb_s}"
assert rpm_s != rpm_l, f"RPM strict == loose: {rpm_s}"
assert deb_s == ["vpp >= 27.02-rc0~687-gb1fa142b0~", "vpp <= 27.02-rc0~687-gb1fa142b0"], deb_s
assert deb_l == ["vpp >= 27.02", "vpp << 27.06~"], deb_l
assert deb_lp == ["vpp >= 26.10", "vpp << 27.02~"], deb_lp
assert rpm_s == ["vpp >= 27.02-rc0~687_gb1fa142b0~", "vpp <= 27.02-rc0~687_gb1fa142b0"], rpm_s
assert rpm_l == ["vpp >= 27.02", "vpp < 27.06"], rpm_l
assert rpm_lp == ["vpp >= 26.10", "vpp < 27.02"], rpm_lp
PY

if command -v rpm >/dev/null 2>&1; then
  assert_ok "RPM vercmp confirms strict bounds accept exact/~bN and reject adjacent commits" \
    python3 - <<'PY'
import subprocess

def vc(a, b):
    out = subprocess.check_output(
        ["rpm", "--eval", f"%{{lua:print(rpm.vercmp(\"{a}\", \"{b}\"))}}"], text=True
    ).strip()
    return int(out)

lo = "27.02-rc0~687_gb1fa142b0~"
hi = "27.02-rc0~687_gb1fa142b0"
for ok_ver in ("27.02-rc0~687_gb1fa142b0", "27.02-rc0~687_gb1fa142b0~b42"):
    assert vc(ok_ver, lo) >= 0 and vc(ok_ver, hi) <= 0, f"Should accept {ok_ver}"
for bad_ver in ("27.02-rc0~686_gffffffff", "27.02-rc0~688_g00000000", "27.02-rc0~687_gb1fa142b1", "27.02-rc0~687_gb1fa142af"):
    assert not (vc(bad_ver, lo) >= 0 and vc(bad_ver, hi) <= 0), f"Should reject {bad_ver}"
PY
else
  skip "rpm not installed; skipping rpm.vercmp check"
fi

assert_ok "verify-prebuilt-package.sh DEB dependency verifier enforces exact multiset match & rejects 3 negative cases (P1-C)" \
  python3 - "${SCRIPT_DIR}/verify-prebuilt-package.sh" "${SCRIPT_DIR}/compute-vpp-depends.sh" "${WORK_ROOT}" <<'PY'
import os
import re
import subprocess
import sys

verify_sh, compute_sh, work_root = sys.argv[1:4]
script_text = open(verify_sh, "r", encoding="utf-8").read()
m = re.search(r"verify_vpp_dependencies\(\) \{.*?python3 - .*?<<'PY'\n(.*?)\nPY", script_text, re.DOTALL)
assert m, "Could not extract verify_vpp_dependencies python checker"
checker_code = m.group(1)

manifest = os.path.join(work_root, "deb-dep-manifest.txt")
with open(manifest, "w", encoding="utf-8") as fh:
    fh.write("HOST_VPP_VERSION=27.02\nVPP_DEPENDENCY_EXACT=27.02-rc0~687-gb1fa142b0\n")

def run_check(mode, expected_ver, raw_deps):
    return subprocess.run(
        [sys.executable, "-c", checker_code, "deb", mode, expected_ver, raw_deps, manifest, compute_sh],
        text=True,
        capture_output=True,
    )

# Positive cases: strict exact, loose series, loose patch-normalized (26.10.1 -> >= 26.10, << 27.02~).
assert run_check("strict", "27.02-rc0~687-gb1fa142b0", "vpp (>= 27.02-rc0~687-gb1fa142b0~), vpp (<= 27.02-rc0~687-gb1fa142b0)").returncode == 0
assert run_check("loose", "27.02", "vpp (>= 27.02), vpp (<< 27.06~)").returncode == 0
assert run_check("loose", "26.10.1", "vpp (>= 26.10), vpp (<< 27.02~)").returncode == 0

# Negative cases for DEB: wrong upper << 99.99~, inverted upper << 26.10~, extra contradictory = 26.10-release,
# arch-qualified vpp:amd64 bypass (standalone & appended), and '|' alternative bypass (P1-C & P1-04).
for mode, exp_ver, bad_deps, expected_err in (
    ("loose", "27.02", "vpp (>= 27.02), vpp (<< 99.99~)", "vpp dependency mismatch"),
    ("loose", "27.02", "vpp (>= 27.02), vpp (<< 26.10~)", "vpp dependency mismatch"),
    ("strict", "27.02-rc0~687-gb1fa142b0", "vpp (>= 27.02-rc0~687-gb1fa142b0~), vpp (<= 27.02-rc0~687-gb1fa142b0), vpp (= 26.10-release)", "vpp dependency mismatch"),
    ("loose", "27.02", "vpp:amd64 (>= 27.02), vpp (<< 27.06~)", "arch-qualified"),
    ("strict", "27.02-rc0~687-gb1fa142b0", "vpp (>= 27.02-rc0~687-gb1fa142b0~), vpp (<= 27.02-rc0~687-gb1fa142b0), vpp:amd64 (>= 27.02)", "arch-qualified"),
    ("loose", "27.02", "vpp (>= 27.02) | vpp-dev, vpp (<< 27.06~)", "alternative"),
):
    r = run_check(mode, exp_ver, bad_deps)
    assert r.returncode != 0 and expected_err in r.stderr, (bad_deps, r.returncode, r.stderr)
PY

# Verify that verify-prebuilt-package.sh fails when readelf is missing (P1-07).
NO_READELF_BIN="${WORK_ROOT}/bin-no-readelf"
mkdir -p "${NO_READELF_BIN}"
for tool in bash python3 od cat mkdir cp rm mktemp dirname basename tr sed grep awk find; do
  tp="$(command -v "${tool}" || true)"
  if [[ -n "${tp}" ]]; then
    ln -sf "${tp}" "${NO_READELF_BIN}/${tool}"
  fi
done
DUMMY_PKG="${WORK_ROOT}/dummy.deb"
printf 'not-a-real-deb' > "${DUMMY_PKG}"
assert_fail_match "verify-prebuilt-package.sh refuses to run when readelf is unavailable" \
  "Required command not found: readelf" \
  env PATH="${NO_READELF_BIN}" "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
    --package-type deb --package-file "${DUMMY_PKG}" --plugin-lib-dir /usr/lib/x86_64-linux-gnu/vpp_plugins

# Verify full 12-message API JSON enforcement by invoking verify_json logic on complete vs incomplete JSON.
API_TEST_DIR="${WORK_ROOT}/api-json-test"
mkdir -p "${API_TEST_DIR}"
assert_ok "verify-prebuilt-package.sh API JSON check validates all 12 pppoeclient.api RPCs and rejects partial JSON" \
  python3 - "${SCRIPT_DIR}/verify-prebuilt-package.sh" "${CLEAN_PLUGIN}/pppoeclient.api" "${API_TEST_DIR}" <<'PY'
import json
import os
import re
import subprocess
import sys

verify_sh, api_file, out_dir = sys.argv[1:4]
script_text = open(verify_sh, "r", encoding="utf-8").read()
m = re.search(r"verify_json\(\) \{.*?python3 - .*?<<'PY'\n(.*?)\nPY", script_text, re.DOTALL)
assert m, "Could not extract verify_json python checker"
checker_code = m.group(1)

all_12 = [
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
]

full_json = os.path.join(out_dir, "full.api.json")
with open(full_json, "w", encoding="utf-8") as fh:
    json.dump({"vl_api_version": "0x1234", "options": {"version": "1.0.0"}, "messages": [[n] for n in all_12]}, fh)
subprocess.run([sys.executable, "-c", checker_code, full_json, api_file], check=True)

partial_json = os.path.join(out_dir, "partial.api.json")
with open(partial_json, "w", encoding="utf-8") as fh:
    json.dump(
        {"vl_api_version": "0x1234", "options": {"version": "1.0.0"}, "messages": [[n] for n in all_12[:3]]},
        fh,
    )
res = subprocess.run([sys.executable, "-c", checker_code, partial_json, api_file], text=True, capture_output=True)
assert res.returncode != 0 and "Missing expected API messages" in res.stderr, res.stderr
PY

echo "=== 5. Immutable release identity, cross-field collision guards & annotated tag dereferencing (P0-01, P0-B, P1-A, P1-03) ==="
SHA_H1="1111111111111111111111111111111111111111"
SHA_H2="2222222222222222222222222222222222222222"
SHA_M1="3333333333333333333333333333333333333333"
SHA_M2="4444444444444444444444444444444444444444"
SHA_P1="5555555555555555555555555555555555555555"
SHA_P2="6666666666666666666666666666666666666666"
SHA_S1="7777777777777777777777777777777777777777"

T_BASE="$("${SCRIPT_DIR}/compute-release-identity.sh" --format tag --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" --upstream-source-commit "${SHA_H1}")"
T_DIFF_H="$("${SCRIPT_DIR}/compute-release-identity.sh" --format tag --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient --host-vpp-commit "${SHA_H2}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" --upstream-source-commit "${SHA_H2}")"
T_DIFF_M="$("${SCRIPT_DIR}/compute-release-identity.sh" --format tag --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M2}" --packaging-commit "${SHA_P1}" --upstream-source-commit "${SHA_H1}")"
T_DIFF_P="$("${SCRIPT_DIR}/compute-release-identity.sh" --format tag --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P2}" --upstream-source-commit "${SHA_H1}")"
T_DIFF_S="$("${SCRIPT_DIR}/compute-release-identity.sh" --format tag --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" --upstream-source-commit "${SHA_S1}")"
T_DIFF_R="$("${SCRIPT_DIR}/compute-release-identity.sh" --format tag --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" --upstream-source-commit "${SHA_H1}" --release-rev r2)"
# Cross-field collision probe (P1-A): release_rev=s777777777 with S=H1 must NOT collide with S=SHA_S1 and empty rev.
T_CROSS_REV="$("${SCRIPT_DIR}/compute-release-identity.sh" --format tag --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" --upstream-source-commit "${SHA_H1}" --release-rev s777777777)"

assert_ok "distinct (S/M/P/H/rev) tuples and cross-field rev=s777777777 never collide (P1-A)" \
  python3 - "${T_BASE}" "${T_DIFF_H}" "${T_DIFF_M}" "${T_DIFF_P}" "${T_DIFF_S}" "${T_DIFF_R}" "${T_CROSS_REV}" <<'PY'
import sys
tags = sys.argv[1:]
assert len(set(tags)) == len(tags), f"Tag collision detected: {tags}"
assert tags[-1].endswith("-rev-s777777777"), tags[-1]
PY

assert_fail_match "compute-release-identity.sh rejects trailing dot release_rev 'r2.' (P1-A)" \
  "Invalid --release-rev" \
  "${SCRIPT_DIR}/compute-release-identity.sh" --format tag \
    --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient \
    --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" \
    --upstream-source-commit "${SHA_H1}" --release-rev "r2."

assert_fail_match "compute-release-identity.sh rejects double-dot release_rev 'r1..2' (P1-A)" \
  "Invalid --release-rev" \
  "${SCRIPT_DIR}/compute-release-identity.sh" --format tag \
    --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient \
    --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" \
    --upstream-source-commit "${SHA_H1}" --release-rev "r1..2"

assert_fail_match "compute-release-identity.sh rejects '.lock' release_rev (P1-A)" \
  "Invalid --release-rev" \
  "${SCRIPT_DIR}/compute-release-identity.sh" --format tag \
    --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient \
    --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" \
    --upstream-source-commit "${SHA_H1}" --release-rev "r2.lock"

assert_fail_match "compute-release-identity.sh rejects unavailable upstream source commit S (P0-B)" \
  "upstream-source-commit.*40-character" \
  "${SCRIPT_DIR}/compute-release-identity.sh" --format tag \
    --vpp-upstream-url https://github.com/Hi-Jiajun/vpp.git --vpp-ref feat/pr-pppoeclient \
    --host-vpp-commit "${SHA_H1}" --plugin-commit "${SHA_M1}" --packaging-commit "${SHA_P1}" \
    --upstream-source-commit "unavailable"

# P1-02: Release absence checker must accept ONLY explicit HTTP 404 (fail closed on 403/500/statusless/exists).
GH_MOCK_DIR="${WORK_ROOT}/gh-mocks"
mkdir -p "${GH_MOCK_DIR}"

make_gh_mock() {
  local name="$1"
  local rc="$2"
  local payload="$3"
  cat > "${GH_MOCK_DIR}/${name}" <<EOF
#!/usr/bin/env bash
cat <<'OUT' >&2
${payload}
OUT
exit ${rc}
EOF
  chmod +x "${GH_MOCK_DIR}/${name}"
}

make_gh_mock "gh_404" 1 $'HTTP/2.0 404 Not Found\n{"message":"Not Found","status":"404"}\ngh: Not Found (HTTP 404)'
make_gh_mock "gh_exists" 0 $'HTTP/2.0 200 OK\n{"tag_name":"vpp-test"}'
make_gh_mock "gh_403_notfound" 1 $'HTTP/2.0 403 Forbidden\ngh: Not Found (HTTP 403)'
make_gh_mock "gh_500" 1 $'HTTP/2.0 500 Internal Server Error\ngh: Internal Server Error (HTTP 500)'
make_gh_mock "gh_no_status" 1 $'Not Found'
make_gh_mock "gh_prose_404" 1 $'Unable to determine whether server returned HTTP 404'

assert_ok "check-release-absent.sh passes on explicit HTTP 404 (P1-02)" \
  "${SCRIPT_DIR}/check-release-absent.sh" --repo Hi-Jiajun/vpp-pppoeclient --tag vpp-test --gh-bin "${GH_MOCK_DIR}/gh_404"
assert_fail_match "check-release-absent.sh rejects existing release (rc=0) (P1-02)" \
  "already exists" \
  "${SCRIPT_DIR}/check-release-absent.sh" --repo Hi-Jiajun/vpp-pppoeclient --tag vpp-test --gh-bin "${GH_MOCK_DIR}/gh_exists"
assert_fail_match "check-release-absent.sh fails closed on 'Not Found (HTTP 403)' (P1-02)" \
  "non-404 HTTP status" \
  "${SCRIPT_DIR}/check-release-absent.sh" --repo Hi-Jiajun/vpp-pppoeclient --tag vpp-test --gh-bin "${GH_MOCK_DIR}/gh_403_notfound"
assert_fail_match "check-release-absent.sh fails closed on HTTP 500 (P1-02)" \
  "non-404 HTTP status" \
  "${SCRIPT_DIR}/check-release-absent.sh" --repo Hi-Jiajun/vpp-pppoeclient --tag vpp-test --gh-bin "${GH_MOCK_DIR}/gh_500"
assert_fail_match "check-release-absent.sh fails closed on bare 'Not Found' without HTTP status code (P1-02)" \
  "without an explicit HTTP status code" \
  "${SCRIPT_DIR}/check-release-absent.sh" --repo Hi-Jiajun/vpp-pppoeclient --tag vpp-test --gh-bin "${GH_MOCK_DIR}/gh_no_status"
assert_fail_match "check-release-absent.sh fails closed on free-form prose mentioning 'HTTP 404'" \
  "without an explicit HTTP status code" \
  "${SCRIPT_DIR}/check-release-absent.sh" --repo Hi-Jiajun/vpp-pppoeclient --tag vpp-test --gh-bin "${GH_MOCK_DIR}/gh_prose_404"

# Annotated tag dereferencing test (P1-03).
TAG_REPO="${WORK_ROOT}/annotated-tag-repo"
TAG_BARE="${WORK_ROOT}/annotated-tag-repo.git"
git init -q -b main "${TAG_REPO}"
git -C "${TAG_REPO}" config user.name "Test Bot"
git -C "${TAG_REPO}" config user.email "test@example.com"
printf 'hello\n' > "${TAG_REPO}/a.txt"
git -C "${TAG_REPO}" add a.txt
git -C "${TAG_REPO}" commit -q -m "initial"
REAL_COMMIT="$(git -C "${TAG_REPO}" rev-parse HEAD)"
git -C "${TAG_REPO}" tag -a v27.02-rc0 -m "annotated release tag"
TAG_OBJ_SHA="$(git -C "${TAG_REPO}" rev-parse refs/tags/v27.02-rc0)"
git clone -q --bare "${TAG_REPO}" "${TAG_BARE}"

RESOLVED_TAG_COMMIT="$("${SCRIPT_DIR}/resolve-git-commit.sh" --repo-url "${TAG_BARE}" --ref v27.02-rc0)"
assert_ok "resolve-git-commit.sh dereferences annotated tag to commit SHA (not tag object SHA)" \
  test "${RESOLVED_TAG_COMMIT}" = "${REAL_COMMIT}" -a "${RESOLVED_TAG_COMMIT}" != "${TAG_OBJ_SHA}"

echo "=== 6. Tree-hash mirror sync fast-forward, provenance closure & error handling (P0-02, P0-B, P2-A) ==="
MIRROR_WORK="${WORK_ROOT}/mirror-test"
UP_SRC="${MIRROR_WORK}/upstream-work"
UP_BARE="${MIRROR_WORK}/upstream.git"
MR_WORK="${MIRROR_WORK}/mirror-work"
MR_BARE="${MIRROR_WORK}/mirror.git"
mkdir -p "${UP_SRC}/src/plugins/pppoeclient" "${MR_WORK}"

git init -q -b feat/pr-pppoeclient "${UP_SRC}"
git -C "${UP_SRC}" config user.name "Test Author"
git -C "${UP_SRC}" config user.email "author@example.com"
cp -a "${CLEAN_PLUGIN}/." "${UP_SRC}/src/plugins/pppoeclient/"
printf 'unrelated host v1\n' > "${UP_SRC}/README.host"
git -C "${UP_SRC}" add -- .
git -C "${UP_SRC}" commit -q -m "upstream initial plugin"
UP_COMMIT_1="$(git -C "${UP_SRC}" rev-parse HEAD)"
UP_TREE_1="$(git -C "${UP_SRC}" rev-parse HEAD:src/plugins/pppoeclient)"
git clone -q --bare "${UP_SRC}" "${UP_BARE}"

# Verify provenance closure script (P0-B).
assert_ok "verify-source-provenance.sh accepts matching S:src/plugins/pppoeclient == T (P0-B)" \
  "${SCRIPT_DIR}/verify-source-provenance.sh" \
    --source-repo-url "file://${UP_BARE}" \
    --source-commit "${UP_COMMIT_1}" \
    --expected-tree "${UP_TREE_1}"

assert_fail_match "verify-source-provenance.sh rejects mismatched T != S:src/plugins/pppoeclient (P0-B)" \
  "Provenance tree mismatch" \
  "${SCRIPT_DIR}/verify-source-provenance.sh" \
    --source-repo-url "file://${UP_BARE}" \
    --source-commit "${UP_COMMIT_1}" \
    --expected-tree "ffffffffffffffffffffffffffffffffffffffff"

git init -q -b master "${MR_WORK}"
git -C "${MR_WORK}" config user.name "Test Bot"
git -C "${MR_WORK}" config user.email "bot@example.com"
cp -a "${CLEAN_PLUGIN}/." "${MR_WORK}/"
printf '\n/* old marker */\n' >> "${MR_WORK}/node.c"
git -C "${MR_WORK}" add -- .
git -C "${MR_WORK}" commit -q -m "initial master snapshot"
ORIG_MASTER_TIP="$(git -C "${MR_WORK}" rev-parse HEAD)"
git clone -q --bare "${MR_WORK}" "${MR_BARE}"

SYNC_OUT1="${MIRROR_WORK}/sync1.out"
assert_ok "sync-master-snapshot.sh fast-forwards master when subtree tree hash changes" \
  "${SCRIPT_DIR}/sync-master-snapshot.sh" \
    --upstream-url "${UP_BARE}" \
    --upstream-ref feat/pr-pppoeclient \
    --mirror-url "${MR_BARE}" \
    --github-output "${SYNC_OUT1}"

MASTER_AFTER_1="$(git -C "${MR_BARE}" rev-parse refs/heads/master)"
MASTER_PARENT_1="$(git -C "${MR_BARE}" rev-parse refs/heads/master^)"
MASTER_MSG_1="$(git -C "${MR_BARE}" log -1 --format=%B refs/heads/master)"
assert_ok "sync-master-snapshot.sh preserves old master as parent (strict fast-forward)" \
  test "${MASTER_PARENT_1}" = "${ORIG_MASTER_TIP}"
assert_ok "sync-master-snapshot.sh records Upstream-VPP-Commit and Plugin-Tree in commit body" \
  python3 - "${MASTER_MSG_1}" <<'PY'
import re, sys
msg = sys.argv[1]
assert re.search(r"^Upstream-VPP-Commit:\s+[0-9a-f]{40}$", msg, re.M), msg
assert re.search(r"^Plugin-Tree:\s+[0-9a-f]{40}$", msg, re.M), msg
assert re.search(r"^Upstream-VPP-Ref:\s+feat/pr-pppoeclient$", msg, re.M), msg
PY

# Change ONLY an unrelated host file in upstream.
printf 'unrelated host v2\n' > "${UP_SRC}/README.host"
git -C "${UP_SRC}" add README.host
git -C "${UP_SRC}" commit -q -m "unrelated host change"
git -C "${UP_SRC}" push -q "${UP_BARE}" feat/pr-pppoeclient

SYNC_OUT2="${MIRROR_WORK}/sync2.out"
assert_ok "sync-master-snapshot.sh skips when plugin tree hash is unchanged despite new upstream commit" \
  "${SCRIPT_DIR}/sync-master-snapshot.sh" \
    --upstream-url "${UP_BARE}" \
    --upstream-ref feat/pr-pppoeclient \
    --mirror-url "${MR_BARE}" \
    --github-output "${SYNC_OUT2}"
MASTER_AFTER_2="$(git -C "${MR_BARE}" rev-parse refs/heads/master)"
assert_ok "unchanged plugin tree leaves master commit SHA untouched" \
  test "${MASTER_AFTER_2}" = "${MASTER_AFTER_1}"
assert_ok "unchanged plugin tree reports changed=false and pushed=false" \
  python3 - "${SYNC_OUT2}" <<'PY'
import sys
kv = dict(line.strip().split("=", 1) for line in open(sys.argv[1]) if "=" in line)
assert kv.get("changed") == "false" and kv.get("pushed") == "false", kv
PY

# P1-01: Verify Upstream-VPP-Repo URL with https:// (multiple colons) is preserved intact when written & parsed.
HTTPS_URL_REPO="${MIRROR_WORK}/https-trailer-check"
git init -q -b master "${HTTPS_URL_REPO}"
git -C "${HTTPS_URL_REPO}" config user.name "Test Bot"
git -C "${HTTPS_URL_REPO}" config user.email "bot@example.com"
printf 'x\n' > "${HTTPS_URL_REPO}/f.txt"
git -C "${HTTPS_URL_REPO}" add f.txt
git -C "${HTTPS_URL_REPO}" commit -q -m $'sync\n\nUpstream-VPP-Repo: https://github.com/Hi-Jiajun/vpp.git\nUpstream-VPP-Commit: 633879975a58d255b5968284c9d0950f948009d1'
EXTRACTED_REPO_URL="$(
  git -C "${HTTPS_URL_REPO}" log -1 --format=%B HEAD \
    | sed -n 's/^Upstream-VPP-Repo:[[:space:]]*//p' \
    | head -n 1 | sed 's/[[:space:]]*$//'
)"
EXTRACTED_SRC_SHA="$(
  git -C "${HTTPS_URL_REPO}" log -1 --format=%B HEAD \
    | sed -n 's/^Upstream-VPP-Commit:[[:space:]]*//p' \
    | head -n 1 | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]'
)"
assert_ok "Upstream-VPP-Repo trailer extraction preserves full https:// URL without colon truncation (P1-01)" \
  test "${EXTRACTED_REPO_URL}" = "https://github.com/Hi-Jiajun/vpp.git" -a "${EXTRACTED_SRC_SHA}" = "633879975a58d255b5968284c9d0950f948009d1"

# P2-A & P2: Invalid/unreachable mirror remote must fail immediately with dedicated diagnostic prefix.
assert_fail_match "sync-master-snapshot.sh fails closed on unreachable mirror remote (P2-A)" \
  "Failed to query mirror remote" \
  "${SCRIPT_DIR}/sync-master-snapshot.sh" \
    --upstream-url "${UP_BARE}" \
    --upstream-ref feat/pr-pppoeclient \
    --mirror-url "${WORK_ROOT}/nonexistent-mirror.git" \
    --dry-run

# Forbidden legacy pppox/pppd file upstream must be rejected before polluting master.
mkdir -p "${UP_SRC}/src/plugins/pppoeclient/pppox/pppd"
printf '/* SPDX-License-Identifier: Apache-2.0 */\n' > "${UP_SRC}/src/plugins/pppoeclient/pppox/pppd/bad.c"
git -C "${UP_SRC}" add -- src/plugins/pppoeclient/pppox/pppd/bad.c
git -C "${UP_SRC}" commit -q -m "bad legacy file"
git -C "${UP_SRC}" push -q "${UP_BARE}" feat/pr-pppoeclient

assert_fail_match "sync-master-snapshot.sh rejects upstream plugin tree violating pure Apache-2.0 gate" \
  "Forbidden legacy third-party directory" \
  "${SCRIPT_DIR}/sync-master-snapshot.sh" \
    --upstream-url "${UP_BARE}" \
    --upstream-ref feat/pr-pppoeclient \
    --mirror-url "${MR_BARE}"
assert_ok "rejected sync leaves mirror master untouched" \
  test "$(git -C "${MR_BARE}" rev-parse refs/heads/master)" = "${MASTER_AFTER_1}"

echo "=== 7. Shallow single-commit & missing v* tag VPP version detection (P1-B & CI incident regression) ==="
VER_WORK="${WORK_ROOT}/vpp-version-fixtures"
mkdir -p "${VER_WORK}"

write_vpp_version_script() {
  local target_dir="$1"
  mkdir -p "${target_dir}/src/scripts"
  cat > "${target_dir}/src/scripts/version" <<'EOF'
#!/usr/bin/env bash
set -u
path="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
cd "${path}"
if [ -f .version ]; then
  vstring="$(cat .version)"
else
  if ! vstring="$(git describe --long --match "v*")"; then
    exit 1
  fi
fi
TAG="$(echo "${vstring}" | cut -d- -f1 | sed -e 's/^v//')"
ADD="$(echo "${vstring}" | cut -s -d- -f2)"
POINT="$(echo "${TAG}" | cut -d. -f3)"
if [ -z "${POINT}" ]; then
  if [ "${ADD}" != "0" ] && [ "${ADD}" != "rc0" ] && [ "${ADD}" != "rc1" ] && [ "${ADD}" != "rc2" ] && [ "${ADD}" != "rc3" ] && [ "${ADD}" != "rc4" ]; then
    TAG="${TAG}.0"
  fi
fi
if git rev-parse >/dev/null 2>&1; then
  CMT="$(git describe --dirty --long --match 'v*' 2>/dev/null | cut -s -d- -f3,4 || true)"
else
  CMT="$(echo "${vstring}" | cut -s -d- -f3,4)"
fi
CMTR="$(echo "${CMT}" | sed 's/-/_/')"
if [ "${1:-}" = "rpm-version" ]; then
  echo "${TAG}"
  exit
fi
if [ "${1:-}" = "rpm-release" ]; then
  [ "${ADD}" = "0" ] && echo release && exit
  echo "${ADD}${CMTR:+~${CMTR}}"
  exit
fi
if [ "${ADD}" != "0" ]; then
  if [ "${1:-}" = "rpm-string" ]; then
    echo "${TAG}-${ADD}${CMTR:+~${CMTR}}"
  else
    echo "${TAG}-${ADD}${CMT:+~${CMT}}"
  fi
else
  echo "${TAG}-release"
fi
EOF
  chmod +x "${target_dir}/src/scripts/version"
}

# 7A: Shallow single-commit clone of a fork missing v* tags, recovered in STRICT mode via unshallow + fallback tags.
UP_VPP_WORK="${VER_WORK}/up-vpp-work"
UP_VPP_BARE="${VER_WORK}/up-vpp.git"
FORK_VPP_BARE="${VER_WORK}/fork-vpp.git"
SHALLOW_VPP="${VER_WORK}/shallow-vpp"

git init -q -b master "${UP_VPP_WORK}"
git -C "${UP_VPP_WORK}" config user.name "VPP Bot"
git -C "${UP_VPP_WORK}" config user.email "vpp@example.com"
write_vpp_version_script "${UP_VPP_WORK}"
git -C "${UP_VPP_WORK}" add -- .
git -C "${UP_VPP_WORK}" commit -q -m "v27.02-rc0 base"
git -C "${UP_VPP_WORK}" tag -a v27.02-rc0 -m "v27.02-rc0"
printf 'c1\n' > "${UP_VPP_WORK}/f1.txt"
git -C "${UP_VPP_WORK}" add f1.txt
git -C "${UP_VPP_WORK}" commit -q -m "commit 1"
printf 'c2\n' > "${UP_VPP_WORK}/f2.txt"
git -C "${UP_VPP_WORK}" add f2.txt
git -C "${UP_VPP_WORK}" commit -q -m "commit 2"
TIP_SHA="$(git -C "${UP_VPP_WORK}" rev-parse HEAD)"
git clone -q --bare "${UP_VPP_WORK}" "${UP_VPP_BARE}"

# Fork has commits but NO v27.02-rc0 tag (reproducing real Hi-Jiajun/vpp CI incident).
git init -q --bare "${FORK_VPP_BARE}"
git -C "${UP_VPP_WORK}" push -q "${FORK_VPP_BARE}" refs/heads/master:refs/heads/feat/pr-pppoeclient

# Single-commit shallow clone by pinned 40-char SHA with zero tags.
git init -q "${SHALLOW_VPP}"
git -C "${SHALLOW_VPP}" remote add origin "file://${FORK_VPP_BARE}"
git -C "${SHALLOW_VPP}" fetch -q --depth=1 --no-tags origin "${TIP_SHA}"
git -C "${SHALLOW_VPP}" checkout -q FETCH_HEAD

DET_7A="$("${SCRIPT_DIR}/detect-vpp-version.sh" \
  --vpp-dir "${SHALLOW_VPP}" \
  --vpp-repo-url "file://${FORK_VPP_BARE}" \
  --vpp-ref-label "feat/pr-pppoeclient" \
  --fallback-tags-url "file://${UP_VPP_BARE}")"

NATIVE_DEB_7A="$("${SHALLOW_VPP}/src/scripts/version")"
NATIVE_RPM_7A="$("${SHALLOW_VPP}/src/scripts/version" rpm-string)"
NATIVE_VER_7A="$("${SHALLOW_VPP}/src/scripts/version" rpm-version)"

assert_ok "detect-vpp-version.sh strict mode matches native src/scripts/version byte-for-byte after shallow recovery (P1-B)" \
  python3 - "${DET_7A}" "${TIP_SHA}" "${NATIVE_DEB_7A}" "${NATIVE_RPM_7A}" "${NATIVE_VER_7A}" <<'PY'
import sys
kv = dict(line.strip().split("=", 1) for line in sys.argv[1].splitlines() if "=" in line)
tip_short, native_deb, native_rpm, native_ver = sys.argv[2:6]
assert kv.get("VPP_TAG") == "v27.02-rc0", kv
assert kv.get("VPP_VERSION") == native_ver == "27.02", (kv, native_ver)
assert kv.get("VPP_VERSION_SOURCE") == "git-describe", kv
assert kv.get("VPP_VERSION_FALLBACK") == "false", kv
assert kv.get("VPP_DEB_VERSION") == native_deb, (kv.get("VPP_DEB_VERSION"), native_deb)
assert kv.get("VPP_RPM_VERSION") == native_rpm, (kv.get("VPP_RPM_VERSION"), native_rpm)
assert f"~2-g{tip_short[:7]}" in native_deb and f"~2_g{tip_short[:7]}" in native_rpm, (native_deb, native_rpm)
PY

# 7B: Completely isolated single-commit shallow repo with ZERO v* tags anywhere.
ISO_SRC="${VER_WORK}/iso-src"
ISO_BARE="${VER_WORK}/iso.git"
ISO_SHALLOW="${VER_WORK}/iso-shallow"
git init -q -b main "${ISO_SRC}"
git -C "${ISO_SRC}" config user.name "VPP Bot"
git -C "${ISO_SRC}" config user.email "vpp@example.com"
write_vpp_version_script "${ISO_SRC}"
mkdir -p "${ISO_SRC}/docs/aboutvpp/releasenotes"
printf 'VPP 26.10 release notes\n' > "${ISO_SRC}/docs/aboutvpp/releasenotes/v26.10.rst"
git -C "${ISO_SRC}" add -- .
git -C "${ISO_SRC}" commit -q -m "single commit without any tags"
git clone -q --bare "${ISO_SRC}" "${ISO_BARE}"
git clone -q --depth=1 --no-tags "file://${ISO_BARE}" "${ISO_SHALLOW}"

# Strict mode MUST fail when zero v* tags exist (P1-B).
assert_fail_match "detect-vpp-version.sh strict mode rejects tagless shallow repo without fabricating version (P1-B)" \
  "Strict mode could not resolve a reachable VPP v\* tag" \
  "${SCRIPT_DIR}/detect-vpp-version.sh" \
    --vpp-dir "${ISO_SHALLOW}" \
    --vpp-repo-url "" \
    --vpp-ref-label "feat/pr-pppoeclient" \
    --fallback-tags-url "" \
    --no-remote-fetch

# Explicit --allow-tagless-fallback populates .version and matches native src/scripts/version EXACTLY (P1-B).
DET_7B="$("${SCRIPT_DIR}/detect-vpp-version.sh" \
  --vpp-dir "${ISO_SHALLOW}" \
  --vpp-repo-url "" \
  --vpp-ref-label "feat/pr-pppoeclient" \
  --fallback-tags-url "" \
  --no-remote-fetch \
  --allow-tagless-fallback \
  --write-dot-version)"

NATIVE_DEB_7B="$("${ISO_SHALLOW}/src/scripts/version" 2>/dev/null)"
NATIVE_RPM_7B="$("${ISO_SHALLOW}/src/scripts/version" rpm-string 2>/dev/null)"
assert_ok "detect-vpp-version.sh fallback mode outputs EXACT native src/scripts/version strings (P1-B)" \
  python3 - "${DET_7B}" "${NATIVE_DEB_7B}" "${NATIVE_RPM_7B}" "${ISO_SHALLOW}/src/scripts/.version" <<'PY'
import os, sys
kv = dict(line.strip().split("=", 1) for line in sys.argv[1].splitlines() if "=" in line)
native_deb, native_rpm, dot_ver_path = sys.argv[2:5]
assert kv.get("VPP_TAG") == "v27.02-rc0", kv
assert kv.get("VPP_VERSION") == "27.02", kv
assert kv.get("VPP_VERSION_FALLBACK") == "true", kv
assert kv.get("VPP_VERSION_SOURCE") == "releasenotes-fallback", kv
assert kv.get("VPP_DEB_VERSION") == native_deb, (kv.get("VPP_DEB_VERSION"), native_deb)
assert kv.get("VPP_RPM_VERSION") == native_rpm, (kv.get("VPP_RPM_VERSION"), native_rpm)
assert os.path.isfile(dot_ver_path), "src/scripts/.version was not written"
PY

# 7C: Formal release tag (v26.10) AND post-release commits (v26.10-3-g<h> -> 26.10.0-3~g<h>) (P1-03).
REL_VPP="${VER_WORK}/release-post-vpp"
git init -q -b stable/2610 "${REL_VPP}"
git -C "${REL_VPP}" config user.name "VPP Bot"
git -C "${REL_VPP}" config user.email "vpp@example.com"
write_vpp_version_script "${REL_VPP}"
git -C "${REL_VPP}" add -- .
git -C "${REL_VPP}" commit -q -m "v26.10 release"
git -C "${REL_VPP}" tag -a v26.10 -m "v26.10"

DET_7C_EXACT="$("${SCRIPT_DIR}/detect-vpp-version.sh" --vpp-dir "${REL_VPP}" --no-remote-fetch)"
assert_ok "detect-vpp-version.sh accepts exact formal release tag v26.10 -> 26.10-release (P1-03)" \
  python3 - "${DET_7C_EXACT}" <<'PY'
import sys
kv = dict(line.strip().split("=", 1) for line in sys.argv[1].splitlines() if "=" in line)
assert kv.get("VPP_TAG") == "v26.10", kv
assert kv.get("VPP_VERSION") == "26.10", kv
assert kv.get("VPP_DEB_VERSION") == "26.10-release", kv
assert kv.get("VPP_RPM_VERSION") == "26.10-release", kv
PY

for i in 1 2 3; do
  printf 'fix %s\n' "${i}" > "${REL_VPP}/fix${i}.txt"
  git -C "${REL_VPP}" add "fix${i}.txt"
  git -C "${REL_VPP}" commit -q -m "post-release fix ${i}"
done
POST_REL_SHA="$(git -C "${REL_VPP}" rev-parse HEAD)"
DET_7C_POST="$("${SCRIPT_DIR}/detect-vpp-version.sh" --vpp-dir "${REL_VPP}" --no-remote-fetch)"
NATIVE_DEB_7C="$("${REL_VPP}/src/scripts/version")"
NATIVE_RPM_7C="$("${REL_VPP}/src/scripts/version" rpm-string)"
assert_ok "detect-vpp-version.sh accepts post-release commits v26.10-3-g<h> -> 26.10.0-3~g<h> (P1-03)" \
  python3 - "${DET_7C_POST}" "${POST_REL_SHA}" "${NATIVE_DEB_7C}" "${NATIVE_RPM_7C}" <<'PY'
import sys
kv = dict(line.strip().split("=", 1) for line in sys.argv[1].splitlines() if "=" in line)
sha, ndeb, nrpm = sys.argv[2:5]
assert kv.get("VPP_TAG") == "v26.10", kv
assert kv.get("VPP_VERSION") == "26.10.0", kv
assert kv.get("VPP_DEB_VERSION") == ndeb, (kv, ndeb)
assert kv.get("VPP_RPM_VERSION") == nrpm, (kv, nrpm)
assert ndeb.startswith(f"26.10.0-3~g{sha[:7]}") and nrpm == ndeb, (ndeb, nrpm)
PY

echo "=== 8. Compliant source archive umask-invariance, tree check, docs links & zero U+00B7 (P1-02, P1-06, P2-B, P2-E) ==="
ARCHIVE_OUT1="${WORK_ROOT}/archive-out-umask022"
ARCHIVE_OUT2="${WORK_ROOT}/archive-out-umask077"
TEST_TAG="vpp-feat-pr-pppoeclient-h111111111-m333333333-p555555555-s777777777"

assert_ok "package-source-archive.sh generates compliant archive under umask 0022" \
  bash -c "umask 0022 && '${SCRIPT_DIR}/package-source-archive.sh' \
    --plugin-source-dir '${CLEAN_PLUGIN}' \
    --packaging-dir '${REPO_ROOT}' \
    --output-dir '${ARCHIVE_OUT1}' \
    --release-tag '${TEST_TAG}' \
    --plugin-commit '${SHA_M1}' \
    --plugin-tree '${CLEAN_PLUGIN_TREE}' \
    --packaging-commit '${SHA_P1}' \
    --host-vpp-commit '${SHA_H1}' \
    --host-vpp-url 'https://github.com/Hi-Jiajun/vpp.git' \
    --host-vpp-ref 'feat/pr-pppoeclient' \
    --upstream-source-commit '${SHA_S1}' \
    --source-date-epoch 1700000000"

assert_ok "package-source-archive.sh generates byte-identical archive under umask 0077 (P2-B)" \
  bash -c "umask 0077 && '${SCRIPT_DIR}/package-source-archive.sh' \
    --plugin-source-dir '${CLEAN_PLUGIN}' \
    --packaging-dir '${REPO_ROOT}' \
    --output-dir '${ARCHIVE_OUT2}' \
    --release-tag '${TEST_TAG}' \
    --plugin-commit '${SHA_M1}' \
    --plugin-tree '${CLEAN_PLUGIN_TREE}' \
    --packaging-commit '${SHA_P1}' \
    --host-vpp-commit '${SHA_H1}' \
    --host-vpp-url 'https://github.com/Hi-Jiajun/vpp.git' \
    --host-vpp-ref 'feat/pr-pppoeclient' \
    --upstream-source-commit '${SHA_S1}' \
    --source-date-epoch 1700000000"

SUM1="$(sha256sum "${ARCHIVE_OUT1}/vpp-pppoeclient-source-${TEST_TAG}.tar.gz" | awk '{print $1}')"
SUM2="$(sha256sum "${ARCHIVE_OUT2}/vpp-pppoeclient-source-${TEST_TAG}.tar.gz" | awk '{print $1}')"
assert_ok "reproducible compliant source archive SHA-256 identical across umask 0022 vs 0077 (P2-B)" \
  test "${SUM1}" = "${SUM2}"
assert_ok "SOURCE-SHA256SUMS verifies cleanly" bash -c "cd '${ARCHIVE_OUT1}' && sha256sum -c SOURCE-SHA256SUMS"

UNPACK_DIR="${WORK_ROOT}/archive-unpack"
mkdir -p "${UNPACK_DIR}"
tar -xzf "${ARCHIVE_OUT1}/vpp-pppoeclient-source-${TEST_TAG}.tar.gz" -C "${UNPACK_DIR}"
BUNDLE_ROOT="${UNPACK_DIR}/vpp-pppoeclient-source-${TEST_TAG}"
assert_ok "extracted compliant source archive contains LICENSE, NOTICE, THIRD_PARTY_LICENSES.md, PROVENANCE-MANIFEST.txt" \
  test -s "${BUNDLE_ROOT}/LICENSE" -a -s "${BUNDLE_ROOT}/NOTICE" -a -s "${BUNDLE_ROOT}/THIRD_PARTY_LICENSES.md" -a -s "${BUNDLE_ROOT}/PROVENANCE-MANIFEST.txt"
assert_ok "extracted source archive plugin tree passes pure Apache-2.0 license gate" \
  "${SCRIPT_DIR}/check-plugin-license.sh" --plugin-source-dir "${BUNDLE_ROOT}/src/plugins/pppoeclient"
assert_ok "PROVENANCE-MANIFEST.txt records full S/M/P/H and verified tree hash T" \
  python3 - "${BUNDLE_ROOT}/PROVENANCE-MANIFEST.txt" "${SHA_S1}" "${SHA_M1}" "${CLEAN_PLUGIN_TREE}" "${SHA_P1}" "${SHA_H1}" <<'PY'
import sys
manifest, s, m, t, p, h = sys.argv[1:7]
txt = open(manifest, "r", encoding="utf-8").read()
for expected in (
    f"UPSTREAM_SOURCE_VPP_COMMIT={s}",
    f"PLUGIN_SNAPSHOT_COMMIT={m}",
    f"PLUGIN_SNAPSHOT_TREE={t}",
    f"PACKAGING_MAIN_COMMIT={p}",
    f"HOST_VPP_COMMIT={h}",
):
    assert expected in txt, f"Missing {expected} in PROVENANCE-MANIFEST.txt"
PY

assert_fail_match "package-source-archive.sh rejects mismatched declared --plugin-tree (P2-B)" \
  "does not match declared PLUGIN_TREE" \
  "${SCRIPT_DIR}/package-source-archive.sh" \
    --plugin-source-dir "${CLEAN_PLUGIN}" \
    --packaging-dir "${REPO_ROOT}" \
    --output-dir "${WORK_ROOT}/archive-bad-tree" \
    --release-tag "${TEST_TAG}" \
    --plugin-commit "${SHA_M1}" \
    --plugin-tree "8888888888888888888888888888888888888888" \
    --packaging-commit "${SHA_P1}" \
    --host-vpp-commit "${SHA_H1}" \
    --host-vpp-url "https://github.com/Hi-Jiajun/vpp.git" \
    --host-vpp-ref "feat/pr-pppoeclient" \
    --upstream-source-commit "${SHA_S1}"

assert_fail_match "package-source-archive.sh rejects unavailable S (P0-B)" \
  "UPSTREAM_SOURCE_COMMIT must be a 40-char hex SHA" \
  "${SCRIPT_DIR}/package-source-archive.sh" \
    --plugin-source-dir "${CLEAN_PLUGIN}" \
    --packaging-dir "${REPO_ROOT}" \
    --output-dir "${WORK_ROOT}/archive-bad-s" \
    --release-tag "${TEST_TAG}" \
    --plugin-commit "${SHA_M1}" \
    --plugin-tree "${CLEAN_PLUGIN_TREE}" \
    --packaging-commit "${SHA_P1}" \
    --host-vpp-commit "${SHA_H1}" \
    --host-vpp-url "https://github.com/Hi-Jiajun/vpp.git" \
    --host-vpp-ref "feat/pr-pppoeclient" \
    --upstream-source-commit "unavailable"

assert_fail_match "package-source-archive.sh rejects impure plugin tree containing pppox/pppd" \
  "Forbidden legacy third-party directory" \
  "${SCRIPT_DIR}/package-source-archive.sh" \
    --plugin-source-dir "${BAD_PPPD}" \
    --packaging-dir "${REPO_ROOT}" \
    --output-dir "${WORK_ROOT}/archive-bad-pppd" \
    --release-tag "${TEST_TAG}" \
    --plugin-commit "${SHA_M1}" \
    --plugin-tree "${CLEAN_PLUGIN_TREE}" \
    --packaging-commit "${SHA_P1}" \
    --host-vpp-commit "${SHA_H1}" \
    --host-vpp-url "https://github.com/Hi-Jiajun/vpp.git" \
    --host-vpp-ref "feat/pr-pppoeclient" \
    --upstream-source-commit "${SHA_S1}"

assert_ok "README/README_EN/PERFORMANCE relative links, P1-06/P2-E wording & repo-wide zero U+00B7 check" \
  python3 - "${REPO_ROOT}" <<'PY'
import os
import re
import sys

root = sys.argv[1]
md_files = [
    "README.md",
    "README_EN.md",
    "THIRD_PARTY_LICENSES.md",
    "docs/PERFORMANCE.md",
    "docs/PERFORMANCE_EN.md",
]
link_re = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")

for mf in md_files:
    full = os.path.join(root, mf)
    assert os.path.isfile(full) and os.path.getsize(full) > 0, f"Missing {mf}"
    base = os.path.dirname(full)
    text = open(full, "r", encoding="utf-8").read()
    for m in link_re.finditer(text):
        target = m.group(1).strip()
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = os.path.normpath(os.path.join(base, target))
        assert os.path.exists(resolved), f"Broken relative link in {mf}: {target} -> {resolved}"

for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d != ".git"]
    for fn in filenames:
        p = os.path.join(dirpath, fn)
        data = open(p, "r", encoding="utf-8", errors="ignore").read()
        assert "\u00b7" not in data, f"Forbidden U+00B7 found in {os.path.relpath(p, root)}"

zh = open(os.path.join(root, "README.md"), "r", encoding="utf-8").read()
en = open(os.path.join(root, "README_EN.md"), "r", encoding="utf-8").read()
for label, txt in (("README.md", zh), ("README_EN.md", en)):
    assert "VNET_LINK_ENCAP_PPP" in txt, f"{label} missing VNET_LINK_ENCAP_PPP"
    assert "#47868" in txt, f"{label} missing #47868"
    assert "#46749" in txt, f"{label} missing #46749"
    assert "rsync -a --delete" in txt, f"{label} missing clean rsync --delete step"
    assert "142" in txt, f"{label} missing 142 regression tests count"
    assert "PS 154" in txt, f"{label} missing PS 154 reference"
    assert "vpp-pppoeclient-packaging" in txt, f"{label} missing main-branch packaging script instruction (P2-E)"
assert "任意 VPP 源码树" not in zh
assert "any FD.io VPP checkout" not in en

perf_zh = open(os.path.join(root, "docs/PERFORMANCE.md"), "r", encoding="utf-8").read()
perf_en = open(os.path.join(root, "docs/PERFORMANCE_EN.md"), "r", encoding="utf-8").read()
assert "保持 Worker 数据面快路径节点不变" not in perf_zh, "Overbroad perf claim still in PERFORMANCE.md"
assert "keeps the worker dataplane fast-path nodes unchanged" not in perf_en, "Overbroad perf claim still in PERFORMANCE_EN.md"
assert "尚未针对后续 PS 153 / PS 154 重跑" in perf_zh
assert "have not yet been re-benchmarked on PS 153 / PS 154" in perf_en
PY

if [[ -n "${CC_BIN}" ]] && command -v rpmbuild >/dev/null 2>&1 && command -v rpm >/dev/null 2>&1 && command -v rpm2cpio >/dev/null 2>&1 && command -v cpio >/dev/null 2>&1; then
  echo "=== 9. End-to-end real RPM verification tests (exact dep set, GNU_STACK, RPATH, S/M/P/H/T equality) (P1-C, P1-G) ==="
  RPM_TEST_ROOT="${WORK_ROOT}/rpm-e2e"
  mkdir -p "${RPM_TEST_ROOT}/src" "${RPM_TEST_ROOT}/out"

  cat > "${RPM_TEST_ROOT}/src/plugin.c" <<'EOF'
int vlib_plugin_registration = 1;
EOF
  "${CC_BIN}" -shared -fPIC -Wl,-z,noexecstack -o "${RPM_TEST_ROOT}/src/pppoeclient_good.so" "${RPM_TEST_ROOT}/src/plugin.c"
  "${CC_BIN}" -shared -fPIC -Wl,-rpath,/tmp/forbidden-rpath -Wl,-z,noexecstack -o "${RPM_TEST_ROOT}/src/pppoeclient_rpath.so" "${RPM_TEST_ROOT}/src/plugin.c"
  "${CC_BIN}" -shared -fPIC -Wl,-z,execstack -o "${RPM_TEST_ROOT}/src/pppoeclient_execstack.so" "${RPM_TEST_ROOT}/src/plugin.c"

  python3 - "${RPM_TEST_ROOT}/src/pppoeclient.api.json" <<'PY'
import json, sys
msgs = [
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
]
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump({"vl_api_version": "0x1234", "options": {"version": "1.0.0"}, "messages": [[m] for m in msgs]}, fh)
PY

  build_test_rpm() {
    local label="$1"
    local dep_mode="$2"
    local req_lines="$3"
    local so_path="$4"
    local src_sha="${5:-${SHA_S1}}"
    local exact_ver="${6:-27.02-rc0~687_gb1fa142b0}"
    local topdir="${RPM_TEST_ROOT}/build-${label}"
    mkdir -p "${topdir}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,tmp}

    local manifest="${topdir}/SOURCES/PROVENANCE-MANIFEST.txt"
    cat > "${manifest}" <<EOF
FORMAT_VERSION=1
LICENSE=Apache-2.0
UPSTREAM_SOURCE_VPP_COMMIT=${src_sha}
PLUGIN_SNAPSHOT_COMMIT=${SHA_M1}
PLUGIN_SNAPSHOT_TREE=${CLEAN_PLUGIN_TREE}
PACKAGING_MAIN_COMMIT=${SHA_P1}
HOST_VPP_COMMIT=${SHA_H1}
HOST_VPP_VERSION=27.02
VPP_DEPENDENCY_MODE=${dep_mode}
VPP_DEPENDENCY_EXACT=${exact_ver}
EOF

    cat > "${topdir}/SPECS/pkg.spec" <<EOF
%define _build_id_links none
%define __strip /bin/true
AutoReqProv: no
Name: vpp-pppoeclient-plugins
Version: 27.02
Release: rc0.test.${label}
Summary: Synthetic test RPM (${label})
License: Apache-2.0
${req_lines}

%description
Synthetic test package for verify-prebuilt-package.sh

%install
install -D -m 755 ${so_path} %{buildroot}/usr/lib64/vpp_plugins/pppoeclient_plugin.so
install -D -m 644 ${RPM_TEST_ROOT}/src/pppoeclient.api.json %{buildroot}/usr/share/vpp/api/plugins/pppoeclient.api.json
install -D -m 644 ${REPO_ROOT}/LICENSE %{buildroot}/usr/share/doc/vpp-pppoeclient-plugins/LICENSE
install -D -m 644 ${REPO_ROOT}/NOTICE %{buildroot}/usr/share/doc/vpp-pppoeclient-plugins/NOTICE
install -D -m 644 ${REPO_ROOT}/THIRD_PARTY_LICENSES.md %{buildroot}/usr/share/doc/vpp-pppoeclient-plugins/THIRD_PARTY_LICENSES.md
install -D -m 644 ${REPO_ROOT}/README.md %{buildroot}/usr/share/doc/vpp-pppoeclient-plugins/README.md
install -D -m 644 ${manifest} %{buildroot}/usr/share/doc/vpp-pppoeclient-plugins/PROVENANCE-MANIFEST.txt

%files
/usr/lib64/vpp_plugins/pppoeclient_plugin.so
/usr/share/vpp/api/plugins/pppoeclient.api.json
/usr/share/doc/vpp-pppoeclient-plugins/LICENSE
/usr/share/doc/vpp-pppoeclient-plugins/NOTICE
/usr/share/doc/vpp-pppoeclient-plugins/THIRD_PARTY_LICENSES.md
/usr/share/doc/vpp-pppoeclient-plugins/README.md
/usr/share/doc/vpp-pppoeclient-plugins/PROVENANCE-MANIFEST.txt
EOF

    rpmbuild --quiet --define "_topdir ${topdir}" --define "_tmppath ${topdir}/tmp" -bb "${topdir}/SPECS/pkg.spec" 2>/dev/null
    find "${topdir}/RPMS" -type f -name '*.rpm' | head -n 1
  }

  RPM_STRICT_FILE="$(build_test_rpm "strict" "strict" $'Requires: vpp >= 27.02-rc0~687_gb1fa142b0~\nRequires: vpp <= 27.02-rc0~687_gb1fa142b0' "${RPM_TEST_ROOT}/src/pppoeclient_good.so")"
  RPM_LOOSE_FILE="$(build_test_rpm "loose" "loose" $'Requires: vpp >= 27.02\nRequires: vpp < 27.06' "${RPM_TEST_ROOT}/src/pppoeclient_good.so")"
  RPM_BAD_UPPER99="$(build_test_rpm "bad99" "loose" $'Requires: vpp >= 27.02\nRequires: vpp < 99.99' "${RPM_TEST_ROOT}/src/pppoeclient_good.so")"
  RPM_BAD_UPPER26="$(build_test_rpm "bad26" "loose" $'Requires: vpp >= 27.02\nRequires: vpp < 26.10' "${RPM_TEST_ROOT}/src/pppoeclient_good.so")"
  RPM_BAD_EXTRA="$(build_test_rpm "badextra" "strict" $'Requires: vpp >= 27.02-rc0~687_gb1fa142b0~\nRequires: vpp <= 27.02-rc0~687_gb1fa142b0\nRequires: vpp = 26.10-release' "${RPM_TEST_ROOT}/src/pppoeclient_good.so")"
  RPM_RPATH_FILE="$(build_test_rpm "rpath" "strict" $'Requires: vpp >= 27.02-rc0~687_gb1fa142b0~\nRequires: vpp <= 27.02-rc0~687_gb1fa142b0' "${RPM_TEST_ROOT}/src/pppoeclient_rpath.so")"
  RPM_EXECSTACK_FILE="$(build_test_rpm "execstack" "strict" $'Requires: vpp >= 27.02-rc0~687_gb1fa142b0~\nRequires: vpp <= 27.02-rc0~687_gb1fa142b0' "${RPM_TEST_ROOT}/src/pppoeclient_execstack.so")"
  RPM_UNAVAIL_S="$(build_test_rpm "unavails" "strict" $'Requires: vpp >= 27.02-rc0~687_gb1fa142b0~\nRequires: vpp <= 27.02-rc0~687_gb1fa142b0' "${RPM_TEST_ROOT}/src/pppoeclient_good.so" "unavailable")"

  assert_ok "verify-prebuilt-package.sh accepts strict RPM with exact deps, 12 RPCs & S/M/P/H/T equality (P1-C & P1-G)" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_STRICT_FILE}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode strict \
      --expected-vpp-version "27.02-rc0~687_gb1fa142b0" \
      --expect-source-sha "${SHA_S1}" \
      --expect-master-sha "${SHA_M1}" \
      --expect-plugin-tree "${CLEAN_PLUGIN_TREE}" \
      --expect-packaging-sha "${SHA_P1}" \
      --expect-host-sha "${SHA_H1}" \
      --api-file "${CLEAN_PLUGIN}/pppoeclient.api"

  assert_fail_match "verify-prebuilt-package.sh rejects mismatched --expect-host-sha (P1-G)" \
    "HOST_VPP_COMMIT mismatch" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_STRICT_FILE}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode strict \
      --expected-vpp-version "27.02-rc0~687_gb1fa142b0" \
      --expect-host-sha "${SHA_H2}"

  assert_fail_match "verify-prebuilt-package.sh rejects unavailable S in PROVENANCE-MANIFEST.txt (P0-B)" \
    "UPSTREAM_SOURCE_VPP_COMMIT must be a 40-char" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_UNAVAIL_S}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode strict

  assert_fail_match "verify-prebuilt-package.sh strict mode rejects loose series-wide RPM" \
    "VPP_DEPENDENCY_MODE mismatch|vpp dependency mismatch" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_LOOSE_FILE}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode strict

  assert_ok "verify-prebuilt-package.sh loose mode accepts exact loose series-wide RPM" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_LOOSE_FILE}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode loose \
      --expected-vpp-version "27.02" \
      --api-file "${CLEAN_PLUGIN}/pppoeclient.api"

  assert_fail_match "verify-prebuilt-package.sh rejects wrong upper bound '< 99.99' (P1-C)" \
    "vpp dependency mismatch" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_BAD_UPPER99}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode loose \
      --expected-vpp-version "27.02"

  assert_fail_match "verify-prebuilt-package.sh rejects inverted upper bound '< 26.10' (P1-C)" \
    "vpp dependency mismatch" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_BAD_UPPER26}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode loose \
      --expected-vpp-version "27.02"

  assert_fail_match "verify-prebuilt-package.sh rejects extra contradictory constraint '= 26.10-release' (P1-C)" \
    "vpp dependency mismatch" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_BAD_EXTRA}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode strict \
      --expected-vpp-version "27.02-rc0~687_gb1fa142b0"

  assert_fail_match "verify-prebuilt-package.sh loose mode rejects strict-locked RPM" \
    "VPP_DEPENDENCY_MODE mismatch|vpp dependency mismatch" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_STRICT_FILE}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode loose

  assert_fail_match "verify-prebuilt-package.sh rejects RPM containing ELF with RPATH/RUNPATH" \
    "unexpected RPATH/RUNPATH" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_RPATH_FILE}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode strict \
      --expected-vpp-version "27.02-rc0~687_gb1fa142b0"

  assert_fail_match "verify-prebuilt-package.sh rejects RPM containing executable GNU_STACK (P1-G)" \
    "missing GNU_STACK header or executable stack" \
    "${SCRIPT_DIR}/verify-prebuilt-package.sh" \
      --package-type rpm \
      --package-file "${RPM_EXECSTACK_FILE}" \
      --plugin-lib-dir /usr/lib64/vpp_plugins \
      --vpp-dep-mode strict \
      --expected-vpp-version "27.02-rc0~687_gb1fa142b0"
else
  skip "rpmbuild/rpm/cc toolchain incomplete; skipping end-to-end RPM verification tests"
fi

echo "========================================"
echo "Release guard regression summary: ${PASS_COUNT} passed, ${FAIL_COUNT} failed, ${SKIP_COUNT} skipped"
echo "========================================"
if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  exit 1
fi
