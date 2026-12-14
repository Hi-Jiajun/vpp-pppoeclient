#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

INTERFACE_C=""
INTERFACE_H=""
VPP_DIR=""
DHCP_PLUGIN_SO=""
WARN_ONLY=0
CHECK_DHCP=0

usage() {
  cat <<'EOF'
Usage: scripts/check-host-vpp-contract.sh [options]

Verifies required host VPP contracts for pppoeclient_plugin.so:
  --vpp-dir <path>          Host VPP source root (implies src/vnet/interface.c
                            and src/vnet/interface.h unless overridden)
  --interface-c <path>      Path to host VPP src/vnet/interface.c
                            Checks via balanced-parenthesis parsing that
                            vnet_rename_interface() itself guards all
                            vlib_node_rename() calls with tx_function/tx_fn_registrations
  --interface-h <path>      Path to host VPP src/vnet/interface.h
                            Expands foreach_vnet_link_encap (via C preprocessor
                            when available) to verify VNET_LINK_ENCAP_PPP exists
                            in vnet_link_encap_t
  --dhcp-plugin-so <path>   Path to built dhcp_plugin.so
                            Verifies all 4 DHCPv6 runtime getter symbols are
                            exported as defined dynamic FUNC symbols
  --require-dhcp-so         Fail if --dhcp-plugin-so is missing or empty
  --warn-only               Emit warnings instead of failing (diagnostic use only)
  -h, --help                Show this help text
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
    --interface-c) require_arg "$@"; INTERFACE_C="$2"; shift 2 ;;
    --interface-h) require_arg "$@"; INTERFACE_H="$2"; shift 2 ;;
    --dhcp-plugin-so)
      [[ $# -ge 2 ]] || { echo "Option $1 requires an argument" >&2; exit 1; }
      DHCP_PLUGIN_SO="$2"
      CHECK_DHCP=1
      shift 2
      ;;
    --require-dhcp-so) CHECK_DHCP=1; shift ;;
    --warn-only) WARN_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -n "${VPP_DIR}" ]]; then
  if [[ -z "${INTERFACE_C}" ]]; then
    INTERFACE_C="${VPP_DIR}/src/vnet/interface.c"
  fi
  if [[ -z "${INTERFACE_H}" ]]; then
    INTERFACE_H="${VPP_DIR}/src/vnet/interface.h"
  fi
fi

if [[ -z "${INTERFACE_C}" && -z "${INTERFACE_H}" && "${CHECK_DHCP}" -eq 0 ]]; then
  echo "ERROR: Specify at least one of --vpp-dir, --interface-c, --interface-h, or --dhcp-plugin-so" >&2
  usage >&2
  exit 1
fi

command -v python3 >/dev/null 2>&1 || {
  echo "ERROR: python3 is required" >&2
  exit 1
}

FAILURES=0

report_failure() {
  local msg="$1"
  if [[ "${WARN_ONLY}" -eq 1 ]]; then
    echo "WARNING: ${msg}" >&2
  else
    echo "ERROR: ${msg}" >&2
    FAILURES=$((FAILURES + 1))
  fi
}

if [[ -n "${INTERFACE_H}" ]]; then
  if [[ ! -f "${INTERFACE_H}" ]]; then
    report_failure "Host VPP interface.h not found: ${INTERFACE_H}"
  else
    if ! python3 - "${INTERFACE_H}" <<'PY'
import re
import shutil
import subprocess
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8", errors="replace") as fh:
    src = fh.read()

def strip_c_comments(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
        elif c == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif c in ('"', "'"):
            quote = c
            out.append(quote)
            i += 1
            while i < n:
                ch = text[i]
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if ch == quote:
                    i += 1
                    break
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)

cleaned = strip_c_comments(src)

# Extract enum vnet_link_encap_t definition (with balanced braces).
enum_pat = re.compile(r"\btypedef\s+enum\s+(?:[A-Za-z_]\w*\s*)?\{", re.DOTALL)
enum_block = None
for m in enum_pat.finditer(cleaned):
    start = m.end() - 1
    depth = 0
    end = None
    for idx in range(start, len(cleaned)):
        if cleaned[idx] == "{":
            depth += 1
        elif cleaned[idx] == "}":
            depth -= 1
            if depth == 0:
                end = idx + 1
                break
    if end is None:
        continue
    tail = cleaned[end:end + 80]
    if re.match(r"\s*vnet_link_encap_t\s*;", tail):
        enum_block = cleaned[m.start():end + tail.index(";") + 1]
        break

if enum_block is None:
    print("typedef enum vnet_link_encap_t not found in interface.h", file=sys.stderr)
    sys.exit(1)

# Direct literal check inside the enum block.
if re.search(r"\bVNET_LINK_ENCAP_PPP\b", enum_block):
    print("Host gate OK: VNET_LINK_ENCAP_PPP literal verified in vnet_link_encap_t")
    sys.exit(0)

# Extract the full #define foreach_vnet_link_encap macro (including line continuations).
macro_lines = []
lines = cleaned.splitlines()
i = 0
while i < len(lines):
    if re.match(r"^\s*#\s*define\s+foreach_vnet_link_encap\b", lines[i]):
        macro_lines.append(lines[i])
        while lines[i].rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            macro_lines.append(lines[i])
        break
    i += 1

if not macro_lines:
    print(
        "VNET_LINK_ENCAP_PPP missing: neither literal enum nor #define foreach_vnet_link_encap found in interface.h",
        file=sys.stderr,
    )
    sys.exit(1)

snippet = "\n".join(macro_lines) + "\n" + enum_block + "\n"

# Prefer real C preprocessor expansion when cc/gcc/clang is available.
cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
if cc:
    proc = subprocess.run(
        [cc, "-E", "-P", "-x", "c", "-"],
        input=snippet,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        print(f"C preprocessor failed while expanding vnet_link_encap_t: {proc.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    expanded = proc.stdout
    if re.search(r"\bVNET_LINK_ENCAP_PPP\b", expanded):
        print(f"Host gate OK: VNET_LINK_ENCAP_PPP verified via {cc} -E expansion of foreach_vnet_link_encap")
        sys.exit(0)
    print(
        "VNET_LINK_ENCAP_PPP missing after C preprocessor expansion of foreach_vnet_link_encap",
        file=sys.stderr,
    )
    sys.exit(1)

# Pure-Python fallback when no C compiler is installed on the host.
joined_macro = re.sub(r"\\\r?\n", " ", "\n".join(macro_lines))
has_ppp_entry = bool(re.search(r"\b_\s*\(\s*PPP\s*,", joined_macro))
has_enum_expansion = bool(
    re.search(r"#\s*define\s+_\s*\(\s*([A-Za-z_]\w*)\s*,[^)]*\)\s*VNET_LINK_ENCAP_##\1\b", enum_block)
    and re.search(r"\bforeach_vnet_link_encap\b", enum_block)
)
if has_ppp_entry and has_enum_expansion:
    print("Host gate OK: VNET_LINK_ENCAP_PPP verified via foreach_vnet_link_encap macro table")
    sys.exit(0)

print(
    "VNET_LINK_ENCAP_PPP missing in foreach_vnet_link_encap / vnet_link_encap_t",
    file=sys.stderr,
)
sys.exit(1)
PY
    then
      report_failure "host VPP lacks VNET_LINK_ENCAP_PPP in ${INTERFACE_H}"
    fi
  fi
fi

if [[ -n "${INTERFACE_C}" ]]; then
  if [[ ! -f "${INTERFACE_C}" ]]; then
    report_failure "Host VPP interface.c not found: ${INTERFACE_C}"
  else
    if ! python3 - "${INTERFACE_C}" <<'PY'
import re
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8", errors="replace") as fh:
    src = fh.read()

# Strip C comments and string/char literals while preserving layout/newlines.
def strip_c_comments_and_strings(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
        elif c == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif c in ('"', "'"):
            quote = c
            out.append(quote)
            i += 1
            while i < n:
                ch = text[i]
                if ch == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if ch == quote:
                    out.append(quote)
                    i += 1
                    break
                out.append("\n" if ch == "\n" else " ")
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)

def find_matching_delim(text: str, open_idx: int, open_ch: str, close_ch: str):
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return None

cleaned = strip_c_comments_and_strings(src)

# Locate the function definition of vnet_rename_interface(...) { ... } using balanced parens.
fn_body = None
for m in re.finditer(r"\bvnet_rename_interface\s*\(", cleaned):
    lparen = m.end() - 1
    rparen = find_matching_delim(cleaned, lparen, "(", ")")
    if rparen is None:
        continue
    j = rparen + 1
    while j < len(cleaned) and cleaned[j].isspace():
        j += 1
    if j < len(cleaned) and cleaned[j] == "{":
        rbrace = find_matching_delim(cleaned, j, "{", "}")
        if rbrace is None:
            print("Unbalanced braces while parsing vnet_rename_interface()", file=sys.stderr)
            sys.exit(1)
        fn_body = cleaned[j:rbrace + 1]
        break

if fn_body is None:
    print("Function definition vnet_rename_interface() not found in interface.c", file=sys.stderr)
    sys.exit(1)

def is_positive_tx_guard_condition(cond: str) -> bool:
    """Verify positive disjunctive guard checking tx_function || tx_fn_registrations."""
    s = re.sub(r"\s+", " ", cond).strip()
    # Unwrap outer balanced parentheses and optional PREDICT_TRUE/PREDICT_FALSE wrappers.
    changed = True
    while changed:
        changed = False
        while s.startswith("(") and s.endswith(")") and find_matching_delim(s, 0, "(", ")") == len(s) - 1:
            s = s[1:-1].strip()
            changed = True
        pm = re.match(r"^(?:PREDICT_TRUE|PREDICT_FALSE|__builtin_expect)\s*\(", s)
        if pm:
            lp = pm.end() - 1
            rp = find_matching_delim(s, lp, "(", ")")
            if rp == len(s) - 1:
                inner = s[lp + 1:rp].strip()
                if pm.group(0).startswith("__builtin_expect") and "," in inner:
                    inner = inner.rsplit(",", 1)[0].strip()
                s = inner
                changed = True

    # Reject negated top-level conditions such as !(dev_class->tx_function || ...).
    if s.startswith("!"):
        return False

    # Split top-level '||' operands (at parenthesis depth 0).
    parts = []
    depth = 0
    start = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and s[i:i + 2] == "||":
            parts.append(s[start:i].strip())
            start = i + 2
            i += 2
            continue
        i += 1
    parts.append(s[start:].strip())

    if len(parts) != 2:
        return False

    def match_positive_member(expr: str, field: str) -> bool:
        e = expr.strip()
        while e.startswith("(") and e.endswith(")") and find_matching_delim(e, 0, "(", ")") == len(e) - 1:
            e = e[1:-1].strip()
        # Accept dev_class->field, dev_class->field != 0, dev_class->field != NULL, 0 != dev_class->field.
        member = rf"dev_class\s*->\s*{field}"
        return bool(
            re.fullmatch(member, e)
            or re.fullmatch(rf"{member}\s*!=\s*(?:0|NULL)", e)
            or re.fullmatch(rf"(?:0|NULL)\s*!=\s*{member}", e)
        )

    p0, p1 = parts
    return (
        (match_positive_member(p0, "tx_function") and match_positive_member(p1, "tx_fn_registrations"))
        or (match_positive_member(p0, "tx_fn_registrations") and match_positive_member(p1, "tx_function"))
    )

# Scan all `if (...)` statements in vnet_rename_interface() using balanced parentheses.
guarded_spans = []
for im in re.finditer(r"\bif\s*\(", fn_body):
    lparen = im.end() - 1
    rparen = find_matching_delim(fn_body, lparen, "(", ")")
    if rparen is None:
        continue
    cond_text = fn_body[lparen + 1:rparen]
    if not is_positive_tx_guard_condition(cond_text):
        continue

    j = rparen + 1
    while j < len(fn_body) and fn_body[j].isspace():
        j += 1
    if j >= len(fn_body):
        continue
    if fn_body[j] == "{":
        rbrace = find_matching_delim(fn_body, j, "{", "}")
        if rbrace is None:
            print("Unbalanced braces inside vnet_rename_interface guard block", file=sys.stderr)
            sys.exit(1)
        guarded_spans.append((j, rbrace + 1))
    else:
        semi = fn_body.find(";", j)
        if semi == -1:
            continue
        guarded_spans.append((j, semi + 1))

if not guarded_spans:
    print(
        "vnet_rename_interface() lacks the positive no-output device class guard "
        "(dev_class->tx_function || dev_class->tx_fn_registrations) (#46749)",
        file=sys.stderr,
    )
    sys.exit(1)

rename_calls = list(re.finditer(r"\bvlib_node_rename\s*\(", fn_body))
if not rename_calls:
    print("vnet_rename_interface() contains no vlib_node_rename() call", file=sys.stderr)
    sys.exit(1)

for call in rename_calls:
    pos = call.start()
    if not any(s <= pos < e for s, e in guarded_spans):
        print(
            "vnet_rename_interface() contains an unguarded vlib_node_rename() call "
            "outside the tx_function/tx_fn_registrations guard (#46749)",
            file=sys.stderr,
        )
        sys.exit(1)

guarded_text = "\n".join(fn_body[s:e] for s, e in guarded_spans)
for required_field in ("tx_node_index", "output_node_index"):
    if required_field not in guarded_text:
        print(
            f"vnet_rename_interface() guard block does not cover {required_field}",
            file=sys.stderr,
        )
        sys.exit(1)

print("Host gate OK: vnet_rename_interface() no-output guard verified (#46749)")
PY
    then
      report_failure "host VPP lacks a valid vnet_rename_interface() guard (#46749) in ${INTERFACE_C}"
    fi
  fi
fi

if [[ "${CHECK_DHCP}" -eq 1 ]]; then
  if [[ -z "${DHCP_PLUGIN_SO}" || ! -f "${DHCP_PLUGIN_SO}" ]]; then
    report_failure "dhcp_plugin.so not found: ${DHCP_PLUGIN_SO:-<empty>}"
  else
    defined_func_syms=""
    if command -v readelf >/dev/null 2>&1; then
      # Strictly require defined dynamic FUNC symbols with GLOBAL or WEAK binding (reject OBJECT/LOCAL/UND).
      defined_func_syms="$(
        readelf --dyn-syms -W "${DHCP_PLUGIN_SO}" 2>/dev/null \
          | awk '$1 ~ /^[0-9]+:$/ && $4 == "FUNC" && ($5 == "GLOBAL" || $5 == "WEAK") && $7 != "UND" {print $8}' \
          | sed 's/@@.*//; s/@.*//'
      )"
    elif command -v nm >/dev/null 2>&1; then
      # Text-section global/weak code symbols only (reject D/B/R data objects and lowercase local symbols).
      defined_func_syms="$(
        nm -D --defined-only "${DHCP_PLUGIN_SO}" 2>/dev/null \
          | awk '$2 ~ /^[TW]$/ {print $NF}' \
          | sed 's/@@.*//; s/@.*//'
      )"
    else
      report_failure "Neither readelf nor nm is available to inspect ${DHCP_PLUGIN_SO}"
    fi

    if [[ -n "${defined_func_syms}" || "${FAILURES}" -eq 0 ]]; then
      for sym in \
        dhcp6_ia_na_client_get_runtime \
        dhcp6_pd_client_get_runtime \
        dhcp6_pd_client_get_active_prefix_runtime \
        dhcp6_pd_client_get_consumer_runtime; do
        if grep -qx "${sym}" <<<"${defined_func_syms}"; then
          echo "Host gate OK: ${sym} exported (FUNC) by $(basename "${DHCP_PLUGIN_SO}")"
        else
          report_failure "host VPP dhcp_plugin.so does not export defined dynamic FUNC symbol ${sym} (#47868)"
        fi
      done
    fi
  fi
fi

if [[ "${FAILURES}" -gt 0 ]]; then
  exit 1
fi
