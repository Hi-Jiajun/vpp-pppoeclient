#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

PLUGIN_SOURCE_DIR=""

usage() {
  cat <<'EOF'
Usage: scripts/check-plugin-license.sh --plugin-source-dir <dir>

Enforces the pure Apache-2.0 source tree gate for pppoeclient releases:
  1. Rejects all symlinks (both directory and file symlinks)
  2. Rejects legacy pppox/pppd/ directories, PROVENANCE.md, or README.import
  3. Requires 100% of plugin source files to carry exact
     "SPDX-License-Identifier: Apache-2.0" (no mixed or missing licenses)
  4. Rejects OpenSSL linkage across all CMakeLists.txt and *.cmake files and
     rejects <openssl/...> / "openssl/..." includes in any text file
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --plugin-source-dir)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Option $1 requires a non-empty value" >&2
        exit 1
      fi
      PLUGIN_SOURCE_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      if [[ -z "${PLUGIN_SOURCE_DIR}" && "$1" != -* ]]; then
        PLUGIN_SOURCE_DIR="$1"
        shift
      else
        echo "Unknown argument: $1" >&2
        usage >&2
        exit 1
      fi
      ;;
  esac
done

if [[ -z "${PLUGIN_SOURCE_DIR}" ]]; then
  echo "ERROR: --plugin-source-dir is required" >&2
  usage >&2
  exit 1
fi

if [[ ! -d "${PLUGIN_SOURCE_DIR}" ]]; then
  echo "ERROR: Plugin source directory not found: ${PLUGIN_SOURCE_DIR}" >&2
  exit 1
fi

if [[ -L "${PLUGIN_SOURCE_DIR}" ]]; then
  echo "ERROR: Plugin source root itself must not be a symlink: ${PLUGIN_SOURCE_DIR}" >&2
  exit 1
fi

command -v python3 >/dev/null 2>&1 || {
  echo "ERROR: python3 is required for license gate checks" >&2
  exit 1
}

python3 - "${PLUGIN_SOURCE_DIR}" <<'PY'
import os
import re
import sys

root = os.path.abspath(sys.argv[1])
errors = []

for required in ("CMakeLists.txt", "pppoeclient.api"):
    req_path = os.path.join(root, required)
    if not os.path.isfile(req_path) or os.path.islink(req_path):
        errors.append(f"Missing required regular plugin file: {required}")

forbidden_names = {"PROVENANCE.md", "README.import"}
all_files = []

for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    # Ignore git metadata directory if this is a checkout root.
    kept_dirs = []
    rel_dir = os.path.relpath(dirpath, root)
    for d in sorted(dirnames):
        if d == ".git":
            continue
        full_d = os.path.join(dirpath, d)
        rel_d = d if rel_dir == "." else os.path.join(rel_dir, d)
        if os.path.islink(full_d):
            errors.append(f"Directory symlink not allowed in plugin source tree: {rel_d}")
            continue
        if d == "pppd" or rel_d == os.path.join("pppox", "pppd"):
            errors.append(f"Forbidden legacy third-party directory present: {rel_d}")
        kept_dirs.append(d)
    dirnames[:] = kept_dirs

    for fname in sorted(filenames):
        rel_f = fname if rel_dir == "." else os.path.join(rel_dir, fname)
        full_f = os.path.join(dirpath, fname)
        if os.path.islink(full_f):
            errors.append(f"File symlink not allowed in plugin source tree: {rel_f}")
            continue
        if fname in forbidden_names:
            errors.append(f"Forbidden legacy license/provenance artifact present: {rel_f}")
        all_files.append((rel_f, full_f))

if not all_files:
    errors.append("Plugin source directory contains no files")

spdx_re = re.compile(r"SPDX-License-Identifier\s*:\s*(.+)")
openssl_inc_re = re.compile(r'^\s*#\s*include\s*[<"]openssl/', re.IGNORECASE | re.MULTILINE)

cmake_checks = [
    (re.compile(r"\bopenssl\b", re.IGNORECASE), "OpenSSL reference"),
    (re.compile(r"\blibssl\b", re.IGNORECASE), "libssl reference"),
    (re.compile(r"\blibcrypto\b", re.IGNORECASE), "libcrypto reference"),
    (re.compile(r"(?:^|[\s\"'();])-l(?:ssl|crypto)\b", re.IGNORECASE), "-lssl/-lcrypto flag"),
]
vpp_link_block_re = re.compile(
    r"\bLINK_LIBRARIES\b\s+(?P<ll>[^)]*?)(?=\b[A-Z_]{3,}\b|\))",
    re.DOTALL,
)
cmake_link_cmd_re = re.compile(
    r"\b(?:target_link_libraries|link_libraries)\s*\((?P<tll>[^)]*)\)",
    re.DOTALL | re.IGNORECASE,
)

def clean_spdx_value(raw: str) -> str:
    val = raw.strip()
    for suffix in ("*/", "-->"):
        if suffix in val:
            val = val.split(suffix, 1)[0].strip()
    return val

def check_cmake_file(rel_path: str, content: str) -> None:
    no_comments = "\n".join(re.sub(r"#.*$", "", line) for line in content.splitlines())
    for pat, label in cmake_checks:
        if pat.search(no_comments):
            errors.append(f"Forbidden {label} in {rel_path}")
    blocks = [m.group("ll") for m in vpp_link_block_re.finditer(no_comments)]
    blocks.extend(m.group("tll") for m in cmake_link_cmd_re.finditer(no_comments))
    for block in blocks:
        for tok in re.split(r"[\s;]+", block):
            cleaned_tok = tok.strip("\"'()").lower()
            if cleaned_tok in ("ssl", "crypto", "-lssl", "-lcrypto"):
                errors.append(f"Forbidden ssl/crypto library ({tok}) in {rel_path} link directives")

for rel_f, full_path in all_files:
    try:
        with open(full_path, "r", encoding="utf-8") as fh:
            content = fh.read()
    except UnicodeDecodeError:
        errors.append(f"Non-UTF-8 or binary file not allowed in pure source tree: {rel_f}")
        continue

    lines = content.splitlines()
    header_spdx = []
    for line in lines[:15]:
        m = spdx_re.search(line)
        if m:
            header_spdx.append(clean_spdx_value(m.group(1)))

    if not header_spdx:
        errors.append(f"Missing 'SPDX-License-Identifier: Apache-2.0' in header of {rel_f}")
    elif any(v != "Apache-2.0" for v in header_spdx):
        errors.append(f"Non-Apache-2.0 SPDX header in {rel_f}: {header_spdx}")

    # Also verify no embedded non-Apache-2.0 SPDX tags appear anywhere else in the file.
    for lineno, line in enumerate(lines, start=1):
        m = spdx_re.search(line)
        if m:
            val = clean_spdx_value(m.group(1))
            if val != "Apache-2.0":
                errors.append(
                    f"Forbidden non-Apache-2.0 SPDX tag at {rel_f}:{lineno}: {val}"
                )

    # Scan ALL text files in the plugin source tree for OpenSSL includes.
    if openssl_inc_re.search(content):
        errors.append(f"Forbidden OpenSSL #include found in {rel_f}")

    # Scan ALL CMakeLists.txt and *.cmake files at any depth.
    base_name = os.path.basename(rel_f)
    if base_name == "CMakeLists.txt" or base_name.endswith(".cmake"):
        check_cmake_file(rel_f, content)

if errors:
    print("ERROR: Pure Apache-2.0 plugin source gate FAILED:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print(
    f"Pure Apache-2.0 gate OK: {len(all_files)} files verified, "
    "zero symlinks, zero legacy pppd files, zero OpenSSL linkage."
)
PY
