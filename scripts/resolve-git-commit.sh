#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
set -euo pipefail

REPO_URL=""
REF=""
LOCAL_REPO=""

usage() {
  cat <<'EOF'
Usage:
  scripts/resolve-git-commit.sh --repo-url <url> --ref <ref>
  scripts/resolve-git-commit.sh --local-repo <path> --ref <ref>

Resolves a branch, lightweight tag, annotated tag (dereferenced via ^{commit}),
or commit SHA into a single verified 40-character lowercase commit SHA.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-url)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Option $1 requires a non-empty value" >&2
        exit 1
      fi
      REPO_URL="$2"
      shift 2
      ;;
    --local-repo)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Option $1 requires a non-empty value" >&2
        exit 1
      fi
      LOCAL_REPO="$2"
      shift 2
      ;;
    --ref)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Option $1 requires a non-empty value" >&2
        exit 1
      fi
      REF="$2"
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

if [[ -z "${REF}" ]]; then
  echo "ERROR: --ref is required" >&2
  exit 1
fi

if [[ -n "${LOCAL_REPO}" && -n "${REPO_URL}" ]]; then
  echo "ERROR: Specify either --local-repo or --repo-url, not both" >&2
  exit 1
fi

if [[ -z "${LOCAL_REPO}" && -z "${REPO_URL}" ]]; then
  echo "ERROR: One of --local-repo or --repo-url is required" >&2
  exit 1
fi

command -v git >/dev/null 2>&1 || {
  echo "ERROR: git is required" >&2
  exit 1
}

if [[ -n "${LOCAL_REPO}" ]]; then
  resolved="$(git -C "${LOCAL_REPO}" rev-parse --verify "${REF}^{commit}")"
  if [[ ! "${resolved}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "ERROR: Resolved ref '${REF}' is not a valid 40-char commit SHA: '${resolved}'" >&2
    exit 1
  fi
  echo "${resolved}"
  exit 0
fi

# Remote resolution: explicitly dereference annotated tags (refs/tags/<ref>^{})
# and reject ambiguous branch/tag collisions pointing to different commits.
ls_out="$(
  git ls-remote "${REPO_URL}" \
    "refs/heads/${REF}" \
    "refs/tags/${REF}" \
    "refs/tags/${REF}^{}" \
    "${REF}" \
    "${REF}^{}" 2>/dev/null || true
)"

candidate=""
if [[ -n "${ls_out}" ]]; then
  candidate="$(python3 - "${REF}" "${ls_out}" <<'PY'
import sys

ref = sys.argv[1]
lines = [ln.strip() for ln in sys.argv[2].splitlines() if ln.strip()]
by_ref = {}
for ln in lines:
    parts = ln.split("\t")
    if len(parts) != 2:
        parts = ln.split()
    if len(parts) >= 2:
        by_ref[parts[1]] = parts[0].lower()

# Exact full ref passed (e.g. refs/tags/v27.02-rc0 or refs/heads/master)
if ref.startswith("refs/"):
    if f"{ref}^{{}}" in by_ref:
        print(by_ref[f"{ref}^{{}}"])
        sys.exit(0)
    if ref in by_ref:
        print(by_ref[ref])
        sys.exit(0)

head_sha = by_ref.get(f"refs/heads/{ref}")
tag_peeled = by_ref.get(f"refs/tags/{ref}^{{}}")
tag_raw = by_ref.get(f"refs/tags/{ref}")
tag_sha = tag_peeled or tag_raw

if head_sha and tag_sha and head_sha != tag_sha:
    print(
        f"AMBIGUOUS: ref '{ref}' matches both refs/heads/{ref} ({head_sha}) "
        f"and refs/tags/{ref} ({tag_sha}); pass a full ref or 40-char commit SHA.",
        file=sys.stderr,
    )
    sys.exit(2)

if tag_sha:
    print(tag_sha)
    sys.exit(0)
if head_sha:
    print(head_sha)
    sys.exit(0)
if f"{ref}^{{}}" in by_ref:
    print(by_ref[f"{ref}^{{}}"])
    sys.exit(0)
if ref in by_ref:
    print(by_ref[ref])
    sys.exit(0)
PY
)"
fi

if [[ -z "${candidate}" ]]; then
  if [[ "${REF}" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
    candidate="$(echo "${REF}" | tr '[:upper:]' '[:lower:]')"
  else
    echo "ERROR: Cannot resolve ref '${REF}' from ${REPO_URL}" >&2
    exit 1
  fi
fi

# Verify object is a real commit and expand any short SHA or tag object to its
# unique 40-char commit SHA using a blobless temporary fetch.
tmp_root="${TMPDIR:-${HOME}/.cache/dsh-tmp}"
mkdir -p "${tmp_root}"
probe_dir="$(mktemp -d "${tmp_root}/git-resolve.XXXXXX")"
cleanup() {
  if [[ -n "${probe_dir}" && -d "${probe_dir}" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${probe_dir}"
  fi
}
trap cleanup EXIT

git init -q "${probe_dir}"
git -C "${probe_dir}" remote add origin "${REPO_URL}"
if ! git -C "${probe_dir}" fetch -q --depth=1 --filter=blob:none origin "${candidate}" 2>/dev/null; then
  if ! git -C "${probe_dir}" fetch -q --depth=1 origin "${candidate}" 2>/dev/null; then
    if ! git -C "${probe_dir}" fetch -q --depth=1 --filter=blob:none origin "${REF}" 2>/dev/null; then
      git -C "${probe_dir}" fetch -q --depth=1 origin "${REF}"
    fi
  fi
fi

fetched_obj="$(git -C "${probe_dir}" rev-parse --verify "FETCH_HEAD")"
fetched_type="$(git -C "${probe_dir}" cat-file -t "${fetched_obj}")"
resolved="$(git -C "${probe_dir}" rev-parse --verify "FETCH_HEAD^{commit}")"
if [[ ! "${resolved}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "ERROR: Resolved '${REF}' from ${REPO_URL} to invalid SHA '${resolved}'" >&2
  exit 1
fi

# Verify that the fetched object (or its dereferenced commit) matches the candidate prefix.
if [[ "${candidate}" =~ ^[0-9a-f]{7,40}$ ]]; then
  if [[ "${fetched_type}" == "tag" ]]; then
    if [[ "${fetched_obj}" != "${candidate}"* && "${resolved}" != "${candidate}"* ]]; then
      echo "ERROR: Resolved tag '${fetched_obj}' -> commit '${resolved}' does not match expected '${candidate}'" >&2
      exit 1
    fi
  elif [[ "${resolved}" != "${candidate}"* ]]; then
    echo "ERROR: Resolved commit '${resolved}' does not match expected '${candidate}'" >&2
    exit 1
  fi
fi

echo "${resolved}"
