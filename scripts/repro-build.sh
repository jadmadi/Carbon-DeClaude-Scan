#!/usr/bin/env bash
# Build linux/amd64 twice with fixed metadata and verify identical SHA-256 digests.

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
[[ -n "${TMP_BASE}" ]] || TMP_BASE="/tmp"
WORK_TMP="$(mktemp -d "${TMP_BASE}/carbon-declaude-repro.XXXXXXXXXX")"
# shellcheck disable=SC2317,SC2329
cleanup() {
  if [[ -n "${WORK_TMP:-}" && ! -L "${WORK_TMP}" && -d "${WORK_TMP}" ]]; then
    rm -rf -- "${WORK_TMP}"
  fi
}
trap cleanup EXIT

export GOCACHE="${WORK_TMP}/gocache"
export GOTMPDIR="${WORK_TMP}"
mkdir -p "${GOCACHE}"

VER_PKG="github.com/jadmadi/Carbon-DeClaude-Scan/internal/version"
FIXED_DATE="2027-01-01T00:00:00Z"
LDFLAGS="-s -w -X ${VER_PKG}.Version=0.1.1 -X ${VER_PKG}.Commit=repro -X ${VER_PKG}.Date=${FIXED_DATE}"

build_once() {
  local out="$1"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="${LDFLAGS}" -o "${out}" ./cmd/carbon-declaude-scan
}

build_once "${WORK_TMP}/first"
build_once "${WORK_TMP}/second"

HASH_A="$(sha256sum "${WORK_TMP}/first" | awk '{print $1}')"
HASH_B="$(sha256sum "${WORK_TMP}/second" | awk '{print $1}')"

if [[ "${HASH_A}" != "${HASH_B}" ]]; then
  printf 'FAIL: non-reproducible build: %s != %s\n' "${HASH_A}" "${HASH_B}" >&2
  exit 1
fi

printf 'PASS: reproducible build verified (sha256: %s)\n' "${HASH_A}"
