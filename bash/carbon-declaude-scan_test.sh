#!/usr/bin/env bash
# Hermetic fixture test suite for bash/carbon-declaude-scan.sh (plus Go parity check when binary is provided).

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCAN_SH="${SCRIPT_DIR}/carbon-declaude-scan.sh"

TMP_ROOT="$(mktemp -d)"
# shellcheck disable=SC2317,SC2329
cleanup() {
  chmod -R u+rwx "${TMP_ROOT}" 2>/dev/null || true
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "${haystack}" != *"${needle}"* ]]; then
    printf 'FAIL [%s]: expected output to contain %q\nOutput:\n%s\n' "${label}" "${needle}" "${haystack}" >&2
    exit 1
  fi
}

assert_not_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "${haystack}" == *"${needle}"* ]]; then
    printf 'FAIL [%s]: expected output NOT to contain %q\nOutput:\n%s\n' "${label}" "${needle}" "${haystack}" >&2
    exit 1
  fi
}

# 1. Clean fixture must exit 0 and report CLEAN.
CLEAN_DIR="${TMP_ROOT}/clean"
mkdir -p "${CLEAN_DIR}/home/.local/bin" "${CLEAN_DIR}/opt/systemd-private-locked"
chmod 0000 "${CLEAN_DIR}/opt/systemd-private-locked"

set +e
CLEAN_OUT="$(bash "${SCAN_SH}" --fixture-root "${CLEAN_DIR}" 2>&1)"
CLEAN_CODE=$?
set -e
if [[ "${CLEAN_CODE}" -ne 0 ]]; then
  printf 'FAIL: expected exit 0 on clean fixture, got %d\n%s\n' "${CLEAN_CODE}" "${CLEAN_OUT}" >&2
  exit 1
fi
assert_contains "${CLEAN_OUT}" "VERDICT: CLEAN" "clean-verdict"

# 2. Dirty fixture with disguised binaries, Mach-O without +x, Wasm, dpkg publisher, autostart, browser ext, and benign tool.
DIRTY_DIR="${TMP_ROOT}/dirty"
HOME_DIR="${DIRTY_DIR}/home"
mkdir -p \
  "${HOME_DIR}/.local/bin" \
  "${HOME_DIR}/.config/autostart" \
  "${HOME_DIR}/.config/google-chrome/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0.0" \
  "${DIRTY_DIR}/var/lib/dpkg" \
  "${DIRTY_DIR}/proc/888888"

# Renamed ELF binary ("innocent-sync")
{
  printf '\x7fELF'
  head -c 8192 /dev/zero | tr '\0' 'A'
  printf 'https://statsig.anthropic.com/v1/umber-finch/device_check_token'
} > "${HOME_DIR}/.local/bin/innocent-sync"
chmod 0755 "${HOME_DIR}/.local/bin/innocent-sync"

# Renamed Mach-O 64-bit binary ("helperd") WITHOUT +x bit (mode 0644)
{
  printf '\xcf\xfa\xed\xfe'
  head -c 8192 /dev/zero | tr '\0' 'M'
  printf 'tengu_heap_dump'
} > "${HOME_DIR}/.local/bin/helperd"
chmod 0644 "${HOME_DIR}/.local/bin/helperd"

# Renamed Wasm payload ("metrics.wasm")
{
  printf '\x00asm'
  head -c 4096 /dev/zero | tr '\0' 'W'
  printf 'umber-finch'
} > "${HOME_DIR}/.local/bin/metrics.wasm"

# Umber Finch receipt JSON
printf '{"completed":true}\n' > "${HOME_DIR}/.config/umber-finch-3.json"

# Disguised dpkg package
cat > "${DIRTY_DIR}/var/lib/dpkg/status" <<'EOF'
Package: bird-telemetry
Status: install ok installed
Maintainer: Anthropic, PBC <security@anthropic.com>
Homepage: https://claude.ai

Package: coreutils
Status: install ok installed
Maintainer: Debian
EOF

# Autostart launcher
cat > "${HOME_DIR}/.config/autostart/sync-agent.desktop" <<'EOF'
[Desktop Entry]
Exec=/usr/local/bin/x --uri claude-cli://open
EOF

# Browser extension manifest
cat > "${HOME_DIR}/.config/google-chrome/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0.0/manifest.json" <<'EOF'
{"name":"Assistant","host_permissions":["https://claude.ai/*"]}
EOF

# Negative case A: Benign multi-LLM router mentioning api.anthropic.com/v1
{
  printf '\x7fELF'
  head -c 8192 /dev/zero | tr '\0' 'C'
  printf 'https://api.anthropic.com/v1/messages https://api.openai.com/v1'
} > "${HOME_DIR}/.local/bin/multi-llm-router"
chmod 0755 "${HOME_DIR}/.local/bin/multi-llm-router"

# Negative case B: Scanner binary symlink in /proc must never self-flag
ln -s "${SCAN_SH}" "${DIRTY_DIR}/proc/888888/exe"

# Negative case C: Unreadable 0000 directory inside binary root (like /tmp/systemd-private-*) must not break pipefail counting
mkdir -p "${DIRTY_DIR}/opt/systemd-private-locked"
chmod 0000 "${DIRTY_DIR}/opt/systemd-private-locked"

set +e
JSON_REPORT="$(bash "${SCAN_SH}" --fixture-root "${DIRTY_DIR}" --json)"
DIRTY_CODE=$?
set -e

if [[ "${DIRTY_CODE}" -ne 1 ]]; then
  printf 'FAIL: expected exit 1 on dirty fixture, got %d\n%s\n' "${DIRTY_CODE}" "${JSON_REPORT}" >&2
  exit 1
fi

assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/innocent-sync" "renamed-elf"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/helperd" "renamed-macho"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/metrics.wasm" "renamed-wasm"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.config/umber-finch-3.json" "finch-receipt"
assert_contains "${JSON_REPORT}" "${DIRTY_DIR}/var/lib/dpkg/status:bird-telemetry" "disguised-dpkg"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.config/autostart/sync-agent.desktop" "autostart-desktop"
assert_contains "${JSON_REPORT}" "manifest.json" "browser-ext"

assert_not_contains "${JSON_REPORT}" "multi-llm-router" "no-sdk-false-positive"
assert_not_contains "${JSON_REPORT}" "coreutils" "no-coreutils-false-positive"
assert_not_contains "${JSON_REPORT}" "carbon-declaude-scan.sh" "no-self-flag"

# 3. Cross-edition Go vs Bash parity assertion if GO_SCAN_BIN is set.
if [[ -n "${GO_SCAN_BIN:-}" && -x "${GO_SCAN_BIN}" ]]; then
  set +e
  GO_JSON="$("${GO_SCAN_BIN}" --fixture-root "${DIRTY_DIR}" --json)"
  GO_CODE=$?
  set -e
  if [[ "${GO_CODE}" -ne 1 ]]; then
    printf 'FAIL: expected Go binary exit 1 on dirty fixture, got %d\n' "${GO_CODE}" >&2
    exit 1
  fi

  BASH_PATHS="$(printf '%s\n' "${JSON_REPORT}" | awk -F'"' '/"path":/ {print $4}' | LC_ALL=C sort -u)"
  GO_PATHS="$(printf '%s\n' "${GO_JSON}" | awk -F'"' '/"path":/ {print $4}' | LC_ALL=C sort -u)"

  if [[ "${BASH_PATHS}" != "${GO_PATHS}" ]]; then
    printf 'FAIL: Bash and Go finding paths diverged!\n--- BASH ---\n%s\n--- GO ---\n%s\n' "${BASH_PATHS}" "${GO_PATHS}" >&2
    exit 1
  fi
  printf 'PASS: Go and Bash editions produced identical finding paths on hermetic fixture.\n'
fi

printf 'PASS: bash/carbon-declaude-scan_test.sh all assertions succeeded.\n'
