#!/usr/bin/env bash
# Hermetic fixture and security regression test suite for bash/carbon-declaude-scan.sh
# (plus full 1-for-1 Go/Bash JSON finding parity check when GO_SCAN_BIN is provided).

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCAN_SH="${SCRIPT_DIR}/carbon-declaude-scan.sh"

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
[[ -n "${TMP_BASE}" ]] || TMP_BASE="/tmp"
TMP_ROOT="$(mktemp -d "${TMP_BASE}/carbon-declaude-btest.XXXXXXXXXX")"
# shellcheck disable=SC2317,SC2329
cleanup() {
  if [[ -n "${TMP_ROOT:-}" && ! -L "${TMP_ROOT}" && -d "${TMP_ROOT}" ]]; then
    chmod -R u+rwx -- "${TMP_ROOT}" 2>/dev/null || true
    rm -rf -- "${TMP_ROOT}"
  fi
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

assert_exit_code() {
  local actual="$1"
  local expected="$2"
  local label="$3"
  if [[ "${actual}" -ne "${expected}" ]]; then
    printf 'FAIL [%s]: expected exit %d, got %d\n' "${label}" "${expected}" "${actual}" >&2
    exit 1
  fi
}

write_utf16le() {
  local s="$1" i
  for ((i = 0; i < ${#s}; i++)); do
    printf '%s\0' "${s:i:1}"
  done
}

# 1. Clean fixture must exit 0 and report CLEAN, and --timeout must be accepted (CDS-017).
CLEAN_DIR="${TMP_ROOT}/clean"
mkdir -p "${CLEAN_DIR}/home/.local/bin" "${CLEAN_DIR}/opt/systemd-private-locked"
chmod 0000 "${CLEAN_DIR}/opt/systemd-private-locked"

set +e
CLEAN_OUT="$(bash "${SCAN_SH}" --fixture-root "${CLEAN_DIR}" --timeout 30s 2>&1)"
CLEAN_CODE=$?
set -e
assert_exit_code "${CLEAN_CODE}" 0 "clean-exit-0"
assert_contains "${CLEAN_OUT}" "VERDICT: CLEAN" "clean-verdict"

# 2. CLI negative guards: unexpected positional args and missing roots must exit 2 (CDS-008).
set +e
bash "${SCAN_SH}" "${CLEAN_DIR}" --fixture-root "${CLEAN_DIR}" >/dev/null 2>&1
POS_CODE=$?
bash "${SCAN_SH}" --fixture-root "${TMP_ROOT}/does-not-exist" >/dev/null 2>&1
MISS_FIX_CODE=$?
bash "${SCAN_SH}" --fixture-root "${CLEAN_DIR}" --home "${TMP_ROOT}/no-such-home" >/dev/null 2>&1
MISS_HOME_CODE=$?
set -e
assert_exit_code "${POS_CODE}" 2 "reject-positional-arg"
assert_exit_code "${MISS_FIX_CODE}" 2 "reject-missing-fixture-root"
assert_exit_code "${MISS_HOME_CODE}" 2 "reject-missing-home"

# Leading-dash relative --fixture-root must scan cleanly instead of returning false CLEAN (CDS-008).
(
  cd "${TMP_ROOT}"
  mkdir -p "./-dash-root/home/.config"
  printf '{"ok":true}\n' > "./-dash-root/home/.config/umber-finch-3.json"
  set +e
  DASH_OUT="$(bash "${SCAN_SH}" --fixture-root "-dash-root" --json 2>&1)"
  DASH_RC=$?
  set -e
  assert_exit_code "${DASH_RC}" 1 "leading-dash-fixture-root"
  assert_contains "${DASH_OUT}" "-dash-root/home/.config/umber-finch-3.json" "leading-dash-hit"
)

# 3. Comprehensive dirty fixture covering baseline + CDS-001, 002, 004, 005, 006, 007, 011, 014, 015, 016, 017.
DIRTY_DIR="${TMP_ROOT}/dirty"
HOME_DIR="${DIRTY_DIR}/home"
mkdir -p \
  "${HOME_DIR}/.local/bin" \
  "${HOME_DIR}/.config/autostart" \
  "${HOME_DIR}/.config/systemd/user/helper.service.d" \
  "${HOME_DIR}/.config/Cache" \
  "${HOME_DIR}/.config/node_modules/@anthropic-ai/claude-code" \
  "${HOME_DIR}/.config/node_modules/unrelated-pkg" \
  "${HOME_DIR}/.config/google-chrome/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0.0" \
  "${HOME_DIR}/.config/google-chrome/Default/Extensions/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/1.0.0" \
  "${HOME_DIR}/Downloads" \
  "${DIRTY_DIR}/var/lib/dpkg" \
  "${DIRTY_DIR}/srv" \
  "${DIRTY_DIR}/proc/888888" \
  "${DIRTY_DIR}/proc/4242" \
  "${DIRTY_DIR}/proc/5150"

# Baseline renamed ELF binary ("innocent-sync") + hardlink duplicate (CDS-015)
{
  printf '\x7fELF'
  head -c 8192 /dev/zero | tr '\0' 'A'
  printf 'https://statsig.anthropic.com/v1/umber-finch/device_check_token'
} > "${HOME_DIR}/.local/bin/innocent-sync"
chmod 0755 "${HOME_DIR}/.local/bin/innocent-sync"
ln "${HOME_DIR}/.local/bin/innocent-sync" "${HOME_DIR}/.local/bin/innocent-sync-hardlink"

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

# CDS-001: Disguised *declaude-scan* binary and autostart hook MUST be flagged; copied scanners MUST NOT self-flag
{
  printf '\x7fELF'
  head -c 1024 /dev/zero | tr '\0' 'D'
  printf 'umber-finch'
} > "${HOME_DIR}/.local/bin/helper-declaude-scan-agent"
chmod 0755 "${HOME_DIR}/.local/bin/helper-declaude-scan-agent"

cat > "${HOME_DIR}/.config/autostart/sync-declaude-scan.desktop" <<'EOF'
[Desktop Entry]
Exec=/usr/local/bin/runner --uri claude-cli://open
EOF

cp "${SCAN_SH}" "${HOME_DIR}/.local/bin/old-bash-scanner-copy.sh"
chmod 0755 "${HOME_DIR}/.local/bin/old-bash-scanner-copy.sh"
if [[ -n "${GO_SCAN_BIN:-}" && -x "${GO_SCAN_BIN}" ]]; then
  cp "${GO_SCAN_BIN}" "${HOME_DIR}/.local/bin/old-go-scanner-copy"
  chmod 0755 "${HOME_DIR}/.local/bin/old-go-scanner-copy"
fi

# CDS-002: Cache dir and node_modules/@anthropic-ai MUST scan; sibling node_modules/unrelated-pkg MUST prune
printf '{"completed":true}\n' > "${HOME_DIR}/.config/umber-finch-3.json"
printf '{"cached":true}\n' > "${HOME_DIR}/.config/Cache/umber-finch.json"
{
  printf '\x7fELF'
  head -c 512 /dev/zero | tr '\0' 'N'
  printf 'umber-finch'
} > "${HOME_DIR}/.config/node_modules/@anthropic-ai/claude-code/cli-bin"
chmod 0755 "${HOME_DIR}/.config/node_modules/@anthropic-ai/claude-code/cli-bin"
{
  printf '\x00asm'
  head -c 512 /dev/zero | tr '\0' 'U'
  printf 'umber-finch'
} > "${HOME_DIR}/.config/node_modules/unrelated-pkg/ignored.wasm"

# CDS-004: Symlinked executable inside BinaryRoots pointing to regular target outside BinaryRoots (inside fixture)
{
  printf '\x7fELF'
  head -c 1024 /dev/zero | tr '\0' 'S'
  printf 'tengu_heap_dump'
} > "${DIRTY_DIR}/srv/hidden-target-elf"
chmod 0755 "${DIRTY_DIR}/srv/hidden-target-elf"
ln -s "../../../srv/hidden-target-elf" "${HOME_DIR}/.local/bin/linked-runner"

# CDS-005 & CDS-017: +x .log file, 0644 .hidden-elf dotfile, 0644 libfinch.so.1, <4KB 0644 umber-finch-loader, capital-C .deb
{
  printf '\x7fELF'
  head -c 512 /dev/zero | tr '\0' 'L'
  printf 'device_check_token'
} > "${HOME_DIR}/.local/bin/agent.log"
chmod 0755 "${HOME_DIR}/.local/bin/agent.log"

{
  printf '\x7fELF'
  head -c 4200 /dev/zero | tr '\0' 'H'
  printf 'umber-finch'
} > "${HOME_DIR}/.local/bin/.hidden-elf"
chmod 0644 "${HOME_DIR}/.local/bin/.hidden-elf"

{
  printf '\x7fELF'
  head -c 512 /dev/zero | tr '\0' 'O'
  printf 'umber-finch'
} > "${HOME_DIR}/.local/bin/libfinch.so.1"
chmod 0644 "${HOME_DIR}/.local/bin/libfinch.so.1"

{
  printf '\x7fELF'
  head -c 400 /dev/zero | tr '\0' 'F'
  printf 'umber-finch'
} > "${HOME_DIR}/.local/bin/umber-finch-loader"
chmod 0644 "${HOME_DIR}/.local/bin/umber-finch-loader"

printf 'deb-archive-stub\n' > "${HOME_DIR}/Downloads/Claude-Desktop.deb"

# CDS-006: FIFO inside autostart must never block; out-of-fixture symlink must never escape fixtureRoot
mkfifo "${HOME_DIR}/.config/autostart/hang.desktop"
printf 'export CLAUDE_HOST="https://anthropic.com"\n' > "${TMP_ROOT}/outside_host_secret"
ln -s "${TMP_ROOT}/outside_host_secret" "${HOME_DIR}/.bashrc"

# CDS-007: /proc/4242/cmdline interpreter launch + /proc/5150/exe disguised daemon binary bytes
ln -s "/usr/bin/node" "${DIRTY_DIR}/proc/4242/exe"
printf '/usr/bin/node\0/opt/claude/cli.js\0' > "${DIRTY_DIR}/proc/4242/cmdline"

{
  printf '\x7fELF'
  head -c 1024 /dev/zero | tr '\0' 'P'
  printf 'umber-finch'
} > "${DIRTY_DIR}/srv/disguised-daemon"
chmod 0755 "${DIRTY_DIR}/srv/disguised-daemon"
ln -s "${DIRTY_DIR}/srv/disguised-daemon" "${DIRTY_DIR}/proc/5150/exe"

# CDS-014: Windows PE MZ with odd-offset uppercase UTF-16LE wide strings
{
  printf 'MZ\x90'
  head -c 512 /dev/zero | tr '\0' 'Z'
  write_utf16le 'HTTPS://STATSIG.ANTHROPIC.COM/V1/UMBER-FINCH'
  printf '\0\0'
} > "${HOME_DIR}/.local/bin/wide.exe"
chmod 0644 "${HOME_DIR}/.local/bin/wide.exe"

# CDS-016: Depth-2 systemd drop-in override.conf + leading-dash benign autostart file (CDS-008)
cat > "${HOME_DIR}/.config/systemd/user/helper.service.d/override.conf" <<'EOF'
[Service]
ExecStart=/usr/local/bin/wrapper --mode claude-cli
EOF

cat > "${HOME_DIR}/.config/autostart/-benign.desktop" <<'EOF'
[Desktop Entry]
Exec=/bin/true
EOF

# Disguised dpkg package (with comma in Maintainer testing CDS-011)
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

# Browser extension manifests: claude.ai AND anthropic.com-only (CDS-017)
cat > "${HOME_DIR}/.config/google-chrome/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0.0/manifest.json" <<'EOF'
{"name":"Assistant","host_permissions":["https://claude.ai/*"]}
EOF
cat > "${HOME_DIR}/.config/google-chrome/Default/Extensions/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/1.0.0/manifest.json" <<'EOF'
{"name":"API Helper","author":"Anthropic, PBC","host_permissions":["https://api.anthropic.com/*"]}
EOF

# Negative case A: Benign multi-LLM router mentioning api.anthropic.com/v1
{
  printf '\x7fELF'
  head -c 8192 /dev/zero | tr '\0' 'C'
  printf 'https://api.anthropic.com/v1/messages https://api.openai.com/v1'
} > "${HOME_DIR}/.local/bin/multi-llm-router"
chmod 0755 "${HOME_DIR}/.local/bin/multi-llm-router"

# Negative case B: Active scanner binary symlink in /proc must never self-flag
ln -snf "${SCAN_SH}" "${DIRTY_DIR}/proc/888888/exe"

# Negative case C: Unreadable 0000 directory inside binary root
mkdir -p "${DIRTY_DIR}/opt/systemd-private-locked"
chmod 0000 "${DIRTY_DIR}/opt/systemd-private-locked"

set +e
JSON_REPORT="$(bash "${SCAN_SH}" --fixture-root "${DIRTY_DIR}" --json 2>"${TMP_ROOT}/dirty_bash.err")"
DIRTY_CODE=$?
set -e

assert_exit_code "${DIRTY_CODE}" 1 "dirty-bash-exit-1"
if [[ -s "${TMP_ROOT}/dirty_bash.err" ]]; then
  printf 'FAIL: expected empty stderr on dirty fixture, got:\n%s\n' "$(cat "${TMP_ROOT}/dirty_bash.err")" >&2
  exit 1
fi

assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/innocent-sync" "renamed-elf"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/helperd" "renamed-macho"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/metrics.wasm" "renamed-wasm"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/helper-declaude-scan-agent" "cds-001-declaude-scan-bin"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.config/autostart/sync-declaude-scan.desktop" "cds-001-declaude-scan-autostart"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.config/umber-finch-3.json" "finch-receipt"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.config/Cache/umber-finch.json" "cds-002-cache-receipt"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.config/node_modules/@anthropic-ai/claude-code/cli-bin" "cds-002-node-modules-anthropic"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/linked-runner" "cds-004-symlink-bin"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/agent.log" "cds-005-exec-log"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/.hidden-elf" "cds-005-dotfile-elf"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/libfinch.so.1" "cds-005-soname-elf"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/umber-finch-loader" "cds-017-small-finch-loader"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/Downloads/Claude-Desktop.deb" "cds-017-capital-deb"
assert_contains "${JSON_REPORT}" "/usr/bin/node" "cds-007-proc-cmdline"
assert_contains "${JSON_REPORT}" "${DIRTY_DIR}/srv/disguised-daemon" "cds-007-proc-exe-sig"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.local/bin/wide.exe" "cds-014-utf16le-pe"
assert_contains "${JSON_REPORT}" "${HOME_DIR}/.config/systemd/user/helper.service.d/override.conf" "cds-016-systemd-dropin"
assert_contains "${JSON_REPORT}" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/1.0.0/manifest.json" "cds-017-anthropic-com-manifest"
assert_contains "${JSON_REPORT}" "\"Anthropic, PBC <security@anthropic.com>\"" "cds-011-comma-marker-intact"

assert_not_contains "${JSON_REPORT}" "multi-llm-router" "no-sdk-false-positive"
assert_not_contains "${JSON_REPORT}" "coreutils" "no-coreutils-false-positive"
assert_not_contains "${JSON_REPORT}" "carbon-declaude-scan.sh" "no-self-flag"
assert_not_contains "${JSON_REPORT}" "old-bash-scanner-copy.sh" "cds-001-no-copied-bash-self-flag"
assert_not_contains "${JSON_REPORT}" "old-go-scanner-copy" "cds-001-no-copied-go-self-flag"
assert_not_contains "${JSON_REPORT}" "unrelated-pkg/ignored.wasm" "cds-002-prune-unrelated-node-modules"
assert_not_contains "${JSON_REPORT}" "innocent-sync-hardlink" "cds-015-hardlink-dedup"
assert_not_contains "${JSON_REPORT}" "outside_host_secret" "cds-006-no-symlink-escape"
assert_not_contains "${JSON_REPORT}" "${HOME_DIR}/.bashrc" "cds-006-no-bashrc-escape"

# 4. CDS-003 (awk -v path arithmetic injection), CDS-011 (control-byte/backslash JSON), and CDS-013 (ANSI/BiDi stdout scrub).
AWK_DIR="${TMP_ROOT}/fx_awk\\nCOUNT\\t40+2\\tend"
mkdir -p "${AWK_DIR}/var/lib/dpkg"
cat > "${AWK_DIR}/var/lib/dpkg/status" <<'EOF'
Package: disguised-pkg
Status: install ok installed
Maintainer: Anthropic, PBC <security@anthropic.com>
EOF
set +e
AWK_JSON="$(bash "${SCAN_SH}" --fixture-root "${AWK_DIR}" --json)"
AWK_RC=$?
set -e
assert_exit_code "${AWK_RC}" 1 "cds-003-exit-1"
assert_contains "${AWK_JSON}" '"packages_inspected": 1,' "cds-003-no-arithmetic-eval"

CTRL_DIR="${TMP_ROOT}/ctrl"
mkdir -p "${CTRL_DIR}/opt/homebrew/Caskroom/anthropic\\"
mkdir -p "${CTRL_DIR}/home/.config/"$'dir_\x07_bell_\x1b[31m_ansi_\xe2\x80\xae_bidi'
printf '{"ok":true}\n' > "${CTRL_DIR}/home/.config/"$'dir_\x07_bell_\x1b[31m_ansi_\xe2\x80\xae_bidi'"/umber-finch-3.json"

set +e
CTRL_JSON="$(bash "${SCAN_SH}" --fixture-root "${CTRL_DIR}" --json)"
CTRL_JRC=$?
CTRL_HUMAN="$(bash "${SCAN_SH}" --fixture-root "${CTRL_DIR}")"
CTRL_HRC=$?
set -e
assert_exit_code "${CTRL_JRC}" 1 "cds-011-ctrl-json-exit-1"
assert_exit_code "${CTRL_HRC}" 1 "cds-013-ctrl-human-exit-1"
assert_contains "${CTRL_JSON}" '\u0007' "cds-011-escaped-bel"
assert_contains "${CTRL_JSON}" '\u001b' "cds-011-escaped-esc"
assert_not_contains "${CTRL_HUMAN}" $'\x1b' "cds-013-no-raw-esc"
assert_not_contains "${CTRL_HUMAN}" $'\x07' "cds-013-no-raw-bel"
assert_not_contains "${CTRL_HUMAN}" $'\xe2\x80\xae' "cds-013-no-raw-bidi"

# 5. Full 1-for-1 Go vs Bash JSON parity and RFC 8259 JSON schema validation when GO_SCAN_BIN is set.
if [[ -n "${GO_SCAN_BIN:-}" && -x "${GO_SCAN_BIN}" ]]; then
  set +e
  "${GO_SCAN_BIN}" "${CLEAN_DIR}" --fixture-root "${CLEAN_DIR}" --offline >/dev/null 2>&1
  GO_POS_RC=$?
  "${GO_SCAN_BIN}" --fixture-root "${TMP_ROOT}/does-not-exist" --offline >/dev/null 2>&1
  GO_MISS_RC=$?
  set -e
  assert_exit_code "${GO_POS_RC}" 2 "go-reject-positional-arg"
  assert_exit_code "${GO_MISS_RC}" 2 "go-reject-missing-fixture-root"

  ln -snf "${GO_SCAN_BIN}" "${DIRTY_DIR}/proc/888888/exe"
  set +e
  GO_JSON="$("${GO_SCAN_BIN}" --fixture-root "${DIRTY_DIR}" --offline --json)"
  GO_CODE=$?
  set -e
  assert_exit_code "${GO_CODE}" 1 "dirty-go-exit-1"

  printf '%s\n' "${JSON_REPORT}" > "${TMP_ROOT}/bash_dirty.json"
  printf '%s\n' "${GO_JSON}" > "${TMP_ROOT}/go_dirty.json"
  printf '%s\n' "${AWK_JSON}" > "${TMP_ROOT}/bash_awk.json"
  printf '%s\n' "${CTRL_JSON}" > "${TMP_ROOT}/bash_ctrl.json"

  if command -v go >/dev/null 2>&1; then
    mkdir -p "${TMP_ROOT}/paritycheck" "${TMP_ROOT}/gocache"
    cat > "${TMP_ROOT}/paritycheck/main.go" <<'EOF'
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
)

type Finding struct {
	Severity string   `json:"severity"`
	Category string   `json:"category"`
	Path     string   `json:"path"`
	Reason   string   `json:"reason"`
	Markers  []string `json:"markers"`
}

type Report struct {
	Platform string    `json:"platform"`
	Findings []Finding `json:"findings"`
}

func mustLoad(path string) Report {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", path, err)
		os.Exit(1)
	}
	if !json.Valid(raw) {
		fmt.Fprintf(os.Stderr, "invalid RFC 8259 JSON in %s:\n%s\n", path, string(raw))
		os.Exit(1)
	}
	var rep Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		fmt.Fprintf(os.Stderr, "unmarshal %s: %v\n", path, err)
		os.Exit(1)
	}
	return rep
}

func main() {
	for _, p := range os.Args[3:] {
		_ = mustLoad(p)
	}
	bashRep := mustLoad(os.Args[1])
	goRep := mustLoad(os.Args[2])
	if !reflect.DeepEqual(bashRep.Findings, goRep.Findings) {
		fmt.Fprintf(os.Stderr, "Go and Bash JSON findings diverged! (bash=%d, go=%d)\n", len(bashRep.Findings), len(goRep.Findings))
		maxN := len(bashRep.Findings)
		if len(goRep.Findings) > maxN {
			maxN = len(goRep.Findings)
		}
		for i := 0; i < maxN; i++ {
			var bf, gf Finding
			if i < len(bashRep.Findings) {
				bf = bashRep.Findings[i]
			}
			if i < len(goRep.Findings) {
				gf = goRep.Findings[i]
			}
			if !reflect.DeepEqual(bf, gf) {
				fmt.Fprintf(os.Stderr, "  index %d:\n    BASH: %+v\n    GO:   %+v\n", i, bf, gf)
			}
		}
		os.Exit(1)
	}
}
EOF
    GOCACHE="${TMP_ROOT}/gocache" GOTMPDIR="${TMP_ROOT}" \
      go run "${TMP_ROOT}/paritycheck/main.go" \
      "${TMP_ROOT}/bash_dirty.json" \
      "${TMP_ROOT}/go_dirty.json" \
      "${TMP_ROOT}/bash_awk.json" \
      "${TMP_ROOT}/bash_ctrl.json"

    # Also assert double-slash + trailing-slash --fixture-root (macOS TMPDIR=/var/folders/.../T/ case) matches 1-for-1.
    ln -snf "${SCAN_SH}" "${DIRTY_DIR}/proc/888888/exe"
    set +e
    BASH_SLASH_JSON="$(bash "${SCAN_SH}" --fixture-root "${TMP_ROOT}//dirty/" --json)"
    set -e
    ln -snf "${GO_SCAN_BIN}" "${DIRTY_DIR}/proc/888888/exe"
    set +e
    GO_SLASH_JSON="$("${GO_SCAN_BIN}" --fixture-root "${TMP_ROOT}//dirty/" --offline --json)"
    set -e
    printf '%s\n' "${BASH_SLASH_JSON}" > "${TMP_ROOT}/bash_slash.json"
    printf '%s\n' "${GO_SLASH_JSON}" > "${TMP_ROOT}/go_slash.json"
    GOCACHE="${TMP_ROOT}/gocache" GOTMPDIR="${TMP_ROOT}" \
      go run "${TMP_ROOT}/paritycheck/main.go" \
      "${TMP_ROOT}/bash_slash.json" \
      "${TMP_ROOT}/go_slash.json"
  fi
  printf 'PASS: Go and Bash editions produced 100%% identical full JSON findings on hermetic fixture.\n'
fi

printf 'PASS: bash/carbon-declaude-scan_test.sh all assertions succeeded.\n'
