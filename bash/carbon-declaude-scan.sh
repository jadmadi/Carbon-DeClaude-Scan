#!/usr/bin/env bash
# Carbon-DeClaude-Scan (Bash Edition)
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Offline, name-independent forensic scanner for Anthropic/Claude binaries,
# Umber Finch Wasm modules, disguised packages, persistence hooks, and leftovers.

set -Eeuo pipefail

readonly APP_VERSION="0.1.1"
readonly APP_CONTRIBUTORS="Jad Madi (@jadmadi)"
SELF_SCRIPT="${BASH_SOURCE[0]}"

# Split signature literals at runtime so scanner copies on disk never self-match (CDS-001).
readonly SIG_UF="umber""-""finch"
readonly SIG_DCT="device_check""_token"
readonly SIG_THD="tengu_heap""_dump"
readonly SIG_SAC="statsig.""anthropic"".com"
readonly SIG_AAC="a-api.""anthropic"".com"
readonly SIG_DCA="downloads.""claude"".ai"
readonly SIG_CIS="claude.ai""/install.sh"
readonly SIG_XSH="x-scheme-handler""/claude-cli"
readonly SIG_SDK="api.""anthropic"".com/v1"

readonly KW_CDESK="claude""-desktop"
readonly KW_CCLI="claude""-cli"
readonly KW_CCODE="claude""-code"
readonly KW_CLDOM="claude"".ai"

readonly SEP_MARKER=$'\x1f'
readonly ENC_NL=$'\x1e'
readonly ENC_TAB=$'\x1d'

JSON_OUT=0
INCLUDE_SDK_REFS=0
HOME_OVERRIDE=""
HOME_EXPLICIT=0
FIXTURE_ROOT=""
FIXTURE_EXPLICIT=0
FIXTURE_ROOT_REAL=""

TMP_WORK=""

# shellcheck disable=SC2317,SC2329
cleanup() {
  if [[ -n "${TMP_WORK}" && ! -L "${TMP_WORK}" && -d "${TMP_WORK}" ]]; then
    rm -f -- \
      "${TMP_WORK}/findings.tsv" \
      "${TMP_WORK}/dedup.tsv" \
      "${TMP_WORK}/proc_cache.tsv" \
      "${TMP_WORK}/raw_cands.nul" \
      "${TMP_WORK}/sorted_cands.nul" \
      "${TMP_WORK}/candidates.nul"
    rmdir -- "${TMP_WORK}" 2>/dev/null || true
  fi
}

# shellcheck disable=SC2317,SC2329
on_err() {
  local exit_code=$?
  local line_no="${1:-unknown}"
  printf 'error: carbon-declaude-scan.sh failed at line %s (exit %d)\n' "${line_no}" "${exit_code}" >&2
  exit 2
}

trap cleanup EXIT
trap 'on_err ${LINENO}' ERR

# Scrub C0 (<0x20), DEL (0x7f), UTF-8 C1 (U+0080..009F), and BiDi overrides (U+202A..202E, U+2066..2069) (CDS-013).
scrub_term() {
  local s="$1"
  s="${s//$'\xe2\x80\xaa'/?}"
  s="${s//$'\xe2\x80\xab'/?}"
  s="${s//$'\xe2\x80\xac'/?}"
  s="${s//$'\xe2\x80\xad'/?}"
  s="${s//$'\xe2\x80\xae'/?}"
  s="${s//$'\xe2\x81\xa6'/?}"
  s="${s//$'\xe2\x81\xa7'/?}"
  s="${s//$'\xe2\x81\xa8'/?}"
  s="${s//$'\xe2\x81\xa9'/?}"
  local b
  for b in \
    $'\x80' $'\x81' $'\x82' $'\x83' $'\x84' $'\x85' $'\x86' $'\x87' \
    $'\x88' $'\x89' $'\x8a' $'\x8b' $'\x8c' $'\x8d' $'\x8e' $'\x8f' \
    $'\x90' $'\x91' $'\x92' $'\x93' $'\x94' $'\x95' $'\x96' $'\x97' \
    $'\x98' $'\x99' $'\x9a' $'\x9b' $'\x9c' $'\x9d' $'\x9e' $'\x9f'; do
    s="${s//$'\xc2'"${b}"/?}"
  done
  printf '%s' "${s}" | LC_ALL=C tr '\000-\037\177' '?'
}

path_basename() {
  local p="$1"
  while [[ "${#p}" -gt 1 && "${p}" == */ ]]; do
    p="${p%/}"
  done
  printf '%s' "${p##*/}"
}

clean_path() {
  local p="$1"
  while [[ "${p}" == *//* ]]; do
    p="${p//\/\///}"
  done
  while [[ "${#p}" -gt 1 && "${p}" == */ ]]; do
    p="${p%/}"
  done
  printf '%s' "${p}"
}

safe_file_arg() {
  local p="$1"
  if [[ "${p}" == -* ]]; then
    printf './%s' "${p}"
  else
    printf '%s' "${p}"
  fi
}

print_version() {
  printf 'carbon-declaude-scan.sh v%s (Bash offline forensic edition; zero network egress)\n' "${APP_VERSION}"
  printf 'Why it matters: Catches renamed Anthropic/Claude binaries, Umber Finch Wasm modules, disguised dpkg/Homebrew packages, persistence hooks, and bundled third-party runtimes without relying on filenames.\n'
  printf 'Contributors: %s\n' "${APP_CONTRIBUTORS}"
  printf 'License: MIT + NO CLAUDE License (MITNC-1.0)\n'
}

print_usage() {
  cat >&2 <<EOF
Usage: carbon-declaude-scan.sh [scan|version|help] [flags]

Flags:
  --json               Emit machine-readable JSON report to stdout
  --include-sdk-refs   Also report third-party tools referencing ${SIG_SDK}
  --home <dir>         Override target user home directory
  --fixture-root <dir> Scan an isolated mounted rootfs or test fixture directory
  --timeout <dur>      Accepted for CLI parity with Go edition (default 3m0s)
  --offline            Accepted for CLI parity with Go edition (Bash never makes network calls)
  --version            Print version, capabilities, and contributor credits
  -h, --help           Show this help message

Exit codes:
  0 = clean (0 findings)
  1 = findings detected
  2 = usage or runtime error
EOF
}

parse_args() {
  if [[ $# -gt 0 ]]; then
    case "$1" in
      scan)
        shift
        ;;
      version)
        print_version
        exit 0
        ;;
      help)
        print_usage
        exit 0
        ;;
    esac
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json)
        JSON_OUT=1
        shift
        ;;
      --include-sdk-refs)
        INCLUDE_SDK_REFS=1
        shift
        ;;
      --offline)
        shift
        ;;
      --timeout)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          printf 'error: --timeout requires a duration argument\n' >&2
          exit 2
        fi
        shift 2
        ;;
      --timeout=*)
        if [[ -z "${1#--timeout=}" ]]; then
          printf 'error: --timeout requires a duration argument\n' >&2
          exit 2
        fi
        shift
        ;;
      --home)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          printf 'error: --home requires a directory argument\n' >&2
          exit 2
        fi
        HOME_OVERRIDE="$2"
        HOME_EXPLICIT=1
        shift 2
        ;;
      --home=*)
        HOME_OVERRIDE="${1#--home=}"
        if [[ -z "${HOME_OVERRIDE}" ]]; then
          printf 'error: --home requires a directory argument\n' >&2
          exit 2
        fi
        HOME_EXPLICIT=1
        shift
        ;;
      --fixture-root)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          printf 'error: --fixture-root requires a directory argument\n' >&2
          exit 2
        fi
        FIXTURE_ROOT="$2"
        FIXTURE_EXPLICIT=1
        shift 2
        ;;
      --fixture-root=*)
        FIXTURE_ROOT="${1#--fixture-root=}"
        if [[ -z "${FIXTURE_ROOT}" ]]; then
          printf 'error: --fixture-root requires a directory argument\n' >&2
          exit 2
        fi
        FIXTURE_EXPLICIT=1
        shift
        ;;
      --version)
        print_version
        exit 0
        ;;
      -h|--help)
        print_usage
        exit 0
        ;;
      --)
        shift
        if [[ $# -gt 0 ]]; then
          printf 'error: unexpected positional argument: %s\n' "$(scrub_term "$1")" >&2
          print_usage
          exit 2
        fi
        ;;
      -*)
        printf 'error: unknown argument: %s\n' "$(scrub_term "$1")" >&2
        print_usage
        exit 2
        ;;
      *)
        printf 'error: unexpected positional argument: %s\n' "$(scrub_term "$1")" >&2
        print_usage
        exit 2
        ;;
    esac
  done
}

# Record one tab-delimited finding row into ${FINDINGS_TSV}:
# severity \t category \t path \t reason \t sep_markers
# Tabs and newlines inside values are reversibly encoded so TSV columns never shift (CDS-011).
record_finding() {
  local sev="$1"
  local cat="$2"
  local path="$3"
  local reason="$4"
  local markers="$5"

  path="${path//$'\t'/${ENC_TAB}}"
  path="${path//$'\n'/${ENC_NL}}"
  reason="${reason//$'\t'/${ENC_TAB}}"
  reason="${reason//$'\n'/${ENC_NL}}"
  markers="${markers//$'\t'/${ENC_TAB}}"
  markers="${markers//$'\n'/${ENC_NL}}"

  printf '%s\t%s\t%s\t%s\t%s\n' "${sev}" "${cat}" "${path}" "${reason}" "${markers}" >> "${FINDINGS_TSV}"
}

is_self_file() {
  local p="$1"
  local sp
  sp="$(safe_file_arg "${p}")"
  [[ -e "${sp}" && "${sp}" -ef "${SELF_SCRIPT}" ]]
}

resolve_realpath() {
  local target
  target="$(safe_file_arg "$1")"
  if command -v realpath >/dev/null 2>&1; then
    realpath "${target}" 2>/dev/null && return 0
  fi
  local cur="${target}" dir base link hops=0
  while [[ -L "${cur}" ]]; do
    hops=$((hops + 1))
    [[ "${hops}" -le 40 ]] || return 1
    dir="$(dirname -- "${cur}" 2>/dev/null || dirname "${cur}")"
    link="$(readlink -- "${cur}" 2>/dev/null || readlink "${cur}" 2>/dev/null)" || return 1
    if [[ "${link}" == /* ]]; then
      cur="${link}"
    else
      cur="${dir}/${link}"
    fi
  done
  [[ -e "${cur}" ]] || return 1
  if [[ -d "${cur}" ]]; then
    (cd -P -- "${cur}" 2>/dev/null && pwd -P)
  else
    dir="$(dirname -- "${cur}" 2>/dev/null || dirname "${cur}")"
    base="$(path_basename "${cur}")"
    (cd -P -- "${dir}" 2>/dev/null && printf '%s/%s\n' "$(pwd -P)" "${base}")
  fi
}

# Verify path is a safe regular file (never FIFO, socket, device, dir, or out-of-fixture symlink) (CDS-006).
is_safe_regular_file() {
  local p="$1"
  local allow_sym="${2:-0}"
  local sp
  sp="$(safe_file_arg "${p}")"

  if [[ "${allow_sym}" -eq 0 && -L "${sp}" ]]; then
    return 1
  fi
  if [[ ! -f "${sp}" || -p "${sp}" || -S "${sp}" || -b "${sp}" || -c "${sp}" || -d "${sp}" ]]; then
    return 1
  fi
  local resolved
  if [[ -L "${sp}" || -n "${FIXTURE_ROOT_REAL}" || "${sp}" == /proc/* || "${sp}" == /sys/* || "${sp}" == /dev/* ]]; then
    resolved="$(resolve_realpath "${sp}")" || return 1
    if [[ -n "${FIXTURE_ROOT_REAL}" && "${FIXTURE_ROOT_REAL}" != "/" ]]; then
      if [[ "${resolved}" != "${FIXTURE_ROOT_REAL}" && "${resolved}" != "${FIXTURE_ROOT_REAL}/"* ]]; then
        return 1
      fi
    fi
    if [[ -z "${FIXTURE_ROOT_REAL}" ]]; then
      case "${resolved}" in
        /proc/kmsg|/proc/kcore|/sys/*|/dev/*) return 1 ;;
      esac
    fi
  fi
  return 0
}

STAT_STYLE="gnu"
if ! stat -L -c '%d:%i:%s:%a' /dev/null >/dev/null 2>&1; then
  STAT_STYLE="bsd"
fi

# Prints "dev:ino:size:octal_perm" following symlinks (-L).
stat_follow_meta() {
  local sp
  sp="$(safe_file_arg "$1")"
  if [[ "${STAT_STYLE}" == "gnu" ]]; then
    stat -L -c '%d:%i:%s:%a' -- "${sp}" 2>/dev/null
  else
    stat -L -f '%d:%i:%z:%Lp' -- "${sp}" 2>/dev/null
  fi
}

detect_platform() {
  local os_raw arch_raw os_norm arch_norm
  os_raw="$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]')"
  arch_raw="$(uname -m 2>/dev/null | tr '[:upper:]' '[:lower:]')"
  case "${os_raw}" in
    linux*) os_norm="linux" ;;
    darwin*) os_norm="darwin" ;;
    *) os_norm="${os_raw:-unknown}" ;;
  esac
  case "${arch_raw}" in
    x86_64|amd64) arch_norm="amd64" ;;
    aarch64|arm64) arch_norm="arm64" ;;
    *) arch_norm="${arch_raw:-unknown}" ;;
  esac
  printf '%s/%s' "${os_norm}" "${arch_norm}"
}

# Effective lowercase extension ignoring any leading dot at index 0 (so .hidden-elf has ext "") (CDS-005).
effective_lower_ext() {
  local lower_base="$1"
  if [[ "${#lower_base}" -le 1 ]]; then
    printf ''
    return 0
  fi
  local rest="${lower_base:1}"
  if [[ "${rest}" == *.* ]]; then
    printf '.%s' "${rest##*.}"
  else
    printf ''
  fi
}

is_shared_or_container_name() {
  local lower_base="$1"
  if [[ "${lower_base}" == *.so.* ]]; then
    return 0
  fi
  local ext
  ext="$(effective_lower_ext "${lower_base}")"
  case "${ext}" in
    .bin|.asar|.wasm|.node|.so|.dylib|.dll|.appimage)
      return 0
      ;;
  esac
  return 1
}

is_binary_candidate_meta() {
  local file_path="$1"
  local size="$2"
  local perm_oct="$3"
  if [[ "${size}" -lt 128 || "${size}" -gt 629145600 ]]; then
    return 1
  fi
  local base lower_base ext perm_num
  base="$(path_basename "${file_path}")"
  lower_base="$(printf '%s' "${base}" | tr '[:upper:]' '[:lower:]')"

  perm_num=$((8#${perm_oct:-0}))
  if [[ $((perm_num & 8#111)) -ne 0 ]]; then
    return 0
  fi
  if [[ "${lower_base}" == *"${SIG_UF}"* ]]; then
    return 0
  fi
  if is_shared_or_container_name "${lower_base}"; then
    return 0
  fi
  ext="$(effective_lower_ext "${lower_base}")"
  if [[ "${ext}" == ".exe" ]]; then
    return 0
  fi
  if [[ -z "${ext}" && "${size}" -ge 4096 ]]; then
    return 0
  fi
  return 1
}

has_exec_or_container_header() {
  local file_path="$1"
  local name_hint="${2:-$1}"
  local base lower_base hex sp
  base="$(path_basename "${name_hint}")"
  lower_base="$(printf '%s' "${base}" | tr '[:upper:]' '[:lower:]')"
  if is_shared_or_container_name "${lower_base}"; then
    return 0
  fi

  sp="$(safe_file_arg "${file_path}")"
  hex="$(od -An -tx1 -N4 "${sp}" 2>/dev/null | tr -d ' \n' || true)"
  if [[ ${#hex} -lt 4 ]]; then
    return 1
  fi
  # Shebang (#! = 2321) or Windows PE (MZ = 4d5a)
  if [[ "${hex:0:4}" == "2321" || "${hex:0:4}" == "4d5a" ]]; then
    return 0
  fi
  if [[ ${#hex} -lt 8 ]]; then
    return 1
  fi
  case "${hex:0:8}" in
    7f454c46|0061736d|feedface|feedfacf|cefaedfe|cffaedfe|cafebabe)
      return 0
      ;;
  esac
  return 1
}

escape_ere_literal() {
  local s="$1" out="" i ch
  for ((i = 0; i < ${#s}; i++)); do
    ch="${s:i:1}"
    case "${ch}" in
      .|\[|\]|\\|^|\$|\*|\+|\?|\{|\}|\(|\)|\||-)
        if [[ "${ch}" == "-" ]]; then
          out="${out}-"
        else
          out="${out}\\${ch}"
        fi
        ;;
      *)
        out="${out}${ch}"
        ;;
    esac
  done
  printf '%s' "${out}"
}

to_utf16le_soh_ere() {
  local s="$1" out="" i ch
  for ((i = 0; i < ${#s}; i++)); do
    ch="${s:i:1}"
    case "${ch}" in
      .|\[|\]|\\|^|\$|\*|\+|\?|\{|\}|\(|\)|\|)
        out="${out}\\${ch}"$'\x01'
        ;;
      *)
        out="${out}${ch}"$'\x01'
        ;;
    esac
  done
  printf '%s' "${out}"
}

build_binary_signature_ere() {
  local -a sigs=(
    "${SIG_UF}"
    "${SIG_DCT}"
    "${SIG_THD}"
    "${SIG_SAC}"
    "${SIG_AAC}"
    "${SIG_DCA}"
    "${SIG_CIS}"
    "${SIG_XSH}"
  )
  if [[ "${INCLUDE_SDK_REFS}" -eq 1 ]]; then
    sigs+=("${SIG_SDK}")
  fi
  local s joined="" a w
  for s in "${sigs[@]}"; do
    a="$(escape_ere_literal "${s}")"
    w="$(to_utf16le_soh_ere "${s}")"
    if [[ -z "${joined}" ]]; then
      joined="${a}|${w}"
    else
      joined="${joined}|${a}|${w}"
    fi
  done
  printf '%s' "${joined}"
}

# Stream file bytes matching both case-insensitive ASCII and UTF-16LE markers (CDS-014).
# Outputs canonical lowercase marker names joined by ${SEP_MARKER}.
extract_binary_signatures() {
  local fpath="$1"
  local pat="$2"
  local sp
  sp="$(safe_file_arg "${fpath}")"
  LC_ALL=C tr '\001-\037\177-\377' '\n' < "${sp}" 2>/dev/null \
    | LC_ALL=C tr -s '\000' '\001' \
    | LC_ALL=C grep -a -i -o -E "${pat}" 2>/dev/null \
    | LC_ALL=C tr -d '\001' \
    | tr '[:upper:]' '[:lower:]' \
    | LC_ALL=C sort -u \
    | paste -sd "${SEP_MARKER}" - || true
}

highest_signature_severity() {
  local hits="$1"
  if [[ "${hits}" == *"${SIG_UF}"* || "${hits}" == *"${SIG_DCT}"* || "${hits}" == *"${SIG_THD}"* || "${hits}" == *"${SIG_SAC}"* || "${hits}" == *"${SIG_AAC}"* ]]; then
    printf 'high'
  elif [[ "${hits}" == *"${SIG_DCA}"* || "${hits}" == *"${SIG_CIS}"* || "${hits}" == *"${SIG_XSH}"* ]]; then
    printf 'medium'
  else
    printf 'low'
  fi
}

# Safe dpkg parser passing status_file via ENVIRON["SFILE"] (never awk -v) with bounded size (CDS-003, CDS-006, CDS-011).
scan_dpkg_status() {
  local status_file="$1"
  if [[ -z "${status_file}" ]] || ! is_safe_regular_file "${status_file}" 0; then
    return 0
  fi
  local sp awk_out
  sp="$(safe_file_arg "${status_file}")"

  awk_out="$(head -c 67108864 "${sp}" 2>/dev/null | SFILE="${status_file}" MSEP="${SEP_MARKER}" ENL="${ENC_NL}" ETAB="${ENC_TAB}" \
    K_CDESK="${KW_CDESK}" K_CLDOM="${KW_CLDOM}" awk '
    function trim(v) {
      sub(/^[ \t\r]+/, "", v)
      sub(/[ \t\r]+$/, "", v)
      return v
    }
    function enc(v,    r) {
      r = v
      gsub(/\t/, ETAB, r)
      gsub(/\n/, ENL, r)
      return r
    }
    function flush_block(    meta, markers) {
      if (!in_block) return
      count++
      if (st ~ /installed/ || st ~ /config-files/) {
        meta = tolower(pkg " " maint " " home)
        if (index(meta, "anthropic") > 0 || index(meta, K_CLDOM) > 0 || index(meta, K_CDESK) > 0) {
          markers = pkg
          if (maint != "") markers = markers MSEP maint
          if (home != "")  markers = markers MSEP home
          printf "HIT\t%s\t%s\t%s\n", enc(sfile ":" pkg), enc("dpkg package carries Anthropic metadata (" st ")"), enc(markers)
        }
      }
      in_block = 0
      pkg = ""; st = ""; maint = ""; home = ""
    }
    BEGIN {
      sfile = ENVIRON["SFILE"]
      MSEP = ENVIRON["MSEP"]
      ENL = ENVIRON["ENL"]
      ETAB = ENVIRON["ETAB"]
      K_CDESK = ENVIRON["K_CDESK"]
      K_CLDOM = ENVIRON["K_CLDOM"]
      count = 0
      in_block = 0
      pkg = ""; st = ""; maint = ""; home = ""
    }
    /^[[:space:]]*$/ {
      flush_block()
      next
    }
    {
      in_block = 1
      if ($0 ~ /^Package:[ \t]*/)         { pkg = trim(substr($0, 9)) }
      else if ($0 ~ /^Status:[ \t]*/)     { st = trim(substr($0, 8)) }
      else if ($0 ~ /^Maintainer:[ \t]*/) { maint = trim(substr($0, 12)) }
      else if ($0 ~ /^Homepage:[ \t]*/)   { home = trim(substr($0, 10)) }
    }
    END {
      flush_block()
      printf "COUNT\t%d\n", count
    }
  ')"

  local tag col2 col3 col4
  while IFS=$'\t' read -r tag col2 col3 col4; do
    if [[ "${tag}" == "COUNT" && "${col2}" =~ ^[0-9]+$ ]]; then
      PACKAGES_INSPECTED=$((PACKAGES_INSPECTED + 10#${col2}))
    elif [[ "${tag}" == "HIT" ]]; then
      record_finding "high" "package-manager" "${col2}" "${col3}" "${col4}"
    fi
  done <<< "${awk_out}"
}

scan_brew_caskrooms() {
  local cask_dir entry base lower
  for cask_dir in "$@"; do
    [[ -d "${cask_dir}" ]] || continue
    for entry in "${cask_dir}"/*; do
      [[ -e "${entry}" || -L "${entry}" ]] || continue
      PACKAGES_INSPECTED=$((PACKAGES_INSPECTED + 1))
      base="$(path_basename "${entry}")"
      lower="$(printf '%s' "${base}" | tr '[:upper:]' '[:lower:]')"
      if [[ "${lower}" == "claude" || "${lower}" == "${KW_CCODE}" || "${lower}" == *"anthropic"* ]]; then
        record_finding "high" "package-manager" "${entry}" "Homebrew Cask installation for Claude/Anthropic" "${base}"
      fi
    done
  done
}

matches_process_token() {
  local tok="$1"
  local norm="${tok//\\//}"
  norm="$(printf '%s' "${norm}" | tr '[:upper:]' '[:lower:]')"
  norm="${norm#"${norm%%[![:space:]]*}"}"
  norm="${norm%"${norm##*[![:space:]]}"}"
  [[ -n "${norm}" ]] || return 1
  if [[ "${norm}" == *"/claude"* || "${norm}" == *"${KW_CCODE}"* || "${norm}" == *"${KW_CDESK}"* || "${norm}" == *"anthropic"* || "${norm}" == *"${SIG_UF}"* ]]; then
    return 0
  fi
  if [[ "${norm}" == "claude" || "${norm}" == "claude.exe" || "${norm}" == claude-* || "${norm}" == claude.* ]]; then
    return 0
  fi
  return 1
}

# Layer 1 process scanner: checks /proc/<pid>/exe path, bounded /proc/<pid>/cmdline, and /proc/<pid>/exe bytes (CDS-001, CDS-007).
scan_processes() {
  local proc_root="$1"
  local bin_sig_ere="$2"
  local self_pid="$$"
  local cur_subshell="${BASHPID:-$$}"
  local proc_seen_inodes=$'\n'
  local proc_cache="${TMP_WORK}/proc_cache.tsv"
  : > "${proc_cache}"

  if [[ -n "${proc_root}" && -d "${proc_root}" ]]; then
    local pid_dir pid exe_raw exe_clean matched_name matched_cmd cmd_file tok hit_path
    local meta dev ino size perm_oct key hits sev sp_cmd ck csev chits
    for pid_dir in "${proc_root}"/[0-9]*; do
      [[ -d "${pid_dir}" ]] || continue
      pid="$(path_basename "${pid_dir}")"
      [[ "${pid}" =~ ^[0-9]+$ ]] || continue
      if [[ "${pid}" == "${self_pid}" || "${pid}" == "${cur_subshell}" ]]; then
        continue
      fi
      PROCS_INSPECTED=$((PROCS_INSPECTED + 1))

      if is_self_file "${pid_dir}/exe"; then
        continue
      fi
      exe_raw="$(readlink -- "${pid_dir}/exe" 2>/dev/null || readlink "${pid_dir}/exe" 2>/dev/null || true)"
      exe_clean="${exe_raw% (deleted)}"
      if [[ -n "${exe_clean}" ]] && is_self_file "${exe_clean}"; then
        continue
      fi

      matched_name=0
      if [[ -n "${exe_clean}" ]] && matches_process_token "${exe_clean}"; then
        record_finding "high" "running-process" "${exe_clean}" "active process executable matches Anthropic/Claude indicator" "pid:${pid}"
        matched_name=1
      fi

      matched_cmd=0
      cmd_file="${pid_dir}/cmdline"
      if [[ "${matched_name}" -eq 0 ]] && is_safe_regular_file "${cmd_file}" 1; then
        sp_cmd="$(safe_file_arg "${cmd_file}")"
        while IFS= read -r -d '' tok || [[ -n "${tok}" ]]; do
          if matches_process_token "${tok}"; then
            hit_path="${exe_clean:-${tok}}"
            record_finding "high" "running-process" "${hit_path}" "active process command matches Anthropic/Claude indicator" "pid:${pid}"
            matched_cmd=1
            break
          fi
        done < <(head -c 65536 "${sp_cmd}" 2>/dev/null || true)
      fi

      if [[ "${matched_name}" -eq 0 && "${matched_cmd}" -eq 0 && -n "${exe_clean}" ]] && is_safe_regular_file "${pid_dir}/exe" 1; then
        meta="$(stat_follow_meta "${pid_dir}/exe" || true)"
        if [[ -n "${meta}" ]]; then
          IFS=: read -r dev ino size perm_oct <<< "${meta}"
          key="${dev}:${ino}"
          if [[ "${size}" -ge 128 && "${size}" -le 629145600 ]]; then
            if [[ "${proc_seen_inodes}" != *$'\n'"${key}"$'\n'* ]]; then
              proc_seen_inodes="${proc_seen_inodes}${key}"$'\n'
              if has_exec_or_container_header "${pid_dir}/exe" "${exe_clean}"; then
                BINARIES_SCANNED=$((BINARIES_SCANNED + 1))
                hits="$(extract_binary_signatures "${pid_dir}/exe" "${bin_sig_ere}")"
                if [[ -n "${hits}" ]]; then
                  sev="$(highest_signature_severity "${hits}")"
                  printf '%s\t%s\t%s\n' "${key}" "${sev}" "${hits}" >> "${proc_cache}"
                  record_finding "${sev}" "running-process" "${exe_clean}" \
                    "active process executable embeds Anthropic or Umber Finch binary signature" \
                    "pid:${pid}${SEP_MARKER}${hits}"
                fi
              fi
            else
              while IFS=$'\t' read -r ck csev chits; do
                if [[ "${ck}" == "${key}" && -n "${chits}" ]]; then
                  record_finding "${csev}" "running-process" "${exe_clean}" \
                    "active process executable embeds Anthropic or Umber Finch binary signature" \
                    "pid:${pid}${SEP_MARKER}${chits}"
                  break
                fi
              done < "${proc_cache}"
            fi
          fi
        fi
      fi
    done
  elif [[ -z "${FIXTURE_ROOT}" ]] && command -v ps >/dev/null 2>&1; then
    local ps_pid ps_args lower cmd0
    while read -r ps_pid ps_args; do
      [[ -n "${ps_pid}" && "${ps_pid}" =~ ^[0-9]+$ ]] || continue
      if [[ "${ps_pid}" == "${self_pid}" || "${ps_pid}" == "${cur_subshell}" ]]; then
        continue
      fi
      if [[ "${ps_args}" == *"${SELF_SCRIPT}"* ]]; then
        continue
      fi
      PROCS_INSPECTED=$((PROCS_INSPECTED + 1))
      cmd0="${ps_args%% *}"
      if [[ -n "${cmd0}" ]] && is_self_file "${cmd0}"; then
        continue
      fi
      lower="$(printf '%s' "${ps_args}" | tr '[:upper:]' '[:lower:]')"
      if [[ "${lower}" == *"/claude"* || "${lower}" == "claude" || "${lower}" == "claude "* || "${lower}" == *"${KW_CCODE}"* || "${lower}" == *"${KW_CDESK}"* || "${lower}" == *"anthropic"* || "${lower}" == *"${SIG_UF}"* ]]; then
        record_finding "high" "running-process" "${cmd0:-${ps_args}}" "active process command matches Anthropic/Claude indicator" "pid:${ps_pid}"
      fi
    done < <(ps -ax -o pid=,args= 2>/dev/null || true)
  fi
}

check_text_persistence_file() {
  local fpath="$1"
  local category="$2"
  if is_self_file "${fpath}" || ! is_safe_regular_file "${fpath}" 0; then
    return 0
  fi

  local meta _dev _ino fsize _perm sp
  meta="$(stat_follow_meta "${fpath}" || true)"
  [[ -n "${meta}" ]] || return 0
  IFS=: read -r _dev _ino fsize _perm <<< "${meta}"
  if [[ "${fsize}" -gt 2097152 ]]; then
    return 0
  fi
  FILES_INSPECTED=$((FILES_INSPECTED + 1))

  local persist_ere
  persist_ere="${SIG_UF}|${SIG_DCT}|${KW_CDESK}|${KW_CCLI}|com\\.anthropic\\.|downloads\\.claude\\.ai|/\\.claude/|/\\.local/bin/claude|packages\\.claude\\.ai|anthropic\\.com"

  sp="$(safe_file_arg "${fpath}")"
  local hits
  hits="$(head -c 2097152 "${sp}" 2>/dev/null | LC_ALL=C grep -a -i -o -E "${persist_ere}" 2>/dev/null | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort -u | paste -sd "${SEP_MARKER}" - || true)"
  if [[ -n "${hits}" ]]; then
    local sev="medium"
    if [[ "${category}" == "persistence" ]]; then
      sev="high"
    fi
    record_finding "${sev}" "${category}" "${fpath}" "startup, preload, repo, or launcher file references Anthropic/Claude" "${hits}"
  fi
}

inspect_persistence_entry() {
  local entry="$1"
  if is_self_file "${entry}"; then
    return 0
  fi
  local base lower
  base="$(path_basename "${entry}")"
  lower="$(printf '%s' "${base}" | tr '[:upper:]' '[:lower:]')"
  if [[ "${lower}" == *"claude"* || "${lower}" == *"anthropic"* || "${lower}" == *"umber"* ]]; then
    record_finding "high" "persistence" "${entry}" "persistence or launcher filename matches Claude/Anthropic" "${base}"
  fi
  check_text_persistence_file "${entry}" "persistence"
}

# Walk ShellFiles and PersistenceDirs up to depth 2 (direct entries + *.d/* / *.wants/*) (CDS-016).
scan_persistence_and_shell() {
  local sf dir entry sub
  for sf in "${SHELL_FILES[@]}"; do
    check_text_persistence_file "${sf}" "shell-or-preload"
  done

  local had_dotglob=0 had_nullglob=0
  shopt -q dotglob && had_dotglob=1
  shopt -q nullglob && had_nullglob=1
  shopt -s dotglob nullglob

  for dir in "${PERSISTENCE_DIRS[@]}"; do
    [[ -d "${dir}" ]] || continue
    for entry in "${dir}"/*; do
      [[ -e "${entry}" || -L "${entry}" ]] || continue
      inspect_persistence_entry "${entry}"
      if [[ -d "${entry}" && ! -L "${entry}" ]]; then
        for sub in "${entry}"/*; do
          [[ -e "${sub}" || -L "${sub}" ]] || continue
          inspect_persistence_entry "${sub}"
        done
      fi
    done
  done

  [[ "${had_dotglob}" -eq 1 ]] || shopt -u dotglob
  [[ "${had_nullglob}" -eq 1 ]] || shopt -u nullglob
}

# Layer 4 browser extensions: trigger on "anthropic", claude.ai, OR anthropic.com (CDS-006, CDS-017).
scan_browser_extensions() {
  local bdir find_root had_dash manifest sp meta _d _i fsize _p hits
  local outer_ere="\"anthropic\"|claude\\.ai|anthropic\\.com"
  local inner_ere="claude\\.ai|anthropic\\.com"

  for bdir in "${BROWSER_DIRS[@]}"; do
    [[ -d "${bdir}" ]] || continue
    find_root="${bdir}"
    had_dash=0
    if [[ "${find_root}" == -* ]]; then
      find_root="./${find_root}"
      had_dash=1
    fi
    while IFS= read -r -d '' manifest; do
      if [[ "${had_dash}" -eq 1 ]]; then
        manifest="${manifest#./}"
      fi
      is_safe_regular_file "${manifest}" 0 || continue
      meta="$(stat_follow_meta "${manifest}" || true)"
      [[ -n "${meta}" ]] || continue
      IFS=: read -r _d _i fsize _p <<< "${meta}"
      [[ "${fsize}" -le 2097152 ]] || continue
      sp="$(safe_file_arg "${manifest}")"
      if head -c 2097152 "${sp}" 2>/dev/null | LC_ALL=C grep -a -q -i -E "${outer_ere}" 2>/dev/null; then
        hits="$(head -c 2097152 "${sp}" 2>/dev/null | LC_ALL=C grep -a -i -o -E "${inner_ere}" 2>/dev/null | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort -u | paste -sd "${SEP_MARKER}" - || true)"
        [[ -n "${hits}" ]] || hits="anthropic"
        record_finding "medium" "browser-extension" "${manifest}" "browser extension manifest references Claude or Anthropic" "${hits}"
      fi
    done < <(find "${find_root}" -mindepth 5 -maxdepth 5 -path '*/Extensions/*/*/manifest.json' -type f -print0 2>/dev/null || true)
  done
}

scan_residuals() {
  local target_home="$1"
  local home_only="$2"
  [[ -n "${target_home}" ]] || return 0

  local -a items=(
    "high|${target_home}/.local/bin/claude|Claude Code launcher binary or symlink"
    "high|${target_home}/.local/share/claude|Claude Code native versions directory"
    "high|${target_home}/.config/OpenBot/provider-runtimes/claude|OpenBot bundled Claude Code binary runtime"
    "medium|${target_home}/.config/Claude|Claude Desktop XDG config directory"
    "medium|${target_home}/.config/claude-desktop|Claude Desktop config directory"
    "medium|${target_home}/.claude|Claude Code home config and sessions directory"
    "low|${target_home}/.cache/Claude|Claude Desktop cache directory"
    "low|${target_home}/.cache/claude|Claude Code staging cache directory"
    "low|${target_home}/.cache/claude-cli-nodejs|Claude CLI Node.js cache directory"
    "low|${target_home}/.cache/thermal/claude|Thermal Claude cache directory"
    "low|${target_home}/.local/state/claude|Claude Code lock and state directory"
    "low|${target_home}/.config/OpenBot/provider-state/claude-settings|OpenBot Claude state directory"
    "low|${target_home}/.local/share/openresearch/agents/claude|OpenResearch Claude symlink directory"
    "low|${target_home}/.claude.json|Claude Code global state JSON"
    "low|${target_home}/.claude.json.backup|Claude Code global state JSON backup"
    "low|${target_home}/.claudecode|Legacy Claude Code directory"
    "high|${target_home}/Applications/Claude.app|User macOS Claude Desktop application bundle"
    "medium|${target_home}/Library/Application Support/Claude|macOS Claude Desktop support directory"
    "low|${target_home}/Library/Caches/com.anthropic.claudefordesktop|macOS Claude Desktop cache"
    "low|${target_home}/Library/Logs/Claude|macOS Claude Desktop logs"
    "low|${target_home}/Library/Preferences/com.anthropic.claudefordesktop.plist|macOS Claude Desktop preferences plist"
  )

  if [[ "${home_only}" -eq 0 ]]; then
    items+=("high|/Applications/Claude.app|macOS Claude Desktop application bundle")
  fi

  local row sev p sp reason
  for row in "${items[@]}"; do
    IFS='|' read -r sev p reason <<< "${row}"
    sp="$(safe_file_arg "${p}")"
    if [[ -e "${sp}" || -L "${sp}" ]]; then
      record_finding "${sev}" "residual-path" "${p}" "${reason}" "$(path_basename "${p}")"
    fi
  done

  if [[ -d "${target_home}/Downloads" ]]; then
    local dl_root="${target_home}/Downloads" had_dash=0 inst base lower
    if [[ "${dl_root}" == -* ]]; then
      dl_root="./${dl_root}"
      had_dash=1
    fi
    while IFS= read -r -d '' inst; do
      if [[ "${had_dash}" -eq 1 ]]; then
        inst="${inst#./}"
      fi
      base="$(path_basename "${inst}")"
      lower="$(printf '%s' "${base}" | tr '[:upper:]' '[:lower:]')"
      case "${lower}" in
        *.deb|*.deb.*|*.rpm|*.dmg|*.pkg|*.exe|*.msi|*.appimage)
          record_finding "low" "cached-installer" "${inst}" "cached Claude installer package in Downloads" "${base}"
          ;;
      esac
    done < <(find "${dl_root}" -mindepth 1 -maxdepth 2 -iname '*claude*' \( -type f -o -type l \) -print0 2>/dev/null || true)
  fi
}

# Layer 5 binary signature scanner (CDS-001, CDS-002, CDS-004, CDS-005, CDS-006, CDS-014, CDS-015, CDS-017, CDS-023).
scan_binaries() {
  local bin_sig_ere="$1"

  local -a perm_args=(-perm /111)
  if ! find /dev/null -perm /111 >/dev/null 2>&1; then
    perm_args=(-perm +111)
  fi

  local -a xargs_parallel=()
  if printf 'x\0' | xargs -0 -P 4 true >/dev/null 2>&1; then
    xargs_parallel=(-P 4)
  fi

  # Prune ONLY exact non-executable/VCS dirs and sibling dirs under node_modules other than .bin and @anthropic-ai (CDS-002).
  local -a prune_args=(
    -type d \(
      -name .git -o -name .sila -o -name rustup -o -name go-build
      -o -name GPUCache -o -name ShaderCache -o -name 'Code Cache'
      -o -name GrShaderCache -o -name DawnCache
      -o \(
        -path '*/node_modules/*'
        ! -path '*/node_modules/.bin'
        ! -path '*/node_modules/.bin/*'
        ! -path '*/node_modules/@anthropic-ai'
        \( ! -path '*/node_modules/@anthropic-ai/*' -o -path '*/node_modules/@anthropic-ai/*/node_modules/*' \)
        ! -path '*/node_modules/@anthropic-ai/*/node_modules/.bin'
        ! -path '*/node_modules/@anthropic-ai/*/node_modules/.bin/*'
        ! -path '*/node_modules/@anthropic-ai/*/node_modules/@anthropic-ai'
        ! -path '*/node_modules/@anthropic-ai/*/node_modules/@anthropic-ai/*'
      \)
    \) -prune
  )

  local raw_cands="${TMP_WORK}/raw_cands.nul"
  local sorted_cands="${TMP_WORK}/sorted_cands.nul"
  local cand_file="${TMP_WORK}/candidates.nul"
  local seen_inodes=$'\n'
  local has_sort_z=0
  if printf 'a\0' | LC_ALL=C sort -z >/dev/null 2>&1; then
    has_sort_z=1
  fi
  local uf_cat="${SIG_UF}-artifact"
  local uf_bin="${SIG_UF}.bin"
  local uf_json="${SIG_UF}.json"
  local uf_3json="${SIG_UF}-3.json"

  local root sp_root find_root had_dash fpath base root_count
  local meta dev ino size perm_oct key cand_count hits sev

  for root in "${BINARY_ROOTS[@]}"; do
    sp_root="$(safe_file_arg "${root}")"
    [[ -e "${sp_root}" ]] || continue

    find_root="${root}"
    had_dash=0
    if [[ "${find_root}" == -* ]]; then
      find_root="./${find_root}"
      had_dash=1
    fi

    # 1. File count + exact Umber Finch receipt/payload filename match.
    root_count="$( (find "${find_root}" "${prune_args[@]}" -o -type f -print 2>/dev/null || true) | wc -l | tr -d ' \n' )"
    [[ -n "${root_count}" ]] || root_count=0
    FILES_INSPECTED=$((FILES_INSPECTED + root_count))

    while IFS= read -r -d '' fpath; do
      if [[ "${had_dash}" -eq 1 ]]; then
        fpath="${fpath#./}"
      fi
      if [[ -L "$(safe_file_arg "${fpath}")" ]]; then
        is_safe_regular_file "${fpath}" 1 || continue
      fi
      base="$(path_basename "${fpath}")"
      record_finding "high" "${uf_cat}" "${fpath}" "Umber Finch payload or execution receipt file found" "${base}"
    done < <(find "${find_root}" "${prune_args[@]}" \
      -o \( -type f -o -type l \) \( -iname "${uf_bin}" -o -iname "${uf_json}" -o -iname "${uf_3json}" \) \
      -print0 2>/dev/null || true)

    # 2. Collect regular candidate files (+x, Umber Finch names, *.so.*, container exts, or extensionless/dotfile >=4KiB) plus symlinks.
    find "${find_root}" "${prune_args[@]}" \
      -o \( \
        -type l \
        -o \( \
          -type f -size +127c -size -629145601c ! -type p ! -type s \
          \( \
            "${perm_args[@]}" \
            -o -iname "*${SIG_UF}*" \
            -o -iname '*.so.*' \
            -o -iname '*.bin' -o -iname '*.wasm' -o -iname '*.asar' -o -iname '*.node' \
            -o -iname '*.so' -o -iname '*.dylib' -o -iname '*.dll' -o -iname '*.exe' -o -iname '*.appimage' \
            -o \( -size +4095c \( ! -name '*.*' -o \( -name '.*' ! -name '?*.*' \) \) \) \
          \) \
        \) \
      \) -print0 2>/dev/null > "${raw_cands}" || true

    if [[ "${has_sort_z}" -eq 1 ]]; then
      LC_ALL=C sort -z < "${raw_cands}" > "${sorted_cands}"
    else
      cp "${raw_cands}" "${sorted_cands}"
    fi

    : > "${cand_file}"
    cand_count=0

    while IFS= read -r -d '' fpath; do
      if [[ "${had_dash}" -eq 1 ]]; then
        fpath="${fpath#./}"
      fi
      if is_self_file "${fpath}"; then
        continue
      fi
      if [[ -L "$(safe_file_arg "${fpath}")" ]]; then
        is_safe_regular_file "${fpath}" 1 || continue
        FILES_INSPECTED=$((FILES_INSPECTED + 1))
        meta="$(stat_follow_meta "${fpath}" || true)"
        [[ -n "${meta}" ]] || continue
        IFS=: read -r dev ino size perm_oct <<< "${meta}"
        if ! is_binary_candidate_meta "${fpath}" "${size}" "${perm_oct}"; then
          local resolved_sym
          resolved_sym="$(resolve_realpath "${fpath}" || true)"
          if [[ -z "${resolved_sym}" ]] || ! is_binary_candidate_meta "${resolved_sym}" "${size}" "${perm_oct}"; then
            continue
          fi
        fi
      else
        is_safe_regular_file "${fpath}" 0 || continue
        meta="$(stat_follow_meta "${fpath}" || true)"
        [[ -n "${meta}" ]] || continue
        IFS=: read -r dev ino size perm_oct <<< "${meta}"
      fi

      key="${dev}:${ino}"
      if [[ "${seen_inodes}" == *$'\n'"${key}"$'\n'* ]]; then
        continue
      fi
      seen_inodes="${seen_inodes}${key}"$'\n'

      if ! has_exec_or_container_header "${fpath}"; then
        continue
      fi

      BINARIES_SCANNED=$((BINARIES_SCANNED + 1))
      cand_count=$((cand_count + 1))
      printf '%s\0' "${fpath}" >> "${cand_file}"
    done < "${sorted_cands}"

    [[ "${cand_count}" -gt 0 ]] || continue

    # 3. Parallel NUL-safe batch scan across ASCII and UTF-16LE signatures (CDS-014, CDS-023).
    # shellcheck disable=SC2016
    while IFS= read -r -d '' fpath; do
      [[ -n "${fpath}" ]] || continue
      hits="$(extract_binary_signatures "${fpath}" "${bin_sig_ere}")"
      [[ -n "${hits}" ]] || continue
      sev="$(highest_signature_severity "${hits}")"
      record_finding "${sev}" "binary-signature" "${fpath}" \
        "executable or container embeds Anthropic or Umber Finch binary signature" \
        "${hits}"
    done < <(LC_ALL=C xargs -0 ${xargs_parallel[@]+"${xargs_parallel[@]}"} sh -c '
      pat="$1"
      shift
      for f in "$@"; do
        sf="$f"
        case "$sf" in -*) sf="./$sf" ;; esac
        if LC_ALL=C tr "\001-\037\177-\377" "\n" < "$sf" 2>/dev/null \
          | LC_ALL=C tr -s "\000" "\001" \
          | LC_ALL=C grep -a -i -q -E "$pat" 2>/dev/null; then
          printf "%s\0" "$f"
        fi
      done
    ' _ "${bin_sig_ere}" < "${cand_file}" 2>/dev/null || true)
  done
}

deduplicate_and_render() {
  local platform="$1"
  local dedup_file="${TMP_WORK}/dedup.tsv"

  MSEP="${SEP_MARKER}" awk -F'\t' '
    function rank(s) {
      if (s == "high") return 0
      if (s == "medium") return 1
      return 2
    }
    BEGIN { MSEP = ENVIRON["MSEP"] }
    NF >= 5 {
      key = $2 "\t" $3
      if (!(key in seen)) {
        seen[key] = 1
        sev[key] = $1
        cat[key] = $2
        path[key] = $3
        reason[key] = $4
        markers[key] = $5
      } else {
        if (rank($1) < rank(sev[key])) {
          sev[key] = $1
        }
        markers[key] = markers[key] MSEP $5
      }
    }
    END {
      for (k in seen) {
        n = split(markers[k], arr, MSEP)
        delete uniq
        out_m = ""
        for (i = 1; i <= n; i++) {
          if (arr[i] != "" && !(arr[i] in uniq)) {
            uniq[arr[i]] = 1
          }
        }
        mcount = 0
        for (m in uniq) {
          mcount++
          mlist[mcount] = m
        }
        for (i = 2; i <= mcount; i++) {
          cur = mlist[i]
          j = i - 1
          while (j >= 1 && mlist[j] > cur) {
            mlist[j + 1] = mlist[j]
            j--
          }
          mlist[j + 1] = cur
        }
        for (i = 1; i <= mcount; i++) {
          out_m = (i == 1) ? mlist[i] : out_m MSEP mlist[i]
        }
        delete mlist
        printf "%d\t%s\t%s\t%s\t%s\t%s\n", rank(sev[k]), sev[k], cat[k], path[k], reason[k], out_m
      }
    }
  ' "${FINDINGS_TSV}" | LC_ALL=C sort -t$'\t' -k1,1n -k3,3 -k4,4 > "${dedup_file}"

  local finding_count
  finding_count="$(wc -l < "${dedup_file}" | tr -d ' ')"

  if [[ "${JSON_OUT}" -eq 1 ]]; then
    PLAT="${platform}" \
    FINSP="${FILES_INSPECTED}" \
    BSCAN="${BINARIES_SCANNED}" \
    PINSP="${PACKAGES_INSPECTED}" \
    PRCINSP="${PROCS_INSPECTED}" \
    MSEP="${SEP_MARKER}" \
    ENL="${ENC_NL}" \
    ETAB="${ENC_TAB}" \
    awk -F'\t' '
      function dec(s,    r) {
        r = s
        gsub(ETAB, "\t", r)
        gsub(ENL, "\n", r)
        return r
      }
      function jesc(s,    raw, out, i, n, ch) {
        raw = dec(s)
        out = ""
        n = length(raw)
        for (i = 1; i <= n; i++) {
          ch = substr(raw, i, 1)
          if (ch in ESC_MAP) {
            out = out ESC_MAP[ch]
          } else {
            out = out ch
          }
        }
        return out
      }
      BEGIN {
        MSEP = ENVIRON["MSEP"]
        ENL = ENVIRON["ENL"]
        ETAB = ENVIRON["ETAB"]
        for (i = 1; i < 32; i++) {
          ESC_MAP[sprintf("%c", i)] = sprintf("\\u%04x", i)
        }
        ESC_MAP["\b"] = "\\b"
        ESC_MAP["\f"] = "\\f"
        ESC_MAP["\n"] = "\\n"
        ESC_MAP["\r"] = "\\r"
        ESC_MAP["\t"] = "\\t"
        ESC_MAP["\""] = "\\\""
        ESC_MAP["\\"] = "\\\\"

        printf "{\n"
        printf "  \"platform\": \"%s\",\n", jesc(ENVIRON["PLAT"])
        printf "  \"files_inspected\": %d,\n", ENVIRON["FINSP"] + 0
        printf "  \"binaries_scanned\": %d,\n", ENVIRON["BSCAN"] + 0
        printf "  \"packages_inspected\": %d,\n", ENVIRON["PINSP"] + 0
        printf "  \"procs_inspected\": %d,\n", ENVIRON["PRCINSP"] + 0
        printf "  \"findings\": ["
        row = 0
      }
      NF >= 5 {
        if (row > 0) printf ","
        printf "\n    {\n"
        printf "      \"severity\": \"%s\",\n", jesc($2)
        printf "      \"category\": \"%s\",\n", jesc($3)
        printf "      \"path\": \"%s\",\n", jesc($4)
        printf "      \"reason\": \"%s\",\n", jesc($5)
        printf "      \"markers\": ["
        n = split($6, marr, MSEP)
        first = 1
        for (i = 1; i <= n; i++) {
          if (marr[i] == "") continue
          if (!first) printf ", "
          printf "\"%s\"", jesc(marr[i])
          first = 0
        }
        printf "]\n    }"
        row++
      }
      END {
        if (row > 0) printf "\n  "
        printf "]\n}\n"
      }
    ' "${dedup_file}"
  else
    printf 'Carbon-DeClaude-Scan (Bash) v%s (%s)\n' "${APP_VERSION}" "$(scrub_term "${platform}")"
    printf 'Scanned %d files (%d binaries, %d packages, %d running PIDs)\n' \
      "${FILES_INSPECTED}" "${BINARIES_SCANNED}" "${PACKAGES_INSPECTED}" "${PROCS_INSPECTED}"
    if [[ "${finding_count}" -eq 0 ]]; then
      printf 'VERDICT: CLEAN (0 Anthropic/Claude binaries, implants, or residuals detected)\n'
    else
      printf 'VERDICT: FOUND %d artifact(s)\n' "${finding_count}"
      local sev cat p reason markers sev_up markers_pretty
      while IFS=$'\t' read -r _ sev cat p reason markers; do
        p="${p//${ENC_TAB}/$'\t'}"
        p="${p//${ENC_NL}/$'\n'}"
        reason="${reason//${ENC_TAB}/$'\t'}"
        reason="${reason//${ENC_NL}/$'\n'}"
        markers="${markers//${ENC_TAB}/$'\t'}"
        markers="${markers//${ENC_NL}/$'\n'}"
        sev_up="$(printf '%s' "${sev}" | tr '[:lower:]' '[:upper:]')"
        markers_pretty="${markers//${SEP_MARKER}/, }"
        printf '  [%s] (%s) %s\n      reason: %s | markers: %s\n' \
          "$(scrub_term "${sev_up}")" \
          "$(scrub_term "${cat}")" \
          "$(scrub_term "${p}")" \
          "$(scrub_term "${reason}")" \
          "$(scrub_term "${markers_pretty}")"
      done < "${dedup_file}"
    fi
  fi

  if [[ "${finding_count}" -gt 0 ]]; then
    return 1
  fi
  return 0
}

main() {
  parse_args "$@"

  if [[ "${FIXTURE_EXPLICIT}" -eq 1 ]]; then
    FIXTURE_ROOT="$(clean_path "${FIXTURE_ROOT}")"
    local sp_fix
    sp_fix="$(safe_file_arg "${FIXTURE_ROOT}")"
    if [[ ! -d "${sp_fix}" ]]; then
      printf 'error: --fixture-root directory does not exist: %s\n' "$(scrub_term "${FIXTURE_ROOT}")" >&2
      exit 2
    fi
    FIXTURE_ROOT_REAL="$(cd -P -- "${sp_fix}" && pwd -P)"
  fi

  if [[ "${HOME_EXPLICIT}" -eq 1 ]]; then
    HOME_OVERRIDE="$(clean_path "${HOME_OVERRIDE}")"
    local sp_home
    sp_home="$(safe_file_arg "${HOME_OVERRIDE}")"
    if [[ ! -d "${sp_home}" ]]; then
      printf 'error: --home directory does not exist: %s\n' "$(scrub_term "${HOME_OVERRIDE}")" >&2
      exit 2
    fi
  fi

  local tmp_base="${TMPDIR:-/tmp}"
  tmp_base="${tmp_base%/}"
  [[ -n "${tmp_base}" ]] || tmp_base="/tmp"
  TMP_WORK="$(mktemp -d "${tmp_base}/carbon-declaude-scan.XXXXXXXXXX")"
  FINDINGS_TSV="${TMP_WORK}/findings.tsv"
  : > "${FINDINGS_TSV}"

  FILES_INSPECTED=0
  BINARIES_SCANNED=0
  PACKAGES_INSPECTED=0
  PROCS_INSPECTED=0

  local platform target_home fx_prefix th_prefix dpkg_status proc_root home_only bin_sig_ere
  platform="$(detect_platform)"
  home_only=0
  bin_sig_ere="$(build_binary_signature_ere)"

  if [[ -n "${FIXTURE_ROOT}" ]]; then
    home_only=1
    fx_prefix="${FIXTURE_ROOT%/}"
    target_home="$(clean_path "${HOME_OVERRIDE:-${fx_prefix}/home}")"
    th_prefix="${target_home%/}"
    dpkg_status="${fx_prefix}/var/lib/dpkg/status"
    proc_root="${fx_prefix}/proc"
    BREW_DIRS=("${fx_prefix}/opt/homebrew/Caskroom")
    PERSISTENCE_DIRS=(
      "${fx_prefix}/etc/apt/sources.list.d"
      "${fx_prefix}/etc/apt/trusted.gpg.d"
      "${fx_prefix}/usr/share/keyrings"
      "${fx_prefix}/etc/systemd/system"
      "${fx_prefix}/etc/xdg/autostart"
      "${th_prefix}/.config/systemd/user"
      "${th_prefix}/.config/autostart"
      "${th_prefix}/.local/share/applications"
      "${th_prefix}/Library/LaunchAgents"
    )
    SHELL_FILES=(
      "${fx_prefix}/etc/ld.so.preload"
      "${th_prefix}/.zshrc"
      "${th_prefix}/.bashrc"
      "${th_prefix}/.profile"
    )
    BINARY_ROOTS=(
      "${th_prefix}/.local"
      "${th_prefix}/.config"
      "${th_prefix}/.cache"
      "${th_prefix}/Applications"
      "${fx_prefix}/usr/local"
      "${fx_prefix}/opt"
      "${fx_prefix}/opt/homebrew/Cellar"
    )
    BROWSER_DIRS=(
      "${th_prefix}/.config/google-chrome"
      "${th_prefix}/.config/BraveSoftware/Brave-Browser"
    )
  elif [[ "${platform}" == darwin/* ]]; then
    target_home="$(clean_path "${HOME_OVERRIDE:-${HOME}}")"
    th_prefix="${target_home%/}"
    dpkg_status=""
    proc_root=""
    BREW_DIRS=("/opt/homebrew/Caskroom" "/usr/local/Caskroom")
    PERSISTENCE_DIRS=(
      "/Library/LaunchAgents"
      "/Library/LaunchDaemons"
      "${th_prefix}/Library/LaunchAgents"
    )
    SHELL_FILES=(
      "${th_prefix}/.zshrc"
      "${th_prefix}/.bashrc"
      "${th_prefix}/.zprofile"
      "${th_prefix}/.bash_profile"
      "${th_prefix}/.profile"
    )
    BINARY_ROOTS=(
      "/Applications/Claude.app"
      "${th_prefix}/Applications"
      "${th_prefix}/.local"
      "${th_prefix}/.config"
      "${th_prefix}/.cache"
      "${th_prefix}/Library/Application Support/Claude"
      "/usr/local/bin"
      "/usr/local/Cellar"
      "/opt/homebrew/bin"
      "/opt/homebrew/Cellar"
    )
    BROWSER_DIRS=(
      "${th_prefix}/Library/Application Support/Google/Chrome"
      "${th_prefix}/Library/Application Support/BraveSoftware/Brave-Browser"
      "${th_prefix}/Library/Application Support/Vivaldi"
      "${th_prefix}/Library/Application Support/Microsoft Edge"
    )
  else
    target_home="$(clean_path "${HOME_OVERRIDE:-${HOME}}")"
    th_prefix="${target_home%/}"
    dpkg_status="/var/lib/dpkg/status"
    proc_root="/proc"
    BREW_DIRS=("/home/linuxbrew/.linuxbrew/Caskroom")
    PERSISTENCE_DIRS=(
      "/etc/apt/sources.list.d"
      "/etc/apt/trusted.gpg.d"
      "/usr/share/keyrings"
      "/etc/systemd/system"
      "/etc/systemd/system-generators"
      "/etc/cron.d"
      "/etc/cron.daily"
      "/etc/cron.hourly"
      "/etc/cron.weekly"
      "/etc/xdg/autostart"
      "/etc/udev/rules.d"
      "/etc/NetworkManager/dispatcher.d"
      "${th_prefix}/.config/systemd/user"
      "${th_prefix}/.config/autostart"
      "${th_prefix}/.local/share/applications"
    )
    SHELL_FILES=(
      "/etc/ld.so.preload"
      "/etc/apt/sources.list"
      "${th_prefix}/.zshrc"
      "${th_prefix}/.bashrc"
      "${th_prefix}/.profile"
      "${th_prefix}/.bash_profile"
      "${th_prefix}/.zshenv"
    )
    BINARY_ROOTS=(
      "${th_prefix}/.local"
      "${th_prefix}/.config"
      "${th_prefix}/.cache"
      "${th_prefix}/Applications"
      "${th_prefix}/bin"
      "/usr/local"
      "/opt"
      "/tmp"
      "/var/tmp"
    )
    BROWSER_DIRS=(
      "${th_prefix}/.config/google-chrome"
      "${th_prefix}/.config/google-chrome-unstable"
      "${th_prefix}/.config/chromium"
      "${th_prefix}/.config/BraveSoftware/Brave-Browser"
      "${th_prefix}/.config/vivaldi"
      "${th_prefix}/.config/microsoft-edge"
    )
  fi

  scan_dpkg_status "${dpkg_status}"
  scan_brew_caskrooms "${BREW_DIRS[@]}"
  scan_processes "${proc_root}" "${bin_sig_ere}"
  scan_persistence_and_shell
  scan_browser_extensions
  scan_residuals "${target_home}" "${home_only}"
  scan_binaries "${bin_sig_ere}"

  if deduplicate_and_render "${platform}"; then
    exit 0
  else
    exit 1
  fi
}

main "$@"
