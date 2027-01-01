#!/usr/bin/env bash
# Carbon-DeClaude-Scan (Bash Edition)
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Offline, name-independent forensic scanner for Anthropic/Claude binaries,
# Umber Finch Wasm modules, disguised packages, persistence hooks, and leftovers.

set -Eeuo pipefail

readonly APP_VERSION="0.1.0"
readonly APP_CONTRIBUTORS="Jad Madi (@jadmadi)"

JSON_OUT=0
INCLUDE_SDK_REFS=0
HOME_OVERRIDE=""
FIXTURE_ROOT=""

TMP_WORK=""

# shellcheck disable=SC2317,SC2329
cleanup() {
  if [[ -n "${TMP_WORK}" && -d "${TMP_WORK}" ]]; then
    rm -rf "${TMP_WORK}"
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

print_version() {
  printf 'carbon-declaude-scan.sh v%s (Bash offline forensic edition; zero network egress)\n' "${APP_VERSION}"
  printf 'Why it matters: Catches renamed Anthropic/Claude binaries, Umber Finch Wasm modules, disguised dpkg/Homebrew packages, persistence hooks, and bundled third-party runtimes without relying on filenames.\n'
  printf 'Contributors: %s\n' "${APP_CONTRIBUTORS}"
  printf 'License: MIT + NO CLAUDE License (MITNC-1.0)\n'
}

print_usage() {
  cat >&2 <<'EOF'
Usage: carbon-declaude-scan.sh [flags]

Flags:
  --json               Emit machine-readable JSON report to stdout
  --include-sdk-refs   Also report third-party tools referencing api.anthropic.com/v1
  --home <dir>         Override target user home directory
  --fixture-root <dir> Scan an isolated mounted rootfs or test fixture directory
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
  while [[ $# -gt 0 ]]; do
    case "$1" in
      scan)
        shift
        ;;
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
      --home)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          printf 'error: --home requires a directory argument\n' >&2
          exit 2
        fi
        HOME_OVERRIDE="$2"
        shift 2
        ;;
      --home=*)
        HOME_OVERRIDE="${1#--home=}"
        shift
        ;;
      --fixture-root)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          printf 'error: --fixture-root requires a directory argument\n' >&2
          exit 2
        fi
        FIXTURE_ROOT="$2"
        shift 2
        ;;
      --fixture-root=*)
        FIXTURE_ROOT="${1#--fixture-root=}"
        shift
        ;;
      --version|version)
        print_version
        exit 0
        ;;
      -h|--help|help)
        print_usage
        exit 0
        ;;
      *)
        printf 'error: unknown argument: %s\n' "$1" >&2
        print_usage
        exit 2
        ;;
    esac
  done
}

# Record one tab-delimited finding row into ${FINDINGS_TSV}:
# severity \t category \t path \t reason \t comma_markers
record_finding() {
  local sev="$1"
  local cat="$2"
  local path="$3"
  local reason="$4"
  local markers="$5"
  # Sanitize any embedded tabs or newlines so TSV stays strictly 5 columns.
  path="${path//$'\t'/ }"
  path="${path//$'\n'/ }"
  reason="${reason//$'\t'/ }"
  markers="${markers//$'\t'/,}"
  printf '%s\t%s\t%s\t%s\t%s\n' "${sev}" "${cat}" "${path}" "${reason}" "${markers}" >> "${FINDINGS_TSV}"
}

is_scanner_name() {
  local base
  base="$(basename "$1" | tr '[:upper:]' '[:lower:]')"
  [[ "${base}" == *"declaude-scan"* ]]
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

has_exec_or_container_header() {
  local file_path="$1"
  local lower_base ext hex
  lower_base="$(basename "${file_path}" | tr '[:upper:]' '[:lower:]')"
  ext=""
  if [[ "${lower_base}" == *.* ]]; then
    ext=".${lower_base##*.}"
  fi
  case "${ext}" in
    .bin|.asar|.wasm|.node|.so|.dylib|.dll|.appimage)
      return 0
      ;;
  esac

  hex="$(od -An -tx1 -N4 "${file_path}" 2>/dev/null | tr -d ' \n' || true)"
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

scan_dpkg_status() {
  local status_file="$1"
  if [[ -z "${status_file}" || ! -f "${status_file}" ]]; then
    return 0
  fi
  local awk_out
  awk_out="$(awk -v sfile="${status_file}" '
    BEGIN { RS=""; FS="\n"; count=0 }
    {
      if (gsub(/[[:space:]]/, "&") == length($0)) next
      count++
      pkg=""; st=""; maint=""; home=""
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^Package: /)    { pkg = substr($i, 10) }
        else if ($i ~ /^Status: /)     { st = substr($i, 9) }
        else if ($i ~ /^Maintainer: /) { maint = substr($i, 13) }
        else if ($i ~ /^Homepage: /)   { home = substr($i, 11) }
      }
      if (st !~ /installed/ && st !~ /config-files/) next
      meta = tolower(pkg " " maint " " home)
      if (meta ~ /anthropic/ || meta ~ /claude\.ai/ || meta ~ /claude-desktop/) {
        markers = pkg
        if (maint != "") markers = markers "," maint
        if (home != "")  markers = markers "," home
        printf "HIT\t%s:%s\tdpkg package carries Anthropic metadata (%s)\t%s\n", sfile, pkg, st, markers
      }
    }
    END { printf "COUNT\t%d\n", count }
  ' "${status_file}")"

  local tag col2 col3 col4
  while IFS=$'\t' read -r tag col2 col3 col4; do
    if [[ "${tag}" == "COUNT" ]]; then
      PACKAGES_INSPECTED=$((PACKAGES_INSPECTED + col2))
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
      [[ -e "${entry}" ]] || continue
      PACKAGES_INSPECTED=$((PACKAGES_INSPECTED + 1))
      base="$(basename "${entry}")"
      lower="$(printf '%s' "${base}" | tr '[:upper:]' '[:lower:]')"
      if [[ "${lower}" == "claude" || "${lower}" == "claude-code" || "${lower}" == *"anthropic"* ]]; then
        record_finding "high" "package-manager" "${entry}" "Homebrew Cask installation for Claude/Anthropic" "${base}"
      fi
    done
  done
}

scan_processes() {
  local proc_root="$1"
  local self_pid="$$"
  local cur_subshell="${BASHPID:-$$}"

  if [[ -n "${proc_root}" && -d "${proc_root}" ]]; then
    local pid_dir pid exe_path lower
    for pid_dir in "${proc_root}"/[0-9]*; do
      [[ -d "${pid_dir}" ]] || continue
      pid="$(basename "${pid_dir}")"
      if [[ "${pid}" == "${self_pid}" || "${pid}" == "${cur_subshell}" ]]; then
        continue
      fi
      PROCS_INSPECTED=$((PROCS_INSPECTED + 1))
      exe_path="$(readlink "${pid_dir}/exe" 2>/dev/null || true)"
      [[ -n "${exe_path}" ]] || continue
      if is_scanner_name "${exe_path}"; then
        continue
      fi
      lower="$(printf '%s' "${exe_path}" | tr '[:upper:]' '[:lower:]')"
      if [[ "${lower}" == *"claude"* || "${lower}" == *"anthropic"* || "${lower}" == *"umber-finch"* ]]; then
        record_finding "high" "running-process" "${exe_path}" "active process executable matches Anthropic/Claude indicator" "pid:${pid}"
      fi
    done
  elif [[ -z "${FIXTURE_ROOT}" ]] && command -v ps >/dev/null 2>&1; then
    local ps_pid ps_comm lower
    while read -r ps_pid ps_comm; do
      [[ -n "${ps_pid}" && "${ps_pid}" =~ ^[0-9]+$ ]] || continue
      if [[ "${ps_pid}" == "${self_pid}" || "${ps_pid}" == "${cur_subshell}" ]]; then
        continue
      fi
      PROCS_INSPECTED=$((PROCS_INSPECTED + 1))
      if is_scanner_name "${ps_comm}"; then
        continue
      fi
      lower="$(printf '%s' "${ps_comm}" | tr '[:upper:]' '[:lower:]')"
      if [[ "${lower}" == *"claude"* || "${lower}" == *"anthropic"* || "${lower}" == *"umber-finch"* ]]; then
        record_finding "high" "running-process" "${ps_comm}" "active process command matches Anthropic/Claude indicator" "pid:${ps_pid}"
      fi
    done < <(ps -ax -o pid=,comm= 2>/dev/null || true)
  fi
}

check_text_persistence_file() {
  local fpath="$1"
  local category="$2"
  [[ -f "${fpath}" ]] || return 0

  local fsize
  fsize="$(wc -c < "${fpath}" 2>/dev/null || printf '0')"
  if [[ "${fsize}" -gt 2097152 ]]; then
    return 0
  fi
  FILES_INSPECTED=$((FILES_INSPECTED + 1))

  local hits
  hits="$(LC_ALL=C grep -i -o -E 'umber-finch|device_check_token|claude-desktop|claude-cli|com\.anthropic\.|downloads\.claude\.ai|/\.claude/|/\.local/bin/claude|packages\.claude\.ai|anthropic\.com' "${fpath}" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sort -u | paste -sd ',' - || true)"
  if [[ -n "${hits}" ]]; then
    local sev="medium"
    if [[ "${category}" == "persistence" ]]; then
      sev="high"
    fi
    record_finding "${sev}" "${category}" "${fpath}" "startup, preload, repo, or launcher file references Anthropic/Claude" "${hits}"
  fi
}

scan_persistence_and_shell() {
  local sf dir entry base lower
  for sf in "${SHELL_FILES[@]}"; do
    check_text_persistence_file "${sf}" "shell-or-preload"
  done

  for dir in "${PERSISTENCE_DIRS[@]}"; do
    [[ -d "${dir}" ]] || continue
    for entry in "${dir}"/*; do
      [[ -e "${entry}" || -L "${entry}" ]] || continue
      base="$(basename "${entry}")"
      if is_scanner_name "${base}"; then
        continue
      fi
      lower="$(printf '%s' "${base}" | tr '[:upper:]' '[:lower:]')"
      if [[ "${lower}" == *"claude"* || "${lower}" == *"anthropic"* || "${lower}" == *"umber"* ]]; then
        record_finding "high" "persistence" "${entry}" "persistence or launcher filename matches Claude/Anthropic" "${base}"
      fi
      check_text_persistence_file "${entry}" "persistence"
    done
  done
}

scan_browser_extensions() {
  local bdir manifest hits
  for bdir in "${BROWSER_DIRS[@]}"; do
    [[ -d "${bdir}" ]] || continue
    while IFS= read -r -d '' manifest; do
      if LC_ALL=C grep -q -i -E '"anthropic"|claude\.ai' "${manifest}" 2>/dev/null; then
        hits="$(LC_ALL=C grep -i -o -E 'claude\.ai|anthropic\.com' "${manifest}" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sort -u | paste -sd ',' - || true)"
        [[ -n "${hits}" ]] || hits="anthropic"
        record_finding "medium" "browser-extension" "${manifest}" "browser extension manifest references Claude or Anthropic" "${hits}"
      fi
    done < <(find "${bdir}" -mindepth 5 -maxdepth 5 -path '*/Extensions/*/*/manifest.json' -type f -print0 2>/dev/null || true)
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

  local row sev p reason
  for row in "${items[@]}"; do
    IFS='|' read -r sev p reason <<< "${row}"
    if [[ -e "${p}" || -L "${p}" ]]; then
      record_finding "${sev}" "residual-path" "${p}" "${reason}" "$(basename "${p}")"
    fi
  done

  if [[ -d "${target_home}/Downloads" ]]; then
    local inst lower
    while IFS= read -r -d '' inst; do
      lower="$(basename "${inst}" | tr '[:upper:]' '[:lower:]')"
      case "${lower}" in
        *.deb|*.deb.*|*.rpm|*.dmg|*.pkg|*.exe|*.msi|*.appimage)
          record_finding "low" "cached-installer" "${inst}" "cached Claude installer package in Downloads" "$(basename "${inst}")"
          ;;
      esac
    done < <(find "${target_home}/Downloads" -maxdepth 2 -iname '*claude*' -type f -print0 2>/dev/null || true)
  fi
}

scan_binaries() {
  local pattern="umber-finch|device_check_token|tengu_heap_dump|statsig\\.anthropic\\.com|a-api\\.anthropic\\.com|downloads\\.claude\\.ai|claude\\.ai/install\\.sh|x-scheme-handler/claude-cli"
  if [[ "${INCLUDE_SDK_REFS}" -eq 1 ]]; then
    pattern="${pattern}|api\\.anthropic\\.com/v1"
  fi

  local perm_flag="-perm /111"
  if ! find /dev/null -perm /111 >/dev/null 2>&1; then
    perm_flag="-perm +111"
  fi

  local grep_null_flag=""
  if printf 'x' | LC_ALL=C grep --null -l 'x' >/dev/null 2>&1; then
    grep_null_flag="--null"
  fi

  local xargs_parallel=()
  if printf 'x\0' | xargs -0 -P 4 true >/dev/null 2>&1; then
    xargs_parallel=(-P 4)
  fi

  local root fpath base root_count cand_file cand_count hits sev
  cand_file="${TMP_WORK}/candidates.nul"

  for root in "${BINARY_ROOTS[@]}"; do
    [[ -e "${root}" ]] || continue

    # 1. Fast C-level file count + exact Umber Finch filename match (zero per-file subshells).
    root_count="$( (find "${root}" \
      \( -name .git -o -name node_modules -o -name .sila -o -name .antigravity -o -name antigravity \
         -o -name carbon-declaude-scan -o -name Carbon-declaude-scan -o -name Carbon-DeClaude-Scan \
         -o -name Cache -o -name 'Code Cache' -o -name GPUCache -o -name ShaderCache \
         -o -name cargo -o -name rustup -o -name go-build \) -prune \
      -o -type f -print 2>/dev/null || true) | wc -l | tr -d ' \n' )"
    [[ -n "${root_count}" ]] || root_count=0
    FILES_INSPECTED=$((FILES_INSPECTED + root_count))

    while IFS= read -r -d '' fpath; do
      base="${fpath##*/}"
      record_finding "high" "umber-finch-artifact" "${fpath}" "Umber Finch payload or execution receipt file found" "${base}"
    done < <(find "${root}" \
      \( -name .git -o -name node_modules -o -name .sila -o -name .antigravity -o -name antigravity \
         -o -name carbon-declaude-scan -o -name Carbon-declaude-scan -o -name Carbon-DeClaude-Scan \
         -o -name Cache -o -name 'Code Cache' -o -name GPUCache -o -name ShaderCache \
         -o -name cargo -o -name rustup -o -name go-build \) -prune \
      -o -type f \( -iname 'umber-finch.bin' -o -iname 'umber-finch.json' -o -iname 'umber-finch-3.json' \) \
      -print0 2>/dev/null || true)

    # 2. Collect candidate executables/containers (excluding known source, text, media, and DB extensions).
    # shellcheck disable=SC2086
    find "${root}" \
      \( -name .git -o -name node_modules -o -name .sila -o -name .antigravity -o -name antigravity \
         -o -name carbon-declaude-scan -o -name Carbon-declaude-scan -o -name Carbon-DeClaude-Scan \
         -o -name Cache -o -name 'Code Cache' -o -name GPUCache -o -name ShaderCache \
         -o -name cargo -o -name rustup -o -name go-build \) -prune \
      -o -type f -size +127c -size -600M \
      ! -iname '*.txt' ! -iname '*.md' ! -iname '*.json' ! -iname '*.jsonl' ! -iname '*.log' \
      ! -iname '*.png' ! -iname '*.jpg' ! -iname '*.jpeg' ! -iname '*.webp' ! -iname '*.svg' \
      ! -iname '*.pdf' ! -iname '*.css' ! -iname '*.html' ! -iname '*.map' ! -iname '*.ts' \
      ! -iname '*.go' ! -iname '*.rs' ! -iname '*.py' ! -iname '*.sql' ! -iname '*.sqlite' \
      ! -iname '*.db' ! -iname '*.idx' ! -iname '*.pack' \
      \( ${perm_flag} -o -iname '*.bin' -o -iname '*.wasm' -o -iname '*.asar' -o -iname '*.node' \
         -o -iname '*.so' -o -iname '*.dylib' -o -iname '*.dll' -o -iname '*.exe' -o -iname '*.appimage' \
         -o \( ! -name '*.*' -size +4095c \) \) \
      -print0 2>/dev/null > "${cand_file}" || true

    cand_count="$(tr -cd '\0' < "${cand_file}" | wc -c | tr -d ' ')"
    [[ "${cand_count}" -gt 0 ]] || continue
    BINARIES_SCANNED=$((BINARIES_SCANNED + cand_count))

    # 3. Batch-scan candidate binaries in parallel via xargs + grep -a -l, then verify magic headers on matches.
    if [[ -n "${grep_null_flag}" ]]; then
      while IFS= read -r -d '' fpath; do
        [[ -n "${fpath}" ]] || continue
        if is_scanner_name "${fpath}" || ! has_exec_or_container_header "${fpath}"; then
          continue
        fi
        hits="$(LC_ALL=C grep -a -o -E "${pattern}" "${fpath}" 2>/dev/null | sort -u | paste -sd ',' - || true)"
        [[ -n "${hits}" ]] || continue
        sev="low"
        if [[ "${hits}" == *"umber-finch"* || "${hits}" == *"device_check_token"* || "${hits}" == *"tengu_heap_dump"* || "${hits}" == *"statsig.anthropic.com"* || "${hits}" == *"a-api.anthropic.com"* ]]; then
          sev="high"
        elif [[ "${hits}" == *"downloads.claude.ai"* || "${hits}" == *"claude.ai/install.sh"* || "${hits}" == *"x-scheme-handler/claude-cli"* ]]; then
          sev="medium"
        fi
        record_finding "${sev}" "binary-signature" "${fpath}" "executable or container embeds Anthropic or Umber Finch binary signature" "${hits}"
      done < <(LC_ALL=C xargs -0 "${xargs_parallel[@]}" grep -a -l --null -E "${pattern}" < "${cand_file}" 2>/dev/null || true)
    else
      while IFS= read -r fpath; do
        [[ -n "${fpath}" ]] || continue
        if is_scanner_name "${fpath}" || ! has_exec_or_container_header "${fpath}"; then
          continue
        fi
        hits="$(LC_ALL=C grep -a -o -E "${pattern}" "${fpath}" 2>/dev/null | sort -u | paste -sd ',' - || true)"
        [[ -n "${hits}" ]] || continue
        sev="low"
        if [[ "${hits}" == *"umber-finch"* || "${hits}" == *"device_check_token"* || "${hits}" == *"tengu_heap_dump"* || "${hits}" == *"statsig.anthropic.com"* || "${hits}" == *"a-api.anthropic.com"* ]]; then
          sev="high"
        elif [[ "${hits}" == *"downloads.claude.ai"* || "${hits}" == *"claude.ai/install.sh"* || "${hits}" == *"x-scheme-handler/claude-cli"* ]]; then
          sev="medium"
        fi
        record_finding "${sev}" "binary-signature" "${fpath}" "executable or container embeds Anthropic or Umber Finch binary signature" "${hits}"
      done < <(LC_ALL=C xargs -0 "${xargs_parallel[@]}" grep -a -l -E "${pattern}" < "${cand_file}" 2>/dev/null || true)
    fi
  done
}

deduplicate_and_render() {
  local platform="$1"
  local dedup_file="${TMP_WORK}/dedup.tsv"

  awk -F'\t' '
    function rank(s) {
      if (s == "high") return 0
      if (s == "medium") return 1
      return 2
    }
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
        markers[key] = markers[key] "," $5
      }
    }
    END {
      for (k in seen) {
        n = split(markers[k], arr, ",")
        delete uniq
        out_m = ""
        for (i = 1; i <= n; i++) {
          if (arr[i] != "" && !(arr[i] in uniq)) {
            uniq[arr[i]] = 1
          }
        }
        # Simple insertion sort on marker strings for deterministic output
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
          out_m = (i == 1) ? mlist[i] : out_m "," mlist[i]
        }
        delete mlist
        printf "%d\t%s\t%s\t%s\t%s\t%s\n", rank(sev[k]), sev[k], cat[k], path[k], reason[k], out_m
      }
    }
  ' "${FINDINGS_TSV}" | LC_ALL=C sort -t$'\t' -k1,1n -k3,3 -k4,4 > "${dedup_file}"

  local finding_count
  finding_count="$(wc -l < "${dedup_file}" | tr -d ' ')"

  if [[ "${JSON_OUT}" -eq 1 ]]; then
    awk -F'\t' \
      -v plat="${platform}" \
      -v finsp="${FILES_INSPECTED}" \
      -v bscan="${BINARIES_SCANNED}" \
      -v pinsp="${PACKAGES_INSPECTED}" \
      -v prcinsp="${PROCS_INSPECTED}" '
      function jesc(s,    out) {
        out = s
        gsub(/\\/, "\\\\", out)
        gsub(/"/, "\\\"", out)
        gsub(/\r/, "\\r", out)
        return out
      }
      BEGIN {
        printf "{\n"
        printf "  \"platform\": \"%s\",\n", jesc(plat)
        printf "  \"files_inspected\": %d,\n", finsp
        printf "  \"binaries_scanned\": %d,\n", bscan
        printf "  \"packages_inspected\": %d,\n", pinsp
        printf "  \"procs_inspected\": %d,\n", prcinsp
        printf "  \"findings\": ["
        row = 0
      }
      NF >= 6 {
        if (row > 0) printf ","
        printf "\n    {\n"
        printf "      \"severity\": \"%s\",\n", jesc($2)
        printf "      \"category\": \"%s\",\n", jesc($3)
        printf "      \"path\": \"%s\",\n", jesc($4)
        printf "      \"reason\": \"%s\",\n", jesc($5)
        printf "      \"markers\": ["
        n = split($6, marr, ",")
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
    printf 'Carbon-DeClaude-Scan (Bash) v%s (%s)\n' "${APP_VERSION}" "${platform}"
    printf 'Scanned %d files (%d binaries, %d packages, %d running PIDs)\n' \
      "${FILES_INSPECTED}" "${BINARIES_SCANNED}" "${PACKAGES_INSPECTED}" "${PROCS_INSPECTED}"
    if [[ "${finding_count}" -eq 0 ]]; then
      printf 'VERDICT: CLEAN (0 Anthropic/Claude binaries, implants, or residuals detected)\n'
    else
      printf 'VERDICT: FOUND %d artifact(s)\n' "${finding_count}"
      local sev cat p reason markers sev_up markers_pretty
      while IFS=$'\t' read -r _ sev cat p reason markers; do
        sev_up="$(printf '%s' "${sev}" | tr '[:lower:]' '[:upper:]')"
        markers_pretty="${markers//,/, }"
        printf '  [%s] (%s) %s\n      reason: %s | markers: %s\n' \
          "${sev_up}" "${cat}" "${p}" "${reason}" "${markers_pretty}"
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

  TMP_WORK="$(mktemp -d)"
  FINDINGS_TSV="${TMP_WORK}/findings.tsv"
  : > "${FINDINGS_TSV}"

  FILES_INSPECTED=0
  BINARIES_SCANNED=0
  PACKAGES_INSPECTED=0
  PROCS_INSPECTED=0

  local platform target_home dpkg_status proc_root home_only
  platform="$(detect_platform)"
  home_only=0

  if [[ -n "${FIXTURE_ROOT}" ]]; then
    home_only=1
    target_home="${HOME_OVERRIDE:-${FIXTURE_ROOT}/home}"
    dpkg_status="${FIXTURE_ROOT}/var/lib/dpkg/status"
    proc_root="${FIXTURE_ROOT}/proc"
    BREW_DIRS=("${FIXTURE_ROOT}/opt/homebrew/Caskroom")
    PERSISTENCE_DIRS=(
      "${FIXTURE_ROOT}/etc/apt/sources.list.d"
      "${FIXTURE_ROOT}/etc/apt/trusted.gpg.d"
      "${FIXTURE_ROOT}/usr/share/keyrings"
      "${FIXTURE_ROOT}/etc/systemd/system"
      "${FIXTURE_ROOT}/etc/xdg/autostart"
      "${target_home}/.config/systemd/user"
      "${target_home}/.config/autostart"
      "${target_home}/.local/share/applications"
      "${target_home}/Library/LaunchAgents"
    )
    SHELL_FILES=(
      "${FIXTURE_ROOT}/etc/ld.so.preload"
      "${target_home}/.zshrc"
      "${target_home}/.bashrc"
      "${target_home}/.profile"
    )
    BINARY_ROOTS=(
      "${target_home}/.local"
      "${target_home}/.config"
      "${target_home}/.cache"
      "${target_home}/Applications"
      "${FIXTURE_ROOT}/usr/local"
      "${FIXTURE_ROOT}/opt"
    )
    BROWSER_DIRS=(
      "${target_home}/.config/google-chrome"
      "${target_home}/.config/BraveSoftware/Brave-Browser"
    )
  elif [[ "${platform}" == darwin/* ]]; then
    target_home="${HOME_OVERRIDE:-${HOME}}"
    dpkg_status=""
    proc_root=""
    BREW_DIRS=("/opt/homebrew/Caskroom" "/usr/local/Caskroom")
    PERSISTENCE_DIRS=(
      "/Library/LaunchAgents"
      "/Library/LaunchDaemons"
      "${target_home}/Library/LaunchAgents"
    )
    SHELL_FILES=(
      "${target_home}/.zshrc"
      "${target_home}/.bashrc"
      "${target_home}/.zprofile"
      "${target_home}/.bash_profile"
      "${target_home}/.profile"
    )
    BINARY_ROOTS=(
      "/Applications/Claude.app"
      "${target_home}/Applications"
      "${target_home}/.local"
      "${target_home}/.config"
      "${target_home}/.cache"
      "${target_home}/Library/Application Support/Claude"
      "/usr/local/bin"
      "/opt/homebrew/bin"
    )
    BROWSER_DIRS=(
      "${target_home}/Library/Application Support/Google/Chrome"
      "${target_home}/Library/Application Support/BraveSoftware/Brave-Browser"
      "${target_home}/Library/Application Support/Vivaldi"
      "${target_home}/Library/Application Support/Microsoft Edge"
    )
  else
    target_home="${HOME_OVERRIDE:-${HOME}}"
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
      "${target_home}/.config/systemd/user"
      "${target_home}/.config/autostart"
      "${target_home}/.local/share/applications"
    )
    SHELL_FILES=(
      "/etc/ld.so.preload"
      "/etc/apt/sources.list"
      "${target_home}/.zshrc"
      "${target_home}/.bashrc"
      "${target_home}/.profile"
      "${target_home}/.bash_profile"
      "${target_home}/.zshenv"
    )
    BINARY_ROOTS=(
      "${target_home}/.local"
      "${target_home}/.config"
      "${target_home}/.cache"
      "${target_home}/Applications"
      "${target_home}/bin"
      "/usr/local"
      "/opt"
      "/tmp"
      "/var/tmp"
    )
    BROWSER_DIRS=(
      "${target_home}/.config/google-chrome"
      "${target_home}/.config/google-chrome-unstable"
      "${target_home}/.config/chromium"
      "${target_home}/.config/BraveSoftware/Brave-Browser"
      "${target_home}/.config/vivaldi"
      "${target_home}/.config/microsoft-edge"
    )
  fi

  scan_dpkg_status "${dpkg_status}"
  scan_brew_caskrooms "${BREW_DIRS[@]}"
  scan_processes "${proc_root}"
  scan_persistence_and_shell
  scan_browser_extensions
  scan_residuals "${target_home}" "${home_only}"
  scan_binaries

  if deduplicate_and_render "${platform}"; then
    exit 0
  else
    exit 1
  fi
}

main "$@"
