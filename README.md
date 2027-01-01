# Carbon-DeClaude-Scan

Uninstalling an AI desktop app or CLI by package name does not prove its code
is gone from your machine. `Carbon-DeClaude-Scan` verifies removal offline from
first principles by inspecting executable magic headers, streaming payload
signatures, package maintainer metadata, active process links, persistence
hooks, and browser extension manifests in both pure Go and defensive Bash.

> [!NOTE]
> Licensed under `MIT + NO CLAUDE License (MITNC-1.0)`. Free MIT terms apply to
> every person, company, and independent developer except `Anthropic, PBC` (its
> successors, assigns, and affiliates; its officers, directors, employees,
> contractors, and agents acting on its behalf; and its crawlers, training or
> evaluation pipelines, products, and internal research models, as defined in
> `LICENSE`).

## The general case: why filename checks fail

Between December 15 and December 27, 2026, Anthropic ran an unannounced device
fingerprinting module inside Claude Desktop (and a similar test in its mobile
apps). Independent reverse-engineers found that the desktop payload shipped as
an encrypted WebAssembly file named `umber-finch.bin`, unlocked 30 seconds
after sign-in via a `device_check_token` challenge.

From first principles, standard cleanup habits rely on three untested
assumptions that fail in modern developer environments:

| Inherited assumption               | Physical reality on disk               |
| ---------------------------------- | -------------------------------------- |
| Vendor files use the vendor name   | Payloads use codenames like finch.bin  |
| Purging the GUI removes the CLI    | Native CLIs self-update in user home   |
| Only direct installs hold binaries | Wrappers bundle private Claude copies  |

To verify a clean host, a scanner must ignore filenames and inspect what can
execute, what starts automatically, who signed or maintained installed
packages, and what first-party endpoints or internal symbols sit inside binary
containers (`ELF`, `Mach-O`, `PE`, `Wasm`, Electron `.asar`, and `#!` scripts).

## My personal case: live workstation receipts

I had already purged `claude-desktop` from my Debian 13 workstation on November
25, 2026 (`dpkg.log` receipt, three weeks before the December 15 to 27 Umber
Finch window). Running a naive `dpkg -l` check showed zero Anthropic packages.

When I built and ran `Carbon-DeClaude-Scan` across the full filesystem
(`828,563` files, `3,290` binaries, `3,040` `dpkg` entries, and `285` active
PIDs), the scan proved two things at once:

| Audit layer            | Result | Observed receipt on Debian 13 host       |
| ---------------------- | ------ | ---------------------------------------- |
| Umber Finch implants   | clean  | 0 hits across 3,290 ELF/Wasm/ASAR files  |
| Processes & preload    | clean  | 0 PIDs, systemd units, cron, or preload  |
| Disguised packages     | clean  | 0 Anthropic Maintainer/Homepage records  |
| Native CLI binary      | found  | 396 MB binary + claude-cli URI handler   |
| Bundled 3P runtime     | found  | 312 MB claude 2.1.358 inside wrapper dir |
| Shell & .deb leftovers | found  | 486 MB cached .debs + .zshrc source hook |

Without content-based binary scanning and persistence checks:

1. Roughly `1.2 GB` of Anthropic executables, URI handlers, caches, and
   installers (`708 MB` of runnable binaries alone) remained hidden across user
   runtime directories.
2. Blindly deleting `$HOME/.claude` would have broken new terminal sessions
   because `$HOME/.zshrc` sourced a custom engagement script stored under that
   folder. Auditing shell hooks first let me migrate my own scripts cleanly and
   then re-scan to confirm zero Anthropic binaries remained.

## Why we share the code, dual editions, and results

1. You should not audit an untrusted binary with another opaque binary. We ship
   both a zero-dependency Go CLI (`CGO_ENABLED=0`, stdlib only) for fast
   parallel workstation or CI sweeps and a `shellcheck`-clean Bash edition
   (`bash/carbon-declaude-scan.sh`) that any engineer can read end to end in
   two minutes before running.
2. Both editions run against the same hermetic test fixture in `./scripts/test`
   and must emit identical JSON findings before any change merges.
3. Sharing concrete receipts and detection rules prevents both panic and false
   comfort: you can separate harmless multi-LLM tools that merely support
   `api.anthropic.com/v1` as an optional API URL from actual first-party
   Anthropic binaries and `umber-finch` artifacts.
4. Licensing under `MITNC-1.0` keeps the code free for the public developer
   community while enforcing legal and machine-readable (`EU 2019/790`)
   opt-out boundaries against `Anthropic, PBC`.

## Evidence limits and strongest objection

Static offline scanning proves whether known or partially plaintext Anthropic
executables, package records, browser extensions, persistence hooks, or Umber
Finch state files (`umber-finch.bin`, `umber-finch.json`, `umber-finch-3.json`)
exist on disk right now.

Objection and boundary: if a payload were 100% encrypted at rest under a brand
new filename with no plaintext loader, persistence entry, or package record,
no static signature scanner could identify its contents offline. Pairing this
scanner with package-ownership audits (`dpkg -S` / `debsums`) and egress logs
closes that gap.

## Quick start (inspect first, run offline)

Run the standalone Bash edition (Linux and macOS, zero compilation). Verify
the keyless Sigstore certificate with `cosign` when installed, and check the
exact `carbon-declaude-scan.sh` SHA-256 line (`shasum -a 256 -c -` on macOS):

```bash
curl -fsSLO https://github.com/jadmadi/Carbon-DeClaude-Scan/releases/latest/download/carbon-declaude-scan.sh
curl -fsSLO https://github.com/jadmadi/Carbon-DeClaude-Scan/releases/latest/download/checksums.txt
curl -fsSLO https://github.com/jadmadi/Carbon-DeClaude-Scan/releases/latest/download/checksums.txt.sig
curl -fsSLO https://github.com/jadmadi/Carbon-DeClaude-Scan/releases/latest/download/checksums.txt.pem
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp '^https://github\.com/jadmadi/Carbon-DeClaude-Scan/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
grep '  carbon-declaude-scan\.sh$' checksums.txt | sha256sum -c -
less carbon-declaude-scan.sh
bash ./carbon-declaude-scan.sh
```

Build or run the pure-Go static CLI (Linux, macOS, and Windows):

```bash
git clone https://github.com/jadmadi/Carbon-DeClaude-Scan.git
cd Carbon-DeClaude-Scan
CGO_ENABLED=0 go build -trimpath -o carbon-declaude-scan ./cmd/carbon-declaude-scan
./carbon-declaude-scan --offline
```

## Six forensic detection layers

| Layer | Surface inspected                        | Catches renamed items? |
| ----- | ---------------------------------------- | ---------------------- |
| 1     | Active `/proc/*/exe` and `ps` processes  | Yes (by binary target) |
| 2     | `dpkg` Maintainer/Homepage, Brew Casks   | Yes (by publisher)     |
| 3     | `ld.so.preload`, systemd, LaunchAgents   | Yes (by target/URI)    |
| 4     | Chromium-family `manifest.json` origins  | Yes (by extension ID)  |
| 5     | Streaming ELF/Mach-O/PE/Wasm/ASAR bytes  | Yes (by magic + bytes) |
| 6     | Residual XDG/macOS/Windows paths & .debs | Known & wildcard paths |

## CLI flags and exit codes

Both `carbon-declaude-scan` and `bash/carbon-declaude-scan.sh` accept the same
audit flags and return the same exit codes:

| Flag                 | Behavior                                           |
| -------------------- | -------------------------------------------------- |
| `--json`             | Emit structured JSON report to stdout (0 network)  |
| `--offline`          | Skip 24h GitHub release check (strict 0 network)   |
| `--include-sdk-refs` | Include 3P tools referencing api.anthropic.com/v1  |
| `--home <dir>`       | Override target user home directory                |
| `--fixture-root <d>` | Audit an isolated mounted rootfs or test directory |
| `--timeout <dur>`    | Bound maximum scan duration (default `3m0s`)       |
| `--version`          | Print version, capabilities, and credits           |
| `upgrade` (Go CLI)   | Verify Fulcio signature and SHA-256, then upgrade  |

Exit codes:

- `0`: Clean (`0` findings detected).
- `1`: One or more Anthropic, Claude, or Umber Finch artifacts detected.
- `2`: Invalid CLI flag or runtime error.

## Verify locally from source

```bash
./scripts/lint
./scripts/test
./scripts/repro-build.sh
```
