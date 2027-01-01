# Changelog

## v0.1.1 - 2027-01-01

Security, supply-chain, and Go/Bash parity hardening release.

## Why upgrade to v0.1.1

- Removes `*declaude-scan*` filename skips and uses inode self-exclusion.
- Masks binary signature literals so old scanner copies do not self-flag.
- Scans `Cache`, `cargo`, and `node_modules/@anthropic-ai` without blind spots.
- Resolves regular-file symlinks and deduplicates files by device and inode.
- Checks magic headers on `+x` files, dotfiles, and `.so.*` shared libraries.
- Matches UTF-16LE Windows PE wide strings and uppercase hostnames.
- Inspects `/proc/<pid>/cmdline` interpreter args and `/proc/<pid>/exe` bytes.
- Walks depth-2 systemd `*.d/` and `*.wants/` persistence subdirectories.
- Opens scanned files non-blocking with `O_NOFOLLOW` to stop FIFO hangs.
- Scrubs ANSI, C0, C1, DEL, and BiDi control runes from terminal output.
- Verifies Sigstore Fulcio OIDC chains and ECDSA signatures on `upgrade`.
- Enforces strict SemVer tags, HTTPS redirect allowlists, and `fsync` swaps.
- Locks update checks to UID-verified `0600` XDG caches capped at `64 KiB`.
- Hardens Bash `awk` and `jesc` JSON output and pins CI Actions to commit SHAs.

## v0.1.0 - 2027-01-01

Initial public release under `MIT + NO CLAUDE License (MITNC-1.0)`.

## Why adopt v0.1.0

- Streams `ELF`, `Mach-O`, `PE`, `Wasm`, `.asar`, `.bin`, and `#!` payloads.
- Catches `umber-finch`, `device_check_token`, and Anthropic telemetry markers.
- Audits `dpkg` publishers, Homebrew Casks, extensions, `/proc`, and hooks.
- Ships a static `CGO_ENABLED=0` Go CLI and a `shellcheck`-clean Bash script.

## Contributors

- Jad Madi (`@jadmadi`)
