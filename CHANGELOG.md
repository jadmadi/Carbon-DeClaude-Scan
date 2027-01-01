# Changelog

## v0.1.0 - 2027-01-01

Initial public release under `MIT + NO CLAUDE License (MITNC-1.0)`.

## Why upgrade or adopt v0.1.0

- Catch renamed or hidden vendor payloads: streams `ELF`, `Mach-O` (including
  files missing `+x` permissions), Windows `PE`, `WebAssembly`, Electron
  `.asar`, `.bin`, and `#!` scripts for first-party Anthropic and Umber Finch
  markers (`umber-finch`, `device_check_token`, `tengu_heap_dump`,
  `statsig.anthropic.com`, `a-api.anthropic.com`) without triggering false
  positives on multi-LLM tools.
- Uncover bundled third-party runtimes and disguised packages: audits `dpkg`
  `Maintainer` and `Homepage` fields, Homebrew Caskrooms, browser extension
  manifests, `/proc/*/exe`, `ld.so.preload`, systemd, LaunchAgents, XDG
  autostart, URI handlers, and shell startup hooks.
- Audit with zero trust or compile fast: ships both a static `CGO_ENABLED=0` Go
  binary (`carbon-declaude-scan`) with SHA-256 verified `upgrade` support and a
  standalone `shellcheck`-verified Bash script (`bash/carbon-declaude-scan.sh`)
  locked in automated JSON parity tests.

## Contributors

- Jad Madi (`@jadmadi`)
