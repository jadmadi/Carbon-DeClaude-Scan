# AGENTS.md - Carbon-DeClaude-Scan

Always read and follow `~/.agents/AGENTS.md` before working in this repository.

## Project invariants

- Pure Go standard library (`CGO_ENABLED=0`) in `cmd/` and `internal/`: zero
  third-party Go module dependencies.
- Defensive Bash parity in `bash/carbon-declaude-scan.sh`: `set -Eeuo pipefail`,
  `shellcheck`-clean, POSIX `awk`/`od`/`find`/`grep` compatible across Linux
  and macOS.
- Cross-edition parity: any new signature, residual path, or CLI flag added to
  the Go scanner must be added to `bash/carbon-declaude-scan.sh` and verified
  by `./scripts/test` in the same commit.
- Offline safety: `--offline` and `--json` must emit zero network packets.
- License: `MIT + NO CLAUDE License (MITNC-1.0)`. Keep `LICENSE` and
  `.aiexclude` intact.
- Keep `GEMINI.md` and `CLAUDE.md` symlinks pointing to `AGENTS.md`.

## Verification commands

Run all three gates and confirm exit code `0` before committing:

```bash
./scripts/lint
./scripts/test
./scripts/repro-build.sh
```
