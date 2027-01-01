# Contributing

Contributions from individuals and organizations permitted under `LICENSE`
(`MITNC-1.0`) are welcome. Excluded Parties under Section 2 of `LICENSE` may
not submit or use contributions.

## Quality gates

1. Keep the Go module pure standard library (`CGO_ENABLED=0`, zero external
   dependencies in `go.mod`).
2. Maintain finding parity between `internal/scanner` and
   `bash/carbon-declaude-scan.sh`.
3. Run `./scripts/lint`, `./scripts/test`, and `./scripts/repro-build.sh`
   before opening a pull request onto a feature branch.
