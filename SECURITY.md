# Security Policy

## Read-only and offline guarantees

- `Carbon-DeClaude-Scan` never modifies, moves, or deletes scanned host files.
- Non-blocking `O_NOFOLLOW` opens stop FIFO hangs and `--fixture-root` escapes.
- `bash/carbon-declaude-scan.sh` makes zero network calls under all flags.
- Go `--offline`, `--json`, and `--fixture-root` emit zero network packets.
- Setting `CARBON_DECLAUDE_OFFLINE=1` also forces strict zero network egress.
- Interactive runs check GitHub Releases once per 24 hours over HTTPS (`2s`).
- Outbound HTTP requests enforce a strict GitHub domain redirect allowlist.
- Update state uses a UID-verified `0600` XDG file (`64 KiB` maximum size).
- When no private home directory exists, the updater skips `/tmp` disk caches.
- Human terminal output scrubs ANSI, C0, C1, DEL, and Unicode BiDi runes.

## Verified self-upgrade and release provenance

- GitHub Actions signs `checksums.txt` keylessly via Sigstore Fulcio OIDC.
- `upgrade` verifies `checksums.txt.pem` and `.sig` in pure Go stdlib.
- Verification pins Fulcio roots, exact tag workflow SAN, and OIDC issuer.
- Replacement requires canonical `vMaj.Min.Patch` tags and 64-hex SHA-256.
- Staging checks parent directory owner and mode, runs `fsync`, and renames.

## Reporting vulnerabilities or false negatives

Open a GitHub security advisory on `jadmadi/Carbon-DeClaude-Scan` with your OS,
package format, and sanitized header or path details. Never attach private API
keys, session files, or raw home archives.
