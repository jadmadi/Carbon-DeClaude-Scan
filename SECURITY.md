# Security Policy

## Read-only and offline guarantees

- `Carbon-DeClaude-Scan` never modifies, moves, or deletes scanned host files.
- `bash/carbon-declaude-scan.sh` makes zero network calls under all flags.
- The Go CLI makes zero network calls when `--offline`, `--json`,
  `--fixture-root`, or `CARBON_DECLAUDE_OFFLINE=1` is set. Interactive human
  runs check GitHub Releases at most once every 24 hours with a 2-second
  timeout and store state in `~/.cache/carbon-declaude-scan/update_check.json`
  with mode `0600`.
- `carbon-declaude-scan upgrade` verifies the downloaded binary's SHA-256
  digest against `checksums.txt` before atomically replacing the executable and
  refuses to overwrite unverified symlinks.

## Reporting vulnerabilities or false negatives

Open a GitHub security advisory on `jadmadi/Carbon-DeClaude-Scan` with the
operating system, package format, and sanitized binary header or path details.
Never attach private API keys, session files, or raw user home archives.
