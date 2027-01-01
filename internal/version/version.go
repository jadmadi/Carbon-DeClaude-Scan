// Package version holds build-time release metadata and contributor credits.
package version

import "fmt"

var (
	// Version is the semantic version injected at build time or defaulted to 0.1.1.
	Version = "0.1.1"
	// Commit is the git commit hash injected via -ldflags.
	Commit = "dev"
	// Date is the UTC RFC3339 build timestamp injected via -ldflags.
	Date = "unknown"
)

const (
	// Repo is the canonical GitHub repository slug.
	Repo = "jadmadi/Carbon-DeClaude-Scan"
	// Contributors acknowledges project authors and maintainers.
	Contributors = "Jad Madi (@jadmadi)"
	// ValueSummary highlights user-facing capabilities and return on investment.
	ValueSummary = "Offline name-independent forensic scanner that catches renamed Anthropic/Claude binaries, Umber Finch Wasm modules, disguised dpkg/Homebrew packages, persistence hooks, and bundled third-party runtimes across Linux, macOS, and Windows."
)

// FormatBanner renders the human-readable --version summary.
func FormatBanner() string {
	return fmt.Sprintf(
		"carbon-declaude-scan v%s (commit: %s, built: %s)\nWhy it matters: %s\nContributors: %s\nLicense: MIT + NO CLAUDE License (MITNC-1.0)\n",
		Version,
		Commit,
		Date,
		ValueSummary,
		Contributors,
	)
}
