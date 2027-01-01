// Command carbon-declaude-scan audits Linux, macOS, and Windows systems offline for
// renamed Anthropic/Claude binaries, Umber Finch payloads, persistence hooks, and leftovers.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jadmadi/Carbon-DeClaude-Scan/internal/scanner"
	"github.com/jadmadi/Carbon-DeClaude-Scan/internal/updater"
	"github.com/jadmadi/Carbon-DeClaude-Scan/internal/version"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout io.Writer, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			verFlags := flag.NewFlagSet("version", flag.ContinueOnError)
			verFlags.SetOutput(stderr)
			if err := verFlags.Parse(args[1:]); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return 0
				}
				return 2
			}
			if verFlags.NArg() > 0 {
				fmt.Fprintf(stderr, "error: unexpected argument for version: %s\n", sanitizeTerminal(verFlags.Arg(0)))
				return 2
			}
			fmt.Fprint(stdout, version.FormatBanner())
			return 0
		case "upgrade":
			return runUpgrade(args[1:], stdout, stderr)
		case "scan":
			args = args[1:]
		}
	}

	var (
		jsonOut        bool
		showVersion    bool
		offline        bool
		includeSDKRefs bool
		homeOverride   string
		fixtureRoot    string
		timeout        time.Duration
	)

	fs := flag.NewFlagSet("carbon-declaude-scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON report to stdout")
	fs.BoolVar(&showVersion, "version", false, "Print version, capabilities, and contributor credits")
	fs.BoolVar(&offline, "offline", false, "Disable the 24-hour cached GitHub release check (strict zero network egress)")
	fs.BoolVar(&includeSDKRefs, "include-sdk-refs", false, "Also report third-party tools that reference "+scanner.SDKReferenceEndpoint())
	fs.StringVar(&homeOverride, "home", "", "Override target user home directory")
	fs.StringVar(&fixtureRoot, "fixture-root", "", "Scan an isolated mounted rootfs or test fixture directory")
	fs.DurationVar(&timeout, "timeout", 3*time.Minute, "Maximum scan duration before cancellation")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: carbon-declaude-scan [scan|upgrade|version] [flags]\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExit codes: 0 = clean, 1 = findings detected, 2 = runtime/usage error\n")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional argument: %s (use --home or --fixture-root)\n", sanitizeTerminal(fs.Arg(0)))
		fs.Usage()
		return 2
	}

	if showVersion {
		fmt.Fprint(stdout, version.FormatBanner())
		return 0
	}

	if timeout <= 0 {
		fmt.Fprintln(stderr, "error: --timeout must be greater than 0")
		return 2
	}

	if os.Getenv("CARBON_DECLAUDE_OFFLINE") == "1" {
		offline = true
	}

	if fixtureRoot != "" {
		st, err := os.Stat(fixtureRoot)
		if err != nil || !st.IsDir() {
			fmt.Fprintf(stderr, "error: invalid --fixture-root %q: must be an existing directory\n", sanitizeTerminal(fixtureRoot))
			return 2
		}
	}
	if homeOverride != "" {
		st, err := os.Stat(homeOverride)
		if err != nil || !st.IsDir() {
			fmt.Fprintf(stderr, "error: invalid --home %q: must be an existing directory\n", sanitizeTerminal(homeOverride))
			return 2
		}
	}

	homeDir := homeOverride
	if homeDir == "" && fixtureRoot == "" {
		resolvedHome, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "error: resolve home directory: %v\n", err)
			return 2
		}
		homeDir = resolvedHome
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cfg := scanner.DefaultConfig(homeDir, fixtureRoot)
	cfg.IncludeSDKRefs = includeSDKRefs

	report, err := scanner.Run(ctx, cfg)
	if err != nil {
		// Emit any already-collected findings before exiting 2 so Layer 6 timeouts
		// cannot suppress active process, package, or persistence hits (CDS-015).
		if len(report.Findings) > 0 {
			_ = renderReport(report, jsonOut, stdout)
		}
		fmt.Fprintf(stderr, "error: scan failed: %v\n", err)
		return 2
	}

	if encErr := renderReport(report, jsonOut, stdout); encErr != nil {
		fmt.Fprintf(stderr, "error: encode json report: %v\n", encErr)
		return 2
	}

	if !jsonOut && !offline && fixtureRoot == "" {
		maybePrintUpdateNotice(ctx, stderr)
	}

	if len(report.Findings) > 0 {
		return 1
	}
	return 0
}

func renderReport(report scanner.Report, jsonOut bool, stdout io.Writer) error {
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	printHumanReport(report, stdout)
	return nil
}

// isUnsafeTerminalRune reports C0 controls, DEL, C1 controls, and Unicode
// bidirectional override/isolate code points that could spoof terminal output (CDS-013).
func isUnsafeTerminalRune(r rune) bool {
	if r < 0x20 || r == 0x7f {
		return true
	}
	if r >= 0x80 && r <= 0x9f {
		return true
	}
	if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
		return true
	}
	return r == 0x200e || r == 0x200f || r == 0x061c
}

func sanitizeTerminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			fmt.Fprintf(&b, "\\x%02x", s[i])
			i++
			continue
		}
		if isUnsafeTerminalRune(r) {
			if r <= 0xff {
				fmt.Fprintf(&b, "\\x%02x", r)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
			i += width
			continue
		}
		b.WriteRune(r)
		i += width
	}
	return b.String()
}

func printHumanReport(rep scanner.Report, stdout io.Writer) {
	fmt.Fprintf(stdout, "Carbon-DeClaude-Scan v%s (%s)\n", sanitizeTerminal(version.Version), sanitizeTerminal(rep.Platform))
	fmt.Fprintf(stdout, "Scanned %d files (%d binaries, %d packages, %d running PIDs)\n",
		rep.FilesInspected, rep.BinariesScanned, rep.PackagesInspected, rep.ProcsInspected)
	if len(rep.Findings) == 0 {
		fmt.Fprintln(stdout, "VERDICT: CLEAN (0 Anthropic/Claude binaries, implants, or residuals detected)")
		return
	}
	fmt.Fprintf(stdout, "VERDICT: FOUND %d artifact(s)\n", len(rep.Findings))
	for _, f := range rep.Findings {
		cleanMarkers := make([]string, len(f.Markers))
		for i, m := range f.Markers {
			cleanMarkers[i] = sanitizeTerminal(m)
		}
		fmt.Fprintf(stdout, "  [%s] (%s) %s\n      reason: %s | markers: %s\n",
			sanitizeTerminal(strings.ToUpper(string(f.Severity))),
			sanitizeTerminal(f.Category),
			sanitizeTerminal(f.Path),
			sanitizeTerminal(f.Reason),
			strings.Join(cleanMarkers, ", "),
		)
	}
}

func maybePrintUpdateNotice(ctx context.Context, stderr io.Writer) {
	notice, err := updater.CheckDaily(ctx, version.Version, updater.Options{
		Repo: version.Repo,
	})
	if err != nil || notice == nil {
		return
	}
	fmt.Fprintf(stderr, "\nUpdate available: v%s -> v%s (%s)\n",
		sanitizeTerminal(notice.CurrentVersion),
		sanitizeTerminal(notice.LatestVersion),
		sanitizeTerminal(notice.Highlights),
	)
	fmt.Fprintf(stderr, "Upgrade now: %s (or see %s)\n",
		sanitizeTerminal(notice.UpgradeCommand),
		sanitizeTerminal(notice.ReleaseURL),
	)
}

func runUpgrade(args []string, stdout io.Writer, stderr io.Writer) int {
	var offline bool
	upFlags := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	upFlags.SetOutput(stderr)
	upFlags.BoolVar(&offline, "offline", false, "Refuse network activity when offline mode is requested")
	upFlags.Usage = func() {
		fmt.Fprintf(stderr, "Usage: carbon-declaude-scan upgrade [flags]\n\nFlags:\n")
		upFlags.PrintDefaults()
	}
	if err := upFlags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if upFlags.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument for upgrade: %s\n", sanitizeTerminal(upFlags.Arg(0)))
		upFlags.Usage()
		return 2
	}
	if offline || os.Getenv("CARBON_DECLAUDE_OFFLINE") == "1" {
		fmt.Fprintln(stderr, "error: upgrade cannot run when --offline or CARBON_DECLAUDE_OFFLINE=1 is set")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), updater.UpgradeTimeout)
	defer cancel()

	newVer, err := updater.SelfUpgrade(ctx, version.Version, "", updater.Options{
		Repo: version.Repo,
	})
	if err != nil {
		fmt.Fprintf(stderr, "upgrade failed: %v\n", err)
		return 2
	}
	if newVer == "" {
		fmt.Fprintf(stdout, "carbon-declaude-scan v%s is already up to date.\n", sanitizeTerminal(version.Version))
		return 0
	}
	fmt.Fprintf(stdout, "Upgraded carbon-declaude-scan to v%s (verified SHA-256 checksum). Contributors: %s\n",
		sanitizeTerminal(newVer),
		sanitizeTerminal(version.Contributors),
	)
	return 0
}
