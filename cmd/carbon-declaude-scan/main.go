// Command carbon-declaude-scan audits Linux, macOS, and Windows systems offline for
// renamed Anthropic/Claude binaries, Umber Finch payloads, persistence hooks, and leftovers.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jadmadi/Carbon-DeClaude-Scan/internal/scanner"
	"github.com/jadmadi/Carbon-DeClaude-Scan/internal/updater"
	"github.com/jadmadi/Carbon-DeClaude-Scan/internal/version"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Print(version.FormatBanner())
			return
		case "upgrade":
			os.Exit(runUpgrade())
		case "scan":
			os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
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

	flag.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON report to stdout")
	flag.BoolVar(&showVersion, "version", false, "Print version, capabilities, and contributor credits")
	flag.BoolVar(&offline, "offline", false, "Disable the 24-hour cached GitHub release check (strict zero network egress)")
	flag.BoolVar(&includeSDKRefs, "include-sdk-refs", false, "Also report third-party tools that reference api.anthropic.com/v1")
	flag.StringVar(&homeOverride, "home", "", "Override target user home directory")
	flag.StringVar(&fixtureRoot, "fixture-root", "", "Scan an isolated mounted rootfs or test fixture directory")
	flag.DurationVar(&timeout, "timeout", 3*time.Minute, "Maximum scan duration before cancellation")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: carbon-declaude-scan [scan|upgrade|version] [flags]\n\nFlags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExit codes: 0 = clean, 1 = findings detected, 2 = runtime/usage error\n")
	}
	flag.Parse()

	if showVersion {
		fmt.Print(version.FormatBanner())
		return
	}

	if os.Getenv("CARBON_DECLAUDE_OFFLINE") == "1" {
		offline = true
	}

	homeDir := homeOverride
	if homeDir == "" && fixtureRoot == "" {
		resolvedHome, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: resolve home directory: %v\n", err)
			os.Exit(2)
		}
		homeDir = resolvedHome
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cfg := scanner.DefaultConfig(homeDir, fixtureRoot)
	cfg.IncludeSDKRefs = includeSDKRefs

	report, err := scanner.Run(ctx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: scan failed: %v\n", err)
		os.Exit(2)
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "error: encode json report: %v\n", err)
			os.Exit(2)
		}
	} else {
		printHumanReport(report)
		if !offline && fixtureRoot == "" {
			maybePrintUpdateNotice(ctx)
		}
	}

	if len(report.Findings) > 0 {
		os.Exit(1)
	}
}

func printHumanReport(rep scanner.Report) {
	fmt.Printf("Carbon-DeClaude-Scan v%s (%s)\n", version.Version, rep.Platform)
	fmt.Printf("Scanned %d files (%d binaries, %d packages, %d running PIDs)\n",
		rep.FilesInspected, rep.BinariesScanned, rep.PackagesInspected, rep.ProcsInspected)
	if len(rep.Findings) == 0 {
		fmt.Println("VERDICT: CLEAN (0 Anthropic/Claude binaries, implants, or residuals detected)")
		return
	}
	fmt.Printf("VERDICT: FOUND %d artifact(s)\n", len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Printf("  [%s] (%s) %s\n      reason: %s | markers: %s\n",
			strings.ToUpper(string(f.Severity)),
			f.Category,
			f.Path,
			f.Reason,
			strings.Join(f.Markers, ", "),
		)
	}
}

func maybePrintUpdateNotice(ctx context.Context) {
	notice, err := updater.CheckDaily(ctx, version.Version, updater.Options{
		Repo: version.Repo,
	})
	if err != nil || notice == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "\nUpdate available: v%s -> v%s (%s)\n", notice.CurrentVersion, notice.LatestVersion, notice.Highlights)
	fmt.Fprintf(os.Stderr, "Upgrade now: %s (or see %s)\n", notice.UpgradeCommand, notice.ReleaseURL)
}

func runUpgrade() int {
	ctx, cancel := context.WithTimeout(context.Background(), updater.UpgradeTimeout)
	defer cancel()

	newVer, err := updater.SelfUpgrade(ctx, version.Version, "", updater.Options{
		Repo: version.Repo,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "upgrade failed: %v\n", err)
		return 2
	}
	if newVer == "" {
		fmt.Printf("carbon-declaude-scan v%s is already up to date.\n", version.Version)
		return 0
	}
	fmt.Printf("Upgraded carbon-declaude-scan to v%s (verified SHA-256 checksum). Contributors: %s\n", newVer, version.Contributors)
	return 0
}
