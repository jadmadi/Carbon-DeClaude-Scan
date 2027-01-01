package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

var skipDirNames = map[string]bool{
	".git":                 true,
	"node_modules":         true,
	".sila":                true,
	".antigravity":         true,
	"antigravity":          true,
	"carbon-declaude-scan": true,
	"Carbon-declaude-scan": true,
	"Carbon-DeClaude-Scan": true,
	"Cache":                true,
	"Code Cache":           true,
	"GPUCache":             true,
	"ShaderCache":          true,
	"cargo":                true,
	"rustup":               true,
	"go-build":             true,
}

// Run executes all six forensic layers offline and returns a deduplicated Report.
func Run(ctx context.Context, cfg Config) (Report, error) {
	report := Report{
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Findings: make([]Finding, 0),
	}

	pkgs, pkgFindings, err := scanPackages(ctx, cfg)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return report, fmt.Errorf("scan packages: %w", err)
	}
	report.PackagesInspected = pkgs
	report.Findings = append(report.Findings, pkgFindings...)

	procs, procFindings, err := scanRunningProcesses(ctx, cfg.ProcRoot)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return report, fmt.Errorf("scan processes: %w", err)
	}
	report.ProcsInspected = procs
	report.Findings = append(report.Findings, procFindings...)

	pCount, pFindings, err := scanPersistenceAndShell(ctx, cfg)
	if err != nil {
		return report, fmt.Errorf("scan persistence: %w", err)
	}
	report.FilesInspected += pCount
	report.Findings = append(report.Findings, pFindings...)

	bFindings, err := scanBrowserExtensions(ctx, cfg.BrowserDirs)
	if err != nil {
		return report, fmt.Errorf("scan browser extensions: %w", err)
	}
	report.Findings = append(report.Findings, bFindings...)

	// In fixture mode only scan home-scoped residuals so host /Applications does not leak in.
	rFindings := scanResiduals(cfg.HomeDir, cfg.FixtureRoot != "")
	report.Findings = append(report.Findings, rFindings...)

	inspected, binScanned, binFindings, err := scanBinarySignatures(ctx, cfg)
	if err != nil {
		return report, fmt.Errorf("scan binaries: %w", err)
	}
	report.FilesInspected += inspected
	report.BinariesScanned = binScanned
	report.Findings = append(report.Findings, binFindings...)

	report.Findings = deduplicateAndSort(report.Findings)
	return report, nil
}

// scanPackages inspects dpkg status blocks (Package, Maintainer, Homepage) and
// Homebrew Caskrooms so disguised package names published by Anthropic are caught.
func scanPackages(ctx context.Context, cfg Config) (int, []Finding, error) {
	findings := make([]Finding, 0)
	count := 0

	if cfg.DpkgStatusPath != "" {
		data, err := os.ReadFile(cfg.DpkgStatusPath)
		if err == nil {
			blocks := strings.Split(string(data), "\n\n")
			for _, block := range blocks {
				if err := ctx.Err(); err != nil {
					return count, findings, err
				}
				if strings.TrimSpace(block) == "" {
					continue
				}
				count++
				var pkgName, status, maintainer, homepage string
				for _, line := range strings.Split(block, "\n") {
					switch {
					case strings.HasPrefix(line, "Package: "):
						pkgName = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
					case strings.HasPrefix(line, "Status: "):
						status = strings.TrimSpace(strings.TrimPrefix(line, "Status: "))
					case strings.HasPrefix(line, "Maintainer: "):
						maintainer = strings.TrimSpace(strings.TrimPrefix(line, "Maintainer: "))
					case strings.HasPrefix(line, "Homepage: "):
						homepage = strings.TrimSpace(strings.TrimPrefix(line, "Homepage: "))
					}
				}
				if !strings.Contains(status, "installed") && !strings.Contains(status, "config-files") {
					continue
				}
				metaLower := strings.ToLower(pkgName + " " + maintainer + " " + homepage)
				if strings.Contains(metaLower, "anthropic") || strings.Contains(metaLower, "claude.ai") || strings.Contains(metaLower, "claude-desktop") {
					findings = append(findings, Finding{
						Severity: SeverityHigh,
						Category: "package-manager",
						Path:     cfg.DpkgStatusPath + ":" + pkgName,
						Reason:   fmt.Sprintf("dpkg package carries Anthropic metadata (%s)", status),
						Markers:  []string{pkgName, maintainer, homepage},
					})
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return count, findings, err
		}
	}

	for _, caskDir := range cfg.BrewCaskDirs {
		entries, err := os.ReadDir(caskDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			count++
			lower := strings.ToLower(e.Name())
			if lower == "claude" || lower == "claude-code" || strings.Contains(lower, "anthropic") {
				findings = append(findings, Finding{
					Severity: SeverityHigh,
					Category: "package-manager",
					Path:     filepath.Join(caskDir, e.Name()),
					Reason:   "Homebrew Cask installation for Claude/Anthropic",
					Markers:  []string{e.Name()},
				})
			}
		}
	}
	return count, findings, nil
}

func resolveSelfExecutable() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, symErr := filepath.EvalSymlinks(exe); symErr == nil && resolved != "" {
		return resolved
	}
	return exe
}

func isScannerBinaryName(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return strings.Contains(base, "declaude-scan")
}

// scanRunningProcesses inspects /proc/<pid>/exe while excluding the scanner itself.
func scanRunningProcesses(ctx context.Context, procRoot string) (int, []Finding, error) {
	findings := make([]Finding, 0)
	if procRoot == "" {
		return 0, findings, nil
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0, findings, err
	}
	selfPID := fmt.Sprintf("%d", os.Getpid())
	selfExe := resolveSelfExecutable()
	seenExe := make(map[string]bool)
	if selfExe != "" {
		seenExe[selfExe] = true
	}

	count := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return count, findings, err
		}
		name := entry.Name()
		if !entry.IsDir() || name[0] < '0' || name[0] > '9' || name == selfPID {
			continue
		}
		count++
		exePath, err := os.Readlink(filepath.Join(procRoot, name, "exe"))
		if err != nil || exePath == "" || seenExe[exePath] || isScannerBinaryName(exePath) {
			continue
		}
		seenExe[exePath] = true
		lower := strings.ToLower(exePath)
		if strings.Contains(lower, "claude") || strings.Contains(lower, "anthropic") || strings.Contains(lower, "umber-finch") {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Category: "running-process",
				Path:     exePath,
				Reason:   "active process executable matches Anthropic/Claude indicator",
				Markers:  []string{"pid:" + name},
			})
		}
	}
	return count, findings, nil
}

func scanPersistenceAndShell(ctx context.Context, cfg Config) (int, []Finding, error) {
	findings := make([]Finding, 0)
	inspected := 0

	keywords := []string{
		"umber-finch",
		"device_check_token",
		"claude-desktop",
		"claude-cli",
		"com.anthropic.",
		"downloads.claude.ai",
		"/.claude/",
		"/.local/bin/claude",
		"packages.claude.ai",
		"anthropic.com",
	}

	checkTextFile := func(path string, category string) {
		info, err := os.Lstat(path)
		if err != nil || info.IsDir() || info.Size() > 2*1024*1024 {
			return
		}
		inspected++
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		lower := strings.ToLower(string(raw))
		markers := make([]string, 0)
		for _, kw := range keywords {
			if strings.Contains(lower, kw) {
				markers = append(markers, kw)
			}
		}
		if len(markers) > 0 {
			sev := SeverityMedium
			if category == "persistence" {
				sev = SeverityHigh
			}
			findings = append(findings, Finding{
				Severity: sev,
				Category: category,
				Path:     path,
				Reason:   "startup, preload, repo, or launcher file references Anthropic/Claude",
				Markers:  markers,
			})
		}
	}

	for _, sf := range cfg.ShellFiles {
		if err := ctx.Err(); err != nil {
			return inspected, findings, err
		}
		checkTextFile(sf, "shell-or-preload")
	}

	for _, dir := range cfg.PersistenceDirs {
		if err := ctx.Err(); err != nil {
			return inspected, findings, err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if isScannerBinaryName(e.Name()) {
				continue
			}
			full := filepath.Join(dir, e.Name())
			nameLower := strings.ToLower(e.Name())
			if strings.Contains(nameLower, "claude") || strings.Contains(nameLower, "anthropic") || strings.Contains(nameLower, "umber") {
				findings = append(findings, Finding{
					Severity: SeverityHigh,
					Category: "persistence",
					Path:     full,
					Reason:   "persistence or launcher filename matches Claude/Anthropic",
					Markers:  []string{e.Name()},
				})
			}
			checkTextFile(full, "persistence")
		}
	}
	return inspected, findings, nil
}

func scanBrowserExtensions(ctx context.Context, browserDirs []string) ([]Finding, error) {
	findings := make([]Finding, 0)
	for _, bdir := range browserDirs {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		matches, err := filepath.Glob(filepath.Join(bdir, "*", "Extensions", "*", "*", "manifest.json"))
		if err != nil {
			continue
		}
		for _, m := range matches {
			raw, err := os.ReadFile(m)
			if err != nil {
				continue
			}
			lower := strings.ToLower(string(raw))
			if strings.Contains(lower, "\"anthropic\"") || strings.Contains(lower, "claude.ai") {
				markers := make([]string, 0)
				if strings.Contains(lower, "claude.ai") {
					markers = append(markers, "claude.ai")
				}
				if strings.Contains(lower, "anthropic.com") {
					markers = append(markers, "anthropic.com")
				}
				findings = append(findings, Finding{
					Severity: SeverityMedium,
					Category: "browser-extension",
					Path:     m,
					Reason:   "browser extension manifest references Claude or Anthropic",
					Markers:  markers,
				})
			}
		}
	}
	return findings, nil
}

func scanResiduals(homeDir string, homeScopedOnly bool) []Finding {
	findings := make([]Finding, 0)
	for _, c := range platformResiduals(homeDir) {
		if homeScopedOnly && !strings.HasPrefix(c.path, homeDir) {
			continue
		}
		if _, err := os.Lstat(c.path); err == nil {
			findings = append(findings, Finding{
				Severity: c.severity,
				Category: "residual-path",
				Path:     c.path,
				Reason:   c.reason,
				Markers:  []string{filepath.Base(c.path)},
			})
		}
	}
	if homeDir == "" {
		return findings
	}
	patterns := []string{
		filepath.Join(homeDir, "Downloads", "*claude*"),
		filepath.Join(homeDir, "Downloads", "*", "*claude*"),
	}
	for _, pat := range patterns {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		for _, d := range matches {
			lower := strings.ToLower(d)
			if strings.Contains(lower, ".deb") || strings.Contains(lower, ".rpm") ||
				strings.Contains(lower, ".dmg") || strings.Contains(lower, ".pkg") ||
				strings.Contains(lower, ".exe") || strings.Contains(lower, ".msi") ||
				strings.Contains(lower, ".appimage") {
				findings = append(findings, Finding{
					Severity: SeverityLow,
					Category: "cached-installer",
					Path:     d,
					Reason:   "cached Claude installer package in Downloads",
					Markers:  []string{filepath.Base(d)},
				})
			}
		}
	}
	return findings
}

func isBinaryCandidate(path string, info fs.FileInfo) bool {
	if !info.Mode().IsRegular() || isScannerBinaryName(path) {
		return false
	}
	if info.Size() < 128 {
		return false
	}
	lower := strings.ToLower(filepath.Base(path))
	if strings.Contains(lower, "umber-finch") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(lower))
	switch ext {
	case ".bin", ".wasm", ".asar", ".node", ".so", ".dylib", ".dll", ".exe", ".appimage":
		return true
	case ".txt", ".md", ".json", ".jsonl", ".log", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".pdf",
		".css", ".html", ".map", ".ts", ".go", ".rs", ".py", ".sql", ".sqlite", ".db", ".idx", ".pack":
		return false
	}
	if info.Mode()&0o111 != 0 {
		return true
	}
	// On filesystems or archive extracts without +x bits, inspect mid-sized extensionless files by magic header.
	return ext == "" && info.Size() >= 4096
}

func scanFileForSignatures(ctx context.Context, path string, includeSDK bool) ([]string, Severity, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, SeverityLow, false, nil
	}
	defer f.Close()

	var header [4]byte
	n, err := io.ReadFull(f, header[:])
	if err != nil || n < 2 {
		return nil, SeverityLow, false, nil
	}
	if !hasExecutableOrContainerHeader(path, header[:n]) {
		return nil, SeverityLow, false, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, SeverityLow, false, nil
	}

	const chunkSize = 1024 * 1024
	const overlap = 64
	buf := make([]byte, chunkSize+overlap)
	carry := 0
	matched := make(map[string]Severity)

	for {
		if err := ctx.Err(); err != nil {
			return nil, SeverityLow, true, err
		}
		readN, readErr := f.Read(buf[carry:])
		total := carry + readN
		if total > 0 {
			window := buf[:total]
			for _, rule := range binarySignatures {
				if rule.sdkOnly && !includeSDK {
					continue
				}
				if _, already := matched[rule.name]; already {
					continue
				}
				if bytes.Contains(window, rule.needle) {
					matched[rule.name] = rule.severity
				}
			}
			if total > overlap {
				copy(buf[:overlap], window[total-overlap:])
				carry = overlap
			} else {
				carry = total
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, SeverityLow, true, nil
		}
	}

	if len(matched) == 0 {
		return nil, SeverityLow, true, nil
	}
	markers := make([]string, 0, len(matched))
	highest := SeverityLow
	for k, sev := range matched {
		markers = append(markers, k)
		if severityRank(sev) < severityRank(highest) {
			highest = sev
		}
	}
	sort.Strings(markers)
	return markers, highest, true, nil
}

func scanBinarySignatures(ctx context.Context, cfg Config) (int, int, []Finding, error) {
	pathsCh := make(chan string, 256)
	findingsCh := make(chan Finding, 64)

	var statsMu sync.Mutex
	inspected := 0
	binScanned := 0

	workers := cfg.Workers
	if workers <= 0 {
		workers = 4
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range pathsCh {
				if ctx.Err() != nil {
					continue
				}
				markers, sev, wasBin, err := scanFileForSignatures(ctx, p, cfg.IncludeSDKRefs)
				if err != nil {
					continue
				}
				if wasBin {
					statsMu.Lock()
					binScanned++
					statsMu.Unlock()
				}
				if len(markers) > 0 {
					findingsCh <- Finding{
						Severity: sev,
						Category: "binary-signature",
						Path:     p,
						Reason:   "executable or container embeds Anthropic or Umber Finch binary signature",
						Markers:  markers,
					}
				}
			}
		}()
	}

	collectorDone := make(chan []Finding, 1)
	go func() {
		collected := make([]Finding, 0)
		for f := range findingsCh {
			collected = append(collected, f)
		}
		collectorDone <- collected
	}()

	selfExe := resolveSelfExecutable()
	seenReal := make(map[string]bool)
	if selfExe != "" {
		seenReal[selfExe] = true
	}
	maxBytes := cfg.MaxBinaryBytes
	if maxBytes <= 0 {
		maxBytes = 600 * 1024 * 1024
	}

	for _, root := range cfg.BinaryRoots {
		if ctx.Err() != nil {
			break
		}
		if _, err := os.Lstat(root); err != nil {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() {
				if skipDirNames[name] {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			statsMu.Lock()
			inspected++
			statsMu.Unlock()

			lowerName := strings.ToLower(name)
			if lowerName == "umber-finch.bin" || lowerName == "umber-finch.json" || lowerName == "umber-finch-3.json" {
				findingsCh <- Finding{
					Severity: SeverityHigh,
					Category: "umber-finch-artifact",
					Path:     path,
					Reason:   "Umber Finch payload or execution receipt file found",
					Markers:  []string{name},
				}
			}

			if info.Size() > maxBytes || !isBinaryCandidate(path, info) {
				return nil
			}
			if seenReal[path] {
				return nil
			}
			seenReal[path] = true
			select {
			case pathsCh <- path:
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		})
	}

	close(pathsCh)
	wg.Wait()
	close(findingsCh)
	findings := <-collectorDone

	if err := ctx.Err(); err != nil {
		return inspected, binScanned, findings, err
	}
	return inspected, binScanned, findings, nil
}

func severityRank(s Severity) int {
	switch s {
	case SeverityHigh:
		return 0
	case SeverityMedium:
		return 1
	default:
		return 2
	}
}

func deduplicateAndSort(in []Finding) []Finding {
	type key struct {
		cat  string
		path string
	}
	byKey := make(map[key]Finding, len(in))
	for _, f := range in {
		if f.Markers == nil {
			f.Markers = make([]string, 0)
		}
		k := key{cat: f.Category, path: f.Path}
		if existing, ok := byKey[k]; ok {
			merged := append(existing.Markers, f.Markers...)
			existing.Markers = uniqueSortedStrings(merged)
			if severityRank(f.Severity) < severityRank(existing.Severity) {
				existing.Severity = f.Severity
			}
			byKey[k] = existing
		} else {
			f.Markers = uniqueSortedStrings(f.Markers)
			byKey[k] = f
		}
	}
	out := make([]Finding, 0, len(byKey))
	for _, f := range byKey {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func uniqueSortedStrings(in []string) []string {
	set := make(map[string]struct{}, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		set[s] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
