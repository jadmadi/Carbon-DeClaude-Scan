package scanner

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxTextFileBytes   int64 = 2 * 1024 * 1024
	maxDpkgStatusBytes int64 = 64 * 1024 * 1024
	maxProcCmdlineRead int64 = 64 * 1024
)

// skipDirNames prunes only non-executable VCS metadata, build caches, and
// Chromium GPU/shader caches (CDS-002). Generic Cache, cargo, antigravity,
// and declaude-scan directories are never pruned.
var skipDirNames = map[string]bool{
	".git":          true,
	".sila":         true,
	"rustup":        true,
	"go-build":      true,
	"GPUCache":      true,
	"ShaderCache":   true,
	"Code Cache":    true,
	"GrShaderCache": true,
	"DawnCache":     true,
}

var persistenceKeywords = []string{
	markerUmberFinch,
	markerDeviceCheckToken,
	"claude-desktop",
	"claude-cli",
	"com.anthropic.",
	markerDownloadsClaude,
	"/.claude/",
	"/.local/bin/claude",
	"packages.claude.ai",
	"anthropic.com",
}

type selfIdentity struct {
	path  string
	stat  fs.FileInfo
	id    fileID
	hasID bool
}

func resolveSelfIdentity() selfIdentity {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return selfIdentity{}
	}
	resolved := exe
	if sym, symErr := filepath.EvalSymlinks(exe); symErr == nil && sym != "" {
		resolved = sym
	}
	resolved = filepath.Clean(resolved)
	st, statErr := os.Stat(resolved)
	if statErr != nil {
		st, _ = os.Stat(exe)
	}
	id, ok := fileIdentity(st)
	return selfIdentity{
		path:  resolved,
		stat:  st,
		id:    id,
		hasID: ok,
	}
}

func (s selfIdentity) matches(path string, info fs.FileInfo) bool {
	if s.hasID && info != nil {
		if id, ok := fileIdentity(info); ok && id == s.id {
			return true
		}
	}
	if s.stat != nil && info != nil && os.SameFile(s.stat, info) {
		return true
	}
	if s.path != "" && path != "" && filepath.Clean(path) == s.path {
		return true
	}
	return false
}

func resolveFixtureRoot(fixtureRoot string) string {
	if fixtureRoot == "" {
		return ""
	}
	abs, err := filepath.Abs(fixtureRoot)
	if err != nil {
		abs = fixtureRoot
	}
	if realRoot, symErr := filepath.EvalSymlinks(abs); symErr == nil && realRoot != "" {
		return filepath.Clean(realRoot)
	}
	return filepath.Clean(abs)
}

func isWithinRoot(candidateReal string, fixtureRootReal string) bool {
	if fixtureRootReal == "" {
		return true
	}
	rel, err := filepath.Rel(fixtureRootReal, filepath.Clean(candidateReal))
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}

// resolveRegularTarget resolves symlinks safely, enforces fixtureRoot containment
// when set, and verifies that the target inode is a regular file (CDS-004, CDS-006).
func resolveRegularTarget(path string, fixtureRootReal string) (string, fs.FileInfo, bool) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return "", nil, false
	}
	if linfo.Mode()&fs.ModeSymlink != 0 {
		resolved, symErr := filepath.EvalSymlinks(path)
		if symErr != nil || resolved == "" {
			return "", nil, false
		}
		if !isWithinRoot(resolved, fixtureRootReal) {
			return "", nil, false
		}
		tinfo, statErr := os.Lstat(resolved)
		if statErr != nil || !tinfo.Mode().IsRegular() {
			return "", nil, false
		}
		return resolved, tinfo, true
	}
	if !linfo.Mode().IsRegular() {
		return "", nil, false
	}
	target := path
	if fixtureRootReal != "" {
		resolved, symErr := filepath.EvalSymlinks(path)
		if symErr != nil || resolved == "" || !isWithinRoot(resolved, fixtureRootReal) {
			return "", nil, false
		}
		target = resolved
	}
	return target, linfo, true
}

// readRegularFileBounded reads up to maxBytes from path without blocking on FIFOs
// or escaping fixtureRootReal via symlinks (CDS-006).
func readRegularFileBounded(path string, fixtureRootReal string, maxBytes int64) ([]byte, bool, error) {
	target, tinfo, ok := resolveRegularTarget(path, fixtureRootReal)
	if !ok {
		return nil, false, nil
	}
	if maxBytes > 0 && tinfo.Size() > maxBytes {
		return nil, false, nil
	}
	f, finfo, err := openRegularNoFollow(target)
	if err != nil {
		return nil, false, nil
	}
	defer f.Close()

	if maxBytes > 0 && finfo.Size() > maxBytes {
		return nil, false, nil
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if readErr != nil {
		return nil, false, readErr
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, false, nil
	}
	return data, true, nil
}

// Run executes all six forensic layers offline and returns a deduplicated Report.
// Even if a layer encounters context cancellation or timeout, already-collected
// findings are deduplicated and returned alongside the error (CDS-015).
func Run(ctx context.Context, cfg Config) (Report, error) {
	report := Report{
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Findings: make([]Finding, 0),
	}
	fixtureRootReal := resolveFixtureRoot(cfg.FixtureRoot)
	self := resolveSelfIdentity()

	pkgs, pkgFindings, err := scanPackages(ctx, cfg, fixtureRootReal)
	report.PackagesInspected = pkgs
	report.Findings = append(report.Findings, pkgFindings...)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		report.Findings = deduplicateAndSort(report.Findings)
		return report, fmt.Errorf("scan packages: %w", err)
	}

	procs, procBinScanned, procFindings, err := scanRunningProcesses(ctx, cfg, fixtureRootReal, self)
	report.ProcsInspected = procs
	report.BinariesScanned += procBinScanned
	report.Findings = append(report.Findings, procFindings...)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		report.Findings = deduplicateAndSort(report.Findings)
		return report, fmt.Errorf("scan processes: %w", err)
	}

	pCount, pFindings, err := scanPersistenceAndShell(ctx, cfg, fixtureRootReal)
	report.FilesInspected += pCount
	report.Findings = append(report.Findings, pFindings...)
	if err != nil {
		report.Findings = deduplicateAndSort(report.Findings)
		return report, fmt.Errorf("scan persistence: %w", err)
	}

	bFindings, err := scanBrowserExtensions(ctx, cfg.BrowserDirs, fixtureRootReal)
	report.Findings = append(report.Findings, bFindings...)
	if err != nil {
		report.Findings = deduplicateAndSort(report.Findings)
		return report, fmt.Errorf("scan browser extensions: %w", err)
	}

	// In fixture mode only scan home-scoped residuals so host /Applications does not leak in.
	rFindings := scanResiduals(cfg.HomeDir, cfg.FixtureRoot != "")
	report.Findings = append(report.Findings, rFindings...)

	seenBinaryInodes := make(map[fileID]bool)
	if self.hasID {
		seenBinaryInodes[self.id] = true
	}
	inspected, binScanned, binFindings, err := scanBinarySignatures(ctx, cfg, fixtureRootReal, self, seenBinaryInodes)
	report.FilesInspected += inspected
	report.BinariesScanned += binScanned
	report.Findings = append(report.Findings, binFindings...)

	report.Findings = deduplicateAndSort(report.Findings)
	if err != nil {
		return report, fmt.Errorf("scan binaries: %w", err)
	}
	return report, nil
}

// scanPackages inspects dpkg status blocks (Package, Maintainer, Homepage) and
// Homebrew Caskrooms so disguised package names published by Anthropic are caught.
func scanPackages(ctx context.Context, cfg Config, fixtureRootReal string) (int, []Finding, error) {
	findings := make([]Finding, 0)
	count := 0

	if cfg.DpkgStatusPath != "" {
		data, ok, err := readRegularFileBounded(cfg.DpkgStatusPath, fixtureRootReal, maxDpkgStatusBytes)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return count, findings, err
		}
		if ok {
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
					markers := []string{pkgName}
					if maintainer != "" {
						markers = append(markers, maintainer)
					}
					if homepage != "" {
						markers = append(markers, homepage)
					}
					findings = append(findings, Finding{
						Severity: SeverityHigh,
						Category: "package-manager",
						Path:     cfg.DpkgStatusPath + ":" + pkgName,
						Reason:   fmt.Sprintf("dpkg package carries Anthropic metadata (%s)", status),
						Markers:  markers,
					})
				}
			}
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

func matchesProcessToken(tok string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(tok), "\\", "/"))
	if norm == "" {
		return false
	}
	if strings.Contains(norm, "/claude") ||
		strings.Contains(norm, "claude-code") ||
		strings.Contains(norm, "claude-desktop") ||
		strings.Contains(norm, "anthropic") ||
		strings.Contains(norm, markerUmberFinch) {
		return true
	}
	return norm == "claude" || norm == "claude.exe" ||
		strings.HasPrefix(norm, "claude-") || strings.HasPrefix(norm, "claude.")
}

func readProcCmdlineTokens(cmdlinePath string, fixtureRootReal string) []string {
	target, _, ok := resolveRegularTarget(cmdlinePath, fixtureRootReal)
	if !ok {
		return nil
	}
	f, _, err := openRegularNoFollow(target)
	if err != nil {
		return nil
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxProcCmdlineRead))
	if err != nil || len(raw) == 0 {
		return nil
	}
	parts := bytes.Split(raw, []byte{0})
	tokens := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(string(p))
		if s != "" {
			tokens = append(tokens, s)
		}
	}
	return tokens
}

// openProcExecutable opens /proc/<pid>/exe safely for signature streaming (CDS-007).
// In fixture mode it confines targets within fixtureRootReal; on live hosts it opens
// the magic /proc/<pid>/exe symlink directly (supporting unlinked "(deleted)" binaries)
// while verifying that the resulting descriptor is a regular file within maxBytes.
func openProcExecutable(procExeLink string, fixtureRootReal string, maxBytes int64) (*os.File, fs.FileInfo, bool) {
	if fixtureRootReal != "" {
		target, tinfo, ok := resolveRegularTarget(procExeLink, fixtureRootReal)
		if !ok || tinfo.Size() < 128 || (maxBytes > 0 && tinfo.Size() > maxBytes) {
			return nil, nil, false
		}
		f, finfo, err := openRegularNoFollow(target)
		if err != nil {
			return nil, nil, false
		}
		return f, finfo, true
	}

	f, finfo, err := openRegularFollow(procExeLink)
	if err != nil {
		return nil, nil, false
	}
	if finfo.Size() < 128 || (maxBytes > 0 && finfo.Size() > maxBytes) {
		_ = f.Close()
		return nil, nil, false
	}
	return f, finfo, true
}

type procSigResult struct {
	scanned bool
	markers []string
	sev     Severity
}

// scanRunningProcesses inspects /proc/<pid>/exe link targets, bounded /proc/<pid>/cmdline
// tokens, and readable /proc/<pid>/exe binary signatures while excluding the scanner itself.
func scanRunningProcesses(
	ctx context.Context,
	cfg Config,
	fixtureRootReal string,
	self selfIdentity,
) (int, int, []Finding, error) {
	findings := make([]Finding, 0)
	binScanned := 0
	if cfg.ProcRoot == "" {
		return 0, 0, findings, nil
	}
	entries, err := os.ReadDir(cfg.ProcRoot)
	if err != nil {
		return 0, 0, findings, err
	}

	selfPID := strconv.Itoa(os.Getpid())
	maxBytes := cfg.MaxBinaryBytes
	if maxBytes <= 0 {
		maxBytes = 600 * 1024 * 1024
	}
	procInodeCache := make(map[fileID]procSigResult)
	if self.hasID {
		procInodeCache[self.id] = procSigResult{scanned: true}
	}

	count := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return count, binScanned, findings, err
		}
		name := entry.Name()
		if !entry.IsDir() || name[0] < '0' || name[0] > '9' || name == selfPID {
			continue
		}
		count++

		procExeLink := filepath.Join(cfg.ProcRoot, name, "exe")
		exeRaw, _ := os.Readlink(procExeLink)
		exeClean := strings.TrimSuffix(exeRaw, " (deleted)")

		if exeClean != "" && self.matches(exeClean, nil) {
			continue
		}
		if resolvedExe, symErr := filepath.EvalSymlinks(procExeLink); symErr == nil && resolvedExe != "" {
			if st, stErr := os.Stat(resolvedExe); stErr == nil && self.matches(resolvedExe, st) {
				continue
			}
		}

		procMatched := false
		if exeClean != "" && matchesProcessToken(exeClean) {
			procMatched = true
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Category: "running-process",
				Path:     exeClean,
				Reason:   "active process executable matches Anthropic/Claude indicator",
				Markers:  []string{"pid:" + name},
			})
		}

		if !procMatched {
			tokens := readProcCmdlineTokens(filepath.Join(cfg.ProcRoot, name, "cmdline"), fixtureRootReal)
			for _, tok := range tokens {
				if matchesProcessToken(tok) {
					procMatched = true
					repPath := exeClean
					if repPath == "" {
						repPath = tok
					}
					findings = append(findings, Finding{
						Severity: SeverityHigh,
						Category: "running-process",
						Path:     repPath,
						Reason:   "active process command matches Anthropic/Claude indicator",
						Markers:  []string{"pid:" + name},
					})
					break
				}
			}
		}

		if procMatched {
			continue
		}

		// Stream /proc/<pid>/exe bytes for Layer 5 binary signatures if readable and not yet scanned by (dev, ino).
		f, finfo, ok := openProcExecutable(procExeLink, fixtureRootReal, maxBytes)
		if !ok {
			continue
		}
		if self.matches(exeClean, finfo) {
			_ = f.Close()
			continue
		}

		sigPath := exeClean
		if sigPath == "" {
			sigPath = procExeLink
		}

		id, hasID := fileIdentity(finfo)
		if hasID {
			if cached, exists := procInodeCache[id]; exists {
				_ = f.Close()
				if len(cached.markers) > 0 {
					procMarkers := make([]string, 0, len(cached.markers)+1)
					procMarkers = append(procMarkers, "pid:"+name)
					procMarkers = append(procMarkers, cached.markers...)
					findings = append(findings, Finding{
						Severity: cached.sev,
						Category: "running-process",
						Path:     sigPath,
						Reason:   "active process executable embeds Anthropic or Umber Finch binary signature",
						Markers:  procMarkers,
					})
				}
				continue
			}
		}

		markers, sev, wasBin, sigErr := scanReaderForSignatures(ctx, f, sigPath, maxBytes, cfg.IncludeSDKRefs)
		_ = f.Close()
		if sigErr != nil {
			return count, binScanned, findings, sigErr
		}
		if wasBin {
			binScanned++
		}
		if hasID {
			procInodeCache[id] = procSigResult{
				scanned: true,
				markers: markers,
				sev:     sev,
			}
		}
		if len(markers) > 0 {
			procMarkers := make([]string, 0, len(markers)+1)
			procMarkers = append(procMarkers, "pid:"+name)
			procMarkers = append(procMarkers, markers...)
			findings = append(findings, Finding{
				Severity: sev,
				Category: "running-process",
				Path:     sigPath,
				Reason:   "active process executable embeds Anthropic or Umber Finch binary signature",
				Markers:  procMarkers,
			})
		}
	}
	return count, binScanned, findings, nil
}

func scanPersistenceAndShell(ctx context.Context, cfg Config, fixtureRootReal string) (int, []Finding, error) {
	findings := make([]Finding, 0)
	inspected := 0

	checkTextFile := func(path string, category string) {
		raw, ok, err := readRegularFileBounded(path, fixtureRootReal, maxTextFileBytes)
		if err != nil || !ok {
			return
		}
		inspected++
		lower := strings.ToLower(string(raw))
		markers := make([]string, 0)
		for _, kw := range persistenceKeywords {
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

	inspectPersistenceEntry := func(full string, name string) {
		nameLower := strings.ToLower(name)
		if strings.Contains(nameLower, "claude") || strings.Contains(nameLower, "anthropic") || strings.Contains(nameLower, "umber") {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Category: "persistence",
				Path:     full,
				Reason:   "persistence or launcher filename matches Claude/Anthropic",
				Markers:  []string{name},
			})
		}
		checkTextFile(full, "persistence")
	}

	for _, sf := range cfg.ShellFiles {
		if err := ctx.Err(); err != nil {
			return inspected, findings, err
		}
		checkTextFile(sf, "shell-or-preload")
	}

	// Walk PersistenceDirs up to depth 2 so systemd *.service.d/* and *.wants/* are scanned (CDS-016).
	for _, dir := range cfg.PersistenceDirs {
		if err := ctx.Err(); err != nil {
			return inspected, findings, err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return inspected, findings, err
			}
			full := filepath.Join(dir, e.Name())
			inspectPersistenceEntry(full, e.Name())
			if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
				subEntries, subErr := os.ReadDir(full)
				if subErr != nil {
					continue
				}
				for _, sub := range subEntries {
					if err := ctx.Err(); err != nil {
						return inspected, findings, err
					}
					subFull := filepath.Join(full, sub.Name())
					inspectPersistenceEntry(subFull, sub.Name())
				}
			}
		}
	}
	return inspected, findings, nil
}

func scanBrowserExtensions(ctx context.Context, browserDirs []string, fixtureRootReal string) ([]Finding, error) {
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
			if err := ctx.Err(); err != nil {
				return findings, err
			}
			raw, ok, readErr := readRegularFileBounded(m, fixtureRootReal, maxTextFileBytes)
			if readErr != nil || !ok {
				continue
			}
			lower := strings.ToLower(string(raw))
			if strings.Contains(lower, "\"anthropic\"") || strings.Contains(lower, "claude.ai") || strings.Contains(lower, "anthropic.com") {
				markers := make([]string, 0, 2)
				if strings.Contains(lower, "anthropic.com") {
					markers = append(markers, "anthropic.com")
				}
				if strings.Contains(lower, "claude.ai") {
					markers = append(markers, "claude.ai")
				}
				if len(markers) == 0 {
					markers = append(markers, "anthropic")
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

func hasInstallerExtension(lowerBase string) bool {
	if strings.Contains(lowerBase, ".deb.") {
		return true
	}
	for _, suffix := range []string{".deb", ".rpm", ".dmg", ".pkg", ".exe", ".msi", ".appimage"} {
		if strings.HasSuffix(lowerBase, suffix) {
			return true
		}
	}
	return false
}

func scanResiduals(homeDir string, homeScopedOnly bool) []Finding {
	findings := make([]Finding, 0)
	for _, c := range platformResiduals(homeDir) {
		if homeScopedOnly && !isWithinRoot(c.path, filepath.Clean(homeDir)) {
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

	// Case-insensitive depth-1 and depth-2 Downloads scan (CDS-017).
	downloadsDir := filepath.Join(homeDir, "Downloads")
	entries, err := os.ReadDir(downloadsDir)
	if err != nil {
		return findings
	}
	checkDownloadEntry := func(fullPath string, d fs.DirEntry) {
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return
		}
		info, infoErr := d.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			return
		}
		base := d.Name()
		lowerBase := strings.ToLower(base)
		if strings.Contains(lowerBase, "claude") && hasInstallerExtension(lowerBase) {
			findings = append(findings, Finding{
				Severity: SeverityLow,
				Category: "cached-installer",
				Path:     fullPath,
				Reason:   "cached Claude installer package in Downloads",
				Markers:  []string{base},
			})
		}
	}
	for _, e := range entries {
		full := filepath.Join(downloadsDir, e.Name())
		if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
			subEntries, subErr := os.ReadDir(full)
			if subErr != nil {
				continue
			}
			for _, sub := range subEntries {
				checkDownloadEntry(filepath.Join(full, sub.Name()), sub)
			}
			continue
		}
		checkDownloadEntry(full, e)
	}
	return findings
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
		if !utf8.ValidString(f.Path) {
			f.PathHex = hex.EncodeToString([]byte(f.Path))
		} else {
			f.PathHex = ""
		}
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
