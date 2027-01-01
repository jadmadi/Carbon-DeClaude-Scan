package scanner

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// isBinaryCandidate implements the Shared Go/Bash Parity Contract (CDS-005, CDS-017):
// inspect magic headers whenever size >= 128 and ANY of:
// (a) mode +x (0111) is set, (b) lowercase basename contains umber-finch,
// (c) container/shared-object/executable extension (including .so.*), or
// (d) extensionless after index 0 (including .hidden-elf) with size >= 4096.
func isBinaryCandidate(path string, info fs.FileInfo) bool {
	if !info.Mode().IsRegular() || info.Size() < 128 {
		return false
	}
	if info.Mode()&0o111 != 0 {
		return true
	}
	lowerBase := strings.ToLower(filepath.Base(path))
	if strings.Contains(lowerBase, markerUmberFinch) {
		return true
	}
	if isSharedObjectOrContainerExt(lowerBase) {
		return true
	}
	ext := effectiveExt(lowerBase)
	if ext == ".exe" {
		return true
	}
	return ext == "" && info.Size() >= 4096
}

type binaryCandidate struct {
	reportPath string
	targetPath string
}

func scanFileForSignatures(ctx context.Context, targetPath string, reportPath string, maxBytes int64, includeSDK bool) ([]string, Severity, bool, error) {
	f, finfo, err := openRegularNoFollow(targetPath)
	if err != nil {
		return nil, SeverityLow, false, nil
	}
	defer f.Close()

	if maxBytes > 0 && finfo.Size() > maxBytes {
		return nil, SeverityLow, false, nil
	}
	return scanReaderForSignatures(ctx, f, reportPath, maxBytes, includeSDK)
}

func scanReaderForSignatures(ctx context.Context, f *os.File, reportPath string, maxBytes int64, includeSDK bool) ([]string, Severity, bool, error) {
	var header [4]byte
	n, err := io.ReadFull(f, header[:])
	if err != nil || n < 2 {
		return nil, SeverityLow, false, nil
	}
	if !hasExecutableOrContainerHeader(reportPath, header[:n]) {
		return nil, SeverityLow, false, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, SeverityLow, false, nil
	}

	var reader io.Reader = f
	if maxBytes > 0 {
		reader = io.LimitReader(f, maxBytes)
	}

	const chunkSize = 1024 * 1024
	const overlap = 128
	buf := make([]byte, chunkSize+overlap)
	lowerBuf := make([]byte, chunkSize+overlap)
	carry := 0
	matched := make(map[string]Severity)

	for {
		if err := ctx.Err(); err != nil {
			return nil, SeverityLow, true, err
		}
		readN, readErr := reader.Read(buf[carry:])
		total := carry + readN
		if total > 0 {
			window := buf[:total]
			for i, b := range window {
				if b >= 'A' && b <= 'Z' {
					lowerBuf[i] = b + ('a' - 'A')
				} else {
					lowerBuf[i] = b
				}
			}
			lowerWin := lowerBuf[:total]

			for _, rule := range binarySignatures {
				if rule.sdkOnly && !includeSDK {
					continue
				}
				if _, already := matched[rule.name]; already {
					continue
				}
				if bytes.Contains(lowerWin, rule.asciiNeedle) || bytes.Contains(lowerWin, rule.utf16LENeedle) {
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

func scanBinarySignatures(
	ctx context.Context,
	cfg Config,
	fixtureRootReal string,
	self selfIdentity,
	seenInodes map[fileID]bool,
) (int, int, []Finding, error) {
	pathsCh := make(chan binaryCandidate, 256)
	findingsCh := make(chan Finding, 64)

	var statsMu sync.Mutex
	inspected := 0
	binScanned := 0

	maxBytes := cfg.MaxBinaryBytes
	if maxBytes <= 0 {
		maxBytes = 600 * 1024 * 1024
	}

	workers := cfg.Workers
	if workers <= 0 {
		workers = 4
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cand := range pathsCh {
				if ctx.Err() != nil {
					continue
				}
				markers, sev, wasBin, err := scanFileForSignatures(ctx, cand.targetPath, cand.reportPath, maxBytes, cfg.IncludeSDKRefs)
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
						Path:     cand.reportPath,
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

	seenWalkPaths := make(map[string]bool)
	seenTargetPaths := make(map[string]bool)
	if self.path != "" {
		seenTargetPaths[self.path] = true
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
			if path != root && filepath.Base(filepath.Dir(path)) == "node_modules" && name != ".bin" && name != "@anthropic-ai" {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if skipDirNames[name] {
					return filepath.SkipDir
				}
				return nil
			}

			cleanWalkPath := filepath.Clean(path)
			if seenWalkPaths[cleanWalkPath] {
				return nil
			}
			seenWalkPaths[cleanWalkPath] = true

			targetPath, info, ok := resolveRegularTarget(path, fixtureRootReal)
			if !ok {
				return nil
			}
			if self.matches(targetPath, info) {
				return nil
			}

			statsMu.Lock()
			inspected++
			statsMu.Unlock()

			lowerName := strings.ToLower(name)
			if lowerName == fileUmberFinchBin || lowerName == fileUmberFinchJSON || lowerName == fileUmberFinch3JSON {
				findingsCh <- Finding{
					Severity: SeverityHigh,
					Category: categoryUmberFinchArtifact,
					Path:     path,
					Reason:   "Umber Finch payload or execution receipt file found",
					Markers:  []string{name},
				}
			}

			if info.Size() > maxBytes || !isBinaryCandidate(path, info) {
				return nil
			}
			if id, hasID := fileIdentity(info); hasID {
				if seenInodes[id] {
					return nil
				}
				seenInodes[id] = true
			} else {
				cleanTarget := filepath.Clean(targetPath)
				if seenTargetPaths[cleanTarget] {
					return nil
				}
				seenTargetPaths[cleanTarget] = true
			}

			select {
			case pathsCh <- binaryCandidate{
				reportPath: path,
				targetPath: targetPath,
			}:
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
