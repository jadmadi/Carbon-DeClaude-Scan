// Package updater implements a 24-hour cached release check and SHA-256 verified binary upgrade.
package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultTTL enforces at most one remote tag check every 24 hours.
	DefaultTTL = 24 * time.Hour
	// CheckTimeout bounds background check latency so CLI startup stays fast.
	CheckTimeout = 2 * time.Second
	// UpgradeTimeout bounds binary download time during explicit self-upgrade.
	UpgradeTimeout = 60 * time.Second
	// maxBinaryBytes caps downloaded release binaries at 64 MiB.
	maxBinaryBytes = 64 * 1024 * 1024
	// maxChecksumsBytes caps checksums.txt at 1 MiB.
	maxChecksumsBytes = 1 * 1024 * 1024
)

// State stores the cached update check timestamp and release metadata.
type State struct {
	LastChecked   time.Time `json:"last_checked"`
	LatestVersion string    `json:"latest_version"`
	ReleaseURL    string    `json:"release_url"`
	Highlights    string    `json:"highlights"`
}

// Notice represents an actionable upgrade offer when a newer tag exists.
type Notice struct {
	CurrentVersion string
	LatestVersion  string
	ReleaseURL     string
	Highlights     string
	UpgradeCommand string
}

// Options configures endpoints and local state paths (overridable in tests).
type Options struct {
	Repo          string
	APIBaseURL    string
	DownloadBase  string
	CacheFilePath string
	Now           func() time.Time
	HTTPClient    *http.Client
}

// DefaultCachePath resolves an XDG-compliant cache path with mode 0600 files.
func DefaultCachePath() string {
	if dir := os.Getenv("XDG_CACHE_HOME"); dir != "" {
		return filepath.Join(dir, "carbon-declaude-scan", "update_check.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "carbon-declaude-scan", "update_check.json")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("carbon-declaude-scan-%d-update.json", os.Getuid()))
}

func withDefaults(opts Options) Options {
	if opts.Repo == "" {
		opts.Repo = "jadmadi/Carbon-DeClaude-Scan"
	}
	if opts.APIBaseURL == "" {
		opts.APIBaseURL = "https://api.github.com"
	}
	if opts.DownloadBase == "" {
		opts.DownloadBase = "https://github.com"
	}
	if opts.CacheFilePath == "" {
		opts.CacheFilePath = DefaultCachePath()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: CheckTimeout}
	}
	return opts
}

// LoadState reads cached check state from disk.
func LoadState(path string) (State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return State{}, fmt.Errorf("read update cache: %w", err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, fmt.Errorf("decode update cache: %w", err)
	}
	return st, nil
}

// SaveState atomically persists check state with mode 0600.
func SaveState(path string, st State) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir cache dir: %w", err)
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode update cache: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".update-check-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp cache file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp cache file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp cache file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp cache file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename cache file: %w", err)
	}
	return nil
}

// CheckDaily returns an upgrade notice when a newer semantic release exists,
// consulting the local 24h cache first so network requests run at most once a day.
func CheckDaily(ctx context.Context, currentVersion string, opts Options) (*Notice, error) {
	opts = withDefaults(opts)
	now := opts.Now()

	st, err := LoadState(opts.CacheFilePath)
	if err != nil || now.Sub(st.LastChecked) >= DefaultTTL {
		fetched, fetchErr := fetchLatestRelease(ctx, opts)
		if fetchErr != nil {
			return nil, fetchErr
		}
		st = fetched
		_ = SaveState(opts.CacheFilePath, st)
	}

	if !IsNewer(currentVersion, st.LatestVersion) {
		return nil, nil
	}
	return &Notice{
		CurrentVersion: cleanVer(currentVersion),
		LatestVersion:  cleanVer(st.LatestVersion),
		ReleaseURL:     st.ReleaseURL,
		Highlights:     st.Highlights,
		UpgradeCommand: "carbon-declaude-scan upgrade",
	}, nil
}

type githubReleasePayload struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
	Body    string `json:"body"`
}

func fetchLatestRelease(ctx context.Context, opts Options) (State, error) {
	reqCtx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()

	url := fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(opts.APIBaseURL, "/"), opts.Repo)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return State{}, fmt.Errorf("build release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "carbon-declaude-scan-updater")

	resp, err := opts.HTTPClient.Do(req)
	if err != nil {
		return State{}, fmt.Errorf("fetch latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return State{}, fmt.Errorf("latest release returned HTTP %d", resp.StatusCode)
	}

	var payload githubReleasePayload
	dec := json.NewDecoder(io.LimitReader(resp.Body, 256*1024))
	if err := dec.Decode(&payload); err != nil {
		return State{}, fmt.Errorf("decode release json: %w", err)
	}

	return State{
		LastChecked:   opts.Now(),
		LatestVersion: payload.TagName,
		ReleaseURL:    payload.HTMLURL,
		Highlights:    summarizeReleaseBody(payload.Body),
	}, nil
}

func summarizeReleaseBody(body string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "- ")
		trimmed = strings.TrimPrefix(trimmed, "* ")
		if len(trimmed) > 140 {
			return trimmed[:137] + "..."
		}
		return trimmed
	}
	return "Faster signature scanning and updated Anthropic/Claude forensic markers."
}

// AssetName returns the deterministic release binary asset filename for goos/goarch.
func AssetName(goos string, goarch string) (string, error) {
	switch goos {
	case "linux", "darwin":
		if goarch != "amd64" && goarch != "arm64" {
			return "", fmt.Errorf("unsupported architecture %s/%s", goos, goarch)
		}
		return fmt.Sprintf("carbon-declaude-scan-%s-%s", goos, goarch), nil
	case "windows":
		if goarch != "amd64" {
			return "", fmt.Errorf("unsupported architecture %s/%s", goos, goarch)
		}
		return "carbon-declaude-scan-windows-amd64.exe", nil
	default:
		return "", fmt.Errorf("unsupported operating system %s", goos)
	}
}

// SelfUpgrade downloads the latest release binary, verifies its SHA-256 checksum
// against checksums.txt, and atomically replaces targetPath.
func SelfUpgrade(ctx context.Context, currentVersion string, targetPath string, opts Options) (string, error) {
	opts = withDefaults(opts)
	upCtx, cancel := context.WithTimeout(ctx, UpgradeTimeout)
	defer cancel()

	client := opts.HTTPClient
	if client.Timeout < UpgradeTimeout {
		client = &http.Client{Timeout: UpgradeTimeout}
		opts.HTTPClient = client
	}

	st, err := fetchLatestRelease(upCtx, opts)
	if err != nil {
		return "", err
	}
	_ = SaveState(opts.CacheFilePath, st)

	if !IsNewer(currentVersion, st.LatestVersion) {
		return "", nil
	}

	asset, err := AssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}

	tag := st.LatestVersion
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	baseURL := fmt.Sprintf("%s/%s/releases/download/%s", strings.TrimRight(opts.DownloadBase, "/"), opts.Repo, tag)

	checksumsRaw, err := downloadBytes(upCtx, client, baseURL+"/checksums.txt", maxChecksumsBytes)
	if err != nil {
		return "", fmt.Errorf("download checksums.txt: %w", err)
	}
	expectedHash, err := lookupChecksum(string(checksumsRaw), asset)
	if err != nil {
		return "", err
	}

	binBytes, err := downloadBytes(upCtx, client, baseURL+"/"+asset, maxBinaryBytes)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", asset, err)
	}
	sum := sha256.Sum256(binBytes)
	actualHash := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actualHash, expectedHash) {
		return "", fmt.Errorf("checksum mismatch for %s: got %s, want %s", asset, actualHash, expectedHash)
	}

	if targetPath == "" {
		exe, exeErr := os.Executable()
		if exeErr != nil {
			return "", fmt.Errorf("locate current executable: %w", exeErr)
		}
		resolved, symErr := filepath.EvalSymlinks(exe)
		if symErr == nil && resolved != "" {
			targetPath = resolved
		} else {
			targetPath = exe
		}
	}

	info, err := os.Lstat(targetPath)
	if err != nil {
		return "", fmt.Errorf("stat target binary: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("refusing to overwrite unverified symlink target")
	}

	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".carbon-declaude-scan-upgrade-*")
	if err != nil {
		return "", fmt.Errorf("create staging binary in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(binBytes); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("write staging binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("chmod staging binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close staging binary: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return "", fmt.Errorf("replace binary %s: %w", targetPath, err)
	}
	return cleanVer(st.LatestVersion), nil
}

func downloadBytes(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "carbon-declaude-scan-updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, url)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("payload exceeds %d byte limit", limit)
	}
	return data, nil
}

func lookupChecksum(checksumsText string, assetName string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(checksumsText))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 {
			candidate := strings.TrimPrefix(fields[1], "*")
			if filepath.Base(candidate) == assetName {
				return strings.ToLower(fields[0]), nil
			}
		}
	}
	return "", fmt.Errorf("asset %s not found in checksums.txt", assetName)
}

func cleanVer(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	return v
}

// IsNewer compares two Maj.Min.Patch versions without external semver modules.
func IsNewer(current string, candidate string) bool {
	cMaj, cMin, cPat, ok1 := parseTriplet(current)
	nMaj, nMin, nPat, ok2 := parseTriplet(candidate)
	if !ok1 || !ok2 {
		return false
	}
	if nMaj != cMaj {
		return nMaj > cMaj
	}
	if nMin != cMin {
		return nMin > cMin
	}
	return nPat > cPat
}

func parseTriplet(v string) (int, int, int, bool) {
	parts := strings.Split(cleanVer(v), ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}
