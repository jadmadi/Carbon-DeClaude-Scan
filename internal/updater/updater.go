// Package updater implements a 24-hour cached release check and Sigstore-verified binary upgrade.
package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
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
	// maxSigBytes caps checksums.txt.sig at 16 KiB.
	maxSigBytes = 16 * 1024
	// maxCertBytes caps checksums.txt.pem at 64 KiB.
	maxCertBytes = 64 * 1024
	// maxCacheBytes caps local update_check.json reads at 64 KiB.
	maxCacheBytes = 64 * 1024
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

// Options configures endpoints, trust roots, and local state paths (overridable in tests).
type Options struct {
	Repo          string
	APIBaseURL    string
	DownloadBase  string
	CacheFilePath string
	Now           func() time.Time
	HTTPClient    *http.Client
	FulcioRoots   *x509.CertPool
}

// DefaultCachePath resolves a private XDG-compliant cache path, returning empty
// when neither an absolute XDG_CACHE_HOME nor an absolute user home directory exists.
func DefaultCachePath() string {
	if dir := os.Getenv("XDG_CACHE_HOME"); dir != "" && filepath.IsAbs(dir) {
		return filepath.Join(dir, "carbon-declaude-scan", "update_check.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && filepath.IsAbs(home) {
		return filepath.Join(home, ".cache", "carbon-declaude-scan", "update_check.json")
	}
	return ""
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
	opts.HTTPClient = secureHTTPClient(opts.HTTPClient, CheckTimeout, opts)
	return opts
}

func secureHTTPClient(base *http.Client, minTimeout time.Duration, opts Options) *http.Client {
	var cloned http.Client
	var callerRedirect func(req *http.Request, via []*http.Request) error
	if base != nil {
		cloned = *base
		callerRedirect = base.CheckRedirect
	}
	if cloned.Timeout < minTimeout {
		cloned.Timeout = minTimeout
	}

	apiHost, apiScheme := parseEndpointHostScheme(opts.APIBaseURL)
	dlHost, dlScheme := parseEndpointHostScheme(opts.DownloadBase)

	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return errors.New("refusing HTTPS to HTTP redirect downgrade")
		}

		targetHost := strings.ToLower(req.URL.Host)
		targetHostname := strings.ToLower(req.URL.Hostname())
		targetPort := req.URL.Port()
		scheme := strings.ToLower(req.URL.Scheme)

		allowedCustomHTTP := scheme == "http" &&
			((apiHost != "" && apiScheme == "http" && targetHost == apiHost) ||
				(dlHost != "" && dlScheme == "http" && targetHost == dlHost))

		if scheme != "https" && !allowedCustomHTTP {
			return fmt.Errorf("refusing redirect to non-HTTPS scheme %q", req.URL.Scheme)
		}

		allowedHost := (apiHost != "" && targetHost == apiHost) ||
			(dlHost != "" && targetHost == dlHost) ||
			(scheme == "https" && (targetPort == "" || targetPort == "443") && isAllowedGitHubHost(targetHostname))

		if !allowedHost {
			return fmt.Errorf("refusing redirect to untrusted host %q", req.URL.Host)
		}

		if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
		}
		if callerRedirect != nil {
			return callerRedirect(req, via)
		}
		return nil
	}
	return &cloned
}

func parseEndpointHostScheme(rawURL string) (string, string) {
	if rawURL == "" {
		return "", ""
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", ""
	}
	return strings.ToLower(u.Host), strings.ToLower(u.Scheme)
}

func isAllowedGitHubHost(hostname string) bool {
	switch hostname {
	case "api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return true
	default:
		return false
	}
}

// LoadState safely reads bounded, UID-verified cached check state from disk.
func LoadState(path string) (State, error) {
	if path == "" {
		return State{}, errors.New("update cache path unavailable")
	}
	f, err := openSafeCacheFile(path)
	if err != nil {
		return State{}, fmt.Errorf("open update cache: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxCacheBytes+1))
	if err != nil {
		return State{}, fmt.Errorf("read update cache: %w", err)
	}
	if len(raw) > maxCacheBytes {
		return State{}, fmt.Errorf("update cache exceeds %d byte limit", maxCacheBytes)
	}

	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, fmt.Errorf("decode update cache: %w", err)
	}
	return st, nil
}

// SaveState atomically persists check state with mode 0600, skipping disk writes when path is empty.
func SaveState(path string, st State) error {
	if path == "" {
		return nil
	}
	if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to overwrite symlinked update cache")
	}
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
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp cache file: %w", err)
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
	if err != nil || st.LastChecked.IsZero() || st.LastChecked.After(now) || now.Sub(st.LastChecked) >= DefaultTTL {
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
	curBare := cleanVer(currentVersion)
	latBare := cleanVer(st.LatestVersion)
	relURL := sanitizeReleaseURL(st.ReleaseURL, opts.Repo, latBare)
	return &Notice{
		CurrentVersion: curBare,
		LatestVersion:  latBare,
		ReleaseURL:     relURL,
		Highlights:     sanitizeTerminalText(st.Highlights),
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

	apiURL := fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(opts.APIBaseURL, "/"), opts.Repo)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, apiURL, nil)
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
		LatestVersion: sanitizeTerminalText(strings.TrimSpace(payload.TagName)),
		ReleaseURL:    sanitizeTerminalText(strings.TrimSpace(payload.HTMLURL)),
		Highlights:    summarizeReleaseBody(payload.Body),
	}, nil
}

func summarizeReleaseBody(body string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "- ")
		trimmed = strings.TrimPrefix(trimmed, "* ")
		clean := strings.TrimSpace(sanitizeTerminalText(trimmed))
		if clean == "" {
			continue
		}
		if len(clean) > 140 {
			cut := 137
			for cut > 0 && !utf8.RuneStart(clean[cut]) {
				cut--
			}
			return clean[:cut] + "..."
		}
		return clean
	}
	return "Faster signature scanning and updated Anthropic/Claude forensic markers."
}

func sanitizeReleaseURL(rawURL string, repo string, bareVersion string) string {
	clean := strings.TrimSpace(sanitizeTerminalText(rawURL))
	if strings.HasPrefix(clean, "https://") || strings.HasPrefix(clean, "http://") {
		return clean
	}
	if isValidRepoSlug(repo) && bareVersion != "" {
		return fmt.Sprintf("https://github.com/%s/releases/tag/v%s", repo, bareVersion)
	}
	return ""
}

// sanitizeTerminalText scrubs C0 (<0x20), DEL (0x7f), C1 (U+0080..0x9F),
// invalid UTF-8 bytes, and Unicode BiDi control runes to prevent terminal injection.
func sanitizeTerminalText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		i += width
		if (r == utf8.RuneError && width == 1) || isUnsafeTerminalRune(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isUnsafeTerminalRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
		return true
	}
	return r == 0x200e || r == 0x200f || r == 0x061c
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

// SelfUpgrade downloads the latest release binary, authenticates checksums.txt via
// Sigstore Fulcio keyless signature verification, verifies the binary SHA-256 digest,
// and atomically replaces targetPath inside a validated parent directory.
func SelfUpgrade(ctx context.Context, currentVersion string, targetPath string, opts Options) (string, error) {
	opts = withDefaults(opts)
	if !isValidRepoSlug(opts.Repo) {
		return "", fmt.Errorf("invalid repository slug %q", opts.Repo)
	}

	upCtx, cancel := context.WithTimeout(ctx, UpgradeTimeout)
	defer cancel()

	client := secureHTTPClient(opts.HTTPClient, UpgradeTimeout, opts)
	opts.HTTPClient = client

	st, err := fetchLatestRelease(upCtx, opts)
	if err != nil {
		return "", err
	}
	_ = SaveState(opts.CacheFilePath, st)

	maj, min, pat, ok := parseTriplet(st.LatestVersion)
	if !ok {
		return "", fmt.Errorf("invalid release tag %q", st.LatestVersion)
	}
	canonicalVer := fmt.Sprintf("%d.%d.%d", maj, min, pat)
	canonicalTag := fmt.Sprintf("v%d.%d.%d", maj, min, pat)

	if !IsNewer(currentVersion, canonicalTag) {
		return "", nil
	}

	asset, err := AssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}

	baseURL := fmt.Sprintf("%s/%s/releases/download/%s", strings.TrimRight(opts.DownloadBase, "/"), opts.Repo, canonicalTag)

	checksumsRaw, err := downloadBytes(upCtx, client, baseURL+"/checksums.txt", maxChecksumsBytes)
	if err != nil {
		return "", fmt.Errorf("download checksums.txt: %w", err)
	}
	sigRaw, err := downloadBytes(upCtx, client, baseURL+"/checksums.txt.sig", maxSigBytes)
	if err != nil {
		return "", fmt.Errorf("download checksums.txt.sig: %w", err)
	}
	certRaw, err := downloadBytes(upCtx, client, baseURL+"/checksums.txt.pem", maxCertBytes)
	if err != nil {
		return "", fmt.Errorf("download checksums.txt.pem: %w", err)
	}
	if err := verifyChecksumsSignature(checksumsRaw, sigRaw, certRaw, opts.Repo, canonicalTag, opts.FulcioRoots); err != nil {
		return "", fmt.Errorf("verify checksums.txt signature: %w", err)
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
		if symErr != nil || resolved == "" {
			return "", fmt.Errorf("resolve executable symlink: %w", symErr)
		}
		targetPath = resolved
	}

	info, err := os.Lstat(targetPath)
	if err != nil {
		return "", fmt.Errorf("stat target binary: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("refusing to overwrite unverified symlink target")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("refusing to overwrite non-regular target file")
	}

	dir := filepath.Dir(targetPath)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("stat parent directory %s: %w", dir, err)
	}
	if err := verifySafeParentDir(dirInfo); err != nil {
		return "", fmt.Errorf("unsafe upgrade directory %s: %w", dir, err)
	}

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
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("sync staging binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close staging binary: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return "", fmt.Errorf("replace binary %s: %w", targetPath, err)
	}
	return canonicalVer, nil
}

func downloadBytes(ctx context.Context, client *http.Client, targetURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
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
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, targetURL)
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
	if assetName == "" || strings.ContainsAny(assetName, "/\\") {
		return "", fmt.Errorf("invalid asset filename %q", assetName)
	}

	sc := bufio.NewScanner(strings.NewReader(checksumsText))
	foundHash := ""

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return "", fmt.Errorf("malformed checksums.txt line: %q", line)
		}
		digest := fields[0]
		candidate := strings.TrimPrefix(fields[1], "*")
		if candidate == "" || strings.ContainsAny(candidate, "/\\") {
			return "", fmt.Errorf("invalid asset path %q in checksums.txt", fields[1])
		}
		if len(digest) != 64 {
			return "", fmt.Errorf("invalid sha256 length for %s", candidate)
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return "", fmt.Errorf("invalid sha256 hex for %s: %w", candidate, err)
		}
		if candidate == assetName {
			if foundHash != "" {
				return "", fmt.Errorf("duplicate checksum entry for %s", assetName)
			}
			foundHash = strings.ToLower(digest)
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("scan checksums.txt: %w", err)
	}
	if foundHash == "" {
		return "", fmt.Errorf("asset %s not found in checksums.txt", assetName)
	}
	return foundHash, nil
}

func cleanVer(v string) string {
	maj, min, pat, ok := parseTriplet(v)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", maj, min, pat)
}

// IsNewer compares two strict Maj.Min.Patch versions without external semver modules.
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

// parseTriplet strictly validates ^v?[0-9]+\.[0-9]+\.[0-9]+$ with no suffixes or path characters.
func parseTriplet(v string) (int, int, int, bool) {
	v = strings.TrimPrefix(v, "v")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	for _, p := range parts {
		if p == "" {
			return 0, 0, 0, false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return 0, 0, 0, false
			}
		}
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}
