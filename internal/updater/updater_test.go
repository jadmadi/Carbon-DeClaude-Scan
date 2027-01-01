package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckDailyUses24HourCacheAndDetectsUpdates(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"tag_name":"v0.2.0","html_url":"https://github.com/jadmadi/Carbon-DeClaude-Scan/releases/tag/v0.2.0","body":"- Adds Windows registry persistence checks"}`)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	cachePath := filepath.Join(tmp, "update_check.json")
	fixedNow := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	opts := Options{
		Repo:          "jadmadi/Carbon-DeClaude-Scan",
		APIBaseURL:    srv.URL,
		CacheFilePath: cachePath,
		Now:           func() time.Time { return fixedNow },
		HTTPClient:    srv.Client(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	notice, err := CheckDaily(ctx, "0.1.0", opts)
	if err != nil {
		t.Fatalf("first CheckDaily failed: %v", err)
	}
	if notice == nil || notice.LatestVersion != "0.2.0" {
		t.Fatalf("expected upgrade notice for 0.2.0, got %+v", notice)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP call, got %d", hits.Load())
	}

	// Second call 2 hours later must use cached file with zero HTTP traffic.
	opts.Now = func() time.Time { return fixedNow.Add(2 * time.Hour) }
	notice2, err := CheckDaily(ctx, "0.1.0", opts)
	if err != nil || notice2 == nil {
		t.Fatalf("cached CheckDaily failed: notice=%+v err=%v", notice2, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit without HTTP call, got %d calls", hits.Load())
	}

	// Negative case: when already on 0.2.0, no notice is returned.
	noNotice, err := CheckDaily(ctx, "0.2.0", opts)
	if err != nil || noNotice != nil {
		t.Fatalf("expected nil notice on current version, got %+v err=%v", noNotice, err)
	}
}

func TestSelfUpgradeVerifiesSHA256AndRejectsTamperedBinary(t *testing.T) {
	asset, err := AssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skipf("unsupported platform in test: %v", err)
	}

	validPayload := []byte("#!/bin/sh\necho upgraded-0.2.0\n")
	sum := sha256.Sum256(validPayload)
	goodHash := hex.EncodeToString(sum[:])

	tamperedMode := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/jadmadi/Carbon-DeClaude-Scan/releases/latest":
			_, _ = fmt.Fprint(w, `{"tag_name":"v0.2.0","html_url":"https://example.test/v0.2.0","body":"- Faster Mach-O scanner"}`)
		case "/jadmadi/Carbon-DeClaude-Scan/releases/download/v0.2.0/checksums.txt":
			_, _ = fmt.Fprintf(w, "%s  %s\n", goodHash, asset)
		case "/jadmadi/Carbon-DeClaude-Scan/releases/download/v0.2.0/" + asset:
			if tamperedMode {
				_, _ = w.Write([]byte("CORRUPTED-PAYLOAD"))
				return
			}
			_, _ = w.Write(validPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	target := filepath.Join(tmp, "carbon-declaude-scan")
	original := []byte("original-binary")
	if err := os.WriteFile(target, original, 0o755); err != nil {
		t.Fatalf("write target: %v", err)
	}

	opts := Options{
		Repo:          "jadmadi/Carbon-DeClaude-Scan",
		APIBaseURL:    srv.URL,
		DownloadBase:  srv.URL,
		CacheFilePath: filepath.Join(tmp, "cache.json"),
		HTTPClient:    srv.Client(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Negative case: tampered download must fail and preserve original binary untouched.
	tamperedMode = true
	if _, err := SelfUpgrade(ctx, "0.1.0", target, opts); err == nil {
		t.Fatal("expected error on tampered checksum, got nil")
	}
	afterFail, _ := os.ReadFile(target)
	if string(afterFail) != string(original) {
		t.Fatalf("original binary modified after failed checksum: got %q", string(afterFail))
	}

	// Positive case: valid SHA-256 replaces binary atomically.
	tamperedMode = false
	ver, err := SelfUpgrade(ctx, "0.1.0", target, opts)
	if err != nil {
		t.Fatalf("SelfUpgrade failed: %v", err)
	}
	if ver != "0.2.0" {
		t.Fatalf("expected upgraded version 0.2.0, got %q", ver)
	}
	afterOK, _ := os.ReadFile(target)
	if string(afterOK) != string(validPayload) {
		t.Fatalf("upgraded binary mismatch: got %q", string(afterOK))
	}
}
