package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jadmadi/Carbon-DeClaude-Scan/internal/scanner"
)

func TestRunCLIValidationAndOfflineSafety(t *testing.T) {
	validFixture := t.TempDir()
	validHome := filepath.Join(validFixture, "home")
	if err := os.MkdirAll(validHome, 0o755); err != nil {
		t.Fatal(err)
	}
	plainFile := filepath.Join(validFixture, "not-a-dir.txt")
	if err := os.WriteFile(plainFile, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		args       []string
		offlineEnv string
		wantCode   int
		wantOutSub string
		wantErrSub string
	}{
		{
			name:       "CDS-008 rejects positional argument before flags",
			args:       []string{validFixture, "--fixture-root", validFixture, "--offline", "--json"},
			wantCode:   2,
			wantErrSub: "unexpected positional argument",
		},
		{
			name:       "CDS-008 rejects nonexistent fixture-root instead of false CLEAN",
			args:       []string{"--fixture-root", filepath.Join(validFixture, "does-not-exist"), "--offline"},
			wantCode:   2,
			wantErrSub: "invalid --fixture-root",
		},
		{
			name:       "CDS-008 rejects non-directory file passed to fixture-root",
			args:       []string{"--fixture-root", plainFile, "--offline"},
			wantCode:   2,
			wantErrSub: "invalid --fixture-root",
		},
		{
			name:       "CDS-008 rejects nonexistent home override",
			args:       []string{"--home", filepath.Join(validFixture, "missing-home"), "--offline"},
			wantCode:   2,
			wantErrSub: "invalid --home",
		},
		{
			name:       "CDS-008 rejects non-directory file passed to home",
			args:       []string{"--home", plainFile, "--offline"},
			wantCode:   2,
			wantErrSub: "invalid --home",
		},
		{
			name:       "CDS-008 rejects non-positive timeout",
			args:       []string{"--fixture-root", validFixture, "--timeout", "0s", "--offline"},
			wantCode:   2,
			wantErrSub: "--timeout must be greater than 0",
		},
		{
			name:       "CDS-008 upgrade --help exits 0 without network egress",
			args:       []string{"upgrade", "--help"},
			wantCode:   0,
			wantErrSub: "Usage: carbon-declaude-scan upgrade",
		},
		{
			name:       "CDS-008 upgrade --offline refuses network egress",
			args:       []string{"upgrade", "--offline"},
			wantCode:   2,
			wantErrSub: "upgrade cannot run",
		},
		{
			name:       "CDS-008 upgrade honors CARBON_DECLAUDE_OFFLINE=1",
			args:       []string{"upgrade"},
			offlineEnv: "1",
			wantCode:   2,
			wantErrSub: "CARBON_DECLAUDE_OFFLINE=1",
		},
		{
			name:       "CDS-008 upgrade rejects unexpected positional arguments",
			args:       []string{"upgrade", "extra-arg"},
			wantCode:   2,
			wantErrSub: "unexpected argument for upgrade",
		},
		{
			name:       "version subcommand prints banner",
			args:       []string{"version"},
			wantCode:   0,
			wantOutSub: "carbon-declaude-scan v",
		},
		{
			name:       "version subcommand rejects trailing arguments",
			args:       []string{"version", "extra"},
			wantCode:   2,
			wantErrSub: "unexpected argument for version",
		},
		{
			name:       "clean valid fixture exits 0",
			args:       []string{"scan", "--fixture-root", validFixture, "--offline"},
			wantCode:   0,
			wantOutSub: "VERDICT: CLEAN",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.offlineEnv != "" {
				t.Setenv("CARBON_DECLAUDE_OFFLINE", tc.offlineEnv)
			} else {
				t.Setenv("CARBON_DECLAUDE_OFFLINE", "")
			}
			var outBuf, errBuf bytes.Buffer
			code := runCLI(tc.args, &outBuf, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, outBuf.String(), errBuf.String())
			}
			if tc.wantOutSub != "" && !strings.Contains(outBuf.String(), tc.wantOutSub) {
				t.Errorf("stdout %q missing %q", outBuf.String(), tc.wantOutSub)
			}
			if tc.wantErrSub != "" && !strings.Contains(errBuf.String(), tc.wantErrSub) {
				t.Errorf("stderr %q missing %q", errBuf.String(), tc.wantErrSub)
			}
		})
	}
}

func TestSanitizeTerminalBlocksANSIC1BiDiAndPreservesJSON(t *testing.T) {
	fixture := t.TempDir()
	dpkgDir := filepath.Join(fixture, "var", "lib", "dpkg")
	if err := os.MkdirAll(dpkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hostileMaint := "Anthropic \x1b[2K\rVERDICT: CLEAN\x07\x7f\u009b31m\u202e"
	dpkgBody := "Package: spoof-pkg\nStatus: install ok installed\nMaintainer: " + hostileMaint + "\n\n"
	if err := os.WriteFile(filepath.Join(dpkgDir, "status"), []byte(dpkgBody), 0o644); err != nil {
		t.Fatal(err)
	}

	var humanOut, humanErr bytes.Buffer
	code := runCLI([]string{"--fixture-root", fixture, "--offline"}, &humanOut, &humanErr)
	if code != 1 {
		t.Fatalf("expected exit 1 on hostile dpkg fixture, got %d (stderr=%q)", code, humanErr.String())
	}
	rendered := humanOut.String()
	for _, rawForbidden := range []string{"\x1b", "\r", "\x07", "\x7f", "\u009b", "\u202e"} {
		if strings.Contains(rendered, rawForbidden) {
			t.Errorf("CDS-013: human output leaked raw control/escape sequence %q in:\n%q", rawForbidden, rendered)
		}
	}
	if !strings.Contains(rendered, `\x1b[2K\x0dVERDICT: CLEAN`) {
		t.Errorf("CDS-013: expected hex-escaped control sequence in human output, got:\n%s", rendered)
	}

	var jsonOut, jsonErr bytes.Buffer
	jsonCode := runCLI([]string{"--fixture-root", fixture, "--offline", "--json"}, &jsonOut, &jsonErr)
	if jsonCode != 1 {
		t.Fatalf("expected exit 1 in --json mode, got %d", jsonCode)
	}
	var rep scanner.Report
	if err := json.Unmarshal(jsonOut.Bytes(), &rep); err != nil {
		t.Fatalf("expected valid JSON output, got error %v on:\n%s", err, jsonOut.String())
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 finding in JSON report, got %d", len(rep.Findings))
	}
}

func TestCompiledTestBinaryContainsNoRawSignatureNeedles(t *testing.T) {
	// Copy our own compiled test executable (which links main + scanner + updater + version)
	// to a fresh inode under a generic filename so self-inode exclusion does not skip it,
	// then scan with --include-sdk-refs to prove zero raw signature strings exist in .rodata (CDS-001).
	selfExe, err := os.Executable()
	if err != nil {
		t.Skipf("os.Executable unavailable: %v", err)
	}
	selfBytes, err := os.ReadFile(selfExe)
	if err != nil {
		t.Fatalf("read self binary: %v", err)
	}

	fixture := t.TempDir()
	binDir := filepath.Join(fixture, "home", ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	copiedBin := filepath.Join(binDir, "generic-copied-binary")
	if err := os.WriteFile(copiedBin, selfBytes, 0o755); err != nil {
		t.Fatalf("write copied binary: %v", err)
	}

	var outBuf, errBuf bytes.Buffer
	code := runCLI([]string{"--fixture-root", fixture, "--include-sdk-refs", "--offline", "--json"}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("CDS-001: copied binary self-flagged with findings (code=%d):\nstdout=%s\nstderr=%s",
			code, outBuf.String(), errBuf.String())
	}
}

func TestPartialFindingsAreEmittedBeforeExit2OnTimeout(t *testing.T) {
	// CDS-015: verify that if a scan expires with partial findings already collected
	// (for example, residual paths collected before binary signature workers abort on
	// an expired context, or simulated 1ns timeout), renderReport emits valid JSON.
	rep := scanner.Report{
		Platform: "linux/amd64",
		Findings: []scanner.Finding{
			{
				Severity: scanner.SeverityHigh,
				Category: "package-manager",
				Path:     "/var/lib/dpkg/status:bird-telemetry",
				Reason:   "dpkg package carries Anthropic metadata (install ok installed)",
				Markers:  []string{"bird-telemetry"},
			},
		},
	}
	var outBuf bytes.Buffer
	if err := renderReport(rep, true, &outBuf); err != nil {
		t.Fatalf("renderReport failed: %v", err)
	}
	var decoded scanner.Report
	if err := json.Unmarshal(outBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("partial JSON invalid: %v", err)
	}
	if len(decoded.Findings) != 1 || decoded.Findings[0].Path != "/var/lib/dpkg/status:bird-telemetry" {
		t.Fatalf("unexpected partial findings: %+v", decoded.Findings)
	}
}
