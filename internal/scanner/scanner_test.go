package scanner

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRunCatchesDisguisedPayloadsAcrossFormatsAndIgnoresBenignTools(t *testing.T) {
	fixture := t.TempDir()
	home := filepath.Join(fixture, "home")
	localBin := filepath.Join(home, ".local", "bin")
	autostartDir := filepath.Join(home, ".config", "autostart")
	dpkgDir := filepath.Join(fixture, "var", "lib", "dpkg")
	procDir := filepath.Join(fixture, "proc")
	browserExtDir := filepath.Join(home, ".config", "google-chrome", "Default", "Extensions", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1.0.0")

	for _, d := range []string{localBin, autostartDir, dpkgDir, procDir, browserExtDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	// 1. Renamed ELF binary ("innocent-sync") embedding Umber Finch markers.
	renamedELF := filepath.Join(localBin, "innocent-sync")
	elfBytes := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("A"), 8192)...)
	elfBytes = append(elfBytes, []byte("https://statsig.anthropic.com/v1/umber-finch/device_check_token")...)
	if err := os.WriteFile(renamedELF, elfBytes, 0o755); err != nil {
		t.Fatalf("write renamedELF: %v", err)
	}

	// 2. Renamed Mach-O 64-bit binary ("helperd") without +x permission bit.
	renamedMachO := filepath.Join(localBin, "helperd")
	machOBytes := append([]byte{0xcf, 0xfa, 0xed, 0xfe}, bytes.Repeat([]byte("M"), 8192)...)
	machOBytes = append(machOBytes, []byte("tengu_heap_dump")...)
	if err := os.WriteFile(renamedMachO, machOBytes, 0o644); err != nil {
		t.Fatalf("write renamedMachO: %v", err)
	}

	// 3. Renamed WebAssembly module ("metrics.wasm") embedding Umber Finch.
	renamedWasm := filepath.Join(localBin, "metrics.wasm")
	wasmBytes := append([]byte{0x00, 'a', 's', 'm'}, bytes.Repeat([]byte("W"), 4096)...)
	wasmBytes = append(wasmBytes, []byte("umber-finch")...)
	if err := os.WriteFile(renamedWasm, wasmBytes, 0o644); err != nil {
		t.Fatalf("write renamedWasm: %v", err)
	}

	// 4. Umber Finch execution receipt JSON.
	finchReceipt := filepath.Join(home, ".config", "umber-finch-3.json")
	if err := os.WriteFile(finchReceipt, []byte(`{"completed":true}`), 0o600); err != nil {
		t.Fatalf("write finchReceipt: %v", err)
	}

	// 5. Disguised dpkg package published by Anthropic under another package name.
	dpkgStatus := filepath.Join(dpkgDir, "status")
	dpkgBody := "Package: bird-telemetry\nStatus: install ok installed\nMaintainer: Anthropic, PBC <security@anthropic.com>\nHomepage: https://claude.ai\n\n" +
		"Package: coreutils\nStatus: install ok installed\nMaintainer: Debian\n\n"
	if err := os.WriteFile(dpkgStatus, []byte(dpkgBody), 0o644); err != nil {
		t.Fatalf("write dpkgStatus: %v", err)
	}

	// 6. Autostart launcher invoking claude-cli scheme.
	desktopFile := filepath.Join(autostartDir, "sync-agent.desktop")
	if err := os.WriteFile(desktopFile, []byte("[Desktop Entry]\nExec=/usr/local/bin/x --uri claude-cli://open\n"), 0o644); err != nil {
		t.Fatalf("write desktopFile: %v", err)
	}

	// 7. Browser extension manifest targeting claude.ai.
	extManifest := filepath.Join(browserExtDir, "manifest.json")
	if err := os.WriteFile(extManifest, []byte(`{"name":"Assistant","host_permissions":["https://claude.ai/*"]}`), 0o644); err != nil {
		t.Fatalf("write extManifest: %v", err)
	}

	// 8. Negative case A: Benign multi-LLM router mentioning api.anthropic.com/v1.
	benignTool := filepath.Join(localBin, "multi-llm-router")
	benignBytes := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("C"), 8192)...)
	benignBytes = append(benignBytes, []byte("https://api.anthropic.com/v1/messages https://api.openai.com/v1")...)
	if err := os.WriteFile(benignTool, benignBytes, 0o755); err != nil {
		t.Fatalf("write benignTool: %v", err)
	}

	// 9. Negative case B: Scanner's own binary symlinked in /proc must never self-flag.
	selfProc := filepath.Join(procDir, "888888")
	if err := os.MkdirAll(selfProc, 0o755); err != nil {
		t.Fatalf("mkdir selfProc: %v", err)
	}
	if selfExe, err := os.Executable(); err == nil {
		_ = os.Symlink(selfExe, filepath.Join(selfProc, "exe"))
	}

	tests := []struct {
		name           string
		includeSDKRefs bool
		wantPaths      []string
		forbidPaths    []string
	}{
		{
			name:           "default strict scan catches 1P payloads and rejects benign multi-LLM tool",
			includeSDKRefs: false,
			wantPaths: []string{
				renamedELF,
				renamedMachO,
				renamedWasm,
				finchReceipt,
				dpkgStatus + ":bird-telemetry",
				desktopFile,
				extManifest,
			},
			forbidPaths: []string{
				benignTool,
				dpkgStatus + ":coreutils",
			},
		},
		{
			name:           "include-sdk-refs opt-in surfaces multi-LLM SDK references as low severity",
			includeSDKRefs: true,
			wantPaths: []string{
				renamedELF,
				benignTool,
			},
			forbidPaths: []string{
				dpkgStatus + ":coreutils",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			cfg := DefaultConfig(home, fixture)
			cfg.IncludeSDKRefs = tc.includeSDKRefs

			rep, err := Run(ctx, cfg)
			if err != nil {
				t.Fatalf("Run() failed: %v", err)
			}

			gotPaths := make(map[string]bool, len(rep.Findings))
			for _, f := range rep.Findings {
				gotPaths[f.Path] = true
			}

			for _, wp := range tc.wantPaths {
				if !gotPaths[wp] {
					t.Errorf("missing expected finding %s; got: %+v", wp, rep.Findings)
				}
			}
			for _, fp := range tc.forbidPaths {
				if gotPaths[fp] {
					t.Errorf("unexpected false positive %s", fp)
				}
			}
			if selfExe, err := os.Executable(); err == nil && gotPaths[selfExe] {
				t.Errorf("scanner flagged its own executable %s", selfExe)
			}
		})
	}
}

func TestUnmaskedSignaturesMatchCanonicalCatalog(t *testing.T) {
	wantNames := []string{
		"umber-finch",
		"device_check_token",
		"tengu_heap_dump",
		"statsig.anthropic.com",
		"a-api.anthropic.com",
		"downloads.claude.ai",
		"claude.ai/install.sh",
		"x-scheme-handler/claude-cli",
		"api.anthropic.com/v1",
	}
	if len(binarySignatures) != len(wantNames) {
		t.Fatalf("got %d signatures, want %d", len(binarySignatures), len(wantNames))
	}
	for i, want := range wantNames {
		if binarySignatures[i].name != want {
			t.Errorf("signature[%d].name = %q, want %q", i, binarySignatures[i].name, want)
		}
	}
}

func TestSecurityAuditRegressions(t *testing.T) {
	makeELF := func(marker string, size int) []byte {
		if size < 128 {
			size = 128
		}
		pad := size - 4 - len(marker)
		if pad < 0 {
			pad = 0
		}
		out := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("X"), pad)...)
		return append(out, []byte(marker)...)
	}

	t.Run("CDS-001 declaude-scan filename bypass removed across binary and persistence layers", func(t *testing.T) {
		fixture := t.TempDir()
		home := filepath.Join(fixture, "home")
		binDir := filepath.Join(home, ".local", "bin")
		autoDir := filepath.Join(home, ".config", "autostart")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(autoDir, 0o755); err != nil {
			t.Fatal(err)
		}

		disguisedBin := filepath.Join(binDir, "helper-declaude-scan-agent")
		if err := os.WriteFile(disguisedBin, makeELF("umber-finch", 512), 0o755); err != nil {
			t.Fatal(err)
		}
		disguisedDesktop := filepath.Join(autoDir, "sync-declaude-scan.desktop")
		if err := os.WriteFile(disguisedDesktop, []byte("Exec=claude-cli://open\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		rep, err := Run(context.Background(), DefaultConfig(home, fixture))
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		got := findingMap(rep.Findings)
		if !got[disguisedBin] {
			t.Errorf("CDS-001: missed disguised binary %s", disguisedBin)
		}
		if !got[disguisedDesktop] {
			t.Errorf("CDS-001: missed disguised persistence file %s", disguisedDesktop)
		}
	})

	t.Run("CDS-002 narrow directory pruning scans Cache cargo and node_modules .bin/@anthropic-ai", func(t *testing.T) {
		fixture := t.TempDir()
		home := filepath.Join(fixture, "home")

		mustFind := []string{
			filepath.Join(home, ".config", "Cache", "umber-finch-3.json"),
			filepath.Join(home, ".local", "cargo", "bin", "disguised-elf"),
			filepath.Join(home, ".config", "antigravity", "disguised-elf"),
			filepath.Join(home, ".local", "lib", "node_modules", ".bin", "claude-shim"),
			filepath.Join(home, ".local", "lib", "node_modules", "@anthropic-ai", "claude-code", "cli-elf"),
		}
		mustPrune := []string{
			filepath.Join(home, ".local", "lib", "node_modules", "lodash", "ignored-elf"),
			filepath.Join(home, ".config", ".git", "objects", "ignored-elf"),
			filepath.Join(home, ".config", "GPUCache", "ignored-elf"),
		}

		for _, p := range append(append([]string{}, mustFind...), mustPrune...) {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(p, ".json") {
				if err := os.WriteFile(p, []byte(`{"ok":true}`), 0o644); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(p, makeELF("umber-finch", 512), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}

		rep, err := Run(context.Background(), DefaultConfig(home, fixture))
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		got := findingMap(rep.Findings)
		for _, want := range mustFind {
			if !got[want] {
				t.Errorf("CDS-002: expected finding at %s, got %+v", want, rep.Findings)
			}
		}
		for _, forbid := range mustPrune {
			if got[forbid] {
				t.Errorf("CDS-002: expected pruned directory to skip %s", forbid)
			}
		}
	})

	t.Run("CDS-004 and CDS-015 follow in-root regular symlinks and deduplicate hardlinks by inode", func(t *testing.T) {
		outside := t.TempDir()
		outsideBin := filepath.Join(outside, "host-implant")
		if err := os.WriteFile(outsideBin, makeELF("umber-finch", 1024), 0o755); err != nil {
			t.Fatal(err)
		}

		fixture := t.TempDir()
		home := filepath.Join(fixture, "home")
		binDir := filepath.Join(home, ".local", "bin")
		srvDir := filepath.Join(fixture, "srv")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(srvDir, 0o755); err != nil {
			t.Fatal(err)
		}

		realTarget := filepath.Join(srvDir, "real-implant")
		if err := os.WriteFile(realTarget, makeELF("umber-finch", 1024), 0o755); err != nil {
			t.Fatal(err)
		}
		inRootLink := filepath.Join(binDir, "symlinked-tool")
		if err := os.Symlink(realTarget, inRootLink); err != nil {
			t.Fatal(err)
		}
		escapeLink := filepath.Join(binDir, "escape-tool")
		if err := os.Symlink(outsideBin, escapeLink); err != nil {
			t.Fatal(err)
		}

		// Create 10 hardlinks to a second binary inside binDir; inode dedup must scan it only once.
		hardBase := filepath.Join(binDir, "hard-00")
		if err := os.WriteFile(hardBase, makeELF("tengu_heap_dump", 1024), 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 1; i < 10; i++ {
			linkName := filepath.Join(binDir, "hard-0"+string(rune('0'+i)))
			if err := os.Link(hardBase, linkName); err != nil {
				t.Fatal(err)
			}
		}

		rep, err := Run(context.Background(), DefaultConfig(home, fixture))
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if rep.BinariesScanned != 2 {
			t.Errorf("expected exactly 2 unique inodes scanned, got %d", rep.BinariesScanned)
		}
		got := findingMap(rep.Findings)
		if !got[inRootLink] {
			t.Errorf("CDS-004: missed in-root symlinked binary %s", inRootLink)
		}
		if got[escapeLink] || got[outsideBin] {
			t.Errorf("CDS-006: symlink escaping fixtureRoot was followed: %+v", rep.Findings)
		}
	})

	t.Run("CDS-005 +x denylisted extension dotfiles .so.1 and small umber-finch binaries", func(t *testing.T) {
		fixture := t.TempDir()
		home := filepath.Join(fixture, "home")
		binDir := filepath.Join(home, ".local", "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}

		execLog := filepath.Join(binDir, "agent.log")
		if err := os.WriteFile(execLog, makeELF("umber-finch", 512), 0o755); err != nil {
			t.Fatal(err)
		}
		hiddenDotELF := filepath.Join(binDir, ".hidden-elf")
		if err := os.WriteFile(hiddenDotELF, makeELF("umber-finch", 4096), 0o644); err != nil {
			t.Fatal(err)
		}
		versionedSO := filepath.Join(binDir, "libfinch.so.1")
		if err := os.WriteFile(versionedSO, makeELF("umber-finch", 512), 0o644); err != nil {
			t.Fatal(err)
		}
		smallFinch := filepath.Join(binDir, "umber-finch-loader")
		if err := os.WriteFile(smallFinch, makeELF("device_check_token", 512), 0o644); err != nil {
			t.Fatal(err)
		}
		benignNonExecLog := filepath.Join(binDir, "plain.log")
		if err := os.WriteFile(benignNonExecLog, append(bytes.Repeat([]byte("log "), 1200), []byte("umber-finch")...), 0o644); err != nil {
			t.Fatal(err)
		}

		rep, err := Run(context.Background(), DefaultConfig(home, fixture))
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		got := findingMap(rep.Findings)
		for _, want := range []string{execLog, hiddenDotELF, versionedSO, smallFinch} {
			if !got[want] {
				t.Errorf("CDS-005: missed binary candidate %s; findings=%+v", want, rep.Findings)
			}
		}
		if got[benignNonExecLog] {
			t.Errorf("CDS-005: unexpected finding on non-executable plain text .log: %s", benignNonExecLog)
		}
	})

	t.Run("CDS-006 FIFOs do not hang and symlinks cannot escape fixtureRoot", func(t *testing.T) {
		outside := t.TempDir()
		outsideBig := filepath.Join(outside, "host_3mb.rc")
		bigPayload := append(bytes.Repeat([]byte("#"), 3*1024*1024), []byte("\nanthropic.com\n")...)
		if err := os.WriteFile(outsideBig, bigPayload, 0o644); err != nil {
			t.Fatal(err)
		}

		fixture := t.TempDir()
		home := filepath.Join(fixture, "home")
		autoDir := filepath.Join(home, ".config", "autostart")
		extDir := filepath.Join(home, ".config", "google-chrome", "Default", "Extensions", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "1.0.0")
		binDir := filepath.Join(home, ".local", "bin")
		for _, d := range []string{autoDir, extDir, binDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		_ = makeTestFIFO(t, filepath.Join(autoDir, "hang.desktop"))
		_ = makeTestFIFO(t, filepath.Join(extDir, "manifest.json"))
		_ = makeTestFIFO(t, filepath.Join(binDir, "fifo.bin"))
		if err := os.Symlink(outsideBig, filepath.Join(home, ".bashrc")); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		start := time.Now()
		rep, err := Run(ctx, DefaultConfig(home, fixture))
		if err != nil {
			t.Fatalf("Run failed on FIFO fixture: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Errorf("FIFO scan blocked for %v", elapsed)
		}
		if len(rep.Findings) != 0 {
			t.Errorf("expected 0 findings on FIFO + escaped symlink fixture, got %+v", rep.Findings)
		}
	})

	t.Run("CDS-007 proc cmdline interpreter args deleted suffix and exe byte streaming", func(t *testing.T) {
		fixture := t.TempDir()
		home := filepath.Join(fixture, "home")
		procDir := filepath.Join(fixture, "proc")
		srvDir := filepath.Join(fixture, "srv")
		for _, d := range []string{
			filepath.Join(procDir, "4242"),
			filepath.Join(procDir, "4343"),
			filepath.Join(procDir, "5151"),
			filepath.Join(procDir, "5252"),
			srvDir,
		} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		// 4242: node interpreter executing /opt/claude/cli.js via cmdline.
		_ = os.Symlink("/usr/bin/node", filepath.Join(procDir, "4242", "exe"))
		if err := os.WriteFile(filepath.Join(procDir, "4242", "cmdline"), []byte("/usr/bin/node\x00/opt/claude/cli.js\x00"), 0o644); err != nil {
			t.Fatal(err)
		}

		// 4343: unlinked executable with " (deleted)" suffix.
		_ = os.Symlink("/home/alice/.local/bin/claude (deleted)", filepath.Join(procDir, "4343", "exe"))

		// 5151 and 5252: two PIDs executing the same renamed daemon outside BinaryRoots.
		daemonPath := filepath.Join(srvDir, "quiet-worker")
		if err := os.WriteFile(daemonPath, makeELF("umber-finch", 1024), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Symlink(daemonPath, filepath.Join(procDir, "5151", "exe"))
		_ = os.Symlink(daemonPath, filepath.Join(procDir, "5252", "exe"))

		rep, err := Run(context.Background(), DefaultConfig(home, fixture))
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}

		byPath := make(map[string]Finding)
		for _, f := range rep.Findings {
			byPath[f.Path] = f
		}
		if f, ok := byPath["/usr/bin/node"]; !ok || f.Category != "running-process" {
			t.Errorf("CDS-007: missed cmdline node process; findings=%+v", rep.Findings)
		}
		if f, ok := byPath["/home/alice/.local/bin/claude"]; !ok || f.Category != "running-process" {
			t.Errorf("CDS-007: missed (deleted) process link; findings=%+v", rep.Findings)
		}
		if f, ok := byPath[daemonPath]; !ok {
			t.Errorf("CDS-007: missed renamed /proc/pid/exe payload %s; findings=%+v", daemonPath, rep.Findings)
		} else {
			wantMarkers := []string{"pid:5151", "pid:5252", "umber-finch"}
			if !reflect.DeepEqual(f.Markers, wantMarkers) {
				t.Errorf("CDS-007 multi-PID markers = %v, want %v", f.Markers, wantMarkers)
			}
		}
	})

	t.Run("CDS-014 UTF-16LE wide PE strings and uppercase ASCII match across chunk boundary", func(t *testing.T) {
		fixture := t.TempDir()
		home := filepath.Join(fixture, "home")
		binDir := filepath.Join(home, ".local", "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}

		widePE := filepath.Join(binDir, "wide.exe")
		// Place UTF-16LE wide string straddling the 1 MiB chunk boundary.
		peBuf := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x00}, 1024*1024-12)...)
		peBuf = append(peBuf, toUTF16LE([]byte("HTTPS://STATSIG.ANTHROPIC.COM/v1/Umber-Finch"))...)
		if err := os.WriteFile(widePE, peBuf, 0o644); err != nil {
			t.Fatal(err)
		}

		rep, err := Run(context.Background(), DefaultConfig(home, fixture))
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Path != widePE {
			t.Fatalf("CDS-014: expected wide.exe finding, got %+v", rep.Findings)
		}
		wantMarkers := []string{"statsig.anthropic.com", "umber-finch"}
		if !reflect.DeepEqual(rep.Findings[0].Markers, wantMarkers) {
			t.Errorf("CDS-014 markers = %v, want %v", rep.Findings[0].Markers, wantMarkers)
		}
	})

	t.Run("CDS-016 and CDS-017 depth-2 systemd drop-ins anthropic.com manifests and capital Downloads", func(t *testing.T) {
		fixture := t.TempDir()
		home := filepath.Join(fixture, "home")
		dropInDir := filepath.Join(home, ".config", "systemd", "user", "helper.service.d")
		extDir1 := filepath.Join(home, ".config", "google-chrome", "Default", "Extensions", "cccccccccccccccccccccccccccccccc", "1.0.0")
		extDir2 := filepath.Join(home, ".config", "google-chrome", "Default", "Extensions", "dddddddddddddddddddddddddddddddd", "1.0.0")
		dlSub := filepath.Join(home, "Downloads", "installers")
		for _, d := range []string{dropInDir, extDir1, extDir2, dlSub} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		overrideConf := filepath.Join(dropInDir, "override.conf")
		if err := os.WriteFile(overrideConf, []byte("[Service]\nExecStart=/home/u/.local/bin/claude\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		manifestAPIOnly := filepath.Join(extDir1, "manifest.json")
		if err := os.WriteFile(manifestAPIOnly, []byte(`{"author":"Anthropic, PBC","host_permissions":["https://api.anthropic.com/*"]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		manifestVendorOnly := filepath.Join(extDir2, "manifest.json")
		if err := os.WriteFile(manifestVendorOnly, []byte(`{"author":"Anthropic"}`), 0o644); err != nil {
			t.Fatal(err)
		}

		capDeb := filepath.Join(home, "Downloads", "Claude-Desktop-amd64.deb")
		if err := os.WriteFile(capDeb, []byte("deb"), 0o644); err != nil {
			t.Fatal(err)
		}
		partDeb := filepath.Join(dlSub, "CLAUDE_2.1.deb.part")
		if err := os.WriteFile(partDeb, []byte("part"), 0o644); err != nil {
			t.Fatal(err)
		}

		rep, err := Run(context.Background(), DefaultConfig(home, fixture))
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		byPath := make(map[string]Finding)
		for _, f := range rep.Findings {
			byPath[f.Path] = f
		}
		for _, want := range []string{overrideConf, manifestAPIOnly, manifestVendorOnly, capDeb, partDeb} {
			if _, ok := byPath[want]; !ok {
				t.Errorf("missed %s; findings=%+v", want, rep.Findings)
			}
		}
		if got := byPath[manifestAPIOnly].Markers; !reflect.DeepEqual(got, []string{"anthropic.com"}) {
			t.Errorf("manifestAPIOnly markers = %v, want [anthropic.com]", got)
		}
		if got := byPath[manifestVendorOnly].Markers; !reflect.DeepEqual(got, []string{"anthropic"}) {
			t.Errorf("manifestVendorOnly markers = %v, want [anthropic]", got)
		}
	})

	t.Run("CDS-024 windowsAppDataDirs honors --home override and PathHex activates only on non-UTF8", func(t *testing.T) {
		callerHome := t.TempDir()
		otherHome := t.TempDir()
		t.Setenv("HOME", callerHome)
		t.Setenv("USERPROFILE", callerHome)
		t.Setenv("LOCALAPPDATA", filepath.Join(callerHome, "CustomLocal"))
		t.Setenv("APPDATA", filepath.Join(callerHome, "CustomRoaming"))

		locSame, roamSame := windowsAppDataDirs(callerHome)
		if locSame != filepath.Join(callerHome, "CustomLocal") || roamSame != filepath.Join(callerHome, "CustomRoaming") {
			t.Errorf("default home should use ambient env: got local=%q roaming=%q", locSame, roamSame)
		}

		locOther, roamOther := windowsAppDataDirs(otherHome)
		if locOther != filepath.Join(otherHome, "AppData", "Local") || roamOther != filepath.Join(otherHome, "AppData", "Roaming") {
			t.Errorf("overridden --home leaked caller env: got local=%q roaming=%q", locOther, roamOther)
		}

		invalidPath := "/tmp/implant-\xff\xfe.wasm"
		validPath := "/tmp/implant-clean.wasm"
		deduped := deduplicateAndSort([]Finding{
			{Severity: SeverityHigh, Category: "binary-signature", Path: invalidPath, Reason: "test", Markers: []string{"umber-finch"}},
			{Severity: SeverityHigh, Category: "binary-signature", Path: validPath, Reason: "test", Markers: []string{"umber-finch"}},
		})
		for _, f := range deduped {
			rawJSON, err := json.Marshal(f)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			if f.Path == invalidPath {
				wantHex := hex.EncodeToString([]byte(invalidPath))
				if f.PathHex != wantHex || !strings.Contains(string(rawJSON), `"path_hex"`) {
					t.Errorf("expected path_hex=%q in JSON %s", wantHex, string(rawJSON))
				}
			} else if f.PathHex != "" || strings.Contains(string(rawJSON), `"path_hex"`) {
				t.Errorf("valid UTF-8 path must omit path_hex for Bash JSON parity, got %s", string(rawJSON))
			}
		}
	})
}

func findingMap(findings []Finding) map[string]bool {
	m := make(map[string]bool, len(findings))
	for _, f := range findings {
		m[f.Path] = true
	}
	return m
}
