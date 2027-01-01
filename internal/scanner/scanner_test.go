package scanner

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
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

	// 2. Renamed Mach-O 64-bit binary ("helperd") without +x permission bit!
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
