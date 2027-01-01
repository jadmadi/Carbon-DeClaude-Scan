// Package scanner implements offline, name-independent forensic detection of Anthropic and Claude artifacts.
package scanner

import (
	"path/filepath"
	"strings"
)

// Severity ranks findings from active/first-party executables down to passive leftovers.
type Severity string

const (
	// SeverityHigh marks active processes, disguised packages, persistence hooks, or 1P Anthropic/Umber Finch payloads.
	SeverityHigh Severity = "high"
	// SeverityMedium marks third-party wrappers embedding Claude installers, shell hooks, or active configs.
	SeverityMedium Severity = "medium"
	// SeverityLow marks passive caches, state files, cached installers, or optional SDK URL references.
	SeverityLow Severity = "low"
)

// Finding represents one verified artifact or signature match.
type Finding struct {
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	Path     string   `json:"path"`
	Reason   string   `json:"reason"`
	Markers  []string `json:"markers"`
}

// Report aggregates scan telemetry and deduplicated findings.
type Report struct {
	Platform          string    `json:"platform"`
	FilesInspected    int       `json:"files_inspected"`
	BinariesScanned   int       `json:"binaries_scanned"`
	PackagesInspected int       `json:"packages_inspected"`
	ProcsInspected    int       `json:"procs_inspected"`
	Findings          []Finding `json:"findings"`
}

type signatureRule struct {
	name     string
	needle   []byte
	severity Severity
	sdkOnly  bool
}

// binarySignatures match Anthropic first-party telemetry, Umber Finch device-check
// modules, and installer endpoints regardless of filename or extension.
var binarySignatures = []signatureRule{
	{name: "umber-finch", needle: []byte("umber-finch"), severity: SeverityHigh, sdkOnly: false},
	{name: "device_check_token", needle: []byte("device_check_token"), severity: SeverityHigh, sdkOnly: false},
	{name: "tengu_heap_dump", needle: []byte("tengu_heap_dump"), severity: SeverityHigh, sdkOnly: false},
	{name: "statsig.anthropic.com", needle: []byte("statsig.anthropic.com"), severity: SeverityHigh, sdkOnly: false},
	{name: "a-api.anthropic.com", needle: []byte("a-api.anthropic.com"), severity: SeverityHigh, sdkOnly: false},
	{name: "downloads.claude.ai", needle: []byte("downloads.claude.ai"), severity: SeverityMedium, sdkOnly: false},
	{name: "claude.ai/install.sh", needle: []byte("claude.ai/install.sh"), severity: SeverityMedium, sdkOnly: false},
	{name: "x-scheme-handler/claude-cli", needle: []byte("x-scheme-handler/claude-cli"), severity: SeverityMedium, sdkOnly: false},
	{name: "api.anthropic.com/v1", needle: []byte("api.anthropic.com/v1"), severity: SeverityLow, sdkOnly: true},
}

// hasExecutableOrContainerHeader checks magic bytes for ELF, Mach-O (32/64/universal),
// Windows PE (MZ), WebAssembly (\x00asm), shebang scripts (#!), or container extensions.
func hasExecutableOrContainerHeader(path string, header []byte) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".bin", ".asar", ".wasm", ".node", ".so", ".dylib", ".dll", ".appimage":
		return true
	}
	if len(header) < 2 {
		return false
	}
	// Shebang script (#!) or Windows PE executable (MZ)
	if (header[0] == '#' && header[1] == '!') || (header[0] == 'M' && header[1] == 'Z') {
		return true
	}
	if len(header) < 4 {
		return false
	}
	// ELF (\x7fELF)
	if header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F' {
		return true
	}
	// WebAssembly (\x00asm)
	if header[0] == 0x00 && header[1] == 'a' && header[2] == 's' && header[3] == 'm' {
		return true
	}
	// Mach-O 32-bit, 64-bit, big/little endian, and universal fat binaries
	b0, b1, b2, b3 := header[0], header[1], header[2], header[3]
	if (b0 == 0xfe && b1 == 0xed && b2 == 0xfa && (b3 == 0xce || b3 == 0xcf)) ||
		((b0 == 0xce || b0 == 0xcf) && b1 == 0xfa && b2 == 0xed && b3 == 0xfe) ||
		(b0 == 0xca && b1 == 0xfe && b2 == 0xba && b3 == 0xbe) {
		return true
	}
	return false
}
