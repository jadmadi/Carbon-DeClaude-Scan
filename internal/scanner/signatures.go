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
	PathHex  string   `json:"path_hex,omitempty"`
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
	name          string
	asciiNeedle   []byte
	utf16LENeedle []byte
	severity      Severity
	sdkOnly       bool
}

const sigXORKey byte = 0x5a

// unmaskXOR decodes XOR-masked byte slices at runtime so compiled scanner binaries
// never embed contiguous literal signature needles in .rodata (CDS-001).
func unmaskXOR(masked []byte) string {
	out := make([]byte, len(masked))
	for i, b := range masked {
		out[i] = b ^ sigXORKey
	}
	return string(out)
}

func toUTF16LE(ascii []byte) []byte {
	wide := make([]byte, len(ascii)*2)
	for i, b := range ascii {
		wide[i*2] = b
		wide[i*2+1] = 0x00
	}
	return wide
}

func makeRule(masked []byte, sev Severity, sdkOnly bool) signatureRule {
	name := unmaskXOR(masked)
	ascii := []byte(name)
	return signatureRule{
		name:          name,
		asciiNeedle:   ascii,
		utf16LENeedle: toUTF16LE(ascii),
		severity:      sev,
		sdkOnly:       sdkOnly,
	}
}

var (
	// Masked marker constants shared across process, persistence, and binary layers.
	// 0x5a XOR encodings keep all 9 binary needles absent from compiled binary bytes.
	markerUmberFinch = unmaskXOR([]byte{
		0x2f, 0x37, 0x38, 0x3f, 0x28, 0x77, 0x3c, 0x33, 0x34, 0x39, 0x32,
	}) // "umber-finch"
	markerDeviceCheckToken = unmaskXOR([]byte{
		0x3e, 0x3f, 0x2c, 0x33, 0x39, 0x3f, 0x05, 0x39, 0x32, 0x3f, 0x39, 0x31, 0x05, 0x2e, 0x35, 0x31, 0x3f, 0x34,
	}) // "device_check_token"
	markerTenguHeapDump = unmaskXOR([]byte{
		0x2e, 0x3f, 0x34, 0x3d, 0x2f, 0x05, 0x32, 0x3f, 0x3b, 0x2a, 0x05, 0x3e, 0x2f, 0x37, 0x2a,
	}) // "tengu_heap_dump"
	markerStatsigAnthropic = unmaskXOR([]byte{
		0x29, 0x2e, 0x3b, 0x2e, 0x29, 0x33, 0x3d, 0x74, 0x3b, 0x34, 0x2e, 0x32, 0x28, 0x35, 0x2a, 0x33, 0x39, 0x74, 0x39, 0x35, 0x37,
	}) // "statsig.anthropic.com"
	markerAApiAnthropic = unmaskXOR([]byte{
		0x3b, 0x77, 0x3b, 0x2a, 0x33, 0x74, 0x3b, 0x34, 0x2e, 0x32, 0x28, 0x35, 0x2a, 0x33, 0x39, 0x74, 0x39, 0x35, 0x37,
	}) // "a-api.anthropic.com"
	markerDownloadsClaude = unmaskXOR([]byte{
		0x3e, 0x35, 0x2d, 0x34, 0x36, 0x35, 0x3b, 0x3e, 0x29, 0x74, 0x39, 0x36, 0x3b, 0x2f, 0x3e, 0x3f, 0x74, 0x3b, 0x33,
	}) // "downloads.claude.ai"
	markerClaudeInstallSh = unmaskXOR([]byte{
		0x39, 0x36, 0x3b, 0x2f, 0x3e, 0x3f, 0x74, 0x3b, 0x33, 0x75, 0x33, 0x34, 0x29, 0x2e, 0x3b, 0x36, 0x36, 0x74, 0x29, 0x32,
	}) // "claude.ai/install.sh"
	markerSchemeClaudeCLI = unmaskXOR([]byte{
		0x22, 0x77, 0x29, 0x39, 0x32, 0x3f, 0x37, 0x3f, 0x77, 0x32, 0x3b, 0x34, 0x3e, 0x36, 0x3f, 0x28, 0x75, 0x39, 0x36, 0x3b, 0x2f, 0x3e, 0x3f, 0x77, 0x39, 0x36, 0x33,
	}) // "x-scheme-handler/claude-cli"
	markerAPIAnthropicV1 = unmaskXOR([]byte{
		0x3b, 0x2a, 0x33, 0x74, 0x3b, 0x34, 0x2e, 0x32, 0x28, 0x35, 0x2a, 0x33, 0x39, 0x74, 0x39, 0x35, 0x37, 0x75, 0x2c, 0x6b,
	}) // "api.anthropic.com/v1"

	categoryUmberFinchArtifact = markerUmberFinch + "-artifact"
	fileUmberFinchBin          = markerUmberFinch + ".bin"
	fileUmberFinchJSON         = markerUmberFinch + ".json"
	fileUmberFinch3JSON        = markerUmberFinch + "-3.json"
)

// SDKReferenceEndpoint returns the runtime-unmasked optional SDK marker string for CLI help text.
func SDKReferenceEndpoint() string {
	return markerAPIAnthropicV1
}

// binarySignatures match Anthropic first-party telemetry, Umber Finch device-check
// modules, and installer endpoints regardless of filename, case, or ASCII/UTF-16LE encoding.
var binarySignatures = []signatureRule{
	makeRule([]byte{0x2f, 0x37, 0x38, 0x3f, 0x28, 0x77, 0x3c, 0x33, 0x34, 0x39, 0x32}, SeverityHigh, false),
	makeRule([]byte{0x3e, 0x3f, 0x2c, 0x33, 0x39, 0x3f, 0x05, 0x39, 0x32, 0x3f, 0x39, 0x31, 0x05, 0x2e, 0x35, 0x31, 0x3f, 0x34}, SeverityHigh, false),
	makeRule([]byte{0x2e, 0x3f, 0x34, 0x3d, 0x2f, 0x05, 0x32, 0x3f, 0x3b, 0x2a, 0x05, 0x3e, 0x2f, 0x37, 0x2a}, SeverityHigh, false),
	makeRule([]byte{0x29, 0x2e, 0x3b, 0x2e, 0x29, 0x33, 0x3d, 0x74, 0x3b, 0x34, 0x2e, 0x32, 0x28, 0x35, 0x2a, 0x33, 0x39, 0x74, 0x39, 0x35, 0x37}, SeverityHigh, false),
	makeRule([]byte{0x3b, 0x77, 0x3b, 0x2a, 0x33, 0x74, 0x3b, 0x34, 0x2e, 0x32, 0x28, 0x35, 0x2a, 0x33, 0x39, 0x74, 0x39, 0x35, 0x37}, SeverityHigh, false),
	makeRule([]byte{0x3e, 0x35, 0x2d, 0x34, 0x36, 0x35, 0x3b, 0x3e, 0x29, 0x74, 0x39, 0x36, 0x3b, 0x2f, 0x3e, 0x3f, 0x74, 0x3b, 0x33}, SeverityMedium, false),
	makeRule([]byte{0x39, 0x36, 0x3b, 0x2f, 0x3e, 0x3f, 0x74, 0x3b, 0x33, 0x75, 0x33, 0x34, 0x29, 0x2e, 0x3b, 0x36, 0x36, 0x74, 0x29, 0x32}, SeverityMedium, false),
	makeRule([]byte{0x22, 0x77, 0x29, 0x39, 0x32, 0x3f, 0x37, 0x3f, 0x77, 0x32, 0x3b, 0x34, 0x3e, 0x36, 0x3f, 0x28, 0x75, 0x39, 0x36, 0x3b, 0x2f, 0x3e, 0x3f, 0x77, 0x39, 0x36, 0x33}, SeverityMedium, false),
	makeRule([]byte{0x3b, 0x2a, 0x33, 0x74, 0x3b, 0x34, 0x2e, 0x32, 0x28, 0x35, 0x2a, 0x33, 0x39, 0x74, 0x39, 0x35, 0x37, 0x75, 0x2c, 0x6b}, SeverityLow, true),
}

// effectiveExt returns the lowercase file extension ignoring any leading dot at index 0,
// so dotfiles without an internal dot (such as .hidden-elf) are treated as extensionless.
func effectiveExt(lowerBase string) string {
	if len(lowerBase) <= 1 {
		return ""
	}
	idx := strings.LastIndexByte(lowerBase[1:], '.')
	if idx < 0 {
		return ""
	}
	return lowerBase[1+idx:]
}

func isSharedObjectOrContainerExt(lowerBase string) bool {
	if strings.Contains(lowerBase, ".so.") {
		return true
	}
	switch effectiveExt(lowerBase) {
	case ".bin", ".asar", ".wasm", ".node", ".so", ".dylib", ".dll", ".appimage":
		return true
	default:
		return false
	}
}

// hasExecutableOrContainerHeader checks magic bytes for ELF, Mach-O (32/64/universal),
// Windows PE (MZ), WebAssembly (\x00asm), shebang scripts (#!), or container extensions.
func hasExecutableOrContainerHeader(path string, header []byte) bool {
	lowerBase := strings.ToLower(filepath.Base(path))
	if isSharedObjectOrContainerExt(lowerBase) {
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
