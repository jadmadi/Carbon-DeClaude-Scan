package scanner

import (
	"os"
	"path/filepath"
	"runtime"
)

// Config controls filesystem roots, concurrency, and optional SDK matching.
type Config struct {
	HomeDir         string
	FixtureRoot     string
	DpkgStatusPath  string
	BrewCaskDirs    []string
	ProcRoot        string
	PersistenceDirs []string
	ShellFiles      []string
	BinaryRoots     []string
	BrowserDirs     []string
	IncludeSDKRefs  bool
	MaxBinaryBytes  int64
	Workers         int
}

// windowsAppDataDirs derives Windows Local and Roaming AppData directories.
// Ambient LOCALAPPDATA and APPDATA environment variables are honored only when
// homeDir matches the invoking user's own home directory, preventing cross-user
// --home overrides from leaking the operator's profile (CDS-024).
func windowsAppDataDirs(homeDir string) (string, string) {
	useAmbientEnv := false
	if homeDir != "" {
		if defaultHome, err := os.UserHomeDir(); err == nil && defaultHome != "" {
			useAmbientEnv = filepath.Clean(homeDir) == filepath.Clean(defaultHome)
		}
	}
	var localAppData, roamingAppData string
	if useAmbientEnv {
		localAppData = os.Getenv("LOCALAPPDATA")
		roamingAppData = os.Getenv("APPDATA")
	}
	if localAppData == "" {
		localAppData = filepath.Join(homeDir, "AppData", "Local")
	}
	if roamingAppData == "" {
		roamingAppData = filepath.Join(homeDir, "AppData", "Roaming")
	}
	return localAppData, roamingAppData
}

// DefaultConfig returns host-appropriate forensic paths for Linux, macOS, or Windows,
// or roots everything hermetically inside fixtureRoot when provided.
func DefaultConfig(homeDir string, fixtureRoot string) Config {
	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	if workers > 8 {
		workers = 8
	}

	if fixtureRoot != "" {
		if homeDir == "" {
			homeDir = filepath.Join(fixtureRoot, "home")
		}
		return Config{
			HomeDir:        homeDir,
			FixtureRoot:    fixtureRoot,
			DpkgStatusPath: filepath.Join(fixtureRoot, "var", "lib", "dpkg", "status"),
			BrewCaskDirs: []string{
				filepath.Join(fixtureRoot, "opt", "homebrew", "Caskroom"),
			},
			ProcRoot: filepath.Join(fixtureRoot, "proc"),
			PersistenceDirs: []string{
				filepath.Join(fixtureRoot, "etc", "apt", "sources.list.d"),
				filepath.Join(fixtureRoot, "etc", "apt", "trusted.gpg.d"),
				filepath.Join(fixtureRoot, "usr", "share", "keyrings"),
				filepath.Join(fixtureRoot, "etc", "systemd", "system"),
				filepath.Join(fixtureRoot, "etc", "xdg", "autostart"),
				filepath.Join(homeDir, ".config", "systemd", "user"),
				filepath.Join(homeDir, ".config", "autostart"),
				filepath.Join(homeDir, ".local", "share", "applications"),
				filepath.Join(homeDir, "Library", "LaunchAgents"),
			},
			ShellFiles: []string{
				filepath.Join(fixtureRoot, "etc", "ld.so.preload"),
				filepath.Join(homeDir, ".zshrc"),
				filepath.Join(homeDir, ".bashrc"),
				filepath.Join(homeDir, ".profile"),
			},
			BinaryRoots: []string{
				filepath.Join(homeDir, ".local"),
				filepath.Join(homeDir, ".config"),
				filepath.Join(homeDir, ".cache"),
				filepath.Join(homeDir, "Applications"),
				filepath.Join(fixtureRoot, "usr", "local"),
				filepath.Join(fixtureRoot, "opt"),
				filepath.Join(fixtureRoot, "opt", "homebrew", "Cellar"),
			},
			BrowserDirs: []string{
				filepath.Join(homeDir, ".config", "google-chrome"),
				filepath.Join(homeDir, ".config", "BraveSoftware", "Brave-Browser"),
			},
			MaxBinaryBytes: 600 * 1024 * 1024,
			Workers:        workers,
		}
	}

	switch runtime.GOOS {
	case "darwin":
		return Config{
			HomeDir:        homeDir,
			DpkgStatusPath: "",
			BrewCaskDirs: []string{
				"/opt/homebrew/Caskroom",
				"/usr/local/Caskroom",
			},
			ProcRoot: "",
			PersistenceDirs: []string{
				"/Library/LaunchAgents",
				"/Library/LaunchDaemons",
				filepath.Join(homeDir, "Library", "LaunchAgents"),
			},
			ShellFiles: []string{
				filepath.Join(homeDir, ".zshrc"),
				filepath.Join(homeDir, ".bashrc"),
				filepath.Join(homeDir, ".zprofile"),
				filepath.Join(homeDir, ".bash_profile"),
				filepath.Join(homeDir, ".profile"),
			},
			BinaryRoots: []string{
				"/Applications/Claude.app",
				filepath.Join(homeDir, "Applications"),
				filepath.Join(homeDir, ".local"),
				filepath.Join(homeDir, ".config"),
				filepath.Join(homeDir, ".cache"),
				filepath.Join(homeDir, "Library", "Application Support", "Claude"),
				"/usr/local/bin",
				"/usr/local/Cellar",
				"/opt/homebrew/bin",
				"/opt/homebrew/Cellar",
			},
			BrowserDirs: []string{
				filepath.Join(homeDir, "Library", "Application Support", "Google", "Chrome"),
				filepath.Join(homeDir, "Library", "Application Support", "BraveSoftware", "Brave-Browser"),
				filepath.Join(homeDir, "Library", "Application Support", "Vivaldi"),
				filepath.Join(homeDir, "Library", "Application Support", "Microsoft Edge"),
			},
			MaxBinaryBytes: 600 * 1024 * 1024,
			Workers:        workers,
		}
	case "windows":
		localAppData, roamingAppData := windowsAppDataDirs(homeDir)
		return Config{
			HomeDir:  homeDir,
			ProcRoot: "",
			PersistenceDirs: []string{
				filepath.Join(roamingAppData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
			},
			ShellFiles: []string{
				filepath.Join(homeDir, ".bashrc"),
				filepath.Join(homeDir, ".zshrc"),
			},
			BinaryRoots: []string{
				filepath.Join(localAppData, "AnthropicClaude"),
				filepath.Join(localAppData, "Programs"),
				filepath.Join(roamingAppData, "Claude"),
				filepath.Join(homeDir, ".local"),
				filepath.Join(homeDir, ".claude"),
			},
			BrowserDirs: []string{
				filepath.Join(localAppData, "Google", "Chrome", "User Data"),
				filepath.Join(localAppData, "BraveSoftware", "Brave-Browser", "User Data"),
				filepath.Join(localAppData, "Microsoft", "Edge", "User Data"),
			},
			MaxBinaryBytes: 600 * 1024 * 1024,
			Workers:        workers,
		}
	default:
		return Config{
			HomeDir:        homeDir,
			DpkgStatusPath: "/var/lib/dpkg/status",
			BrewCaskDirs:   []string{"/home/linuxbrew/.linuxbrew/Caskroom"},
			ProcRoot:       "/proc",
			PersistenceDirs: []string{
				"/etc/apt/sources.list.d",
				"/etc/apt/trusted.gpg.d",
				"/usr/share/keyrings",
				"/etc/systemd/system",
				"/etc/systemd/system-generators",
				"/etc/cron.d",
				"/etc/cron.daily",
				"/etc/cron.hourly",
				"/etc/cron.weekly",
				"/etc/xdg/autostart",
				"/etc/udev/rules.d",
				"/etc/NetworkManager/dispatcher.d",
				filepath.Join(homeDir, ".config", "systemd", "user"),
				filepath.Join(homeDir, ".config", "autostart"),
				filepath.Join(homeDir, ".local", "share", "applications"),
			},
			ShellFiles: []string{
				"/etc/ld.so.preload",
				"/etc/apt/sources.list",
				filepath.Join(homeDir, ".zshrc"),
				filepath.Join(homeDir, ".bashrc"),
				filepath.Join(homeDir, ".profile"),
				filepath.Join(homeDir, ".bash_profile"),
				filepath.Join(homeDir, ".zshenv"),
			},
			BinaryRoots: []string{
				filepath.Join(homeDir, ".local"),
				filepath.Join(homeDir, ".config"),
				filepath.Join(homeDir, ".cache"),
				filepath.Join(homeDir, "Applications"),
				filepath.Join(homeDir, "bin"),
				"/usr/local",
				"/opt",
				"/tmp",
				"/var/tmp",
			},
			BrowserDirs: []string{
				filepath.Join(homeDir, ".config", "google-chrome"),
				filepath.Join(homeDir, ".config", "google-chrome-unstable"),
				filepath.Join(homeDir, ".config", "chromium"),
				filepath.Join(homeDir, ".config", "BraveSoftware", "Brave-Browser"),
				filepath.Join(homeDir, ".config", "vivaldi"),
				filepath.Join(homeDir, ".config", "microsoft-edge"),
			},
			MaxBinaryBytes: 600 * 1024 * 1024,
			Workers:        workers,
		}
	}
}

type residualTarget struct {
	path     string
	severity Severity
	reason   string
}

func platformResiduals(homeDir string) []residualTarget {
	if homeDir == "" {
		return make([]residualTarget, 0)
	}
	targets := []residualTarget{
		{path: filepath.Join(homeDir, ".local", "bin", "claude"), severity: SeverityHigh, reason: "Claude Code launcher binary or symlink"},
		{path: filepath.Join(homeDir, ".local", "share", "claude"), severity: SeverityHigh, reason: "Claude Code native versions directory"},
		{path: filepath.Join(homeDir, ".config", "OpenBot", "provider-runtimes", "claude"), severity: SeverityHigh, reason: "OpenBot bundled Claude Code binary runtime"},
		{path: filepath.Join(homeDir, ".config", "Claude"), severity: SeverityMedium, reason: "Claude Desktop XDG config directory"},
		{path: filepath.Join(homeDir, ".config", "claude-desktop"), severity: SeverityMedium, reason: "Claude Desktop config directory"},
		{path: filepath.Join(homeDir, ".claude"), severity: SeverityMedium, reason: "Claude Code home config and sessions directory"},
		{path: filepath.Join(homeDir, ".cache", "Claude"), severity: SeverityLow, reason: "Claude Desktop cache directory"},
		{path: filepath.Join(homeDir, ".cache", "claude"), severity: SeverityLow, reason: "Claude Code staging cache directory"},
		{path: filepath.Join(homeDir, ".cache", "claude-cli-nodejs"), severity: SeverityLow, reason: "Claude CLI Node.js cache directory"},
		{path: filepath.Join(homeDir, ".cache", "thermal", "claude"), severity: SeverityLow, reason: "Thermal Claude cache directory"},
		{path: filepath.Join(homeDir, ".local", "state", "claude"), severity: SeverityLow, reason: "Claude Code lock and state directory"},
		{path: filepath.Join(homeDir, ".config", "OpenBot", "provider-state", "claude-settings"), severity: SeverityLow, reason: "OpenBot Claude state directory"},
		{path: filepath.Join(homeDir, ".local", "share", "openresearch", "agents", "claude"), severity: SeverityLow, reason: "OpenResearch Claude symlink directory"},
		{path: filepath.Join(homeDir, ".claude.json"), severity: SeverityLow, reason: "Claude Code global state JSON"},
		{path: filepath.Join(homeDir, ".claude.json.backup"), severity: SeverityLow, reason: "Claude Code global state JSON backup"},
		{path: filepath.Join(homeDir, ".claudecode"), severity: SeverityLow, reason: "Legacy Claude Code directory"},
		// macOS specific locations
		{path: "/Applications/Claude.app", severity: SeverityHigh, reason: "macOS Claude Desktop application bundle"},
		{path: filepath.Join(homeDir, "Applications", "Claude.app"), severity: SeverityHigh, reason: "User macOS Claude Desktop application bundle"},
		{path: filepath.Join(homeDir, "Library", "Application Support", "Claude"), severity: SeverityMedium, reason: "macOS Claude Desktop support directory"},
		{path: filepath.Join(homeDir, "Library", "Caches", "com.anthropic.claudefordesktop"), severity: SeverityLow, reason: "macOS Claude Desktop cache"},
		{path: filepath.Join(homeDir, "Library", "Logs", "Claude"), severity: SeverityLow, reason: "macOS Claude Desktop logs"},
		{path: filepath.Join(homeDir, "Library", "Preferences", "com.anthropic.claudefordesktop.plist"), severity: SeverityLow, reason: "macOS Claude Desktop preferences plist"},
	}
	if runtime.GOOS == "windows" {
		localAppData, roamingAppData := windowsAppDataDirs(homeDir)
		targets = append(targets,
			residualTarget{path: filepath.Join(localAppData, "AnthropicClaude"), severity: SeverityHigh, reason: "Windows Claude Desktop installation directory"},
			residualTarget{path: filepath.Join(roamingAppData, "Claude"), severity: SeverityMedium, reason: "Windows Claude Desktop roaming profile"},
		)
	}
	return targets
}
