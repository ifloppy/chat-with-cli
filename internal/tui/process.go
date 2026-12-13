package tui

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Linux may report the invoked link name or the resolved executable.
func isClientName(name string) bool {
	return name == "cwc" || name == "chat-with-cli"
}

// Check the user unit's actual MainPID, never a PID supplied by a config file.
// Both the installed unit and systemd-run pass "agent --config <path>".
func managedProcessMatches(pid int, configPath string) bool {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return false
	}
	args := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	if len(args) < 4 || args[1] != "agent" || args[2] != "--config" || args[3] != configPath {
		return false
	}
	for _, arg := range args[4:] {
		if arg == "--config" || arg == "-config" || strings.HasPrefix(arg, "--config=") || strings.HasPrefix(arg, "-config=") {
			return false
		}
	}
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return false
	}
	agent, err := os.Stat(filepath.Join(dir, "exe"))
	return err == nil && os.SameFile(self, agent)
}

// otherAgentProcessPresent finds local foreground Agent processes without
// confusing other open TUI windows with an Agent. This is not a network check.
func otherAgentProcessPresent() bool {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return false
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	self := os.Getpid()
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
		if err != nil || !isClientName(strings.TrimSpace(string(comm))) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		parts := strings.Split(string(raw), "\x00")
		if !isClientName(filepath.Base(parts[0])) {
			continue
		}
		if len(parts) > 1 && (parts[1] == "connect" || (parts[1] == "agent" && (len(parts) < 3 || parts[2] != "setup"))) {
			return true
		}
	}
	return false
}
