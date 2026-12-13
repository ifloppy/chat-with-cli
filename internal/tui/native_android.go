package tui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const nativeAgentBackend = true

// Native Termux has no systemd user manager. Start the same executable in
// a separate session with private logs and no terminal file descriptors.
func openPrivateRuntimeFile(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errors.New("unsafe runtime file")
	}
	return f, nil
}

func startNativeAgent(binary, configPath string) error {
	dir := filepath.Dir(configPath)
	lock, err := openPrivateRuntimeFile(filepath.Join(dir, "agent-start.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return fmt.Errorf("open Agent startup lock: %w", err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("Agent startup lock: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if otherAgentProcessPresent() {
		return errors.New("an Agent is already running")
	}
	return launchNativeAgent(binary, configPath)
}

func launchNativeAgent(binary, configPath string) error {
	dir := filepath.Dir(configPath)
	logFile, err := openPrivateRuntimeFile(filepath.Join(dir, "agent-runtime.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return fmt.Errorf("open Agent runtime log: %w", err)
	}
	defer logFile.Close()
	cmd := exec.Command(binary, "agent", "--config", configPath, "--approval-mode=configured")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start detached Agent: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case err := <-done:
		return fmt.Errorf("Agent exited during startup (%v); see Logs", err)
	case <-timer.C:
		select {
		case err := <-done:
			return fmt.Errorf("Agent exited during startup (%v); see Logs", err)
		default:
			return nil
		}
	}
}

func readNativeAgentLogs(configPath string, limit int) []string {
	f, err := openPrivateRuntimeFile(filepath.Join(filepath.Dir(configPath), "agent-runtime.log"), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return []string{"No detached Agent runtime logs yet. Press c to start."}
	}
	if err != nil {
		return []string{"Cannot open Agent runtime log: " + err.Error()}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return []string{"Cannot inspect Agent runtime log."}
	}
	const maxTail int64 = 192 << 10
	start := info.Size() - maxTail
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return []string{"Cannot seek Agent runtime log."}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTail))
	if err != nil {
		return []string{"Cannot read Agent runtime log."}
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if start > 0 && len(lines) > 1 {
		lines = lines[1:]
	}
	if limit <= 0 || limit > 150 {
		limit = 100
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	if len(lines) == 1 && lines[0] == "" {
		return []string{"No detached Agent runtime logs yet."}
	}
	return lines
}

func nativeServiceState(_ string) serviceState {
	return serviceState{Ready: true, Label: "Agent not running"}
}

func stopNativeAgent(_, _ string) error {
	return errors.New("no verified managed Agent handle on this platform")
}
