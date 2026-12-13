package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const nativeAgentBackend = true

// Use the same signed-in-user scheduled task as the Windows installer.
const windowsTaskPrelude = `
$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsIdentity]::GetCurrent()
$name = 'Chat-With-CLI Agent-' + $user.User.Value
$task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
`

func windowsTaskCommand(ctx context.Context, script string, env ...string) ([]byte, error) {
	// Use the system PowerShell, not a potentially shadowed executable on PATH.
	shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", windowsTaskPrelude+script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Env = append(os.Environ(), env...)
	return cmd.CombinedOutput()
}

var windowsStatusCache struct {
	sync.Mutex
	at    time.Time
	state serviceState
}

func nativeServiceState() serviceState {
	windowsStatusCache.Lock()
	defer windowsStatusCache.Unlock()
	if time.Since(windowsStatusCache.at) < 3*time.Second {
		return windowsStatusCache.state
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := windowsTaskCommand(ctx, `
if ($task) { @{ installed=$true; active=($task.State -eq 'Running') } | ConvertTo-Json -Compress }
else { @{ installed=$false; active=$false } | ConvertTo-Json -Compress }
`)
	state := serviceState{Label: "no managed Agent"}
	if err != nil {
		state.Label = "Windows Task Scheduler status unavailable"
	} else if err := json.Unmarshal(out, &state); err != nil {
		state.Label = "Windows Task Scheduler status unavailable"
	} else if state.Active {
		state.Label = "running (Windows Task Scheduler; Relay link unverified)"
	} else if state.Installed {
		state.Label = "Windows scheduled Agent stopped"
	}
	windowsStatusCache.at, windowsStatusCache.state = time.Now(), state
	return state
}

func startNativeAgent(binary, configPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := windowsTaskCommand(ctx, `
$exe = $env:CWC_MANAGED_BINARY
$config = $env:CWC_MANAGED_CONFIG
$arguments = 'agent --config "' + $config + '" --approval-mode=configured'
if ($task) {
    if ($task.State -eq 'Running') { throw 'Agent scheduled task is already running.' }
    $existing = $task.Actions
    if ($existing.Count -ne 1 -or $existing[0].Execute.Trim('"') -ine $exe -or
        ($existing[0].Arguments -ine $arguments -and $existing[0].Arguments -ine ($arguments -replace 'configured$', 'allow-all'))) {
        throw 'Existing scheduled task has different executable or settings. Review it before starting.'
    }
}
# Check foreground Agent/connect sessions as well, not just the scheduled task.
$running = Get-CimInstance Win32_Process -Filter "Name = 'chat-with-cli.exe' OR Name = 'cwc.exe'" -ErrorAction Stop | Where-Object {
    $_.CommandLine -match '(?i)^\s*(?:"[^"]+"|\S+)\s+(agent|connect)(?:\s|$)' -and
    $_.CommandLine -notmatch '(?i)^\s*(?:"[^"]+"|\S+)\s+agent\s+setup(?:\s|$)'
}
if ($running) { throw 'An Agent or foreground connection is already running.' }
if (-not $task) {
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory (Split-Path -Parent $exe)
    $principal = New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    # TUI start is on-demand only. Installer explicitly adds a logon trigger.
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Description 'CWC Agent in the signed-in user session' | Out-Null
}
Start-ScheduledTask -TaskName $name
Start-Sleep -Seconds 1
if ((Get-ScheduledTask -TaskName $name).State -ne 'Running') { throw 'Agent exited during startup; inspect Task Scheduler or run connect in foreground.' }
`, "CWC_MANAGED_BINARY="+binary, "CWC_MANAGED_CONFIG="+configPath)
	windowsStatusCache.Lock()
	windowsStatusCache.at = time.Time{}
	windowsStatusCache.Unlock()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("Windows Task Scheduler start timed out; refresh status before retrying")
		}
		return fmt.Errorf("start Windows Agent: %w (%s)", err, truncate(strings.TrimSpace(string(out)), 300))
	}
	return nil
}

func readNativeAgentLogs(_ string, _ int) []string {
	return []string{"Windows Agent runs in Task Scheduler. For startup diagnostics inspect Task Scheduler history or run cwc connect in foreground.", "Tool calls are available in the Audit view (g)."}
}
