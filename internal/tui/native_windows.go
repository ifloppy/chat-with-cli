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
$task = Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object { $_.TaskName -eq $name }
$exe = $env:CWC_MANAGED_BINARY
$config = $env:CWC_MANAGED_CONFIG
$arguments = 'agent --config "' + $config + '" --approval-mode=configured'
if ($task) {
    $existing = @($task.Actions)
    $owner = $task.Principal.UserId
    if ($owner -ine $user.User.Value -and $owner -ine $user.Name) {
        $owner = ([Security.Principal.NTAccount]::new($owner)).Translate([Security.Principal.SecurityIdentifier]).Value
        if ($owner -ine $user.User.Value) { throw 'Scheduled task belongs to another account.' }
    }
    if ($existing.Count -ne 1 -or $existing[0].Execute.Trim('"') -ine $exe -or
        ($existing[0].Arguments -ine $arguments -and $existing[0].Arguments -ine ($arguments -replace 'configured$', 'allow-all'))) {
        throw 'Scheduled task has different executable or settings.'
    }
}
function Test-Foreground {
    $running = Get-CimInstance Win32_Process -Filter "Name = 'chat-with-cli.exe' OR Name = 'cwc.exe'" -ErrorAction Stop | Where-Object {
        $_.CommandLine -match '(?i)^\s*(?:"[^"]+"|\S+)\s+(agent|connect)(?:\s|$)' -and
        $_.CommandLine -notmatch '(?i)^\s*(?:"[^"]+"|\S+)\s+agent\s+setup(?:\s|$)'
    }
    return [bool]$running
}
function Get-AgentInstance {
    return ($task | Get-ScheduledTaskInfo -ErrorAction Stop).LastRunTime.ToUniversalTime().Ticks.ToString()
}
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
	at         time.Time
	configPath string
	state      serviceState
}

func nativeServiceState(configPath string) serviceState {
	windowsStatusCache.Lock()
	defer windowsStatusCache.Unlock()
	if windowsStatusCache.configPath == configPath && time.Since(windowsStatusCache.at) < 3*time.Second {
		return windowsStatusCache.state
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	binary, err := os.Executable()
	if err != nil {
		return serviceState{Label: "Windows Agent executable unavailable"}
	}
	out, err := windowsTaskCommand(ctx, `
if ($task -and $task.State -eq 'Running') {
    @{ installed=$true; active=$true; ready=$true; instance=(Get-AgentInstance) } | ConvertTo-Json -Compress
} elseif ($task -and $task.State -ne 'Ready') {
    @{ installed=$true; active=$false; ready=$false } | ConvertTo-Json -Compress
} else {
    @{ installed=[bool]$task; active=$false; ready=$true; external=(Test-Foreground) } | ConvertTo-Json -Compress
}
`, "CWC_MANAGED_BINARY="+binary, "CWC_MANAGED_CONFIG="+configPath)
	var state serviceState
	if err != nil || json.Unmarshal(out, &state) != nil || state.Active && state.Instance == "" {
		state = serviceState{Label: "Windows task unavailable or different settings"}
	} else if !state.Ready {
		state.Label = "Windows Agent task not ready"
	} else if state.Active {
		state.Label = "running (Windows Task Scheduler; Relay link unverified)"
	} else if state.Installed {
		state.Label = "Windows scheduled Agent stopped"
	} else {
		state.Label = "Agent not running"
	}
	windowsStatusCache.at, windowsStatusCache.state = time.Now(), state
	windowsStatusCache.configPath = configPath
	return state
}

func startNativeAgent(binary, configPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := windowsTaskCommand(ctx, `
if ($task -and $task.State -ne 'Ready') { throw 'Agent task already running or unavailable.' }
if (Test-Foreground) { throw 'An Agent or foreground connection is already running.' }
if (-not $task) {
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory (Split-Path -Parent $exe)
    $principal = New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    # TUI start is on-demand only. Installer explicitly adds a logon trigger.
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Description 'CWC Agent in the signed-in user session' | Out-Null
}
Start-ScheduledTask -TaskName $name -TaskPath '\'
Start-Sleep -Seconds 1
if ((Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop).State -ne 'Running') { throw 'Agent exited during startup; inspect Task Scheduler or run connect in foreground.' }
`, "CWC_MANAGED_BINARY="+binary, "CWC_MANAGED_CONFIG="+configPath)
	invalidateWindowsStatus()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("Windows Task Scheduler start timed out; refresh status before retrying")
		}
		return fmt.Errorf("start Windows Agent: %w (%s)", err, truncate(strings.TrimSpace(string(out)), 300))
	}
	return nil
}

func stopNativeAgent(configPath, instance string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	defer invalidateWindowsStatus()
	_, err = windowsTaskCommand(ctx, `
if (-not $task -or $task.State -ne 'Running' -or (Get-AgentInstance) -ne $env:CWC_MANAGED_INSTANCE) {
    throw 'Scheduled Agent changed; refresh before retrying.'
}
$task | Stop-ScheduledTask -ErrorAction Stop
$deadline = (Get-Date).AddSeconds(8)
do {
    Start-Sleep -Milliseconds 250
    $state = (Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop).State
} while ($state -eq 'Running' -and (Get-Date) -lt $deadline)
if ($state -ne 'Ready') { throw 'Could not verify Agent stop.' }
`, "CWC_MANAGED_BINARY="+binary, "CWC_MANAGED_CONFIG="+configPath, "CWC_MANAGED_INSTANCE="+instance)
	if err != nil {
		return errors.New("could not verify stop of this Windows task; refresh status")
	}
	return nil
}

func invalidateWindowsStatus() {
	windowsStatusCache.Lock()
	windowsStatusCache.at = time.Time{}
	windowsStatusCache.Unlock()
}

func readNativeAgentLogs(_ string, _ int) []string {
	return []string{"Windows Agent runs in Task Scheduler. For startup diagnostics inspect Task Scheduler history or run cwc connect in foreground.", "Tool calls are available in the Audit view (g)."}
}
