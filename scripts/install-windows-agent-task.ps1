# Run locally as the intended workstation user, after agent setup and login.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [string]$Config = (Join-Path $env:APPDATA 'chat-with-cli\config.toml'),
    [ValidateSet('configured','allow-all')][string]$ApprovalMode = 'configured',
    [string]$TaskName = 'Chat-With-CLI Agent'
)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $Executable).Path
$configPath = (Resolve-Path -LiteralPath $Config).Path
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($ApprovalMode -eq 'allow-all') {
    Write-Warning 'Unattended allow-all grants remote execution as this Windows user, without an additional shell sandbox.'
}
$action = New-ScheduledTaskAction -Execute $exe -Argument ('agent --config "{0}" --approval-mode={1}' -f $configPath,$ApprovalMode) -WorkingDirectory (Split-Path -Parent $exe)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
if ($PSCmdlet.ShouldProcess($TaskName, "Register logon task for $user")) {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'CWC agent in the signed-in user session' -Force | Out-Null
    Write-Host 'Task registered. It starts on next logon; use Start-ScheduledTask manually to test after reviewing the configuration.'
}
