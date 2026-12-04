# Windows PowerShell 5.1+; install as the intended signed-in user, not SYSTEM.
[CmdletBinding()]
param(
    [string]$Relay = 'https://chat-with-cli.iruanp.com',
    [string]$Device = $env:COMPUTERNAME,
    [string]$Workspace = (Join-Path $env:USERPROFILE 'cwc-workspace'),
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Chat-With-CLI'),
    [string]$Binary,
    [string]$Version = 'latest',
    [ValidateSet('configured','allow-all')][string]$ApprovalMode = 'configured',
    [switch]$ManualOAuth,
    [switch]$LoginAgain,
    [switch]$NoStart,
    [switch]$Foreground,
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
    throw 'Windows x64 is required.'
}
$nativeArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($nativeArch -ne 'AMD64') { throw 'This installer currently targets Windows AMD64 only.' }
if ($Foreground -and $NoStart) { throw '-Foreground and -NoStart cannot be combined.' }
if ($Device -notmatch '^[A-Za-z0-9._-]{1,128}$') { throw 'Invalid device name. Use ASCII letters, numbers, dot, underscore or hyphen.' }
if ($Relay -notmatch '^https://') { throw 'A HTTPS Relay is required.' }
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$configHome = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { $env:APPDATA }
$config = Join-Path $configHome 'chat-with-cli\config.toml'
$exe = Join-Path $InstallDir 'chat-with-cli.exe'
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent()
# Per-user name avoids overwriting another Windows user's scheduled task.
$taskName = 'Chat-With-CLI Agent-' + $user.User.Value
$assetName = 'chat-with-cli-windows-amd64.exe'
$repo = 'ifloppy/chat-with-cli'
$existingConfig = Test-Path -LiteralPath $config -PathType Leaf
if ($existingConfig) {
    foreach ($key in @('Relay','Device','Workspace')) {
        if ($PSBoundParameters.ContainsKey($key)) { throw "Existing configuration is preserved. Change $key in CWC settings before rerunning, rather than silently replacing identity or permissions." }
    }
}
function Invoke-Cwc {
    param([string[]]$Arguments)
    & $exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "CWC $($Arguments[0]) failed (exit $LASTEXITCODE)." }
}
function Confirm-Checksum {
    param([string]$File, [string]$Sums, [string]$Name)
    $pattern = '^([A-Fa-f0-9]{64})\s+\*?' + [regex]::Escape($Name) + '$'
    $expected = @()
    foreach ($line in Get-Content -LiteralPath $Sums) {
        if ($line.Trim() -match $pattern) { $expected += $Matches[1] }
    }
    if ($expected.Count -ne 1) { throw "No unique SHA256 checksum for $Name." }
    if ((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $expected[0]) {
        throw "SHA256 mismatch for $Name."
    }
}
Write-Host "Install path: $exe"
Write-Host "Config:       $config"
if ($existingConfig) { Write-Host 'Existing device configuration and credentials will be preserved.' }
else {
    Write-Host "Relay:        $Relay"
    Write-Host "Device:       $Device"
    Write-Host "Workspace:    $Workspace"
    Write-Host 'New device profile: read-write (shell, file tools and MCP management; no extra shell sandbox).'
}
if ($Foreground) { Write-Host 'Startup: interactive local approvals.' }
else { Write-Host "Startup: signed-in user scheduled task ($ApprovalMode), no elevation." }
if ($ApprovalMode -eq 'allow-all' -and -not $Foreground) {
    Write-Warning 'Allow-all grants the authenticated remote controller all supported operations as this OS user.'
}
if (-not $Yes) {
    $reply = Read-Host 'Continue? [Y/n]'
    if ($reply -notin @('','y','Y','yes','YES')) { Write-Host 'Cancelled.'; return }
}
$temp = Join-Path ([IO.Path]::GetTempPath()) ('cwc-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
$staged = Join-Path $temp $assetName
$backup = $null
$replaced = $false
$stopped = $false
$success = $false
try {
    if (-not $Binary) {
        foreach ($candidate in @((Join-Path $PSScriptRoot $assetName), (Join-Path $PSScriptRoot 'chat-with-cli.exe'))) {
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $Binary = $candidate; break }
        }
    }
    if ($Binary) {
        $source = (Resolve-Path -LiteralPath $Binary).Path
        Copy-Item -LiteralPath $source -Destination $staged
        $sums = Join-Path (Split-Path -Parent $source) 'SHA256SUMS'
        if (Test-Path -LiteralPath $sums -PathType Leaf) { Confirm-Checksum $staged $sums (Split-Path -Leaf $source) }
        else { Write-Warning 'Using a local executable without a checksum manifest. Only use a trusted build.' }
    } else {
        # GitHub's /latest excludes prereleases; locate a release with both Windows assets.
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $headers = @{ 'User-Agent' = 'Chat-With-CLI-Windows-Installer'; 'Accept' = 'application/vnd.github+json' }
        $api = "https://api.github.com/repos/$repo/releases"
        if ($Version -eq 'latest') {
            $releases = @(Invoke-RestMethod -Uri "${api}?per_page=30" -Headers $headers)
            $release = $releases | Where-Object {
                -not $_.draft -and ($_.assets.name -contains $assetName) -and ($_.assets.name -contains 'SHA256SUMS')
            } | Select-Object -First 1
        } else {
            if ($Version -notmatch '^v?[0-9][A-Za-z0-9.+-]*$') { throw 'Invalid release version.' }
            $tag = if ($Version.StartsWith('v')) { $Version } else { "v$Version" }
            $release = Invoke-RestMethod -Uri "$api/tags/$tag" -Headers $headers
        }
        if (-not $release) { throw 'No Windows release found. Use the local Windows package or -Binary until a release is published.' }
        $asset = $release.assets | Where-Object name -eq $assetName | Select-Object -First 1
        $sumsAsset = $release.assets | Where-Object name -eq 'SHA256SUMS' | Select-Object -First 1
        if (-not $asset -or -not $sumsAsset) { throw 'Selected release has no Windows executable or checksums.' }
        $sums = Join-Path $temp 'SHA256SUMS'
        Write-Host "Downloading $($release.tag_name)..."
        Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $staged
        Invoke-WebRequest -UseBasicParsing -Uri $sumsAsset.browser_download_url -OutFile $sums
        Confirm-Checksum $staged $sums $assetName
    }
    # Verify a valid CLI before touching the installed binary or task.
    & $staged version
    if ($LASTEXITCODE -ne 0) { throw 'Downloaded executable failed its version check.' }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $oldTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($oldTask) {
        if ($oldTask.Actions.Count -ne 1 -or $oldTask.Actions[0].Execute.Trim('"') -ne $exe) {
            throw 'An existing task with this name has a different executable. Refusing to replace it.'
        }
        if ($oldTask.State -eq 'Running') {
            if ($Foreground -or $NoStart) { throw 'Stop the existing scheduled Agent before using -Foreground or -NoStart.' }
            Stop-ScheduledTask -TaskName $taskName
            $stopped = $true
            $deadline = (Get-Date).AddSeconds(15)
            do { Start-Sleep -Milliseconds 250; $state = (Get-ScheduledTask -TaskName $taskName).State } while ($state -eq 'Running' -and (Get-Date) -lt $deadline)
            if ($state -eq 'Running') { throw 'Existing task did not stop.' }
        }
    }
    if (Test-Path -LiteralPath $exe -PathType Leaf) {
        if ((Get-FileHash -LiteralPath $exe).Hash -ne (Get-FileHash -LiteralPath $staged).Hash) {
            # Stage on the same volume; atomic replacement leaves a rollback copy.
            $next = Join-Path $InstallDir ('cwc-next-' + [guid]::NewGuid().ToString('N') + '.exe')
            $backup = Join-Path $InstallDir ('cwc-previous-' + [guid]::NewGuid().ToString('N') + '.exe')
            try {
                Copy-Item -LiteralPath $staged -Destination $next
                [IO.File]::Replace($next, $exe, $backup)
                $replaced = $true
            } finally { Remove-Item -LiteralPath $next -Force -ErrorAction SilentlyContinue }
        }
    } else { Copy-Item -LiteralPath $staged -Destination $exe; $replaced = $true }
    if (-not $existingConfig) {
        New-Item -ItemType Directory -Force -Path $Workspace | Out-Null
        Invoke-Cwc @('agent','setup','--config',$config,'--relay',$Relay,'--device',$Device,'--root',$Workspace,'--profile','read-write','--exec-sandbox','none')
    }
    # Login on every install attempt, including a retry after interrupted setup.
    # CWC reuses valid cached credentials via its normal agent authorization path.
    $credentialPath = Join-Path (Split-Path -Parent $config) 'credentials.json'
    if ($LoginAgain -or -not (Test-Path -LiteralPath $credentialPath -PathType Leaf)) {
        $loginArgs = @('login','--config',$config)
        if ($ManualOAuth) { $loginArgs += '--manual-oauth' }
        Invoke-Cwc $loginArgs
    } else {
        Write-Host 'Existing credentials detected. Use -LoginAgain if authorization must be renewed.'
    }
    if ($Foreground) {
        $success = $true
        Invoke-Cwc @('connect','--config',$config,'--approval-mode=ask')
        return
    }
    if ($NoStart) {
        $success = $true
        Write-Host "Installed and configured. No new task was registered or started."
        return
    }
    $action = New-ScheduledTaskAction -Execute $exe -Argument ('agent --config "{0}" --approval-mode={1}' -f $config,$ApprovalMode) -WorkingDirectory $InstallDir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user.Name
    $principal = New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'CWC Agent in the signed-in user session' -Force | Out-Null
    $success = $true
    Start-ScheduledTask -TaskName $taskName
    Start-Sleep -Seconds 3
    $status = (Get-ScheduledTask -TaskName $taskName).State
    Write-Host "Scheduled task: $taskName ($status)"
    if ($status -ne 'Running') { throw 'Agent did not remain running. Inspect the task history or run the foreground installer mode.' }
    Write-Host 'Installation complete. Check the device online status in CWC; task running does not prove Relay connectivity.'
    Write-Host "Stop: Stop-ScheduledTask -TaskName '$taskName'"
    Write-Host "Start: Start-ScheduledTask -TaskName '$taskName'"
} finally {
    if (-not $success) {
        if ($replaced -and $backup -and (Test-Path -LiteralPath $backup)) {
            Copy-Item -LiteralPath $backup -Destination $exe -Force
        }
        if ($stopped) { Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue }
    }
    if ($success -and $backup) { Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
