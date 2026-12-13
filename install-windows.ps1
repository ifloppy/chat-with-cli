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
# Existing configuration is not proof of completed onboarding.
# Never overwrite device identity or permissions on a retry.
# Windows symlinks may require additional privileges, and a hard link would
# retain the previous executable after File.Replace. Always invoke the one
# stable executable used by existing scheduled tasks and rollback.
function Install-CwcLauncher {
    param([string]$Directory, [switch]$CheckOnly)
    $path = Join-Path $Directory 'cwc.cmd'
    $content = '@echo off' + "`r`n" + '"%~dp0chat-with-cli.exe" %*' + "`r`n" + 'exit /b %errorlevel%' + "`r`n"
    foreach ($other in @('cwc.exe','cwc.com','cwc.bat','cwc.ps1')) {
        if (Test-Path -LiteralPath (Join-Path $Directory $other)) {
            throw "Another cwc command exists in the installation directory: $other. Choose a different -InstallDir."
        }
    }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if ($item) {
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.Length -ne $content.Length -or [IO.File]::ReadAllText($path) -cne $content) {
            throw "Refusing to overwrite an unrelated command: $path"
        }
        return
    }
    if ($CheckOnly) { return }
    $bytes = [Text.Encoding]::ASCII.GetBytes($content)
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

function Add-CwcPath {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($userPath -split ';' | Where-Object { $_ })
    $normalized = $InstallDir.TrimEnd([char]92)
    if (-not ($parts | Where-Object { [Environment]::ExpandEnvironmentVariables($_.Trim('"')).TrimEnd([char]92) -ieq $normalized })) {
        [Environment]::SetEnvironmentVariable('Path', (($parts + $InstallDir) -join ';'), 'User')
    }
    if (-not ($env:Path -split ';' | Where-Object { $_.TrimEnd([char]92) -ieq $normalized })) {
        $env:Path = "$InstallDir;$env:Path"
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
# Decide before downloading, changing PATH or stopping an existing Agent.
function Get-CwcInstallChoice {
    if ($Yes) { return 'resume' }
    $prompt = if ($existingConfig) {
        'Resume [Enter], edit settings [E], manual sign-in [M], or cancel [N]'
    } else {
        'Install [Enter], manual sign-in [M], or cancel [N]'
    }
    while ($true) {
        $reply = Read-Host $prompt
        if ($null -eq $reply) { return 'cancel' }
        switch -Regex ($reply.Trim()) {
            '^($|y|yes|r|resume)$' { return 'resume' }
            '^(e|edit)$' { if ($existingConfig) { return 'edit' } }
            '^(m|manual)$' { return 'manual' }
            '^(n|no|c|cancel|q|quit)$' { return 'cancel' }
        }
        Write-Warning 'Choose one of the listed options, or press N to cancel.'
    }
}

# Keep the verified binary in place while the user corrects a failed step.
# Relay, root and permissions are only reconfigured on an explicit edit.
function Invoke-CwcOnboarding {
    param([ValidateSet('resume','manual','edit')][string]$Choice)
    $step = if ($Choice -eq 'edit') { 'edit' } elseif ($existingConfig) { 'login' } else { 'setup' }
    $manual = $ManualOAuth -or $Choice -eq 'manual'
    $renew = [bool]$LoginAgain
    while ($true) {
        try {
            if ($step -eq 'setup') {
                Write-Host '[2/3] Creating the workstation...'
                New-Item -ItemType Directory -Force -Path $Workspace | Out-Null
                Invoke-Cwc @('agent','setup','--config',$config,'--relay',$Relay,'--device',$Device,'--root',$Workspace,'--profile','read-write','--exec-sandbox','none') | Out-Host
            } elseif ($step -eq 'edit') {
                Write-Host '[2/3] Reviewing workstation settings...'
                Invoke-Cwc @('agent','setup','--interactive','--config',$config) | Out-Host
                $renew = $true
            }
            $step = 'login'
            $loginArgs = @('login','--config',$config)
            if (-not $renew) { $loginArgs += '--ensure' }
            if ($manual) {
                Write-Host '[3/3] Sign in if prompted. Copy the final callback URL back into this window.'
                $loginArgs += '--manual-oauth'
            } else {
                Write-Host '[3/3] Checking sign-in. If the browser does not open, use the URL shown below.'
            }
            Invoke-Cwc $loginArgs | Out-Host
            return $manual
        } catch {
            if ($Yes) { throw }
            Write-Warning $_
            if ($step -eq 'login') {
                $retry = Read-Host 'Sign-in failed. Browser [B], manual [M], edit settings [E], retry [R], or quit [Enter]'
            } else {
                $retry = Read-Host 'Setup failed. Retry [R], edit settings [E], or quit [Enter]'
            }
            switch -Regex ($retry) {
                '^(r|retry)$' {}
                '^(e|edit)$' { $step = 'edit' }
                '^(m|manual)$' { if ($step -ne 'login') { throw }; $manual = $true }
                '^(b|browser)$' { if ($step -ne 'login') { throw }; $manual = $false }
                default { throw }
            }
        }
    }
}

Write-Host "Command:      cwc  (also available as chat-with-cli)"
Write-Host "Install path: $exe"
Write-Host "Config:       $config"
if ($existingConfig) {
    Write-Host 'Existing device configuration and credentials will be preserved. Incomplete authorization can be resumed.'
    if ($PSBoundParameters.ContainsKey('Relay') -or $PSBoundParameters.ContainsKey('Device') -or $PSBoundParameters.ContainsKey('Workspace')) {
        Write-Host 'Existing settings take precedence over installer defaults. Choose Edit settings below to change them.'
    }
}
else {
    if ($Relay -notmatch '^https://') { throw 'A HTTPS Relay is required.' }
    while ($Device -notmatch '^[A-Za-z0-9._-]{1,128}$') {
        if ($Yes) { throw 'Invalid device name. Use -Device with ASCII letters, numbers, dot, underscore or hyphen.' }
        $Device = Read-Host 'Choose a device name (ASCII letters, digits, dot, underscore or hyphen; Enter cancels)'
        if (-not $Device) { Write-Host 'Cancelled.'; return }
    }
    Write-Host "Relay:        $Relay"
    Write-Host "Device:       $Device"
    Write-Host "Workspace:    $Workspace"
    Write-Host 'New device profile: read-write (shell, file tools and MCP management; no extra shell sandbox).'
}
if ($Foreground) { Write-Host 'Startup: interactive local approvals.' }
elseif ($NoStart) { Write-Host 'Startup: none. This run will not register or start a task.' }
else { Write-Host "Startup: signed-in user scheduled task ($ApprovalMode), no elevation." }
if ($ApprovalMode -eq 'allow-all' -and -not $Foreground -and -not $NoStart) {
    Write-Warning 'Allow-all grants the authenticated remote controller all supported operations as this OS user.'
}
$choice = Get-CwcInstallChoice
if ($choice -eq 'cancel') { Write-Host 'Cancelled; nothing changed.'; return }
Install-CwcLauncher -Directory $InstallDir -CheckOnly
Write-Host '[1/3] Preparing and verifying the Windows executable...'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('cwc-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
$staged = Join-Path $temp $assetName
$backup = $null
$replaced = $false
$stopped = $false
$taskRegistered = $false
$oldTaskXml = $null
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
            $releases = Invoke-RestMethod -Uri "${api}?per_page=30" -Headers $headers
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
    # Refuse self-replacement before stopping a scheduled task. Windows jobs
    # can terminate the installer when its parent Agent exits.
    $ancestor = $PID
    for ($i = 0; $ancestor -gt 0 -and $i -lt 64; $i++) {
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$ancestor" -ErrorAction SilentlyContinue
        if (-not $process) { break }
        if ($process.ExecutablePath -ieq $exe) { throw 'Run this installer independently of the Agent being upgraded (for example via Task Scheduler).' }
        $ancestor = $process.ParentProcessId
    }
    $oldTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($oldTask) {
        $oldTaskXml = Export-ScheduledTask -TaskName $taskName
        if ($oldTask.Actions.Count -ne 1 -or $oldTask.Actions[0].Execute.Trim('"') -ne $exe) {
            throw 'An existing task with this name has a different executable. Refusing to replace it.'
        }
        if ($oldTask.State -eq 'Running') {
            if ($Foreground -or $NoStart) {
                if ($Yes) { throw 'An existing scheduled Agent is running. Stop it explicitly before using -Foreground or -NoStart.' }
                $stop = Read-Host 'An existing scheduled Agent is running. Stop it and continue? [y/N]'
                if ($stop -notin @('y','Y','yes','YES')) { Write-Host 'Cancelled; existing Agent unchanged.'; return }
            }
            Stop-ScheduledTask -TaskName $taskName
            $stopped = $true
            $deadline = (Get-Date).AddSeconds(15)
            do { Start-Sleep -Milliseconds 250; $state = (Get-ScheduledTask -TaskName $taskName).State } while ($state -eq 'Running' -and (Get-Date) -lt $deadline)
            if ($state -eq 'Running') { throw 'Existing task did not stop.' }
        }
    }
    # A foreground Agent is not owned by the installer. Never attempt to
    # overwrite its executable or kill the process that invoked this script.
    $running = @(Get-Process -Name 'chat-with-cli' -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $exe })
    if ($running.Count -gt 0) { throw 'A foreground Agent is still using the installed binary. Stop it from an independent local session before upgrading.' }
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
    Install-CwcLauncher -Directory $InstallDir
    Add-CwcPath
    if ($existingConfig -and $choice -ne 'edit') { Write-Host '[2/3] Reusing the existing workstation.' }
    $useManual = Invoke-CwcOnboarding -Choice $choice
    if ($Foreground) {
        $success = $true
        $connectArgs = @('connect','--config',$config,'--approval-mode=ask')
        if ($useManual) { $connectArgs += '--manual-oauth' }
        Invoke-Cwc $connectArgs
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
    if (-not $oldTask -or $PSBoundParameters.ContainsKey('ApprovalMode')) {
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'CWC Agent in the signed-in user session' -Force | Out-Null
        $taskRegistered = $true
    }
    Start-ScheduledTask -TaskName $taskName
    Start-Sleep -Seconds 3
    $status = (Get-ScheduledTask -TaskName $taskName).State
    Write-Host "Scheduled task: $taskName ($status)"
    if ($status -ne 'Running') { throw 'Agent did not remain running. Inspect the task history or run the foreground installer mode.' }
    $success = $true
    Write-Host 'Installation complete. Check the device online status in CWC; task running does not prove Relay connectivity.'
    Write-Host "Stop: Stop-ScheduledTask -TaskName '$taskName'"
    Write-Host "Start: Start-ScheduledTask -TaskName '$taskName'"
} finally {
    if (-not $success) {
        Write-Warning 'Installation did not finish. Run this installer again to resume with any saved settings.'
        try {
            if ($taskRegistered -or $stopped) {
                Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                $deadline = (Get-Date).AddSeconds(15)
                while ((Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State -eq 'Running' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
            }
            if ($replaced -and $backup -and (Test-Path -LiteralPath $backup)) {
                Copy-Item -LiteralPath $backup -Destination $exe -Force
            }
            if ($taskRegistered) {
                if ($oldTaskXml) { Register-ScheduledTask -TaskName $taskName -Xml $oldTaskXml -Force | Out-Null }
                else { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
            }
            if ($stopped) { Start-ScheduledTask -TaskName $taskName }
        } catch { Write-Warning "Automatic rollback failed: $_. Backup: $backup" }
    }
    if ($backup -and (Test-Path -LiteralPath $backup)) { Write-Host "Previous binary retained: $backup" }
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
