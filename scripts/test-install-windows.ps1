# Run from a checkout with Windows PowerShell 5.1+ or pwsh.
# Import only the prompt functions and launcher writer. Never run the installer, its
# network requests, Task Scheduler, PATH changes, or an actual CWC executable.
$ErrorActionPreference = 'Stop'
$file = Join-Path (Split-Path -Parent $PSScriptRoot) 'install-windows.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in @('Get-CwcInstallChoice','Invoke-CwcOnboarding','Install-CwcLauncher')) {
    $def = $ast.Find({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    if (-not $def) { throw "Missing $name" }
    . ([scriptblock]::Create($def.Extent.Text))
}

$Device = 'desktop'
$Relay = 'https://relay.example.test'
$config = 'C:\Test User\config.toml'
$Workspace = 'C:\Test User\workspace'
$LoginAgain = $ManualOAuth = $Yes = $existingConfig = $false
$replies = New-Object System.Collections.Queue
$calls = New-Object System.Collections.ArrayList
function Read-Host($prompt) {
    if (-not $replies.Count) { throw "Unexpected prompt: $prompt" }
    return $replies.Dequeue()
}
function New-Item($ItemType, [switch]$Force, $Path) {
    if ($Path -ne $Workspace -or $ItemType -ne 'Directory') { throw 'Unexpected directory creation.' }
}
function Invoke-Cwc([string[]]$Arguments) {
    [void]$calls.Add(($Arguments -join '|'))
    if ($calls.Count -in $failAt) { throw "Mock failure #$($calls.Count)" }
}
function Assert-Cwc($condition, $reason) {
    if (-not $condition) { throw "$reason. Calls: $($calls -join ', ')" }
}

# An invalid key re-prompts instead of installing. Cancel happens at preflight.
$replies.Enqueue('bad')
$replies.Enqueue('n')
Assert-Cwc ((Get-CwcInstallChoice) -eq 'cancel') 'Cancel was ignored'
$replies.Enqueue('M')
$choice = Get-CwcInstallChoice
$failAt = @(1,3)
$replies.Enqueue('R')
$replies.Enqueue('B')
$manual = Invoke-CwcOnboarding -Choice $choice
Assert-Cwc ($calls.Count -eq 4 -and $calls[0] -eq $calls[1]) 'Setup retry changed parameters'
Assert-Cwc ($calls[0] -like 'agent|setup|*' -and $calls[0] -notlike '*--force*') 'Unexpected setup'
Assert-Cwc ($calls[2] -eq "login|--config|$config|--ensure|--manual-oauth") 'First manual sign-in'
Assert-Cwc ($manual -eq $false -and $calls[3] -eq "login|--config|$config|--ensure") 'Browser retry was sticky'

# A resumed sign-in must not recreate settings. Retry just the failed step.
$calls.Clear()
$existingConfig = $true
$failAt = @(1)
$replies.Enqueue('')
$replies.Enqueue('M')
$manual = Invoke-CwcOnboarding -Choice (Get-CwcInstallChoice)
Assert-Cwc ($calls.Count -eq 2 -and $calls[0] -eq "login|--config|$config|--ensure") 'Resume ran setup'
Assert-Cwc ($manual -eq $true -and $calls[1] -like '*|--manual-oauth') 'Manual retry did not persist'

# Explicit editing renews OAuth. Failed edits can be retried in place.
$calls.Clear()
$failAt = @(1,2)
$replies.Enqueue('E')
$replies.Enqueue('R')
$null = Invoke-CwcOnboarding -Choice 'resume'
Assert-Cwc ($calls[1] -eq "agent|setup|--interactive|--config|$config" -and $calls[1] -eq $calls[2]) 'Edit retry'
Assert-Cwc ($calls[3] -eq "login|--config|$config") 'Edited setup incorrectly reused a session'

# Quitting a failed sign-in and -Yes both propagate failures without looping.
foreach ($silent in @($false,$true)) {
    $calls.Clear()
    $Yes = $silent
    $failAt = @(1)
    if (-not $Yes) { $replies.Enqueue(''); $replies.Enqueue('') }
    $failed = $false
    try { $null = Invoke-CwcOnboarding -Choice (Get-CwcInstallChoice) }
    catch { $failed = $_.Exception.Message -like '*Mock failure*' }
    Assert-Cwc ($failed -and $calls.Count -eq 1 -and $replies.Count -eq 0) 'Failure was swallowed or retried'
}
# A relative, idempotent launcher survives binary updates without privileges.
# Only create inert text fixtures under a unique temporary directory.
$dir = Join-Path ([IO.Path]::GetTempPath()) ('cwc test ' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
try {
    $launcher = Join-Path $dir 'cwc.cmd'
    Install-CwcLauncher -Directory $dir -CheckOnly
    Assert-Cwc (-not (Test-Path -LiteralPath $launcher)) 'Preflight changed the directory'
    Install-CwcLauncher -Directory $dir
    Install-CwcLauncher -Directory $dir
    $contents = [IO.File]::ReadAllText($launcher)
    Assert-Cwc ($contents.Contains('"%~dp0chat-with-cli.exe" %*') -and $contents.Contains('exit /b %errorlevel%')) 'Argument and exit status forwarding'
    [IO.File]::WriteAllText($launcher, 'unrelated')
    $denied = $false
    try { Install-CwcLauncher -Directory $dir } catch { $denied = $true }
    Assert-Cwc ($denied -and [IO.File]::ReadAllText($launcher) -eq 'unrelated') 'Unrelated launcher was overwritten'
} finally {
    [IO.Directory]::Delete($dir, $true)
}
Write-Host 'Windows installer offline onboarding and cwc launcher checks passed.'
