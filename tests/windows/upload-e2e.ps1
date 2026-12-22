# End-to-end check of uploads on a disposable GitHub Actions Windows machine. The machine
# is both the control node (OpenSSH Server, local accounts, folder rights) and the PC
# that sends (Task Scheduler). It changes system settings, so it refuses to run anywhere
# but GitHub Actions.
# ASCII only: Windows PowerShell 5.1 misreads UTF-8 scripts without a BOM.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This changes system settings. Run it only on GitHub Actions.' }
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root
$Work = Join-Path $env:RUNNER_TEMP 'kisa-upload'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$Base = 'C:\ProgramData\kisa-upload'
$Name = 'winrunner'
$Account = "kisa-$Name"
$Inbox = Join-Path $Base "$Account\in"
$File = Join-Path $Inbox 'kisa-sec-inventory.tsv'
$Installed = Join-Path $env:LOCALAPPDATA 'kisa-secmatch\send'
$OpenSsh = Join-Path $env:WINDIR 'System32\OpenSSH'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAILED: $Message" }
    Write-Output "ok: $Message"
}

function Invoke-Tool([string[]]$Arguments) {
    $output = & uv run --locked kisa-secmatch @Arguments
    if ($LASTEXITCODE -ne 0) { throw "kisa-secmatch $($Arguments -join ' ') failed ($LASTEXITCODE): $output" }
    return $output
}

# Windows PowerShell 5.1 stops on a program's stderr while ErrorActionPreference is Stop,
# before the exit code can be read. Run programs with Continue here.
function Invoke-Capture([string]$File, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $output = & $File @Arguments 2>&1 | ForEach-Object { "$_" }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($output -join "`n") }
}

function Invoke-Script([string]$Path, [string[]]$Arguments = @()) {
    $result = Invoke-Capture 'powershell' (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Path) + $Arguments)
    Write-Output $result.Text | Out-Host
    return $result
}

Write-Output '--- control node'
Invoke-Tool @('upload', 'server', '-o', "$Work\server.ps1") | Out-Null
$sshdConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
$service = Get-Service -Name sshd -ErrorAction SilentlyContinue
if ($service -and $service.Status -eq 'Running') {
    # An sshd that is already in use keeps its global settings.
    $before = [IO.File]::ReadAllText($sshdConfig)
    Write-Output 'existing global settings:'
    ($before -split "`r?`n") | Where-Object { $_ -match '^\s*(AllowGroups|AllowUsers|PasswordAuthentication|Match)\b' } | Out-Host
    $result = Invoke-Script "$Work\server.ps1"
    Assert-True ($result.Code -eq 0) 'server script runs with an sshd already in use'
    Assert-True ($result.Text -match 'already set up') 'it warns that global settings were left alone'
    $config = [IO.File]::ReadAllText($sshdConfig)
    Assert-True ($config -notmatch '(?m)^AllowGroups kisa-upload') 'an sshd already in use keeps its global settings'
    Assert-True ($config.Contains(($before -replace '\s+$', ''))) 'the existing settings are kept'
    # Make it look never enabled to check the case where kisa-secmatch turns sshd on.
    Stop-Service -Name sshd
    Set-Service -Name sshd -StartupType Disabled
}
$result = Invoke-Script "$Work\server.ps1"
Assert-True ($result.Code -eq 0) 'server script runs'
$config = [IO.File]::ReadAllText($sshdConfig)
Assert-True ($config -match '(?m)^AllowGroups kisa-upload') 'a newly started sshd accepts only upload accounts'
Assert-True ($config.StartsWith('# kisa-secmatch global begin')) 'global settings come first, so sshd uses them'
Assert-True (-not (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP').Enabled.Equals([Microsoft.PowerShell.Cmdletization.GeneratedTypes.NetSecurity.Enabled]::True)) 'the firewall rule is off until a VM is registered'
Assert-True ((Get-Service sshd).Status -eq 'Running') 'sshd runs'
$again = Invoke-Script "$Work\server.ps1"
Assert-True ($again.Code -eq 0) 'server script runs again'
$config = [IO.File]::ReadAllText($sshdConfig)
Assert-True (([regex]::Matches($config, 'Match Group kisa-upload')).Count -eq 1) 'running again keeps one Match block'
Assert-True (([regex]::Matches($config, '(?m)^AllowGroups kisa-upload')).Count -eq 1) 'running again keeps the global settings once'

Write-Output '--- PC setup'
$hostkey = Invoke-Tool @('upload', 'hostkey', '--host', '127.0.0.1')
$command = $hostkey | Where-Object { $_ -like 'powershell *' } | Select-Object -First 1
Assert-True ($command -match "-HostKey '([^']+)'") 'hostkey shows the Windows command'
$key = $Matches[1]
$send = Join-Path $Root 'collector\windows\kisa-sec-send.ps1'
$setup = Invoke-Script $send @('-Setup', '-Server', '127.0.0.1', '-HostKey', $key, '-Name', $Name)
Assert-True ($setup.Code -eq 0) 'PC setup runs'
$line = ($setup.Text -split "`n") | Where-Object { $_ -like "$Name *" } | Select-Object -First 1
Assert-True ($line -match "^$Name 127\.0\.0\.1 ssh-ed25519 ") 'setup prints the line for the control node'
$task = Get-ScheduledTask -TaskName 'kisa-sec-send'
Assert-True ($task.Principal.LogonType -eq 'S4U') 'task runs while logged off'
Assert-True ($task.Settings.DisallowStartIfOnBatteries -eq $false) 'task runs on battery'

$refused = Invoke-Script (Join-Path $Installed 'kisa-sec-send.ps1') @('-Now')
Assert-True ($refused.Code -eq 5) 'an unregistered PC is refused'

[IO.File]::WriteAllText("$Work\vms.txt", "$line`n")
Invoke-Tool @('upload', 'add', '--list', "$Work\vms.txt", '-o', "$Work\add.ps1") | Out-Null
$result = Invoke-Script "$Work\add.ps1"
Assert-True ($result.Code -eq 0) 'add script runs'
$user = Get-LocalUser -Name $Account
Assert-True ($user.PasswordExpires -eq $null) 'upload account password never expires'
Assert-True ((Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' | Get-NetFirewallAddressFilter).RemoteAddress -contains '127.0.0.1') 'firewall allows only registered addresses'

Write-Output '--- send'
$sent = Invoke-Script (Join-Path $Installed 'kisa-sec-send.ps1') @('-Now')
Assert-True ($sent.Code -eq 0) 'PC sends to the Windows control node'
Assert-True (Test-Path -LiteralPath $File) 'the file is in the inbox'
Assert-True ((Get-Content -LiteralPath $File -TotalCount 1) -eq "#format`t1") 'the file is a collection result'
$first = (Get-Item -LiteralPath $File).LastWriteTimeUtc
Start-Sleep -Seconds 2
$sent = Invoke-Script (Join-Path $Installed 'kisa-sec-send.ps1') @('-Now')
Assert-True ($sent.Code -eq 0) 'sending again replaces the file'
Assert-True ((Get-Item -LiteralPath $File).LastWriteTimeUtc -gt $first) 'the replaced file is newer'
$names = @(Get-ChildItem -LiteralPath $Inbox -Force | ForEach-Object { $_.Name })
Assert-True ($names.Count -eq 1) "only the result is left in the inbox ($($names -join ', '))"
$operator = "$env:USERDOMAIN\$env:USERNAME"
$rights = (Get-Acl -LiteralPath $Inbox).Access | Where-Object { $_.IdentityReference.Value -eq $operator }
Assert-True ($null -ne $rights) 'the operator may read the inbox'

Write-Output '--- what the upload account cannot do'
$slash = $Installed.Replace('\', '/')
@(
    'Host kisa-control',
    '  HostName 127.0.0.1',
    "  User $Account",
    "  IdentityFile `"$slash/upload_key`"",
    '  IdentitiesOnly yes',
    '  BatchMode yes',
    "  UserKnownHostsFile `"$slash/known_hosts`"",
    '  HostKeyAlias kisa-control',
    '  StrictHostKeyChecking yes'
) -join "`n" | ForEach-Object { [IO.File]::WriteAllText("$Work\ssh_config", "$_`n") }
[IO.File]::WriteAllText("$Work\small", "hello`n")
Set-Location $Work
foreach ($command in @(
        'ls',
        'get kisa-sec-inventory.tsv',
        'rm kisa-sec-inventory.tsv',
        'mkdir x',
        'ln -s kisa-sec-inventory.tsv link',
        'chmod 777 kisa-sec-inventory.tsv',
        'put small /x',
        'put small ../x',
        'put small /../../ssh/x',
        'rename kisa-sec-inventory.tsv ../moved'
    )) {
    [IO.File]::WriteAllText("$Work\batch", "$command`n")
    $result = Invoke-Capture (Join-Path $OpenSsh 'sftp.exe') @('-F', "$Work\ssh_config", '-b', "$Work\batch", 'kisa-control')
    $text = $result.Text -replace "`n", ' '
    $denied = ($result.Code -ne 0) -or ($text -match 'Permission denied|Failure|not permitted|denied')
    Assert-True $denied "refused: $command ($text)"
}
Set-Location $Root
Assert-True (Test-Path -LiteralPath $File) 'the result is still there'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $Base "$Account\x"))) 'nothing was written outside the inbox'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $env:ProgramData 'ssh\x'))) 'nothing was written outside the chroot'
Assert-True ((@(Get-ChildItem -LiteralPath $Inbox -Force)).Count -eq 1) 'nothing else was written in the inbox'
$shell = Invoke-Capture (Join-Path $OpenSsh 'ssh.exe') @('-F', "$Work\ssh_config", 'kisa-control', 'echo shell-ran')
Assert-True (-not ($shell.Text -match 'shell-ran')) 'no shell commands'
$password = Invoke-Capture (Join-Path $OpenSsh 'ssh.exe') @('-F', "$Work\ssh_config", '-o', 'PreferredAuthentications=password', '-o', 'IdentitiesOnly=no', 'kisa-control', 'echo x')
Assert-True ($password.Text -match 'Permission denied') 'no password logins'

Write-Output '--- scheduled task'
Remove-Item -LiteralPath (Join-Path $Installed 'last_sent') -Force
$before = (Get-ScheduledTaskInfo -TaskName 'kisa-sec-send').LastRunTime
Start-ScheduledTask -TaskName 'kisa-sec-send'
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Seconds 5
    $info = Get-ScheduledTaskInfo -TaskName 'kisa-sec-send'
    if ($info.LastRunTime -ne $before -and (Get-ScheduledTask -TaskName 'kisa-sec-send').State -eq 'Ready') { break }
}
Assert-True ($info.LastTaskResult -eq 0) "the task finished without error ($($info.LastTaskResult))"
$korean = [DateTime]::UtcNow.AddHours(9)
if ($korean.Hour -ge 8) {
    Assert-True (Test-Path -LiteralPath (Join-Path $Installed 'last_sent')) 'the task sent the result (after 08:00 KST)'
}

Write-Output '--- check'
$listed = & uv run --locked kisa-secmatch upload list --uploads $Base
Write-Output $listed | Out-Host
Assert-True ($LASTEXITCODE -eq 0) 'upload list finds no problem'
Assert-True (($listed | Out-String) -match $Name) 'upload list shows the PC'

Write-Output '--- remove'
Invoke-Tool @('upload', 'remove', $Name, '-o', "$Work\remove.ps1") | Out-Null
$result = Invoke-Script "$Work\remove.ps1"
Assert-True ($result.Code -eq 0) 'remove script runs'
Assert-True ($null -eq (Get-LocalUser -Name $Account -ErrorAction SilentlyContinue)) 'the account is removed'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $Base $Account))) 'the folder is moved away'
# Windows can hold the profile of a recent SSH login until sshd restarts. Removal then
# warns instead of restarting sshd, which would drop other SSH sessions.
if ($result.Text -match 'Could not remove the Windows profile') { Write-Output 'note: the account profile was in use and is left with a warning' }
$result = Invoke-Script (Join-Path $Installed 'kisa-sec-send.ps1') @('-Uninstall')
Assert-True ($result.Code -eq 0) 'uninstall runs'
Assert-True ($null -eq (Get-ScheduledTask -TaskName 'kisa-sec-send' -ErrorAction SilentlyContinue)) 'the task is removed'
Assert-True (-not (Test-Path -LiteralPath $Installed)) 'the PC files are removed'
Write-Output 'All Windows upload checks passed.'
