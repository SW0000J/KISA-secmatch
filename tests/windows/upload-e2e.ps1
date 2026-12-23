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

# The account that runs the check is an ordinary user, not an administrator.
$OperatorName = 'kisaop'
$OperatorPassword = 'Op-' + [Guid]::NewGuid().ToString('N') + '!a1'
New-LocalUser -Name $OperatorName -Password (ConvertTo-SecureString $OperatorPassword -AsPlainText -Force) -PasswordNeverExpires | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $OperatorName
$Operator = "$env:COMPUTERNAME\$OperatorName"
$OperatorDir = 'C:\kisa-operator'
New-Item -ItemType Directory -Force -Path $OperatorDir | Out-Null
& icacls.exe $OperatorDir /grant "${Operator}:(OI)(CI)M" | Out-Null
# A new ordinary account may not log on as a batch job, which Task Scheduler needs.
$operatorSid = (Get-LocalUser -Name $OperatorName).SID.Value
& secedit.exe /export /cfg "$OperatorDir\rights.inf" /areas USER_RIGHTS | Out-Null
$rights = [IO.File]::ReadAllText("$OperatorDir\rights.inf")
if ($rights -match '(?m)^SeBatchLogonRight = .*$') { $rights = $rights -replace '(?m)^(SeBatchLogonRight = .*?)\s*$', "`$1,*$operatorSid" }
else { $rights = $rights -replace '(?m)^\[Privilege Rights\]\s*$', "[Privilege Rights]`r`nSeBatchLogonRight = *$operatorSid" }
[IO.File]::WriteAllText("$OperatorDir\rights.inf", $rights, [Text.Encoding]::Unicode)
& secedit.exe /configure /db "$OperatorDir\rights.sdb" /cfg "$OperatorDir\rights.inf" /areas USER_RIGHTS | Out-Null

# Runs a script as the operator through Task Scheduler and returns what it wrote.
function Invoke-AsOperator([string]$Body) {
    $script = Join-Path $OperatorDir 'check.ps1'
    $out = Join-Path $OperatorDir 'out.txt'
    Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
    [IO.File]::WriteAllText($script, $Body)
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`""
    Register-ScheduledTask -TaskName 'kisa-operator-check' -Action $action -User $Operator -Password $OperatorPassword -RunLevel Limited -Force | Out-Null
    Start-ScheduledTask -TaskName 'kisa-operator-check'
    for ($i = 0; $i -lt 60 -and -not (Test-Path -LiteralPath $out); $i++) { Start-Sleep -Seconds 2 }
    Start-Sleep -Seconds 2
    $info = Get-ScheduledTaskInfo -TaskName 'kisa-operator-check'
    Unregister-ScheduledTask -TaskName 'kisa-operator-check' -Confirm:$false
    if (-not (Test-Path -LiteralPath $out)) { throw "the operator task wrote nothing (result 0x$('{0:X}' -f $info.LastTaskResult), last run $($info.LastRunTime))" }
    return [IO.File]::ReadAllText($out)
}

Write-Output '--- control node'
Invoke-Tool @('upload', 'server', '--operator', $Operator, '-o', "$Work\server.ps1") | Out-Null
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
Assert-True ($task.Triggers[0].Repetition.Interval -eq 'PT10M') 'task repeats every 10 minutes'
$wait = ((Get-ScheduledTaskInfo -TaskName 'kisa-sec-send').NextRunTime - (Get-Date)).TotalMinutes
Assert-True ($wait -gt 0 -and $wait -le 12.5) "task runs again within 10 minutes ($([int]$wait) min)"

$refused = Invoke-Script (Join-Path $Installed 'kisa-sec-send.ps1') @('-Now')
Assert-True ($refused.Code -eq 5) 'an unregistered PC is refused'
$status = Invoke-Script (Join-Path $Installed 'kisa-sec-send.ps1') @('-Status')
Assert-True ($status.Text -match '(?m)^Version: \d+\.\d+\.\d+\s*$') 'status shows the script version'
$collectorLine = (Get-Content -LiteralPath (Join-Path $Root 'collector\windows\kisa-sec-collect.ps1') | Where-Object { $_ -match '^\$CollectorVersion' } | Select-Object -First 1)
Assert-True ($collectorLine -match "'([0-9.]+)'" -and $status.Text -match "Version: $([regex]::Escape($Matches[1]))") 'send and collect scripts have the same version'

[IO.File]::WriteAllText("$Work\vms.txt", "$line`n")
Invoke-Tool @('upload', 'add', '--list', "$Work\vms.txt", '--operator', $Operator, '-o', "$Work\add.ps1") | Out-Null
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
$read = Invoke-AsOperator @"
`$lines = @()
try { `$lines += 'read: ' + (Get-Content -LiteralPath '$File' -TotalCount 1) } catch { `$lines += 'read: denied' }
try { [IO.File]::WriteAllText('$Inbox\x.txt', 'x'); `$lines += 'write: allowed' } catch { `$lines += 'write: denied' }
try { [void][IO.File]::ReadAllText('C:\ProgramData\ssh\kisa-upload\$Account'); `$lines += 'key: readable' } catch { `$lines += 'key: denied' }
`$lines | Set-Content -LiteralPath '$OperatorDir\out.txt'
"@
Write-Output $read
Assert-True ($read -match "read: #format") 'the operator (not an administrator) reads the result'
Assert-True ($read -match 'write: denied') 'the operator cannot write into the inbox'
Assert-True ($read -match 'key: denied') 'the operator cannot read the upload keys'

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

Write-Output '--- daily check on the Windows control node'
# Register the task exactly as notify schedule shows it, with a fake uv that writes down
# what it receives. The paths have a space and a percent sign.
$fakeDir = Join-Path $Work 'fake uv'
New-Item -ItemType Directory -Force -Path $fakeDir | Out-Null
$fake = Join-Path $fakeDir 'uv.cmd'
$argsFile = Join-Path $Work 'uv-args.txt'
[IO.File]::WriteAllText($fake, "@echo off`r`n>`"$argsFile`" echo %*`r`n")
$generator = @'
import subprocess, sys
from pathlib import Path
from kisa_secmatch.notify import command
command.shutil.which = lambda _: sys.argv[1]
data = r"C:\kisa data\50%"
lines = command.schedule_lines(Path(data), "", "win32", r"C:\ProgramData\kisa-upload")
start = next(i for i, line in enumerate(lines) if line.startswith("Windows PowerShell"))
print("\n".join(lines[start + 1 : lines.index("", start)]))
words = ["run", "--project", str(command._PROJECT), "kisa-secmatch", "--uploads",
         r"C:\ProgramData\kisa-upload", "--data", data, "--notify", "--no-open"]
print("#EXPECTED " + subprocess.list2cmdline(words))
'@
[IO.File]::WriteAllText("$Work\generate.py", $generator)
$generated = & uv run --locked python "$Work\generate.py" $fake
$expected = ($generated | Where-Object { $_ -like '#EXPECTED *' }).Substring(10)
[IO.File]::WriteAllText("$Work\schedule.ps1", (($generated | Where-Object { $_ -notlike '#EXPECTED *' }) -join "`r`n"))
$result = Invoke-Script "$Work\schedule.ps1"
Assert-True ($result.Code -eq 0) 'the daily check task is registered as shown'
$check = Get-ScheduledTask -TaskName 'kisa-secmatch'
Assert-True ($check.Actions[0].Execute -eq $fake) 'the task runs uv'
Assert-True ($check.Actions[0].Arguments -eq $expected) "the task keeps the paths ($($check.Actions[0].Arguments))"
$nine = [DateTime]::UtcNow.Date
if ($nine -le [DateTime]::UtcNow) { $nine = $nine.AddDays(1) }
$next = (Get-ScheduledTaskInfo -TaskName 'kisa-secmatch').NextRunTime.ToUniversalTime()
Assert-True ([Math]::Abs(($next - $nine).TotalSeconds) -lt 2) "the check runs next at 09:00 KST ($next UTC)"
# Run it now. Without anyone logged on, run it as S4U so that Task Scheduler starts it.
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
Set-ScheduledTask -TaskName 'kisa-secmatch' -Principal (New-ScheduledTaskPrincipal -UserId $me -LogonType S4U) | Out-Null
Start-ScheduledTask -TaskName 'kisa-secmatch'
for ($i = 0; $i -lt 30 -and -not (Test-Path -LiteralPath $argsFile); $i++) { Start-Sleep -Seconds 2 }
Assert-True ((Test-Path -LiteralPath $argsFile) -and ([IO.File]::ReadAllText($argsFile).Trim() -eq $expected)) 'the task hands the paths to uv as they are'
Unregister-ScheduledTask -TaskName 'kisa-secmatch' -Confirm:$false

Write-Output '--- remove'
Invoke-Tool @('upload', 'remove', $Name, '-o', "$Work\remove.ps1") | Out-Null
$result = Invoke-Script "$Work\remove.ps1"
Assert-True ($result.Code -eq 0) 'remove script runs'
Assert-True ($null -eq (Get-LocalUser -Name $Account -ErrorAction SilentlyContinue)) 'the account is removed'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $Base $Account))) 'the folder is moved away'
# Windows can hold the profile of a recent SSH login until sshd restarts. Removal then
# warns instead of restarting sshd, which would drop other SSH sessions.
if ($result.Text -match 'Could not remove the Windows profile') { Write-Output 'note: the account profile was in use and is left with a warning' }
$none = Invoke-Script (Join-Path $Installed 'kisa-sec-send.ps1') @('-Setup', '-Server', '127.0.0.1', '-HostKey', $key, '-Name', $Name, '-Schedule', 'none')
Assert-True ($none.Code -eq 0) 'setup with -Schedule none runs'
Assert-True ($null -eq (Get-ScheduledTask -TaskName 'kisa-sec-send' -ErrorAction SilentlyContinue)) '-Schedule none removes the task an earlier setup made'
$result = Invoke-Script (Join-Path $Installed 'kisa-sec-send.ps1') @('-Uninstall')
Assert-True ($result.Code -eq 0) 'uninstall runs'
Assert-True ($null -eq (Get-ScheduledTask -TaskName 'kisa-sec-send' -ErrorAction SilentlyContinue)) 'the task is removed'
Assert-True (-not (Test-Path -LiteralPath $Installed)) 'the PC files are removed'
Remove-LocalUser -Name $OperatorName
Write-Output 'All Windows upload checks passed.'
