# Collects this PC's installed software list and uploads it to the kisa-secmatch control
# node over SFTP. No administrator rights are needed.
#
# Once (the command that "kisa-secmatch upload hostkey" shows on the control node):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\kisa-sec-send.ps1 -Setup -Server CONTROL_IP -HostKey "ssh-ed25519 AAAA..."
# Afterwards Task Scheduler runs this script every 10 minutes. It sends once a day from
# 08:00 Korean time and, when sending fails, tries again until it succeeds that day.
#
#   -Now        send now, whatever the time
#   -Status     show the settings, the line for the control node, and the recent log
#   -Uninstall  remove the scheduled task, key, settings, and log
# ASCII only: Windows PowerShell 5.1 misreads UTF-8 scripts without a BOM.
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Setup', Mandatory = $true)][switch]$Setup,
    [Parameter(ParameterSetName = 'Setup', Mandatory = $true)][string]$Server,
    [Parameter(ParameterSetName = 'Setup', Mandatory = $true)][string]$HostKey,
    [Parameter(ParameterSetName = 'Setup')][int]$Port = 22,
    [Parameter(ParameterSetName = 'Setup')][string]$Name = '',
    [Parameter(ParameterSetName = 'Setup')][ValidateSet('auto', 'none')][string]$Schedule = 'auto',
    [Parameter(ParameterSetName = 'Setup')][switch]$NewKey,
    [Parameter(ParameterSetName = 'Now', Mandatory = $true)][switch]$Now,
    [Parameter(ParameterSetName = 'Status', Mandatory = $true)][switch]$Status,
    [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)][switch]$Uninstall,
    # Where the key, settings, and log are kept. The default is in your own profile.
    [string]$Folder = ''
)

$ErrorActionPreference = 'Stop'
$ExitConfig = 2
$ExitCollect = 3
$ExitConnect = 4
$ExitAuth = 5
$ExitRefused = 6
$StartHour = 8
# The task runs every 10 minutes, so retry a little early to catch the next run.
$RetrySoon = 540
$RetryLater = 3540
$LogLines = 500
$Remote = 'kisa-sec-inventory.tsv'
# Same value as kisa-sec-collect.ps1 and pyproject.toml.
$Version = '0.1.0'
$Alias = 'kisa-control'
$TaskName = 'kisa-sec-send'
$OpenSsh = Join-Path $env:WINDIR 'System32\OpenSSH'
$PowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

if (-not $Folder) {
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'send.conf')) { $Folder = $PSScriptRoot }
    else { $Folder = Join-Path $env:LOCALAPPDATA 'kisa-secmatch\send' }
}
$Folder = [IO.Path]::GetFullPath($Folder)

function Exit-WithError([int]$Code, [string]$Message) {
    [Console]::Error.WriteLine($Message)
    exit $Code
}

# The paths go inside quotes in the ssh settings and the sftp command file.
if ($Folder.Contains('"')) { Exit-WithError $ExitConfig 'The folder path contains a double quote.' }

function Test-Pattern([string]$Pattern, [string]$Text) {
    return ($Text -notmatch "[`r`n]") -and ($Text -cmatch "^(?:$Pattern)$")
}

function Test-Name([string]$Text) {
    # The control node's groups are kisa-read and kisa-upload.
    return (Test-Pattern '[a-z][a-z0-9-]{0,14}' $Text) -and ($Text -ne 'read') -and ($Text -ne 'upload')
}

function Test-Address([string]$Text) {
    # A name could resolve to IPv4 or IPv6 and miss the address limit (from=) on the node.
    return (Test-Pattern '[0-9A-Fa-f:.]{2,45}' $Text) -and ($Text -match '[.:]')
}

function Test-HostKey([string]$Text) {
    return Test-Pattern '(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]{40,1000}={0,3}' $Text
}

function Get-Epoch {
    # Only tests set the time. It decides only whether to send.
    if ($env:KISA_SECMATCH_TEST_NOW) {
        if ($env:KISA_SECMATCH_TEST_NOW -notmatch '^[0-9]{1,12}$') { Exit-WithError $ExitConfig 'Bad test time.' }
        return [long]$env:KISA_SECMATCH_TEST_NOW
    }
    return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}

function Get-Korean([long]$Epoch) {
    return [DateTimeOffset]::FromUnixTimeSeconds($Epoch).UtcDateTime.AddHours(9)
}

# Write to another name first so that a broken write never leaves half a file.
function Write-Text([string]$Path, [string]$Text) {
    $temporary = "$Path.$([Guid]::NewGuid().ToString('N')).new"
    [IO.File]::WriteAllText($temporary, $Text, (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath $temporary -Destination $Path -Force
}

function Read-Text([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return [IO.File]::ReadAllText($Path).Trim() }
    return ''
}

function ConvertTo-Argument([string]$Text) {
    return '"' + $Text + '"'
}

# Runs a program and keeps its output without turning stderr into PowerShell errors.
function Invoke-Native([string]$File, [string]$Arguments, [int]$Seconds = 300) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $File
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $process = [Diagnostics.Process]::Start($info)
    $process.StandardInput.Close()
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($Seconds * 1000)) {
        try { $process.Kill() } catch { $null = $_ }
        return [pscustomobject]@{ Code = 124; Out = ''; Err = 'timed out' }
    }
    $process.WaitForExit()
    return [pscustomobject]@{ Code = $process.ExitCode; Out = $out.Result; Err = $err.Result }
}

function Read-SendConfig {
    $path = Join-Path $Folder 'send.conf'
    if (-not (Test-Path -LiteralPath $path)) {
        Exit-WithError $ExitConfig 'Not set up. Run: kisa-sec-send.ps1 -Setup -Server CONTROL_IP -HostKey "TYPE KEY"'
    }
    $values = @{ host = ''; port = ''; name = '' }
    # Read key=value lines without running the file.
    foreach ($line in [IO.File]::ReadAllLines($path)) {
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        $parts = $line.Split('=', 2)
        if ($parts.Count -ne 2 -or -not $values.ContainsKey($parts[0])) { Exit-WithError $ExitConfig "Unknown line in $path" }
        $values[$parts[0]] = $parts[1]
    }
    if (-not (Test-Address $values.host)) { Exit-WithError $ExitConfig "Bad host in $path" }
    if (-not (Test-Pattern '[0-9]{1,5}' $values.port) -or [int]$values.port -lt 1 -or [int]$values.port -gt 65535) { Exit-WithError $ExitConfig "Bad port in $path" }
    if (-not (Test-Name $values.name)) { Exit-WithError $ExitConfig "Bad name in $path" }
    foreach ($file in 'upload_key', 'known_hosts') {
        if (-not (Test-Path -LiteralPath (Join-Path $Folder $file))) { Exit-WithError $ExitConfig "Missing $file. Run -Setup again." }
    }
    return $values
}

function Get-SshConfig($Settings) {
    $slash = $Folder.Replace('\', '/')
    $type = (Read-Text (Join-Path $Folder 'known_hosts')).Split(' ')[1]
    # ssh-rsa means SHA-1 signatures, which new servers refuse. Accept SHA-2 for RSA keys.
    if ($type -eq 'ssh-rsa') { $type = 'rsa-sha2-512,rsa-sha2-256' }
    $lines = @(
        "Host $Alias",
        "  HostName $($Settings.host)",
        "  Port $($Settings.port)",
        "  User kisa-$($Settings.name)",
        "  IdentityFile `"$slash/upload_key`"",
        '  IdentitiesOnly yes',
        '  IdentityAgent none',
        '  BatchMode yes',
        '  PasswordAuthentication no',
        '  KbdInteractiveAuthentication no',
        '  PubkeyAuthentication yes',
        '  StrictHostKeyChecking yes',
        "  UserKnownHostsFile `"$slash/known_hosts`"",
        "  GlobalKnownHostsFile `"$slash/known_hosts`"",
        "  HostKeyAlias $Alias",
        "  HostKeyAlgorithms $type",
        '  CheckHostIP no',
        '  UpdateHostKeys no',
        '  ForwardAgent no',
        '  ForwardX11 no',
        '  ClearAllForwardings yes',
        '  ConnectTimeout 20',
        '  ServerAliveInterval 15',
        '  ServerAliveCountMax 2',
        '  LogLevel ERROR'
    )
    return ($lines -join "`n") + "`n"
}

function Add-SendLog([long]$Epoch, [string]$Text) {
    $path = Join-Path $Folder 'send.log'
    $stamp = (Get-Korean $Epoch).ToString('yyyy-MM-ddTHH:mm:ss') + '+09:00'
    [IO.File]::AppendAllText($path, "$stamp $Text`n", (New-Object Text.UTF8Encoding $false))
    $lines = [IO.File]::ReadAllLines($path)
    if ($lines.Count -gt $LogLines + 100) {
        Write-Text $path ((($lines | Select-Object -Last $LogLines) -join "`n") + "`n")
    }
}

function Exit-Failed([int]$Code, [long]$Epoch, [int]$Delay, [string]$Reason) {
    Write-Text (Join-Path $Folder 'next_try') ([string]($Epoch + $Delay))
    Add-SendLog $Epoch "failed ($Code): $Reason"
    Exit-WithError $Code "Failed: $Reason"
}

function Invoke-Send([bool]$Scheduled) {
    $settings = Read-SendConfig
    # Only one run at a time. The lock is released when this process ends.
    try {
        $lock = [IO.File]::Open((Join-Path $Folder 'lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    }
    catch { exit 0 }
    $epoch = Get-Epoch
    $korean = Get-Korean $epoch
    $today = $korean.ToString('yyyy-MM-dd')
    if ($Scheduled) {
        if ($korean.Hour -lt $StartHour) { exit 0 }
        if ((Read-Text (Join-Path $Folder 'last_sent')) -eq $today) { exit 0 }
        $next = Read-Text (Join-Path $Folder 'next_try')
        # A far time set while the clock was ahead must not stop sending for long.
        if ($next -match '^[0-9]{1,12}$' -and $epoch -lt [long]$next -and [long]$next -le $epoch + $RetryLater) { exit 0 }
    }
    $collector = Join-Path $PSScriptRoot 'kisa-sec-collect.ps1'
    if (-not (Test-Path -LiteralPath $collector)) { Exit-Failed $ExitConfig $epoch $RetryLater 'kisa-sec-collect.ps1 is missing next to this script' }
    $sftp = Join-Path $OpenSsh 'sftp.exe'
    if (-not (Test-Path -LiteralPath $sftp)) { Exit-Failed $ExitConfig $epoch $RetryLater 'the OpenSSH client (sftp.exe) is not installed' }

    $work = Join-Path $Folder ('work-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $inventory = Join-Path $work 'inventory.tsv'
        $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + (ConvertTo-Argument $collector) + ' -OutFile ' + (ConvertTo-Argument $inventory)
        $collected = Invoke-Native $PowerShell $arguments 600
        if ($collected.Code -ne 0) {
            Exit-Failed $ExitCollect $epoch $RetryLater ("collection: " + ($collected.Err.Trim() -replace '\s+', ' '))
        }
        $utf8 = New-Object Text.UTF8Encoding $false
        $config = Join-Path $work 'ssh_config'
        [IO.File]::WriteAllText($config, (Get-SshConfig $settings), $utf8)
        # Upload under another name and rename at once, so the check never reads half a file.
        $batch = Join-Path $work 'batch'
        $local = $inventory.Replace('\', '/')
        $commands = "put -f `"$local`" $Remote.part`nrename $Remote.part $Remote`n"
        [IO.File]::WriteAllText($batch, $commands, $utf8)
        $arguments = '-F ' + (ConvertTo-Argument $config) + ' -b ' + (ConvertTo-Argument $batch) + " $Alias"
        $sent = Invoke-Native $sftp $arguments 300
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    $reason = (($sent.Err -split "`r?`n") | Where-Object { $_ } | Select-Object -Last 3) -join ' '
    if ($sent.Code -eq 0) {
        Write-Text (Join-Path $Folder 'last_sent') $today
        Remove-Item -LiteralPath (Join-Path $Folder 'next_try') -Force -ErrorAction SilentlyContinue
        Add-SendLog $epoch "sent to $($settings.host)"
        Write-Output "Sent to $($settings.host)."
        $lock.Dispose()
        exit 0
    }
    # sftp exits with 255 for connection, host key, and login errors alike, so read the text.
    if ($sent.Code -eq 1) { Exit-Failed $ExitRefused $epoch $RetryLater "control node refused the file: $reason" }
    if ($sent.Err -match 'Host key verification failed|HOST IDENTIFICATION HAS CHANGED|host key is known') {
        Exit-Failed $ExitAuth $epoch $RetryLater "host key does not match: $reason"
    }
    if ($sent.Err -match 'Permission denied') {
        Exit-Failed $ExitAuth $epoch $RetryLater "not registered on the control node or wrong address: $reason"
    }
    Exit-Failed $ExitConnect $epoch $RetrySoon "cannot connect (exit $($sent.Code)): $reason"
}

function Get-SourceAddress([string]$Target) {
    try {
        $found = Find-NetRoute -RemoteIPAddress $Target -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1
        if ($found) { return $found.IPAddress }
    }
    catch { $null = $_ }
    return '-'
}

function Get-Line($Settings) {
    $key = (Read-Text (Join-Path $Folder 'upload_key.pub')).Split(' ')
    return "$($Settings.name) $(Get-SourceAddress $Settings.host) $($key[0]) $($key[1])"
}

# Keep the key readable only by you, SYSTEM, and administrators. ssh refuses other keys.
function Protect-Folder {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $output = & icacls.exe $Folder /inheritance:r /grant:r "*${me}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1
    if ($LASTEXITCODE -ne 0) { Exit-WithError $ExitConfig "Could not protect $Folder : $output" }
}

function Install-Task {
    $script = Join-Path $Folder 'kisa-sec-send.ps1'
    $action = New-ScheduledTaskAction -Execute $PowerShell -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ' + (ConvertTo-Argument $script))
    $trigger = New-ScheduledTaskTrigger -Daily -At '00:00'
    $repeat = New-ScheduledTaskTrigger -Once -At '00:00' -RepetitionInterval (New-TimeSpan -Minutes 10) -RepetitionDuration (New-TimeSpan -Days 1)
    $trigger.Repetition = $repeat.Repetition
    $trigger.RandomDelay = 'PT2M'
    # Laptops: run on battery too. A run never takes this long.
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    try {
        # Runs whether you are logged on or not, without storing a password, and shows no window.
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
        return 'task'
    }
    catch {
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
        return 'task-logon'
    }
}

function Invoke-Setup([string]$Server, [string]$HostKey, [int]$Port, [string]$Name, [string]$Schedule, [bool]$NewKey) {
    if (-not (Test-Address $Server)) { Exit-WithError $ExitConfig 'CONTROL_IP must be an IP address.' }
    if ($Port -lt 1 -or $Port -gt 65535) { Exit-WithError $ExitConfig 'Bad port.' }
    if (-not (Test-HostKey $HostKey)) { Exit-WithError $ExitConfig 'Bad -HostKey. Copy it from: kisa-secmatch upload hostkey' }
    if (-not $Name) {
        $Name = $env:COMPUTERNAME.ToLowerInvariant()
        if (-not (Test-Name $Name)) { Exit-WithError $ExitConfig "This PC's name ($Name) does not fit the rule. Give -Name: 1-15 characters, lowercase letters, digits, and -, starting with a letter." }
    }
    if (-not (Test-Name $Name)) { Exit-WithError $ExitConfig 'Bad -Name: 1-15 characters, lowercase letters, digits, and -, starting with a letter (not read or upload).' }
    foreach ($program in 'sftp.exe', 'ssh-keygen.exe') {
        if (-not (Test-Path -LiteralPath (Join-Path $OpenSsh $program))) {
            Exit-WithError $ExitConfig "$program is missing. An administrator can add it: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"
        }
    }
    $collector = Join-Path $PSScriptRoot 'kisa-sec-collect.ps1'
    if (-not (Test-Path -LiteralPath $collector)) { Exit-WithError $ExitConfig "kisa-sec-collect.ps1 must be in the same folder: $PSScriptRoot" }

    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    Protect-Folder
    # Tell about collection problems before setting anything up.
    $check = Join-Path $Folder 'check.tsv'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + (ConvertTo-Argument $collector) + ' -OutFile ' + (ConvertTo-Argument $check)
    $collected = Invoke-Native $PowerShell $arguments 600
    Remove-Item -LiteralPath $check -Force -ErrorAction SilentlyContinue
    if ($collected.Code -ne 0) { Exit-WithError $ExitCollect "Collection does not work on this PC: $($collected.Err.Trim())" }

    $key = Join-Path $Folder 'upload_key'
    if ($NewKey) { Remove-Item -LiteralPath $key, "$key.pub" -Force -ErrorAction SilentlyContinue }
    if (-not (Test-Path -LiteralPath $key)) {
        # No passphrase because it runs unattended. On the control node this key can only
        # write one file into this PC's folder.
        $made = Invoke-Native (Join-Path $OpenSsh 'ssh-keygen.exe') ('-q -t ed25519 -N "" -C ' + (ConvertTo-Argument "kisa-secmatch $Name") + ' -f ' + (ConvertTo-Argument $key)) 60
        if ($made.Code -ne 0) { Exit-WithError $ExitConfig "ssh-keygen failed: $($made.Err)" }
    }
    Write-Text (Join-Path $Folder 'send.conf') "# kisa-secmatch send settings`nhost=$Server`nport=$Port`nname=$Name`n"
    Write-Text (Join-Path $Folder 'known_hosts') "$Alias $HostKey`n"
    if ([IO.Path]::GetFullPath($PSScriptRoot) -ne $Folder) {
        foreach ($script in 'kisa-sec-send.ps1', 'kisa-sec-collect.ps1') {
            # Copy to another name first so that a scheduled run never reads half a file.
            $temporary = Join-Path $Folder "$script.new"
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $script) -Destination $temporary -Force
            Move-Item -LiteralPath $temporary -Destination (Join-Path $Folder $script) -Force
        }
    }
    $scheduled = 'none'
    if ($Schedule -eq 'auto') {
        $scheduled = Install-Task
    } elseif (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        # -Schedule none means running it yourself. Remove the task an earlier setup made.
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    Write-Text (Join-Path $Folder 'schedule') $scheduled

    $settings = @{ host = $Server; port = $Port; name = $Name }
    $line = Get-Line $settings
    Write-Output 'Setup done.'
    Write-Output 'Add this line to the list on the control node, then run: kisa-secmatch upload add --list LIST_FILE'
    Write-Output ''
    Write-Output $line
    Write-Output ''
    if ($line.Split(' ')[1] -eq '-') { Write-Warning 'Could not find the address this PC uses to reach the control node. Replace - with it.' }
    switch ($scheduled) {
        'task' { Write-Output 'Schedule: Task Scheduler, every 10 minutes, also while logged off (sends once a day from 08:00 KST).' }
        'task-logon' { Write-Output 'Schedule: Task Scheduler, every 10 minutes while you are logged on (sends once a day from 08:00 KST).' }
        default { Write-Output 'Schedule: none (-Schedule none). Run this script every 10 minutes yourself.' }
    }
    Write-Output "It sends after the control node registers this PC. To send now: powershell -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Folder 'kisa-sec-send.ps1')`" -Now"
}

function Show-Status {
    $settings = Read-SendConfig
    Write-Output "Version: $Version"
    Write-Output "Control node: $($settings.host) port $($settings.port), account kisa-$($settings.name)"
    $print = Invoke-Native (Join-Path $OpenSsh 'ssh-keygen.exe') ('-lf ' + (ConvertTo-Argument (Join-Path $Folder 'upload_key.pub'))) 30
    Write-Output "Key: $(($print.Out.Trim() -split ' ')[1])"
    Write-Output "Schedule: $(Read-Text (Join-Path $Folder 'schedule'))"
    $last = Read-Text (Join-Path $Folder 'last_sent')
    if ($last) { Write-Output "Last sent: $last (KST)" }
    $next = Read-Text (Join-Path $Folder 'next_try')
    if ($next -match '^[0-9]{1,12}$') { Write-Output "Next try after: $((Get-Korean ([long]$next)).ToString('yyyy-MM-dd HH:mm')) (KST)" }
    Write-Output 'Line for the control node:'
    Write-Output (Get-Line $settings)
    $log = Join-Path $Folder 'send.log'
    if (Test-Path -LiteralPath $log) {
        Write-Output 'Recent log:'
        Get-Content -LiteralPath $log -Tail 10
    }
}

function Invoke-Uninstall {
    $what = 'key, settings, and log'
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        $what = "scheduled task, $what"
    }
    $name = ''
    $conf = Join-Path $Folder 'send.conf'
    if (Test-Path -LiteralPath $conf) {
        $found = [IO.File]::ReadAllLines($conf) | Where-Object { $_.StartsWith('name=') } | Select-Object -First 1
        if ($found) { $name = $found.Substring(5) }
    }
    # This script may be running from the folder; Windows still lets it be removed.
    Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue
    Write-Output "Removed the $what."
    if ($name) { Write-Output "On the control node, run: kisa-secmatch upload remove $name" }
}

if ($Setup) { Invoke-Setup -Server $Server -HostKey $HostKey -Port $Port -Name $Name -Schedule $Schedule -NewKey $NewKey.IsPresent }
elseif ($Status) { Show-Status }
elseif ($Uninstall) { Invoke-Uninstall }
elseif ($Now) { Invoke-Send $false }
else { Invoke-Send $true }
exit 0
