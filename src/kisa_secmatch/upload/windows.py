"""Windows 관제 노드에서 관리자가 실행할 PowerShell 스크립트를 만든다.

PowerShell 5.1은 BOM 없는 UTF-8 한글을 잘못 읽고, 리디렉션한 출력도 깨뜨릴 수 있어
스크립트에는 ASCII만 쓴다. 폴더 권한은 언어마다 이름이 다른 그룹 대신 SID로 준다.

Windows의 sshd를 이 용도로 새로 켰으면, 관리자를 포함한 모든 계정에 비밀번호 SSH
로그인이 열리지 않게 업로드 계정만 받도록 전역 설정과 방화벽 주소를 제한한다. 이미 쓰던
sshd면 관리자의 설정을 바꾸지 않고 알리기만 한다.
"""

from collections.abc import Sequence

from kisa_secmatch.upload import INBOX, PREFIX, WINDOWS_BASE, Machine
from kisa_secmatch.upload.linux import REQUESTS

KEYS = r"C:\ProgramData\ssh\kisa-upload"
RULE = "OpenSSH-Server-In-TCP"
MATCH = f"""Match Group kisa-upload
    AuthenticationMethods publickey
    PasswordAuthentication no
    AuthorizedKeysFile __PROGRAMDATA__/ssh/kisa-upload/%u
    ChrootDirectory {WINDOWS_BASE.replace(chr(92), "/")}/%u
    ForceCommand internal-sftp -d /{INBOX} -u 0027 -p {REQUESTS}
    DisableForwarding yes
    PermitTTY no
    PermitTunnel no
    MaxAuthTries 2"""
GLOBAL = """# sshd was turned on for kisa-secmatch: only upload accounts may log in.
AllowGroups kisa-upload
PasswordAuthentication no"""

_HEAD = f"""$ErrorActionPreference = 'Stop'
$Base = '{WINDOWS_BASE}'
$Keys = '{KEYS}'
$Config = Join-Path $env:ProgramData 'ssh\\sshd_config'
$Sshd = Join-Path $env:WINDIR 'System32\\OpenSSH\\sshd.exe'
$Rule = '{RULE}'
$SystemSid = 'S-1-5-18'
$AdminsSid = 'S-1-5-32-544'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    throw 'Run this in PowerShell as administrator.'
}}

function Invoke-Icacls([string[]]$Arguments) {{
    $output = & icacls.exe @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {{ throw "icacls failed: $($Arguments -join ' '): $output" }}
}}

function Get-Sid([string]$Account) {{
    $name = New-Object Security.Principal.NTAccount($Account)
    return $name.Translate([Security.Principal.SecurityIdentifier]).Value
}}

# Only when kisa-secmatch turned sshd on: allow just the registered VM addresses.
function Update-Firewall {{
    $text = [IO.File]::ReadAllText($Config)
    if ($text -notmatch '(?m)^# kisa-secmatch global begin') {{ return }}
    $addresses = @(Get-ChildItem -LiteralPath $Keys -File | ForEach-Object {{
        $line = [IO.File]::ReadAllText($_.FullName)
        if ($line -match 'from="([^"]+)"') {{ $Matches[1] }}
    }} | Sort-Object -Unique)
    if (-not (Get-NetFirewallRule -Name $Rule -ErrorAction SilentlyContinue)) {{
        New-NetFirewallRule -Name $Rule -DisplayName 'OpenSSH Server (sshd)' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow | Out-Null
    }}
    if ($addresses.Count -eq 0) {{
        Set-NetFirewallRule -Name $Rule -Enabled False
    }}
    else {{
        Set-NetFirewallRule -Name $Rule -RemoteAddress $addresses -Enabled True
    }}
}}
"""


def _banner(title: str) -> str:
    return f"""# kisa-secmatch: {title} (Windows control node)
# Review it, then run in PowerShell as administrator:
#   powershell -NoProfile -ExecutionPolicy Bypass -File THIS_FILE
"""


def _operator(operator: str) -> str:
    # 확인한 계정 이름이라 작은따옴표가 없지만, 그래도 PowerShell 규칙대로 감싼다.
    quoted = operator.replace("'", "''")
    return f"$OperatorSid = Get-Sid '{quoted}'\n"


def server_script(operator: str) -> str:
    """관제 노드 준비: OpenSSH 서버, 그룹, 폴더, sshd 설정. 처음 한 번 실행한다."""
    return f"""{_banner("prepare the control node (once; safe to run again)")}{_HEAD}{_operator(operator)}
$service = Get-Service -Name sshd -ErrorAction SilentlyContinue
$wasRunning = ($null -ne $service) -and ($service.Status -eq 'Running')
if (-not (Test-Path -LiteralPath $Sshd)) {{
    $capability = Get-WindowsCapability -Online | Where-Object {{ $_.Name -like 'OpenSSH.Server*' }} | Select-Object -First 1
    if (-not $capability) {{ throw 'OpenSSH Server is not available on this Windows.' }}
    Add-WindowsCapability -Online -Name $capability.Name | Out-Null
}}
# The first start creates the host keys and the default sshd_config.
Set-Service -Name sshd -StartupType Automatic
Start-Service -Name sshd

if (-not (Get-LocalGroup -Name 'kisa-upload' -ErrorAction SilentlyContinue)) {{
    New-LocalGroup -Name 'kisa-upload' -Description 'kisa-secmatch upload accounts' | Out-Null
}}
New-Item -ItemType Directory -Force -Path $Base, $Keys | Out-Null
# ProgramData lets every user create files in new folders. Replace the inherited rights.
Invoke-Icacls @($Base, '/inheritance:r', '/grant:r', "*${{SystemSid}}:(OI)(CI)F", "*${{AdminsSid}}:(OI)(CI)F", "*${{OperatorSid}}:(RX)")
Invoke-Icacls @($Keys, '/inheritance:r', '/grant:r', "*${{SystemSid}}:(OI)(CI)F", "*${{AdminsSid}}:(OI)(CI)F")

$original = [IO.File]::ReadAllText($Config)
$hadGlobal = $original -match '(?m)^# kisa-secmatch global begin'
$text = [regex]::Replace($original, '(?ms)^# kisa-secmatch (global )?begin\\r?\\n.*?^# kisa-secmatch (global )?end\\r?\\n?', '')
$text = $text.TrimEnd() + "`r`n"
if ($hadGlobal -or -not $wasRunning) {{
    # Settings before the first Match line apply to every account.
    $global = "# kisa-secmatch global begin`r`n{GLOBAL.replace(chr(10), "`r`n")}`r`n# kisa-secmatch global end`r`n"
    $first = [regex]::Match($text, '(?mi)^[ \\t]*Match[ \\t]')
    if ($first.Success) {{ $text = $text.Insert($first.Index, $global) }} else {{ $text += $global }}
}}
else {{
    Write-Warning 'sshd was already running, so its global settings and firewall were left as they are. Make sure password logins and other accounts are limited as you intend.'
}}
$text += "# kisa-secmatch begin`r`n{MATCH.replace(chr(10), "`r`n")}`r`n# kisa-secmatch end`r`n"
$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText($Config, $text, $utf8)
$check = & $Sshd -t 2>&1
if ($LASTEXITCODE -ne 0) {{
    [IO.File]::WriteAllText($Config, $original, $utf8)
    throw "sshd rejected the new settings, so they were restored: $check"
}}
Restart-Service -Name sshd
Update-Firewall
Write-Output 'The control node is ready.'
Write-Output 'Next: kisa-secmatch upload hostkey --host THIS_NODE_IP'
"""


def add_script(machines: Sequence[Machine], operator: str) -> str:
    """업로드 계정 등록. 이미 있는 계정은 키, 주소, 권한만 다시 맞춘다."""
    calls = "\n".join(
        f"Add-Machine '{m.name}' '{m.address}' '{m.key}'" for m in machines
    )
    names = ", ".join(machine.name for machine in machines)
    return f"""{_banner(f"register upload accounts: {names}")}{_HEAD}{_operator(operator)}
if (-not (Get-LocalGroup -Name 'kisa-upload' -ErrorAction SilentlyContinue) -or -not (Test-Path -LiteralPath $Base) -or -not (Test-Path -LiteralPath $Keys)) {{
    throw 'Prepare the control node first: kisa-secmatch upload server'
}}

# Nobody knows or stores this password. It only keeps the account from having none.
function New-RandomPassword {{
    $bytes = New-Object byte[] 48
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    $random.Dispose()
    return ([Convert]::ToBase64String($bytes) -replace '[+/=]', '') + 'aA1!'
}}

function Add-Machine([string]$Name, [string]$Address, [string]$Key) {{
    $user = "{PREFIX}$Name"
    $account = Get-LocalUser -Name $user -ErrorAction SilentlyContinue
    if (-not $account) {{
        $password = ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force
        $account = New-LocalUser -Name $user -Password $password -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description "kisa-secmatch upload $Name"
    }}
    # An expired password would stop key logins too.
    Set-LocalUser -Name $user -PasswordNeverExpires $true -AccountNeverExpires
    if (-not (Get-LocalGroupMember -Group 'kisa-upload' -Member $user -ErrorAction SilentlyContinue)) {{
        Add-LocalGroupMember -Group 'kisa-upload' -Member $user
    }}
    $sid = $account.SID.Value
    $folder = Join-Path $Base $user
    $inbox = Join-Path $folder '{INBOX}'
    New-Item -ItemType Directory -Force -Path $inbox | Out-Null
    Invoke-Icacls @($folder, '/inheritance:r', '/grant:r', "*${{SystemSid}}:(OI)(CI)F", "*${{AdminsSid}}:(OI)(CI)F", "*${{sid}}:(RX)", "*${{OperatorSid}}:(RX)")
    Invoke-Icacls @($inbox, '/inheritance:r', '/grant:r', "*${{SystemSid}}:(OI)(CI)F", "*${{AdminsSid}}:(OI)(CI)F", "*${{sid}}:(OI)(CI)M", "*${{OperatorSid}}:(OI)(CI)RX")
    $line = "restrict,from=`"$Address`" $Key kisa-secmatch $Name`n"
    [IO.File]::WriteAllText((Join-Path $Keys $user), $line, (New-Object Text.ASCIIEncoding))
    Write-Output "Registered $Name ($Address)"
}}

{calls}
Update-Firewall
Write-Output 'Done. The VMs send within an hour (or now with -Now on the VM).'
Write-Output 'Check: kisa-secmatch upload list'
"""


def remove_script(names: Sequence[str]) -> str:
    """업로드 계정 삭제. 폴더는 지우지 않고 보관 폴더로 옮긴다."""
    calls = "\n".join(f"Remove-Machine '{name}'" for name in names)
    return f"""{_banner(f"remove upload accounts: {', '.join(names)}")}{_HEAD}
function Remove-Machine([string]$Name) {{
    $user = "{PREFIX}$Name"
    Remove-Item -LiteralPath (Join-Path $Keys $user) -Force -ErrorAction SilentlyContinue
    $account = Get-LocalUser -Name $user -ErrorAction SilentlyContinue
    if ($account) {{
        $sid = $account.SID.Value
        Remove-LocalUser -Name $user
        Get-CimInstance -ClassName Win32_UserProfile | Where-Object {{ $_.SID -eq $sid }} | Remove-CimInstance
    }}
    # The check reads only folders whose names start with kisa-.
    $folder = Join-Path $Base $user
    if (Test-Path -LiteralPath $folder) {{
        $removed = Join-Path $Base 'removed'
        New-Item -ItemType Directory -Force -Path $removed | Out-Null
        Move-Item -LiteralPath $folder -Destination (Join-Path $removed ("$user-" + (Get-Date -Format 'yyyyMMddHHmmss')))
    }}
    Write-Output "Removed $Name"
}}

{calls}
Update-Firewall
"""
