"""Windows 관제 노드에서 관리자가 실행할 PowerShell 스크립트를 만든다.

PowerShell 5.1은 BOM 없는 UTF-8 한글을 잘못 읽고, 리디렉션한 출력도 깨뜨릴 수 있어
스크립트에는 ASCII만 쓴다. 폴더 권한은 언어마다 이름이 다른 그룹 대신 SID로 준다.

Windows의 sshd를 이 용도로 새로 켰으면, 관리자를 포함한 모든 계정에 비밀번호 SSH
로그인이 열리지 않게 업로드 계정만 받도록 전역 설정과 방화벽 주소를 제한한다. 이미 쓰던
sshd면 관리자의 설정을 바꾸지 않고 알리기만 한다.
"""

from collections.abc import Sequence

from kisa_secmatch.notify.config import MARKER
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

# Windows PowerShell 5.1 stops on any stderr line of a program while ErrorActionPreference
# is Stop, before the exit code can be checked. Run programs with Continue here.
function Invoke-Program([string]$File, [string[]]$Arguments) {{
    $ErrorActionPreference = 'Continue'
    $output = & $File @Arguments 2>&1 | ForEach-Object {{ "$_" }}
    return [pscustomobject]@{{ Code = $LASTEXITCODE; Text = ($output -join ' ') }}
}}

function Invoke-Icacls([string[]]$Arguments) {{
    $result = Invoke-Program 'icacls.exe' $Arguments
    if ($result.Code -ne 0) {{ throw "icacls failed: $($Arguments -join ' '): $($result.Text)" }}
}}

# Only accounts made by kisa-secmatch. A VM name comes from the VM, and must not take
# over or remove another account such as kisa-admin.
function Assert-Ours($Account) {{
    if ($Account.Description -notlike 'kisa-secmatch upload *') {{
        throw "$($Account.Name) exists but was not made by kisa-secmatch. Use another VM name."
    }}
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
# It has VM names and internal addresses: do not commit it ({MARKER}).
# Review it, then run in PowerShell as administrator:
#   powershell -NoProfile -ExecutionPolicy Bypass -File THIS_FILE
"""


def _quote(text: str) -> str:
    """PowerShell의 작은따옴표 문자열. 넣는 값은 모두 검사한 것이지만 그래도 감싼다."""
    return "'" + text.replace("'", "''") + "'"


def _operator(operator: str) -> str:
    return f"$OperatorSid = Get-Sid {_quote(operator)}\n"


def server_script(operator: str) -> str:
    """관제 노드 준비: OpenSSH 서버, 그룹, 폴더, sshd 설정. 처음 한 번 실행한다."""
    return f"""{_banner("prepare the control node (once; safe to run again)")}{_HEAD}{_operator(operator)}
# Limit global settings only when kisa-secmatch turns sshd on: it was not installed, or it
# was installed but never enabled (Windows Server 2025 ships it disabled).
$service = Get-Service -Name sshd -ErrorAction SilentlyContinue
$fresh = (-not (Test-Path -LiteralPath $Sshd)) -or ($null -eq $service) -or (($service.StartType -eq 'Disabled') -and ($service.Status -ne 'Running'))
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
# A user who made the folder first would stay its owner and could give rights back.
Invoke-Icacls @($Base, '/setowner', "*${{AdminsSid}}", '/T', '/C')
Invoke-Icacls @($Keys, '/setowner', "*${{AdminsSid}}", '/T', '/C')
# ProgramData lets every user create files in new folders. Replace the inherited rights.
Invoke-Icacls @($Base, '/inheritance:r', '/grant:r', "*${{SystemSid}}:(OI)(CI)F", "*${{AdminsSid}}:(OI)(CI)F", "*${{OperatorSid}}:(RX)")
Invoke-Icacls @($Keys, '/inheritance:r', '/grant:r', "*${{SystemSid}}:(OI)(CI)F", "*${{AdminsSid}}:(OI)(CI)F")

$original = [IO.File]::ReadAllText($Config)
$hadGlobal = $original -match '(?m)^# kisa-secmatch global begin'
$text = [regex]::Replace($original, '(?ms)^# kisa-secmatch (global )?begin\\r?\\n.*?^# kisa-secmatch (global )?end\\r?\\n?', '')
$text = $text.TrimEnd() + "`r`n"
if ($hadGlobal -or $fresh) {{
    # At the very top: sshd uses the first value it reads, so these win over later lines.
    $global = "# kisa-secmatch global begin`r`n{GLOBAL.replace(chr(10), "`r`n")}`r`n# kisa-secmatch global end`r`n"
    $text = $global + $text
}}
else {{
    Write-Warning 'sshd was already set up on this computer, so its global settings and firewall were left as they are. Make sure password logins and the allowed addresses are limited as you intend.'
}}
$text += "# kisa-secmatch begin`r`n{MATCH.replace(chr(10), "`r`n")}`r`n# kisa-secmatch end`r`n"
$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText($Config, $text, $utf8)
$check = Invoke-Program $Sshd @('-t')
if ($check.Code -ne 0) {{
    [IO.File]::WriteAllText($Config, $original, $utf8)
    throw "sshd rejected the new settings, so they were restored: $($check.Text)"
}}
Restart-Service -Name sshd
Update-Firewall
Write-Output 'The control node is ready.'
Write-Output 'Next: kisa-secmatch upload hostkey --host THIS_NODE_IP'
"""


def add_script(machines: Sequence[Machine], operator: str) -> str:
    """업로드 계정 등록. 이미 있는 계정은 키, 주소, 권한만 다시 맞춘다."""
    calls = "\n".join(
        f"Add-Machine {_quote(m.name)} {_quote(m.address)} {_quote(m.key)}"
        for m in machines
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
    if ($account) {{ Assert-Ours $account }}
    else {{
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
    calls = "\n".join(f"Remove-Machine {_quote(name)}" for name in names)
    return f"""{_banner(f"remove upload accounts: {', '.join(names)}")}{_HEAD}
function Remove-Machine([string]$Name) {{
    $user = "{PREFIX}$Name"
    $account = Get-LocalUser -Name $user -ErrorAction SilentlyContinue
    if ($account) {{ Assert-Ours $account }}
    Remove-Item -LiteralPath (Join-Path $Keys $user) -Force -ErrorAction SilentlyContinue
    if ($account) {{
        $sid = $account.SID.Value
        # End its SFTP sessions so that Windows lets go of the account's profile.
        Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object {{ $_.UserName -like "*\\$user" }} | Stop-Process -Force -ErrorAction SilentlyContinue
        Remove-LocalUser -Name $user
        # Windows may hold the profile of a recent login for a while. It is only tidying up.
        $profileGone = $false
        for ($try = 0; $try -lt 5 -and -not $profileGone; $try++) {{
            try {{
                Get-CimInstance -ClassName Win32_UserProfile | Where-Object {{ $_.SID -eq $sid }} | Remove-CimInstance -ErrorAction Stop
                $profileGone = $true
            }}
            catch {{ Start-Sleep -Seconds 3 }}
        }}
        if (-not $profileGone) {{
            Write-Warning "Could not remove the Windows profile of $user now (in use). Remove it later in System Properties > User Profiles."
        }}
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
