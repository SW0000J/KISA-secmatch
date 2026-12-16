# Collects the installed software list of this Windows machine (read only).
# Output format: shared/INVENTORY-FORMAT.md
# ASCII only: Windows PowerShell 5.1 misreads UTF-8 scripts without a BOM.
param([Parameter(Mandatory = $true)][string]$OutFile)

$ErrorActionPreference = 'Stop'
$FormatVersion = '1'
$CollectorVersion = '0.1.0'
$ExitConfig = 2
$ExitCollect = 3

# A 32-bit process sees redirected registry keys and would miss 64-bit programs.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    [Console]::Error.WriteLine('Run this script with 64-bit PowerShell.')
    exit $ExitConfig
}

$script:rows = New-Object System.Collections.Generic.List[string]

function Add-Row([object[]]$Values) {
    # Tabs and line breaks inside a value would break the column layout.
    $clean = $Values | ForEach-Object { ([string]$_ -replace '[\x00-\x1f\x7f]+', ' ').Trim() }
    $script:rows.Add($clean -join "`t")
}

function Get-FileVersion([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $version = (Get-Item -LiteralPath $Path).VersionInfo.FileVersionRaw
    if ($version) { return $version.ToString() }
    return ''
}

# Some products register a fixed version and update only their executables.
function Get-ProductFileVersion([string]$Publisher, [string]$Location) {
    if ($Publisher -ne 'Hancom' -or -not $Location) { return '' }
    $pattern = Join-Path $Location 'HOffice*\Bin\Hwp.exe'
    $file = Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($file) { return Get-FileVersion $file.FullName }
    return ''
}

function Add-AppRow([string]$Hive, [string]$View, [string]$Scope) {
    $count = 0
    $failed = 0
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
    $root = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    if ($root) {
        foreach ($keyName in $root.GetSubKeyNames()) {
            try {
                $key = $root.OpenSubKey($keyName)
                $name = $key.GetValue('DisplayName')
                if (-not $name) { continue }
                $publisher = [string]$key.GetValue('Publisher')
                $location = [string]$key.GetValue('InstallLocation')
                $fileVersion = Get-ProductFileVersion $publisher $location
                Add-Row @('app', 'win', $name, $key.GetValue('DisplayVersion'), $publisher, $Scope, $fileVersion)
                $count++
            }
            catch {
                $failed++
            }
        }
    }
    Add-Row @('source', "registry-$Scope", $count, $failed)
    return $count
}

try {
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if (-not $os.CurrentBuild -or $null -eq $os.UBR) { throw 'Windows build number not found.' }
    Add-Row @('os', 'windows', $os.DisplayVersion, "$($os.CurrentBuild).$($os.UBR)", $os.InstallationType, $env:PROCESSOR_ARCHITECTURE, $os.ProductName)

    $total = 0
    $total += Add-AppRow 'LocalMachine' 'Registry64' 'machine64'
    $total += Add-AppRow 'LocalMachine' 'Registry32' 'machine32'
    $total += Add-AppRow 'CurrentUser' 'Default' 'user'
    if ($total -eq 0) { throw 'No installed programs were found.' }

    try {
        $updates = @(Get-CimInstance -ClassName Win32_QuickFixEngineering | Where-Object { $_.HotFixID -match '^KB\d+$' })
        foreach ($update in $updates) { Add-Row @('kb', $update.HotFixID) }
        Add-Row @('source', 'hotfix', $updates.Count, 0)
    }
    catch {
        Add-Row @('source', 'hotfix', 0, 1)
    }

    $now = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $lines = @(
        "#format`t$FormatVersion",
        "#collector`t$CollectorVersion",
        "#host`t$env:COMPUTERNAME`t$now"
    ) + $script:rows + @("#end`t$($script:rows.Count)")

    # Write to a temporary file first so that a failure keeps the previous result.
    $target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
    # CreateNew refuses an existing file, so a prepared link cannot redirect the write.
    $temp = "$target.$([Guid]::NewGuid().ToString('N')).tmp"
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $bytes = $utf8.GetBytes(($lines -join "`n") + "`n")
    $stream = New-Object IO.FileStream $temp, 'CreateNew', 'Write', 'None'
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    Move-Item -LiteralPath $temp -Destination $target -Force
}
catch {
    [Console]::Error.WriteLine("Collection failed: $($_.Exception.Message)")
    exit $ExitCollect
}
exit 0
