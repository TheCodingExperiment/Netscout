<#
  NetScout - install or update Python and Bluetooth support (bleak) on this Windows PC.
  Run by the NetScout installer (ticked option) or from Start Menu > NetScout > "Update Python and Bluetooth".

  What it does, in order:
    1. Finds the newest stable Python 3 release on python.org.
    2. Looks at the Pythons already on this PC (python.org installs; the Microsoft Store stub is ignored).
         - none installed            -> installs the newest Python, for this user (no admin needed)
         - same version line, older  -> updates it in place (e.g. 3.13.0 -> 3.13.1)
         - older version line        -> installs the newest one NEXT TO it, so nothing that relies
                                         on the old one breaks (e.g. 3.11 stays, 3.13 is added)
         - already the newest        -> nothing to do
    3. Checks the downloaded installer's digital signature (must be valid and signed by the Python
       Software Foundation) before running it. Anything else is deleted and nothing is installed.
    4. Installs / updates pip and bleak for the newest Python.
  A log is written to %LOCALAPPDATA%\NetScout\python-setup.log.
#>
[CmdletBinding()]
param([switch]$Quiet)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$LogDir = Join-Path $env:LOCALAPPDATA 'NetScout'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Log = Join-Path $LogDir 'python-setup.log'

function Say([string]$m, [string]$c = 'Gray') {
    $line = "{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m
    Add-Content -Path $Log -Value $line
    if (-not $Quiet) { Write-Host $m -ForegroundColor $c }
}
function Finish([int]$code) {
    if (-not $Quiet) { Write-Host ''; Read-Host 'Press Enter to close' | Out-Null }
    exit $code
}

Say '=== NetScout: Python + Bluetooth (bleak) setup ===' 'Red'
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } elseif ([Environment]::Is64BitOperatingSystem) { 'amd64' } else { '' }

# ---- 1. newest stable Python 3 on python.org --------------------------------------------------
function Get-LatestPython {
    try {
        $page = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 30 'https://www.python.org/downloads/windows/').Content
        $m = [regex]::Match($page, 'Latest Python 3 Release - Python (3\.\d+\.\d+)')
        if ($m.Success) { return [version]$m.Groups[1].Value }
    } catch { Say "python.org downloads page unreachable: $($_.Exception.Message)" 'Yellow' }
    try {   # fallback: the FTP index, newest version that has a FINAL Windows installer (skips alphas/betas)
        $idx = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 30 'https://www.python.org/ftp/python/').Content
        $vers = [regex]::Matches($idx, 'href="(3\.\d+\.\d+)/"') | ForEach-Object { [version]$_.Groups[1].Value } |
                Sort-Object -Descending | Select-Object -First 8
        foreach ($v in $vers) {
            $u = "https://www.python.org/ftp/python/$v/python-$v-$arch.exe"
            try { Invoke-WebRequest -UseBasicParsing -Method Head -TimeoutSec 20 $u | Out-Null; return $v } catch { }
        }
    } catch { Say "python.org FTP index unreachable: $($_.Exception.Message)" 'Yellow' }
    return $null
}

# ---- 2. Pythons already installed (registry - same place the 'py' launcher looks) -------------
function Get-InstalledPythons {
    $found = @()
    foreach ($root in 'HKCU:\Software\Python\PythonCore', 'HKLM:\Software\Python\PythonCore',
                      'HKLM:\Software\WOW6432Node\Python\PythonCore') {
        if (-not (Test-Path $root)) { continue }
        foreach ($k in Get-ChildItem $root -ErrorAction SilentlyContinue) {
            $ip = Join-Path $k.PSPath 'InstallPath'
            $exe = (Get-ItemProperty $ip -ErrorAction SilentlyContinue).ExecutablePath
            if (-not $exe) { $d = (Get-ItemProperty $ip -ErrorAction SilentlyContinue).'(default)'; if ($d) { $exe = Join-Path $d 'python.exe' } }
            if (-not $exe -or -not (Test-Path $exe) -or $exe -like '*WindowsApps*') { continue }
            try {
                $v = & $exe -c "import sys;print('%d.%d.%d' % sys.version_info[:3])" 2>$null
                if ($v -match '^\d+\.\d+\.\d+$') { $found += [pscustomobject]@{ Version = [version]$v; Exe = $exe } }
            } catch { }
        }
    }
    $found | Sort-Object Version -Descending | Group-Object { $_.Exe } | ForEach-Object { $_.Group[0] }
}

if (-not $arch) { Say 'This is 32-bit Windows; python.org no longer ships current 32-bit installers here. Skipping Python.' 'Yellow'; Finish 0 }
$latest = Get-LatestPython
$have = @(Get-InstalledPythons)
if ($have.Count) { Say ("Installed: " + (($have | ForEach-Object { "Python $($_.Version)" }) -join ', ')) }
else { Say 'No Python installed yet.' }
if (-not $latest) {
    Say 'Could not reach python.org - no internet, or a proxy/firewall blocks it. Nothing was changed.' 'Yellow'
    if ($have.Count) { $target = $have[0].Exe } else { Finish 2 }
} else {
    Say "Newest Python on python.org: $latest" 'Cyan'
    $sameLine = $have | Where-Object { $_.Version.Major -eq $latest.Major -and $_.Version.Minor -eq $latest.Minor } | Select-Object -First 1
    $target = $null
    if ($sameLine -and $sameLine.Version -ge $latest) {
        Say "Python $($sameLine.Version) is already the newest - nothing to update." 'Green'
        $target = $sameLine.Exe
    } else {
        if ($sameLine) { Say "Updating Python $($sameLine.Version) -> $latest (in place)." 'Cyan' }
        elseif ($have.Count) { Say "Installing Python $latest next to Python $($have[0].Version) (the old one stays, so nothing that uses it breaks)." 'Cyan' }
        else { Say "Installing Python $latest for this user (no admin rights needed)." 'Cyan' }

        # ---- 3. download + signature check + silent install ----------------------------------
        $url = "https://www.python.org/ftp/python/$latest/python-$latest-$arch.exe"
        $tmp = Join-Path $env:TEMP "netscout-python-$latest-$arch.exe"
        try {
            Say "Downloading $url"
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 600 -OutFile $tmp $url
        } catch { Say "Download failed: $($_.Exception.Message)" 'Red'; Finish 3 }
        $sig = Get-AuthenticodeSignature $tmp
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
            Remove-Item $tmp -Force -ErrorAction SilentlyContinue
            Say "REFUSED: the downloaded installer is not validly signed by the Python Software Foundation ($($sig.Status)). Nothing was installed." 'Red'
            Finish 4
        }
        Say "Signature OK: $($sig.SignerCertificate.Subject.Split(',')[0])" 'Green'
        $pyArgs = @('/quiet', 'InstallAllUsers=0', 'PrependPath=1', 'Include_launcher=1', 'Include_pip=1',
                  'Include_tcltk=1', 'Include_test=0', 'Shortcuts=1')
        $p = Start-Process -FilePath $tmp -ArgumentList $pyArgs -Wait -PassThru
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { Say "The Python installer reported error $($p.ExitCode)." 'Red'; Finish 5 }
        Say "Python $latest is installed." 'Green'
        $target = (Get-InstalledPythons | Where-Object { $_.Version -eq $latest } | Select-Object -First 1).Exe
        if (-not $target) { $target = (Get-InstalledPythons | Select-Object -First 1).Exe }
    }
}

# ---- 4. pip + bleak --------------------------------------------------------------------------
if (-not $target) { Say 'No usable Python found after setup.' 'Red'; Finish 6 }
Say "Installing / updating pip and bleak for $target ..." 'Cyan'
& $target -m pip install --upgrade --disable-pip-version-check pip 2>&1 | ForEach-Object { Add-Content $Log $_ }
# --only-binary: never try to COMPILE bleak's Windows parts from source (needs a full C++ toolchain).
& $target -m pip install --upgrade --disable-pip-version-check --only-binary=:all: 'bleak<4' 2>&1 | ForEach-Object { Add-Content $Log $_ }
$ok = & $target -c "import bleak; print('ok')" 2>$null
if ($ok -eq 'ok') {
    $bv = & $target -c "import importlib.metadata as m; print(m.version('bleak'))" 2>$null
    Say "Bluetooth support (bleak $bv) is ready." 'Green'
    Finish 0
}
Say 'bleak could not be installed (see the log). Everything except Bluetooth scanning still works.' 'Yellow'
Finish 7
