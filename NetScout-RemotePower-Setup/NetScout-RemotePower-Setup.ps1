<#
    NetScout - Remote Power setup (run ONCE per PC or server, as administrator)
    ---------------------------------------------------------------------------
    Everything here is PERMANENT - it survives reboots, so you set each machine
    up a single time and never repeat it.

    It can do three things (pick from the menu, or pass switches for silent /
    mass deployment):

      1. Turn ON remote power control  - so NetScout (run by an administrator)
         can shut this machine down or restart it over the network. Opens the
         right firewall rules, enables WinRM, and sets the one registry value a
         workgroup PC needs so an admin login works remotely.

      2. Auto power-off (saves power)  - this machine turns ITSELF off, with no
         login and no command from anywhere: either at a set time each day
         (e.g. 20:00) or after it has been idle for N minutes. This is the fix
         for "it ran for an hour then wasted power all night".

      3. Shared admin account          - create one local admin (same name and
         password on every machine) so NetScout needs just ONE login for the
         whole fleet. Skip this on a Windows domain - there you already have
         domain admins.

    Silent examples (for pushing to many machines):
      powershell -ExecutionPolicy Bypass -File NetScout-RemotePower-Setup.ps1 -EnableRemote
      powershell ... -File ... .ps1 -EnableRemote -AutoOffDailyAt 20:00
      powershell ... -File ... .ps1 -EnableRemote -AutoOffIdleMinutes 45
      powershell ... -File ... .ps1 -RemoveAutoOff
      powershell ... -File ... .ps1 -Status

    Nothing here installs a background program that waits for shutdown commands.
    Remote power uses Windows' own built-in, authenticated remote-shutdown; auto
    power-off is a scheduled task the machine runs on itself. No listener, no
    agent, no open door.
#>

[CmdletBinding()]
param(
    [switch] $EnableRemote,
    [switch] $DisableRemote,
    [string] $AutoOffDailyAt   = "",      # "HH:mm", e.g. 20:00
    [int]    $AutoOffIdleMinutes = 0,     # e.g. 45  (0 = don't use idle shutdown)
    [switch] $RemoveAutoOff,
    [switch] $Status
)

$ErrorActionPreference = "Stop"
$TASK_DAILY = "NetScout Auto Power-Off (daily)"
$TASK_IDLE  = "NetScout Auto Power-Off (idle)"
$DATA_DIR   = Join-Path $env:ProgramData "NetScout"
$IDLE_HELPER = Join-Path $DATA_DIR "IdleShutdown.ps1"
$REG_PATH   = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
        Write-Host "This needs to run as administrator. Right-click the .bat and 'Run as administrator'." -ForegroundColor Red
        exit 1
    }
}

function Write-Step($ok, $text) {
    if ($ok) { Write-Host "  [ OK ] $text" -ForegroundColor Green }
    else     { Write-Host "  [SKIP] $text" -ForegroundColor Yellow }
}

function Enable-RemotePower {
    Write-Host "`nTurning ON remote power control..." -ForegroundColor Cyan
    # 1) Firewall: File and Printer Sharing carries the remote-shutdown (RPC) and WMI traffic.
    try {
        netsh advfirewall firewall set rule group="File and Printer Sharing" new enable=Yes | Out-Null
        Write-Step $true "Firewall: File and Printer Sharing allowed"
    } catch { Write-Step $false "Firewall: File and Printer Sharing ($($_.Exception.Message))" }
    try {
        netsh advfirewall firewall set rule group="Windows Management Instrumentation (WMI)" new enable=Yes | Out-Null
        Write-Step $true "Firewall: WMI allowed"
    } catch { Write-Step $false "Firewall: WMI" }

    # 2) WinRM (the second power route NetScout can use), with its own firewall rule.
    try {
        Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
        Write-Step $true "WinRM (PowerShell remoting) enabled"
    } catch { Write-Step $false "WinRM: $($_.Exception.Message)" }

    # 3) The registry value a WORKGROUP (non-domain) PC needs so a local admin's rights work remotely.
    #    On a domain this is harmless; domain admins already work.
    try {
        if (-not (Test-Path $REG_PATH)) { New-Item -Path $REG_PATH -Force | Out-Null }
        New-ItemProperty -Path $REG_PATH -Name "LocalAccountTokenFilterPolicy" -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Step $true "LocalAccountTokenFilterPolicy = 1 (admin rights work remotely)"
    } catch { Write-Step $false "Registry value: $($_.Exception.Message)" }

    Write-Host "Done. This machine now accepts remote power actions from an administrator." -ForegroundColor Green
    Write-Host "(Only someone with an admin login on it can act - that's the point.)" -ForegroundColor DarkGray
}

function Disable-RemotePower {
    Write-Host "`nTurning OFF remote power control..." -ForegroundColor Cyan
    try { netsh advfirewall firewall set rule group="File and Printer Sharing" new enable=No | Out-Null
          Write-Step $true "Firewall: File and Printer Sharing blocked again" } catch { Write-Step $false "Firewall" }
    try { Disable-PSRemoting -Force | Out-Null; Write-Step $true "WinRM disabled" } catch { Write-Step $false "WinRM" }
    try { Remove-ItemProperty -Path $REG_PATH -Name "LocalAccountTokenFilterPolicy" -ErrorAction SilentlyContinue
          Write-Step $true "Registry value removed" } catch { Write-Step $false "Registry value" }
    Write-Host "Remote power control is off again." -ForegroundColor Green
}

function Set-AutoOffDaily($hhmm) {
    if ($hhmm -notmatch '^([01]?\d|2[0-3]):[0-5]\d$') {
        Write-Host "Time must look like 20:00 (24-hour)." -ForegroundColor Red; return
    }
    Write-Host "`nSetting this machine to shut itself down every day at $hhmm ..." -ForegroundColor Cyan
    # a plain, bulletproof scheduled task: at $hhmm, shut down with a 60s warning anyone can see
    $action  = New-ScheduledTaskAction -Execute "shutdown.exe" -Argument "/s /f /t 60 /c ""NetScout: this machine powers off at $hhmm to save energy. Save your work."""
    $trigger = New-ScheduledTaskTrigger -Daily -At $hhmm
    $set     = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $TASK_DAILY -Action $action -Trigger $trigger -Settings $set `
        -User "SYSTEM" -RunLevel Highest -Force | Out-Null
    Write-Step $true "Scheduled: self power-off daily at $hhmm (60-second warning)"
    Write-Host "It turns itself off - no login, no command needed." -ForegroundColor Green
}

function Set-AutoOffIdle($minutes) {
    if ($minutes -lt 5) { Write-Host "Use at least 5 minutes of idle." -ForegroundColor Red; return }
    Write-Host "`nSetting this machine to shut itself down after $minutes minutes idle ..." -ForegroundColor Cyan
    if (-not (Test-Path $DATA_DIR)) { New-Item -ItemType Directory -Path $DATA_DIR -Force | Out-Null }
    # helper the task runs every 5 min: shut down if there is NO active user session AND no keyboard/mouse
    # input for $minutes (so a server that finished its job, with nobody on it, powers itself off).
    $helper = @"
# NetScout idle-shutdown check (written by the setup script). Shuts the machine down when it has been
# idle for IDLE_MIN minutes: no active interactive session, and no keyboard/mouse input.
`$IDLE_MIN = $minutes
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class NsIdle {
    [StructLayout(LayoutKind.Sequential)] struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
    [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LASTINPUTINFO p);
    public static uint IdleMs() {
        LASTINPUTINFO i = new LASTINPUTINFO(); i.cbSize = (uint)Marshal.SizeOf(i);
        if (!GetLastInputInfo(ref i)) return 0;
        return (uint)Environment.TickCount - i.dwTime;
    }
}
'@
# any ACTIVE interactive session? (someone logged on and using it) - if so, never auto-off
`$active = (query session 2>`$null | Select-String "Active")
if (`$active) { exit }
# keyboard/mouse idle long enough?
`$idleMin = [NsIdle]::IdleMs() / 60000
if (`$idleMin -ge `$IDLE_MIN) {
    shutdown.exe /s /f /t 60 /c "NetScout: idle for `$IDLE_MIN min - powering off to save energy."
}
"@
    Set-Content -Path $IDLE_HELPER -Value $helper -Encoding UTF8
    $action  = New-ScheduledTaskAction -Execute "powershell.exe" `
                 -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File ""$IDLE_HELPER"""
    # run every 5 minutes, forever, starting at boot
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $trigger.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) `
                              -RepetitionInterval (New-TimeSpan -Minutes 5) `
                              -RepetitionDuration ([TimeSpan]::MaxValue)).Repetition
    $set     = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $TASK_IDLE -Action $action -Trigger $trigger -Settings $set `
        -User "SYSTEM" -RunLevel Highest -Force | Out-Null
    Write-Step $true "Scheduled: self power-off after $minutes min idle (checked every 5 min)"
    Write-Host "A server that finishes its work, with nobody on it, now powers itself off." -ForegroundColor Green
}

function Remove-AutoOff {
    Write-Host "`nRemoving auto power-off..." -ForegroundColor Cyan
    foreach ($t in @($TASK_DAILY, $TASK_IDLE)) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $t -Confirm:$false
            Write-Step $true "Removed: $t"
        }
    }
    if (Test-Path $IDLE_HELPER) { Remove-Item $IDLE_HELPER -Force }
    Write-Host "Auto power-off removed. This machine won't turn itself off any more." -ForegroundColor Green
}

function New-SharedAdmin {
    Write-Host "`nCreate a shared local admin account (one login for the whole fleet)." -ForegroundColor Cyan
    Write-Host "Skip this on a Windows domain - use your domain admin there instead." -ForegroundColor DarkGray
    $name = Read-Host "  Account name (e.g. netscout-admin)"
    if (-not $name) { Write-Host "  Cancelled." -ForegroundColor Yellow; return }
    $pw   = Read-Host "  Password" -AsSecureString
    try {
        if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) {
            Set-LocalUser -Name $name -Password $pw
            Write-Step $true "Password updated for existing account '$name'"
        } else {
            New-LocalUser -Name $name -Password $pw -FullName "NetScout Admin" `
                -Description "Remote power admin for NetScout" -PasswordNeverExpires | Out-Null
            Write-Step $true "Created account '$name'"
        }
        Add-LocalGroupMember -Group "Administrators" -Member $name -ErrorAction SilentlyContinue
        Write-Step $true "'$name' is a local administrator"
        Write-Host "Use the SAME name and password on every machine, then store it once in NetScout." -ForegroundColor Green
    } catch { Write-Host "  Failed: $($_.Exception.Message)" -ForegroundColor Red }
}

function Show-Status {
    Write-Host "`nCurrent state of this machine:" -ForegroundColor Cyan
    $fps = (netsh advfirewall firewall show rule group="File and Printer Sharing" | Select-String "Enabled:\s+Yes")
    Write-Host ("  Remote shutdown (File & Printer Sharing): " + $(if ($fps) {"ON"} else {"off"}))
    $winrm = (Get-Service WinRM -ErrorAction SilentlyContinue)
    Write-Host ("  WinRM service: " + $(if ($winrm -and $winrm.Status -eq 'Running') {"running"} else {"not running"}))
    $ltfp = (Get-ItemProperty -Path $REG_PATH -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue)
    Write-Host ("  Workgroup remote-admin key: " + $(if ($ltfp.LocalAccountTokenFilterPolicy -eq 1) {"set"} else {"not set"}))
    foreach ($t in @($TASK_DAILY, $TASK_IDLE)) {
        $task = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
        Write-Host ("  " + $t + ": " + $(if ($task) {"ON"} else {"off"}))
    }
    $dom = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
    Write-Host ("  This machine is on a " + $(if ($dom) {"Windows DOMAIN (use your domain admin - no stored login needed)"} else {"workgroup (store one admin login in NetScout)"}))
}

function Menu {
    Assert-Admin
    while ($true) {
        Write-Host "`n==================== NetScout Remote Power setup ====================" -ForegroundColor White
        Write-Host "  1  Turn ON remote power control (let NetScout shut this PC down)"
        Write-Host "  2  Auto power-off DAILY at a set time (e.g. 20:00)"
        Write-Host "  3  Auto power-off after IDLE minutes (server finishes, powers off)"
        Write-Host "  4  Create a shared admin account (one login for all machines)"
        Write-Host "  5  Show this machine's status"
        Write-Host "  6  Remove auto power-off"
        Write-Host "  7  Turn OFF remote power control"
        Write-Host "  0  Quit"
        switch (Read-Host "Choose") {
            "1" { Enable-RemotePower }
            "2" { Set-AutoOffDaily (Read-Host "  Time each day (HH:mm, e.g. 20:00)") }
            "3" { Set-AutoOffIdle ([int](Read-Host "  Idle minutes before power-off (e.g. 45)")) }
            "4" { New-SharedAdmin }
            "5" { Show-Status }
            "6" { Remove-AutoOff }
            "7" { Disable-RemotePower }
            "0" { return }
            default { Write-Host "Pick a number from the list." -ForegroundColor Yellow }
        }
    }
}

# ---- silent switches (for mass deployment) win over the menu ----
Assert-Admin
$didSomething = $false
if ($EnableRemote)              { Enable-RemotePower;            $didSomething = $true }
if ($DisableRemote)             { Disable-RemotePower;           $didSomething = $true }
if ($AutoOffDailyAt)            { Set-AutoOffDaily $AutoOffDailyAt; $didSomething = $true }
if ($AutoOffIdleMinutes -gt 0)  { Set-AutoOffIdle $AutoOffIdleMinutes; $didSomething = $true }
if ($RemoveAutoOff)             { Remove-AutoOff;                $didSomething = $true }
if ($Status)                    { Show-Status;                   $didSomething = $true }
if (-not $didSomething)         { Menu }
