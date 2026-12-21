@echo off
REM ====================================================================
REM  NetScout - one-time Remote Power setup (run ONCE per PC/server)
REM  Double-click this. It asks Windows for administrator rights, then
REM  opens the setup menu. Everything it does is permanent (survives
REM  reboots), so you never repeat it.
REM ====================================================================
setlocal
REM --- make sure we are running as administrator; if not, relaunch elevated ---
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Asking for administrator rights...
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
REM --- run the PowerShell setup, allowing it to run even if the machine's policy is Restricted ---
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0NetScout-RemotePower-Setup.ps1"
echo.
pause
