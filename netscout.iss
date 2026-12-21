; ============================================================================
;  NetScout - Windows installer (Inno Setup 6)
;  Build it with Inno Setup's compiler:   iscc netscout.iss
;  build_windows.bat does this for you automatically if Inno Setup is installed.
;
;  Produces:  dist\NetScout-Setup.exe  - a single, friendly installer that:
;    - needs NO admin rights (installs just for the current user, so no UAC prompt)
;    - installs the FAST "folder" build (starts instantly - never unpacks to %TEMP%)
;    - adds Start Menu + optional Desktop shortcuts with your reaper icon
;    - shows your license, and registers a proper uninstaller
;    - OPTIONAL (ticked by default): installs Python if this PC has none, updates it if a newer
;      release is out, and installs/updates bleak (Bluetooth). NetScout.exe itself does NOT need
;      Python - this is for running NetScout from source, its command-line tools, and Bluetooth.
;      Only python.org installers with a valid Python Software Foundation signature are run.
;  Get Inno Setup (free): https://jrsoftware.org/isdl.php
; ============================================================================

#define AppName "NetScout"
#define AppVersion "5.0.0"
#define AppPublisher "TheCodingExperiment"
#define AppExe "NetScout.exe"

[Setup]
; A fixed AppId keeps upgrades and the uninstaller matched across versions - do not change it.
AppId={{8F3C2A14-6B7E-4D59-9E2A-1C0DE5CA0001}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}
VersionInfoDescription=NetScout Security Edition installer
VersionInfoCopyright=Copyright (C) 2026 {#AppPublisher}. All rights reserved.

; --- install for the current user only: no administrator rights, no UAC prompt ---
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
AllowNoIcons=yes

; --- where the finished installer is written, and what it's called ---
OutputDir=dist
OutputBaseFilename=NetScout-Setup
Compression=lzma2/max
SolidCompression=yes

; --- branding: your reaper logo throughout the wizard ---
SetupIconFile=netscout.ico
WizardStyle=modern
; 100% and 200% artwork - Inno Setup picks the sharpest one for the screen's DPI
WizardImageFile=installer\wizard_large.bmp,installer\wizard_large_200.bmp
WizardSmallImageFile=installer\wizard_small.bmp,installer\wizard_small_200.bmp
WizardImageStretch=no
DisableWelcomePage=no

; --- show the license the user agreed to ---
LicenseFile=LICENSE

UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "pythonbleak"; Description: "Install or update &Python and Bluetooth support (bleak) - needs internet"; GroupDescription: "Extras:"
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "quicklaunchicon"; Description: "Create a &Quick Launch shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
; Ship the WHOLE folder build (fast start, antivirus-friendly - nothing unpacks at launch).
; build_windows.bat produces dist\NetScout-Folder before this installer is compiled.
Source: "dist\NetScout-Folder\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
; Keep the license alongside the app so it travels with every install.
Source: "LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
; Python + bleak setup script (also reachable later from the Start Menu)
Source: "installer\Install-PythonAndBleak.ps1"; DestDir: "{app}\tools"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"
Name: "{group}\Update Python and Bluetooth (bleak)"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tools\Install-PythonAndBleak.ps1"""; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExe}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Tasks: desktopicon
Name: "{userappdata}\Microsoft\Internet Explorer\Quick Launch\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Tasks: quicklaunchicon

[Run]
; Python + bleak (only if the task is ticked). Shown in a window so the user sees what happens;
; a silent install (/SILENT, /VERYSILENT) runs it hidden with -Quiet.
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tools\Install-PythonAndBleak.ps1"""; StatusMsg: "Installing / updating Python and Bluetooth support..."; Tasks: pythonbleak; Flags: waituntilterminated; Check: not WizardSilent
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tools\Install-PythonAndBleak.ps1"" -Quiet"; StatusMsg: "Installing / updating Python and Bluetooth support..."; Tasks: pythonbleak; Flags: waituntilterminated runhidden; Check: WizardSilent
; Offer to launch NetScout right after a successful install.
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName} now"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Leave the user's saved settings (~/.netscout_*) alone - those are their data, not ours to delete.
Type: dirifempty; Name: "{app}"
