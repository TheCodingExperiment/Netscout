BUILDING NETSCOUT AS A STANDALONE APP (no Python needed on the target machine)
========================================================================

WHY DOES THIS HAVE TO BE DONE SEPARATELY PER OPERATING SYSTEM?
The tool that does this is called PyInstaller. It packs the Python code,
together with everything it needs, into a program of its own. But it cannot
"cross-build" for a different operating system - a Windows .exe has to be
built on a Windows machine, a macOS version on a Mac, a Linux version on a
Linux machine. That is a limit of PyInstaller itself, not of NetScout.

The machine that does the BUILDING needs Python for that, once. The finished
result needs NO Python - and the build scripts now PROVE that before they
finish (see "THE AUTOMATIC CHECK" below).

DOWNLOADS (only needed on the BUILD machine)
  Python ............ https://www.python.org/downloads/
     Windows ........ https://www.python.org/downloads/windows/
     macOS .......... https://www.python.org/downloads/macos/
     Linux .......... use your package manager (python3, python3-tk, python3-pip)
  bleak (Bluetooth) . https://pypi.org/project/bleak/
                      docs: https://bleak.readthedocs.io/
                      (the build scripts install it for you - this is just for reference)
  Pillow (camera) ... https://pypi.org/project/pillow/
                      (also installed by the build scripts; shows the IP CAMERA picture)
  PyInstaller ....... https://pyinstaller.org/
                      (also installed by the build scripts automatically)
  Microsoft Visual C++ Redistributable (rarely needed, see troubleshooting):
                      https://aka.ms/vs/17/release/vc_redist.x64.exe

FILES YOU NEED (put them all in one folder):
  netscout.py             - the engine
  netscout_gui.py         - the interface
  netscout.spec           - build recipe for PyInstaller (same for all 3 systems)
  netscout.ico            - app icon, Windows
  netscout.icns           - app icon, macOS
  netscout.png            - app icon, Linux
  fonts/                  - NEW IN 3.0: Inter + JetBrains Mono and their licences (OFL).
                            Keep this folder next to netscout_gui.py - netscout.spec
                            packs it into the app, the .deb and the installers copy it.
                            If it's missing NetScout still runs, with the system fonts.
  build_windows.bat      \
  build_macos.sh          |-  use whichever script matches your system
  build_linux.sh         /
  netscout.iss            - Windows one-click-installer recipe (Inno Setup)
  build_deb.sh            - makes a Linux .deb installer (Debian/Ubuntu/Mint)
  installer/              - the logo artwork for the installers (keep this folder
                            next to the scripts: wizard images at 100% + 200%,
                            DMG background, icons) + Install-PythonAndBleak.ps1
  install-netscout-linux.sh       - Linux installer (Python + bleak + NetScout)
  install-netscout-macos.command  - macOS installer (Python + bleak + NetScout.app)
  LICENSE                 - shown in the Windows installer and shipped with each install
  netscout_intel/         - 4.0 network intelligence (see "4.0 NETWORK INTELLIGENCE
                            PACKAGE" below) - keep the whole folder next to netscout_gui.py
  netscout_reaper/        - NEW IN 4.1: the Reaper's animation engine - keep the whole
                            folder next to netscout_gui.py (see "4.1" below)

STEPS:

  Windows:
    1. Install Python FROM PYTHON.ORG (link above) - NOT the Microsoft Store
       version (see "WHY IT USED TO NEED PYTHON ON SOME PCS"). On the first
       installer screen tick "Add python.exe to PATH"; leave "tcl/tk and
       IDLE" ticked.
    2. Put all the files above in one folder.
    3. Double-click build_windows.bat.
    4. Results, in the dist folder:
         NetScout.exe          - one single file. Hand this out.
         NetScout-Folder.zip   - the same program as a folder. Hand this out
                                 for PCs where the single file won't open
                                 (strict antivirus / company laptops).
       Plus a "NetScout" shortcut on your Desktop.
    5. Copy NetScout.exe (or the zip) to as many Windows PCs as you like.

    NEVER hand out the .py files, and never anything from the "build"
    folder - those are the ones that need Python. (The script deletes the
    build folder now, so it can't happen by accident.)

  macOS:
    1. Put all the files above in one folder.
    2. Terminal, in that folder:  bash build_macos.sh
    3. Result: dist/NetScout.app - offers to copy it into /Applications.
    4. Copy it to other Macs with the SAME KIND OF CHIP (Apple Silicon /
       M-series and Intel don't mix - when in doubt, build once on each).

  Linux:
    1. Put all the files above in one folder.
    2. Terminal:  bash build_linux.sh
    3. Result: dist/NetScout, plus a menu entry and a Desktop entry. On GNOME a
       Desktop entry may need a one-time right-click -> "Allow Launching".
    4. Copy the binary to other Linux machines - most reliable on machines
       with a distro release as new as, or OLDER than, the build machine's.

NICE INSTALLERS (the polished, branded way to hand NetScout out)
The build scripts above produce the program; these turn it into a proper
installer with your reaper logo, shortcuts and an uninstaller. Each one is
OPTIONAL - the plain program from the step above still works on its own.

  Windows  ->  NetScout-Setup.exe  (one-click installer, with your logo)
    - Install Inno Setup 6 (free): https://jrsoftware.org/isdl.php
    - Then just run build_windows.bat as usual. If it finds Inno Setup it
      AUTOMATICALLY builds dist\NetScout-Setup.exe from the fast folder build.
    - That installer needs NO admin rights (installs per-user, so no UAC popup),
      starts instantly (never unpacks to %TEMP%), adds Start-Menu + Desktop
      shortcuts, shows your LICENSE, and registers a clean uninstaller.
    - This is the file to upload to GitHub as the Windows download.

  macOS  ->  NetScout.dmg  (drag-to-Applications installer, with your logo)
    - build_macos.sh now builds dist/NetScout.dmg automatically: a window with
      your reaper background showing NetScout and an Applications folder, so the
      user just drags one onto the other. Upload this .dmg as the macOS download.

  Linux  ->  netscout_<version>_<arch>.deb  (Debian / Ubuntu / Mint)
    Two ways, pick one:

    EASIEST - no build step at all (recommended):  bash build_deb_source.sh
      - Produces netscout_<version>_all.deb straight from the source. NetScout is
        pure Python + Tkinter, so this .deb just runs on the system's own Python;
        apt pulls in python3 + python3-tk automatically on install.
      - One file works on EVERY CPU (amd64, arm64, Raspberry Pi...). Needs only
        dpkg-deb, already on every Debian-based system - so you can even build it
        on one machine and hand it to all the others.
      - A ready-made netscout_1.6.0_all.deb is included so you can try it now.

    STANDALONE - bundles its own Python (no python3-tk needed on the target):
      - Run  bash build_linux.sh  first (needs PyInstaller), then  bash build_deb.sh
      - Bigger, and tied to the CPU type it was built on, but the target needs
        nothing installed at all.

    Either way: double-click to install (opens in the Software Center), adds
    NetScout to the applications menu with your icon and a `netscout` command,
    and uninstalls cleanly with `sudo apt remove netscout`.

THE SECURITY EDITION INSTALLERS (Python + Bluetooth, every OS)
Each installer can install Python where it's missing, UPDATE it when a newer
release is out, and install/update bleak (Bluetooth) - without breaking
anything that already uses the old Python.

  Windows  ->  NetScout-Setup.exe (built by build_windows.bat + Inno Setup)
    - Wizard artwork: the NetScout reaper, at 100% and 200% DPI.
    - Ticked option "Install or update Python and Bluetooth support (bleak)"
      runs installer\Install-PythonAndBleak.ps1, which:
        * reads the newest stable Python 3 from python.org;
        * none installed -> installs it for this user (no admin);
          same line, older (3.13.0 -> 3.13.1) -> updates in place;
          older line (3.11 vs 3.13) -> adds the new one NEXT TO it;
          newest already -> leaves it;
        * runs the downloaded installer ONLY if its Authenticode signature
          is valid and from the Python Software Foundation;
        * installs/updates pip + bleak (--only-binary, never compiles).
      Log: %LOCALAPPDATA%\NetScout\python-setup.log.  A silent install
      (NetScout-Setup.exe /VERYSILENT) runs it hidden. Start Menu also gets
      "Update Python and Bluetooth (bleak)" to run it again later.
    - NetScout.exe itself does NOT need Python; the option is for running
      from source, the command line, and Bluetooth.

  Linux  ->  sudo ./install-netscout-linux.sh      (no build step needed)
    - apt / dnf / yum / zypper / pacman. Installs python3 + Tk if missing and
      upgrades them to the newest version THE DISTRIBUTION ships (Linux's
      Python belongs to the OS - swapping it for a python.org build breaks
      system tools). bleak: distro package, else pip --user (only ~/.local).
    - Installs the .deb on Debian/Ubuntu/Mint; if that can't resolve its
      dependencies (e.g. offline) or on other distros: /opt/netscout + menu
      entry + `netscout` command.  --remove uninstalls (settings are kept).

  macOS  ->  double-click install-netscout-macos.command   (no build needed)
    - Same rules as Windows with the python.org macOS package; it must be
      signed "Developer ID Installer: Python Software Foundation" AND pass
      `spctl` (notarization), else it is deleted unused. Runs Python's
      "Install Certificates" step, installs/updates bleak, and creates
      ~/Applications/NetScout.app (reaper icon, Bluetooth + local-network
      permission texts).  --remove uninstalls.
    - build_macos.sh still makes a standalone NetScout.dmg if you prefer.

  Offline, every installer keeps what is already installed and says so.

TESTS BEFORE YOU HAND IT OUT
  python run_pytest.py            190 tests (unit, integration, security, migration, credentials, platform,
                                  and every original check script as regression) - about 2 minutes
  python run_pytest.py -m "not slow"   the fast part in about a second
  Needs:  pip install pytest   and a Python with Tk (python.org builds have it).
  The built app itself: NetScout.exe --selftest (build_windows.bat does this for you).

THE FOLDERS YOU HAND OUT (NetScout Builds)
  NetScout Windows Build / Company version | GitHub version | docs
  NetScout Linux Build   / Company version | GitHub version | docs
  NetScout macOS Build   / Company version | GitHub version | docs
  Company and GitHub contain the same program + installer; their README
  explains remote power for that setting, and both contain
  NetScout-RemotePower-Setup with:
    Setup-NetScout-RemotePower.bat / .ps1  - for Windows machines
    netscout-remotepower-setup.sh          - for Linux machines and Macs
      (password-less account only the NetScout PC's key can use, key
       "restrict"ed, may run only `shutdown` as root; daily/idle auto-off;
       --enable --key "..." for silent roll-outs; option 7 undoes it all)

WHY IT USED TO NEED PYTHON ON SOME PCS - AND WHAT WAS FIXED
The report was: the .exe works on some Windows PCs, but others ask for
Python. A PyInstaller program normally carries its own Python inside, so
this always means something it needed was NOT packed in, and those PCs that
"worked" were silently borrowing it from their own Python install. The
causes, and what the new build does about each:

  1. Tcl/Tk (the library that draws the window) not packed in.
     Happens when the build machine uses the MICROSOFT STORE Python, or a
     Python whose Tcl/Tk is broken. Fixed: netscout.spec now forces Tcl/Tk
     into the build, and build_windows.bat REFUSES to build with Store Python
     or with a Python whose Tcl/Tk doesn't work - with a message telling you
     exactly what to install.

  2. Antivirus / company security blocking the single .exe.
     The single-file .exe unpacks itself into the Temp folder every time it
     starts. Strict antivirus sometimes blocks that, and the error then says
     "Failed to load Python DLL" - which looks like "install Python" but
     isn't. Fixed: the script now also builds NetScout-Folder.zip, which
     never unpacks anything and runs on those PCs.

  3. 32-bit Windows, or an ARM64 build.
     A program built with 64-bit Python does not run on old 32-bit Windows,
     and one built on an ARM64 (Snapdragon) laptop does not run on normal
     PCs. Fixed: the script now prints which kind it's building and warns.
     (NetScout needs 64-bit Windows 10 or 11 - Python itself no longer
     supports Windows 7/8.)

  4. Someone copied the wrong file (a .py, or the half-built .exe inside the
     "build" folder). Fixed: the build folder is deleted after building, and
     the finished message lists exactly which files to hand out.

THE AUTOMATIC CHECK
After building, every build script starts the finished program with Python
HIDDEN from it (Python removed from PATH, every Python/Tcl setting cleared)
and asks it to open and close a hidden window (NetScout.exe --selftest). Since
v1.6.0 it also opens a small database, to prove SQLite (which the asset
inventory and dashboard use) was packaged too. If
the program secretly leaned on the installed Python, it fails right there,
on the build machine, with a clear error - instead of later on someone
else's laptop. A build that says "DONE - and verified to run without Python"
is one you can hand out.

BLUETOOTH IN THE BUILT APP:
Only works if bleak was installed at build time - the scripts do that
automatically, as a SEPARATE, OPTIONAL step. If it fails (no ready-made bleak
package exists for your Python build, say), the scripts warn and build
anyway: everything except Bluetooth works, and the app says plainly that
Bluetooth isn't available in that copy. pip is told to use ready-made
packages only (--only-binary) so it never tries to compile bleak's Windows
"winrt" parts from source, which needs a full MSVC toolchain and can grind
for minutes before crashing.

THE CAMERA PICTURE IN THE BUILT APP:
Same idea as bleak: Pillow is installed as a separate, optional step. Without it the built app's
IP CAMERA still logs in and steers cameras (W/A/S/D) - it just can't draw the picture, and says so.

USE A NORMAL PYTHON, NOT A "FREE-THREADED" ONE:
Python 3.13 also comes in an experimental "free-threaded" flavour (3.13t).
Hardly any package has a ready-made build for it yet, bleak included. Use a
plain Python 3.11, 3.12 or 3.13 from python.org. build_windows.bat warns if
it sees the free-threaded one.

TROUBLESHOOTING
  "No working Python installation was found"
      Install Python from python.org (link above), tick "Add python.exe to
      PATH". If Windows opens the Microsoft Store instead: Settings > Apps >
      Advanced app settings > App execution aliases, turn OFF python.exe and
      python3.exe.
  "This is the Microsoft Store version of Python"
      Install the python.org version, then run the script again.
  "This Python has no working Tcl/Tk"
      Run the python.org installer again > Modify > tick "tcl/tk and IDLE".
      Linux: sudo apt install python3-tk (Debian/Ubuntu),
             sudo dnf install python3-tkinter (Fedora).
  "The built NetScout.exe did NOT start without Python"
      Check your antivirus quarantine, restart, and build again. To see the
      exact reason: set console=True in netscout.spec, build, and run
      dist\NetScout.exe from a Command Prompt.
  "...can't open its asset-inventory database - SQLite was not packaged"
      The self-test (exit code 4) found the build is missing SQLite. Build with
      a python.org Python (Windows/macOS) or your distro's python3 (Linux) -
      their sqlite3 is included - and run the build script again.
  "...data-safety / money self-check failed"
      The self-test (exit code 5) found a standard module missing from the build
      (it saves, backs up and re-reads a file and formats an amount inside the
      built app). Same fix: build with a python.org / Homebrew / distro Python.
  "...the netscout_intel or netscout_reaper folder was not packed into it"
      The self-test (exit code 6, new in 4.1) found that the built app started
      without one of the two packages - it would run, but with network
      intelligence or the Reaper's animation switched off. Put BOTH folders next
      to netscout_gui.py and build again.
  On a target PC: "Failed to load Python DLL"
      Use NetScout-Folder.zip on that PC. If even that fails, install the
      Microsoft Visual C++ Redistributable (link above) on it.
  On a target PC: "This app can't run on your PC"
      It's 32-bit Windows or a different processor type - see cause 3.
  On a target PC: "Windows protected your PC" (SmartScreen)
      Normal for any app that isn't expensively code-signed: More info >
      Run anyway.

CHANGING THE CODE LATER:
Replace netscout.py / netscout_gui.py (and the netscout_intel and netscout_reaper
folders) and run the matching build script again - netscout.spec stays unchanged.

5.0 - DETECTION ENGINES AND PINNED BUILD TOOLS:
  - netscout_intel/ gains svcdb.py, svcprobe.py, osprobe.py, topology.py and
    platforms.py (standard library only). netscout.spec lists them as hidden
    imports; the build scripts, the .deb and the installers copy the whole
    folder as before.
  - The build scripts now install PyInstaller ">=6,<7" and bleak "<4", so a
    future major release of either cannot silently change a build. Bleak 1.0
    removed old APIs; the ones NetScout uses are unchanged up to 3.x.
  - python3 netscout.py platform (or View > What works on this computer...)
    shows which features this computer supports before you build there.
  - .github/workflows/netscout-ci.yml runs the tests on Windows, macOS and
    Linux once the code is on GitHub.

4.1 - THE REAPER'S ANIMATION ENGINE AND THE BACKGROUND SERVICE:
  - netscout_reaper/ (motion, behaviours, choreography, particles, director) is
    pure Python standard library, like netscout_intel/. The build scripts stop
    if it is missing; netscout.spec lists every module; the .deb, the Linux and
    the macOS installers copy it; --selftest exits 6 if the built app lacks it.
  - The background monitoring service is the SAME program: "NetScout service run"
    (built app) or "python3 netscout.py service run" (from source). Nothing extra
    to build. In the app: PERFORMANCE > SERVICE (start now, stop, start at login,
    settings). From a terminal: NetScout service status | start | stop |
    install | uninstall (install / uninstall print the plan and need --yes).
  - Start at login is per user and needs no administrator rights: a systemd
    user unit (Linux), a LaunchAgent (macOS), a Task Scheduler task (Windows).

4.0 NETWORK INTELLIGENCE PACKAGE (netscout_intel):
NetScout 4.0 adds a folder called netscout_intel next to netscout_gui.py. It
holds the subnets, device identity, switches, performance, anomalies,
vulnerability, playbook, report and backup code (Python standard library only).
  - Keep the WHOLE folder next to netscout_gui.py when you build or run from
    source. build_windows.bat / build_linux.sh / build_macos.sh stop with a
    clear message if it is missing.
  - netscout.spec lists every module of it as a hidden import, so PyInstaller
    always packs the complete package into NetScout.exe / NetScout.app /
    the Linux build - never half of it.
  - The .deb (build_deb_source.sh) installs it to /opt/netscout/netscout_intel;
    install-netscout-linux.sh does the same without the .deb, and
    install-netscout-macos.command copies it into NetScout.app.
  - Its data lives in ONE file per user: ~/.netscout_intel.db (owner-only).
    The schema only ever changes through numbered migrations, each of which
    copies the database to ~/.netscout_intel.db.pre-v<N>.bak first. Verified
    backups go to ~/.netscout_backups (DATA & BACKUPS in the app).
  - Quick check after a build: open the app, SUBNETS & SCOPE > Run. If the
    folder was missing the workspace says so instead of failing.

3.0 ARTWORK (only needed if you change the look - the finished files are
already in this folder and inside netscout_gui.py):
  build_line_icons.py   - the 31 line icons (sidebar, tabs, header), SVG ->
                          anti-aliased PNG, embedded into netscout_gui.py
  build_reaper_states.py - the Reaper's extra eye frames (cold ERROR, flaring
                          THREAT), made from its own rendered eyes
  make_icons_v3.py      - the 3.0 icon set: netscout.ico (10 sizes),
                          netscout.icns, netscout.png, icons/*.png, the window
                          icons, the top-bar logo, the compact head, the splash
  build_gui.py          - assembles netscout_gui.py from gui_template.py and the
                          artwork above
  These need Python with Pillow + Playwright (Chromium) - the APP itself does
  not: it stays standard-library only.
