#!/bin/bash
# =====================================================================================================
#  NetScout - macOS installer.  Double-click this file (or run it in Terminal).
#     ./install-netscout-macos.command            install / update
#     ./install-netscout-macos.command --remove   uninstall (your settings in ~/.netscout_* stay)
#
#  1. Finds the newest stable Python 3 on python.org and the python.org Pythons already on this Mac.
#       none installed           -> installs the newest
#       same version line, older -> updates it in place (e.g. 3.13.0 -> 3.13.1)
#       older version line       -> installs the newest NEXT TO it (the old one keeps working)
#       already the newest       -> nothing to do
#     The downloaded installer must be signed "Developer ID Installer: Python Software Foundation" and
#     pass Apple's notarization check, or it is deleted and nothing is installed. macOS asks for YOUR
#     admin password for that step - NetScout never sees it.
#  2. Installs / updates bleak (Bluetooth) for that Python.
#  3. Puts NetScout.app in ~/Applications (opens like any app; uses the Python from step 1).
# =====================================================================================================
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; DIM=$'\e[2m'; RST=$'\e[0m'
say()  { printf '%s\n' "${RED}NetScout${RST}  $*"; }
ok()   { printf '%s\n' "  ${GRN}OK${RST}  $*"; }
warn() { printf '%s\n' "  ${YEL}!!${RST}  $*"; }
done_() { echo; read -r -p "Press Enter to close " _ 2>/dev/null || true; exit "${1:-0}"; }
APP="$HOME/Applications/NetScout.app"

if [ "${1:-}" = "--remove" ]; then
    rm -rf "$APP"; ok "Removed NetScout.app. Your settings in ~/.netscout_* were left alone."; exit 0
fi
[ "$(uname)" = Darwin ] || { echo "This installer is for macOS."; exit 1; }
say "Installing on macOS $(sw_vers -productVersion)"

# version compare: vge A B  -> true if A >= B   (no 'sort -V' dependence)
vge() { local IFS=.; local a=($1) b=($2) i; for i in 0 1 2; do
        [ "${a[i]:-0}" -gt "${b[i]:-0}" ] && return 0; [ "${a[i]:-0}" -lt "${b[i]:-0}" ] && return 1; done; return 0; }

# ---- 1. newest Python on python.org ------------------------------------------------------------
latest="$(curl -fsSL --max-time 30 https://www.python.org/downloads/macos/ 2>/dev/null \
          | grep -oE 'Latest Python 3 Release - Python 3\.[0-9]+\.[0-9]+' | head -1 | grep -oE '3\.[0-9]+\.[0-9]+')"
if [ -z "$latest" ]; then          # fallback: FTP index, newest folder that has a FINAL macOS installer
    for v in $(curl -fsSL --max-time 30 https://www.python.org/ftp/python/ 2>/dev/null \
               | grep -oE 'href="3\.[0-9]+\.[0-9]+/"' | grep -oE '3\.[0-9]+\.[0-9]+' \
               | awk -F. '{printf "%05d%05d%05d %s\n",$1,$2,$3,$0}' | sort -r | head -8 | cut -d' ' -f2); do
        curl -fsI --max-time 20 "https://www.python.org/ftp/python/$v/python-$v-macos11.pkg" >/dev/null 2>&1 && { latest="$v"; break; }
    done
fi

# python.org Pythons already installed
best=""; bestpy=""
for py in /Library/Frameworks/Python.framework/Versions/3.*/bin/python3; do
    [ -x "$py" ] || continue
    v="$("$py" -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])' 2>/dev/null)" || continue
    if [ -z "$best" ] || vge "$v" "$best"; then best="$v"; bestpy="$py"; fi
done
[ -n "$best" ] && ok "Installed: Python $best (python.org)" || say "No python.org Python on this Mac yet (Apple's built-in python3 is too old to rely on)."

PY="$bestpy"
if [ -z "$latest" ]; then
    warn "Couldn't reach python.org (offline, or blocked) - nothing was changed."
    [ -n "$PY" ] || { warn "No usable Python - connect to the internet and run this again."; done_ 2; }
else
    say "Newest Python on python.org: $latest"
    same_line=""
    for py in /Library/Frameworks/Python.framework/Versions/"${latest%.*}"/bin/python3; do [ -x "$py" ] && same_line="$py"; done
    cur=""; [ -n "$same_line" ] && cur="$("$same_line" -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])')"
    if [ -n "$cur" ] && vge "$cur" "$latest"; then
        ok "Python $cur is already the newest - nothing to update."; PY="$same_line"
    else
        if [ -n "$cur" ]; then say "Updating Python $cur -> $latest (in place)."
        elif [ -n "$best" ]; then say "Installing Python $latest next to Python $best (the old one keeps working)."
        else say "Installing Python $latest."; fi
        pkg="$(mktemp -d)/python-$latest-macos11.pkg"
        curl -fL --max-time 900 -o "$pkg" "https://www.python.org/ftp/python/$latest/python-$latest-macos11.pkg" \
          || { warn "Download failed."; done_ 3; }
        sig="$(pkgutil --check-signature "$pkg" 2>&1)"
        if ! grep -q "Developer ID Installer: Python Software Foundation" <<<"$sig" \
           || ! spctl -a -t install "$pkg" >/dev/null 2>&1; then
            rm -f "$pkg"; warn "REFUSED: the installer isn't signed by the Python Software Foundation / not notarized. Nothing was installed."; done_ 4
        fi
        ok "Signature + notarization OK (Python Software Foundation)"
        echo "  macOS will now ask for your Mac's admin password to install Python:"
        sudo installer -pkg "$pkg" -target / || { rm -f "$pkg"; warn "The Python installer failed."; done_ 5; }
        rm -f "$pkg"
        certs="/Applications/Python ${latest%.*}/Install Certificates.command"
        [ -f "$certs" ] && "$certs" >/dev/null 2>&1 && ok "HTTPS certificates set up for the new Python"
        PY="/Library/Frameworks/Python.framework/Versions/${latest%.*}/bin/python3"
        ok "Python $("$PY" -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])') installed"
    fi
fi
"$PY" -c 'import tkinter' 2>/dev/null && ok "Tk (the window toolkit) is present" || warn "Tk is missing from $PY"

# ---- 2. bleak ------------------------------------------------------------------------------------
"$PY" -m pip install --upgrade --quiet --disable-pip-version-check pip 'bleak<4' 2>/dev/null \
  || warn "pip couldn't install bleak (offline?) - keeping what's there"
if "$PY" -c 'import bleak' 2>/dev/null; then
    ok "Bluetooth support: bleak $("$PY" -c 'import importlib.metadata as m;print(m.version("bleak"))')"
    echo "  ${DIM}(macOS asks once for Bluetooth permission the first time NetScout scans.)${RST}"
else warn "bleak not available - everything except Bluetooth scanning still works"; fi

# ---- 3. NetScout.app ---------------------------------------------------------------------------
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$HERE/netscout.py" "$HERE/netscout_gui.py" "$APP/Contents/Resources/"
mkdir -p "$APP/Contents/Resources/netscout_intel" "$APP/Contents/Resources/netscout_reaper"
cp "$HERE/netscout_intel/"*.py "$APP/Contents/Resources/netscout_intel/"
cp "$HERE/netscout_reaper/"*.py "$APP/Contents/Resources/netscout_reaper/"
[ -f "$HERE/netscout.icns" ] && cp "$HERE/netscout.icns" "$APP/Contents/Resources/"
[ -d "$HERE/fonts" ] && cp -R "$HERE/fonts" "$APP/Contents/Resources/"
cat > "$APP/Contents/MacOS/NetScout" <<EOF
#!/bin/bash
cd "\$(dirname "\$0")/../Resources"
exec "$PY" netscout_gui.py "\$@"
EOF
chmod +x "$APP/Contents/MacOS/NetScout"
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>NetScout</string>
  <key>CFBundleDisplayName</key><string>NetScout</string>
  <key>CFBundleIdentifier</key><string>com.thecodingexperiment.netscout</string>
  <key>CFBundleExecutable</key><string>NetScout</string>
  <key>CFBundleIconFile</key><string>netscout</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>5.0.0</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSBluetoothAlwaysUsageDescription</key><string>NetScout lists nearby Bluetooth devices when you run BLUETOOTH SCAN.</string>
  <key>NSLocalNetworkUsageDescription</key><string>NetScout scans the local network you choose.</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
EOF
touch "$APP"
ok "NetScout.app is in ~/Applications - open it from Launchpad, Spotlight or Finder"
echo
say "${GRN}Done.${RST} ${DIM}Use NetScout only on networks you own or are allowed to test.${RST}"
done_ 0
