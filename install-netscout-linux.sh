#!/usr/bin/env bash
# =====================================================================================================
#  NetScout - Linux installer
#    sudo ./install-netscout-linux.sh            install / update
#    sudo ./install-netscout-linux.sh --remove   uninstall (your saved settings in ~/.netscout_* stay)
#
#  1. Installs Python 3 + Tk if missing, and UPDATES them to the newest version your distribution ships.
#     (On Linux, Python belongs to the system: replacing it with a different version from python.org
#      breaks system tools. "Newest" here = the newest your distro has tested - with all security fixes.)
#  2. Installs / updates bleak (Bluetooth): the distro package if there is one, otherwise pip into the
#     user's own folder (~/.local) - never into the system Python.
#  3. Installs NetScout: the .deb on Debian/Ubuntu/Mint, otherwise /opt/netscout + a menu entry.
#  Works on: Debian, Ubuntu, Mint, Pop!_OS, Fedora, RHEL/Rocky/Alma, openSUSE, Arch/Manjaro.
# =====================================================================================================
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; DIM=$'\e[2m'; RST=$'\e[0m'
say()  { printf '%s\n' "${RED}NetScout${RST}  $*"; }
ok()   { printf '%s\n' "  ${GRN}OK${RST}  $*"; }
warn() { printf '%s\n' "  ${YEL}!!${RST}  $*"; }

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo:  sudo $0 $*"; exit 1
fi
REAL_USER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6)"
as_user() { if [ "$REAL_USER" = root ]; then "$@"; else sudo -u "$REAL_USER" -H "$@"; fi; }

# ---- which package manager -------------------------------------------------------------------
if   command -v apt-get >/dev/null; then PM=apt
elif command -v dnf     >/dev/null; then PM=dnf
elif command -v yum     >/dev/null; then PM=yum
elif command -v zypper  >/dev/null; then PM=zypper
elif command -v pacman  >/dev/null; then PM=pacman
else PM=none; fi

if [ "${1:-}" = "--remove" ]; then
    say "Removing NetScout..."
    if [ "$PM" = apt ] && dpkg -s netscout >/dev/null 2>&1; then apt-get remove -y netscout; fi
    rm -rf /opt/netscout /usr/share/applications/netscout.desktop /usr/local/bin/netscout
    ok "Removed. Your settings in $REAL_HOME/.netscout_* were left alone."
    exit 0
fi

say "Installing on: $( . /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}" )  (package manager: $PM)"

# ---- 1. Python 3 + Tk: install, then update to the distro's newest -------------------------------
before="$(python3 -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])' 2>/dev/null || echo none)"
case "$PM" in
  apt)    export DEBIAN_FRONTEND=noninteractive
          apt-get update -qq || warn "couldn't refresh the package lists (offline?) - using what's cached"
          apt-get install -y -qq python3 python3-tk python3-pip python3-venv >/dev/null || apt-get install -y -qq python3 python3-tk >/dev/null || warn "couldn't install Python packages (offline?)"
          apt-get install -y -qq --only-upgrade python3 python3-tk python3-minimal libpython3-stdlib >/dev/null || true ;;
  dnf|yum) $PM install -y -q python3 python3-tkinter python3-pip
          $PM upgrade -y -q python3 python3-tkinter || true ;;
  zypper) zypper --non-interactive -q install python3 python3-tk python3-pip
          zypper --non-interactive -q update python3 python3-tk || true ;;
  pacman) pacman -Sy --noconfirm --needed python tk python-pip >/dev/null ;;   # Arch is rolling: -Sy = newest
  none)   command -v python3 >/dev/null || { echo "No supported package manager and no python3 - install Python 3 first."; exit 2; } ;;
esac
after="$(python3 -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])' 2>/dev/null || echo none)"
if [ "$before" = none ]; then ok "Python $after installed"
elif [ "$before" != "$after" ]; then ok "Python updated $before -> $after"
else ok "Python $after is the newest your distribution provides"; fi
python3 -c 'import tkinter' 2>/dev/null && ok "Tk (the window toolkit) is present" || warn "Tk is missing - the window won't open (python3-tk)"

# ---- 2. bleak (Bluetooth) ----------------------------------------------------------------------
have_bleak() { as_user python3 -c 'import bleak' 2>/dev/null; }
case "$PM" in
  apt)    apt-get install -y -qq python3-bleak >/dev/null 2>&1 || true ;;
  dnf|yum) $PM install -y -q python3-bleak >/dev/null 2>&1 || true ;;
  pacman) pacman -S --noconfirm --needed python-bleak >/dev/null 2>&1 || true ;;
  zypper) zypper --non-interactive -q install python3-bleak >/dev/null 2>&1 || true ;;
esac
# then the newest bleak from pip, for the user only. --break-system-packages is needed on newer distros
# (PEP 668) even for --user installs; it only writes to ~/.local, never to the system Python.
as_user python3 -m pip install --user --upgrade --quiet 'bleak<4' 2>/dev/null \
  || as_user python3 -m pip install --user --upgrade --quiet --break-system-packages 'bleak<4' 2>/dev/null \
  || warn "pip couldn't reach the internet - keeping whatever bleak is already installed"
if have_bleak; then ok "Bluetooth support: bleak $(as_user python3 -c 'import importlib.metadata as m;print(m.version("bleak"))' 2>/dev/null)"
else warn "bleak could not be installed - everything except Bluetooth scanning still works"; fi

# ---- 3. NetScout itself ------------------------------------------------------------------------
DEB="$(ls "$HERE"/netscout_*_all.deb 2>/dev/null | sort -V | tail -1 || true)"
if [ "$PM" = apt ] && [ -n "$DEB" ] && apt-get install -y -qq "$DEB" >/dev/null 2>&1; then
    ok "NetScout installed from $(basename "$DEB") - it's in your applications menu, or run: netscout"
else
    [ "$PM" = apt ] && [ -n "$DEB" ] && warn "the .deb couldn't be installed (a dependency is missing - usually python3-tk while offline); installing the files directly instead"
    install -d /opt/netscout
    install -m 0644 "$HERE/netscout.py" "$HERE/netscout_gui.py" /opt/netscout/
    install -d /opt/netscout/netscout_intel /opt/netscout/netscout_reaper
    install -m 0644 "$HERE/netscout_intel/"*.py /opt/netscout/netscout_intel/
    install -m 0644 "$HERE/netscout_reaper/"*.py /opt/netscout/netscout_reaper/
    [ -f "$HERE/netscout.png" ] && install -m 0644 "$HERE/netscout.png" /opt/netscout/
    if [ -d "$HERE/fonts" ]; then install -d /opt/netscout/fonts; install -m 0644 "$HERE/fonts/"* /opt/netscout/fonts/; fi
    printf '#!/bin/sh\nexec python3 /opt/netscout/netscout_gui.py "$@"\n' > /usr/local/bin/netscout
    chmod 0755 /usr/local/bin/netscout
    cat > /usr/share/applications/netscout.desktop <<EOF
[Desktop Entry]
Type=Application
Name=NetScout
Comment=Defensive network security toolkit
Exec=netscout
Icon=/opt/netscout/netscout.png
Terminal=false
Categories=Network;System;Security;
EOF
    ok "NetScout installed in /opt/netscout - it's in your applications menu, or run: netscout"
fi
echo
say "${GRN}Done.${RST} ${DIM}Use NetScout only on networks you own or are allowed to test.${RST}"
