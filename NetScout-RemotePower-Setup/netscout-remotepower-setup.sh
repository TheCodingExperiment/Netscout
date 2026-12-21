#!/bin/bash
# =====================================================================================================
#  NetScout Remote Power setup - LINUX and macOS machines.  Run ONCE on each machine, as admin:
#       sudo bash netscout-remotepower-setup.sh
#  Same menu as the Windows setup. Lets NetScout (on your admin PC) shut this machine down / restart it
#  over SSH - and NOTHING else:
#    - a dedicated account (default "netscout-power") that can ONLY log in with your NetScout PC's SSH
#      key (no password at all), with the key marked "restrict" (no tunnels, no forwarding);
#    - that account may run exactly ONE thing as admin: shutdown (and cancelling a pending shutdown);
#    - every change can be undone from the same menu (option 7).
#  Bash 3.2 compatible (macOS's built-in bash).
# =====================================================================================================
set -u
ACCOUNT="${NETSCOUT_ACCOUNT:-netscout-power}"
SUDOERS="/etc/sudoers.d/netscout-power"
CRON="/etc/cron.d/netscout-nightly-off"            # same file NetScout's own power policy uses
IDLE_BIN="/usr/local/sbin/netscout-idle-check"
IDLE_CRON="/etc/cron.d/netscout-idle-off"
MAC_IDLE_PLIST="/Library/LaunchDaemons/com.thecodingexperiment.netscout.idle.plist"
OS="$(uname)"
B=$'\e[1m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; N=$'\e[0m'
ok()   { printf '  %sOK%s  %s\n' "$G" "$N" "$*"; }
warn() { printf '  %s!!%s  %s\n' "$Y" "$N" "$*"; }
err()  { printf '  %sXX%s  %s\n' "$R" "$N" "$*"; }

[ "$(id -u)" -eq 0 ] || { echo "Run it as admin:  sudo bash $0"; exit 1; }
user_home() { if [ "$OS" = Darwin ]; then dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | awk '{print $2}';
              else getent passwd "$1" | cut -d: -f6; fi; }
user_exists() { id "$1" >/dev/null 2>&1; }

enable_ssh() {
    if [ "$OS" = Darwin ]; then
        systemsetup -setremotelogin on >/dev/null 2>&1 \
          || launchctl load -w /System/Library/LaunchDaemons/ssh.plist >/dev/null 2>&1 \
          || { warn "Couldn't switch Remote Login on - do it in System Settings > General > Sharing > Remote Login"; return; }
        ok "Remote Login (SSH) is on"
        return
    fi
    if ! command -v sshd >/dev/null && [ ! -x /usr/sbin/sshd ]; then
        if command -v apt-get >/dev/null; then apt-get install -y -qq openssh-server >/dev/null
        elif command -v dnf >/dev/null; then dnf install -y -q openssh-server
        elif command -v zypper >/dev/null; then zypper --non-interactive -q install openssh
        elif command -v pacman >/dev/null; then pacman -S --noconfirm --needed openssh >/dev/null; fi
    fi
    for svc in ssh sshd; do systemctl enable --now "$svc" >/dev/null 2>&1 && { ok "SSH server ($svc) is on"; return; }; done
    warn "Couldn't start the SSH server automatically - start it with your system's service tool"
}

create_account() {
    if user_exists "$ACCOUNT"; then ok "Account '$ACCOUNT' already exists"; return; fi
    if [ "$OS" = Darwin ]; then
        pw="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 40)"     # random, never shown, never used
        sysadminctl -addUser "$ACCOUNT" -fullName "NetScout remote power" -password "$pw" >/dev/null 2>&1
        unset pw
        dscl . -create "/Users/$ACCOUNT" IsHidden 1 2>/dev/null
        dseditgroup -o edit -a "$ACCOUNT" -t user com.apple.access_ssh >/dev/null 2>&1 || true
    else
        useradd -m -s /bin/sh -c "NetScout remote power" "$ACCOUNT"
        passwd -l "$ACCOUNT" >/dev/null 2>&1                                  # no password login, key only
    fi
    user_exists "$ACCOUNT" && ok "Created '$ACCOUNT' - no password; it can only log in with your NetScout PC's key" \
                           || err "Couldn't create the account '$ACCOUNT'"
}

install_key() {
    echo
    echo "  On the NetScout PC, show its public key with:"
    echo "     Windows:      type %USERPROFILE%\\.ssh\\id_ed25519.pub"
    echo "     Linux/macOS:  cat ~/.ssh/id_ed25519.pub"
    echo "  (No key yet? Create one there once with:  ssh-keygen -t ed25519)"
    if [ -n "${PRESET_KEY:-}" ]; then key="$PRESET_KEY"; else
        printf "  Paste the whole line (starts with ssh-ed25519 / ssh-rsa / ecdsa-): "
        read -r key
    fi
    case "$key" in
        ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-*\ *|sk-ssh-ed25519@openssh.com\ *) ;;
        *) err "That doesn't look like an SSH public key - nothing was changed."; return 1 ;;
    esac
    case "$key" in *PRIVATE*) err "That is a PRIVATE key - never paste it anywhere. Nothing was changed."; return 1 ;; esac
    home="$(user_home "$ACCOUNT")"
    [ -n "$home" ] || { err "No home folder for '$ACCOUNT'"; return 1; }
    mkdir -p "$home/.ssh"
    touch "$home/.ssh/authorized_keys"
    if grep -qF "${key#* }" "$home/.ssh/authorized_keys" 2>/dev/null; then ok "That key is already allowed"
    else echo "restrict $key" >> "$home/.ssh/authorized_keys"; ok "Key added (restricted: no tunnels, no forwarding)"; fi
    chown -R "$ACCOUNT" "$home/.ssh"; chmod 700 "$home/.ssh"; chmod 600 "$home/.ssh/authorized_keys"
}

install_sudoers() {
    tmp="$(mktemp)"
    cat > "$tmp" <<EOF
# NetScout remote power (written by netscout-remotepower-setup.sh). '$ACCOUNT' may run ONLY these as root,
# without a password - power off / restart / cancel a pending shutdown. Remove with option 7.
$ACCOUNT ALL=(root) NOPASSWD: /sbin/shutdown, /usr/sbin/shutdown, /usr/bin/killall shutdown
EOF
    if visudo -cf "$tmp" >/dev/null 2>&1; then
        install -m 0440 "$tmp" "$SUDOERS"; [ "$OS" = Darwin ] && chown root:wheel "$SUDOERS" || chown root:root "$SUDOERS"
        ok "'$ACCOUNT' may run shutdown (and nothing else) as admin"
    else err "The sudo rule didn't validate - nothing was installed"; fi
    rm -f "$tmp"
}

enable_remote_power() {
    echo; echo "${B}Turning ON remote power control for NetScout${N}"
    if [ -z "${BATCH:-}" ]; then printf "  Account NetScout logs in as [%s]: " "$ACCOUNT"; read -r a; [ -n "$a" ] && ACCOUNT="$a"; fi
    case "$ACCOUNT" in *[!A-Za-z0-9._-]*|"") err "Use letters, digits, . _ - only."; return ;; esac
    enable_ssh
    create_account
    install_key || return
    install_sudoers
    ip="$( (hostname -I 2>/dev/null || ipconfig getifaddr en0 2>/dev/null) | awk '{print $1}')"
    echo
    ok "Done. In NetScout > POWER CONTROL use method SSH, user '${B}$ACCOUNT${N}' for ${ip:-this machine}."
}

set_daily() {
    if [ -n "${PRESET_DAILY:-}" ]; then t="$PRESET_DAILY"; else printf "  Time each day (HH:MM, 24h, e.g. 20:00): "; read -r t; fi
    case "$t" in [0-2][0-9]:[0-5][0-9]) ;; *) err "Use HH:MM, e.g. 20:00"; return ;; esac
    hh="${t%%:*}"; mm="${t##*:}"; [ "$hh" -le 23 ] || { err "Hour must be 00-23"; return; }
    if [ "$OS" = Darwin ]; then
        pmset repeat shutdown MTWRFSU "$hh:$mm:00" && ok "This Mac shuts itself down every day at $t"
    else
        printf '%s %s * * * root /sbin/shutdown -h +5 "NetScout daily power-off in 5 minutes"\n' "$((10#$mm))" "$((10#$hh))" > "$CRON"
        chmod 644 "$CRON"; ok "This machine shuts itself down every day at $t (users get a 5-minute warning)"
    fi
}

set_idle() {
    if [ -n "${PRESET_IDLE:-}" ]; then m="$PRESET_IDLE"; else printf "  Idle minutes before power-off (at least 10, e.g. 45): "; read -r m; fi
    case "$m" in ''|*[!0-9]*) err "Give a number of minutes"; return ;; esac
    [ "$m" -ge 10 ] || { err "Use at least 10 minutes"; return; }
    mkdir -p "$(dirname "$IDLE_BIN")"
    cat > "$IDLE_BIN" <<EOF
#!/bin/sh
# NetScout idle power-off check, every 5 minutes. "Idle" = nobody logged in AND the machine is not busy
# (1-minute load below 0.30 per CPU) - so a server that finished its job, with nobody on it, powers off.
IDLE_MIN=$m
STATE=/var/tmp/netscout-idle-minutes
users=\$(who | wc -l | tr -d ' ')
cpus=\$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1)
load=\$(uptime | sed 's/.*load averages*: *//' | cut -d' ' -f1 | tr -d ',')
busy=\$(awk -v l="\$load" -v c="\$cpus" 'BEGIN{print (l/c >= 0.30) ? 1 : 0}')
if [ "\$users" -gt 0 ] || [ "\$busy" -eq 1 ]; then echo 0 > "\$STATE"; exit 0; fi
n=\$(( \$(cat "\$STATE" 2>/dev/null || echo 0) + 5 ))
echo "\$n" > "\$STATE"
if [ "\$n" -ge "\$IDLE_MIN" ]; then echo 0 > "\$STATE"; /sbin/shutdown -h now "NetScout: idle for \$IDLE_MIN minutes"; fi
EOF
    chmod 755 "$IDLE_BIN"
    if [ "$OS" = Darwin ]; then
        cat > "$MAC_IDLE_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.thecodingexperiment.netscout.idle</string>
  <key>ProgramArguments</key><array><string>$IDLE_BIN</string></array>
  <key>StartInterval</key><integer>300</integer>
</dict></plist>
EOF
        launchctl unload "$MAC_IDLE_PLIST" >/dev/null 2>&1; launchctl load -w "$MAC_IDLE_PLIST"
    else
        echo "*/5 * * * * root $IDLE_BIN" > "$IDLE_CRON"; chmod 644 "$IDLE_CRON"
    fi
    ok "This machine powers itself off after $m idle minutes (nobody logged in, not busy)"
}

remove_auto() {
    rm -f "$CRON" "$IDLE_CRON" "$IDLE_BIN" /var/tmp/netscout-idle-minutes
    if [ "$OS" = Darwin ]; then
        pmset repeat cancel >/dev/null 2>&1
        [ -f "$MAC_IDLE_PLIST" ] && { launchctl unload "$MAC_IDLE_PLIST" >/dev/null 2>&1; rm -f "$MAC_IDLE_PLIST"; }
    fi
    ok "Automatic power-off removed"
}

disable_remote_power() {
    rm -f "$SUDOERS"
    home="$(user_home "$ACCOUNT")"
    if [ -n "$home" ] && [ -f "$home/.ssh/authorized_keys" ]; then
        grep -v '^restrict ' "$home/.ssh/authorized_keys" > "$home/.ssh/ak.tmp" || true
        mv "$home/.ssh/ak.tmp" "$home/.ssh/authorized_keys"; chown "$ACCOUNT" "$home/.ssh/authorized_keys"; chmod 600 "$home/.ssh/authorized_keys"
    fi
    ok "Remote power control is OFF: the sudo rule and NetScout's key(s) were removed"
    if [ -n "${BATCH:-}" ]; then y="${PRESET_DELETE:-n}"; else printf "  Also delete the account '%s'? [y/N] " "$ACCOUNT"; read -r y; fi
    if [ "$y" = y ] || [ "$y" = Y ]; then
        if [ "$OS" = Darwin ]; then sysadminctl -deleteUser "$ACCOUNT" >/dev/null 2>&1; else userdel -r "$ACCOUNT" >/dev/null 2>&1; fi
        user_exists "$ACCOUNT" && err "Couldn't delete it" || ok "Account deleted"
    fi
    echo "  (SSH itself was left on - other tools may use it. Turn it off yourself if you don't need it.)"
}

status() {
    echo; echo "${B}This machine${N}: $(hostname)  ($OS)"
    if [ "$OS" = Darwin ]; then systemsetup -getremotelogin 2>/dev/null | sed 's/^/  /'
    else for s in ssh sshd; do systemctl is-active "$s" >/dev/null 2>&1 && echo "  SSH server: on ($s)"; done; fi
    user_exists "$ACCOUNT" && echo "  Account '$ACCOUNT': exists" || echo "  Account '$ACCOUNT': not created"
    home="$(user_home "$ACCOUNT")"
    n=0; [ -n "$home" ] && [ -f "$home/.ssh/authorized_keys" ] && n=$(grep -c '^restrict ' "$home/.ssh/authorized_keys")
    echo "  NetScout keys allowed: $n"
    [ -f "$SUDOERS" ] && echo "  Shutdown permission: yes" || echo "  Shutdown permission: no"
    [ -f "$CRON" ] && echo "  Daily power-off: $(awk '{printf "%02d:%02d", $2, $1}' "$CRON")"
    [ "$OS" = Darwin ] && pmset -g sched 2>/dev/null | grep -i shutdown | sed 's/^/  Daily power-off: /'
    { [ -f "$IDLE_CRON" ] || [ -f "$MAC_IDLE_PLIST" ]; } && echo "  Idle power-off: $(grep -m1 IDLE_MIN= "$IDLE_BIN" | cut -d= -f2) minutes"
    true
}

# ---- non-interactive use (push to many machines: Ansible, Jamf/MDM, a for-loop over ssh) ----------
#   sudo bash netscout-remotepower-setup.sh --enable --key "ssh-ed25519 AAAA... admin@netscout-pc"
#        [--account netscout-power] [--daily 20:00] [--idle 45]
#   sudo bash netscout-remotepower-setup.sh --status | --remove-auto | --disable [--delete-account]
if [ $# -gt 0 ]; then
    BATCH=1; act=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --enable) act="$act enable" ;; --status) act="$act status" ;; --remove-auto) act="$act removeauto" ;;
            --disable) act="$act disable" ;; --delete-account) PRESET_DELETE=y ;;
            --key) PRESET_KEY="${2:-}"; shift ;; --account) ACCOUNT="${2:-}"; shift ;;
            --daily) PRESET_DAILY="${2:-}"; act="$act daily"; shift ;; --idle) PRESET_IDLE="${2:-}"; act="$act idle"; shift ;;
            -h|--help) sed -n '2,14p' "$0"; grep '^#   sudo' "$0"; exit 0 ;;
            *) echo "Unknown option: $1 (see --help)"; exit 2 ;;
        esac; shift
    done
    case "$act" in *enable*) [ -n "${PRESET_KEY:-}" ] || { err "--enable needs --key \"ssh-ed25519 ...\""; exit 2; } ;; esac
    rc=0
    for a in $act; do
        case "$a" in
            enable) enable_remote_power || rc=1 ;; daily) set_daily || rc=1 ;; idle) set_idle || rc=1 ;;
            status) status ;; removeauto) remove_auto ;; disable) disable_remote_power ;;
        esac
    done
    exit $rc
fi

while true; do
    echo; echo "${B}==================== NetScout Remote Power setup ($OS) ====================${N}"
    echo "  1  Turn ON remote power control (let NetScout shut this machine down)"
    echo "  2  Auto power-off DAILY at a set time (e.g. 20:00)"
    echo "  3  Auto power-off after IDLE minutes (server finishes, powers off)"
    echo "  4  Create the shared account only ('$ACCOUNT', same on every machine)"
    echo "  5  Show this machine's status"
    echo "  6  Remove auto power-off"
    echo "  7  Turn OFF remote power control"
    echo "  0  Quit"
    printf "Choose: "; read -r c || exit 0
    case "$c" in
        1) enable_remote_power ;; 2) set_daily ;; 3) set_idle ;; 4) create_account ;;
        5) status ;; 6) remove_auto ;; 7) disable_remote_power ;; 0) exit 0 ;;
        *) warn "Pick a number from the list" ;;
    esac
done
