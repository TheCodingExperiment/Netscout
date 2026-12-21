NetScout - Remote Power setup  (Windows, Linux and macOS machines)
=================================================================

There are two setup scripts in this folder - use the one for the machine you set up
(not the one NetScout runs on - NetScout on a Mac can power off Windows PCs and back):
  Windows PCs/servers  ->  Setup-NetScout-RemotePower.bat   (+ the .ps1 next to it)
  Linux and Macs       ->  netscout-remotepower-setup.sh    (see the LINUX AND MACOS part below)

Run it ONCE on each PC or server. Everything it does is permanent (it survives
reboots), so you never repeat it. This is what removes the 20-minute ritual.

HOW TO RUN
----------
1. Copy this folder onto the machine (or a shared drive it can reach).
2. Right-click  Setup-NetScout-RemotePower.bat  ->  "Run as administrator".
   (It will ask for admin rights itself if you just double-click it.)
3. Pick from the menu.

WHAT THE MENU DOES
------------------
1  Turn ON remote power control
   Lets NetScout (run by an administrator) shut this machine down or restart it
   over the network. It opens the right firewall rules, switches on WinRM, and
   sets the one registry value a workgroup PC needs so an admin login works
   remotely. Only someone with an admin login on the machine can act - that is
   the whole point.

2  Auto power-off DAILY at a set time (e.g. 20:00)
   The machine turns ITSELF off at that time every day, with a 60-second warning.
   No login, no command, nothing running - the simplest way to stop servers
   wasting power overnight.

3  Auto power-off after IDLE minutes
   The machine powers itself off once nobody is on it and it has had no
   keyboard/mouse input for the minutes you choose. Good for a server that does
   a job for an hour and should then switch off on its own.

4  Create a shared admin account
   Makes one local admin (same name + password on every machine) so NetScout
   needs just ONE login for the whole fleet. SKIP this on a Windows domain -
   there you use your domain admin instead.

DOMAIN vs WORKGROUP (which "version" you need)
----------------------------------------------
- On a Windows DOMAIN (a real company network): run option 1 on each machine
  (or push it by Group Policy). Then in NetScout, signed in as a domain admin,
  you shut machines down with NO login typed - it uses your Windows sign-in.
  This is the "Company version".

- On a WORKGROUP / home network (no domain): run options 1 and 4, then store
  that one admin login in NetScout once. This is the "GitHub version".

For pushing to many machines at once (silent), the .ps1 takes switches:
   powershell -ExecutionPolicy Bypass -File NetScout-RemotePower-Setup.ps1 -EnableRemote
   powershell ... -EnableRemote -AutoOffDailyAt 20:00
   powershell ... -EnableRemote -AutoOffIdleMinutes 45
   powershell ... -RemoveAutoOff
   powershell ... -Status

WHAT THIS DOES NOT DO
---------------------
It does NOT install any background program that waits for shutdown commands.
Remote power uses Windows' own built-in, authenticated remote-shutdown; auto
power-off is a scheduled task the machine runs on itself. No listener, no agent,
no open door that an outsider could use.

To undo: menu option 6 removes auto power-off; option 7 turns remote power
control back off.


LINUX AND MACOS MACHINES
========================
Run once on each machine, in a terminal:      sudo bash netscout-remotepower-setup.sh
Same menu numbers as on Windows. NetScout reaches these machines over SSH.

Before option 1, get your NetScout PC's SSH key (on the NetScout PC):
   Windows:      type %USERPROFILE%\.ssh\id_ed25519.pub
   Linux/macOS:  cat ~/.ssh/id_ed25519.pub
   no key yet?   ssh-keygen -t ed25519      (once, press Enter at every question)

1  Turn ON remote power control
   Switches SSH on, creates the account "netscout-power" and allows ONLY your
   NetScout PC's key to log in to it. That account:
     - has NO password at all (key only), is hidden on Macs;
     - its key is marked "restrict" (no tunnels, no port forwarding);
     - may run exactly one thing as admin: shutdown (power off / restart /
       cancel a pending shutdown). Anything else as admin is refused.
   In NetScout > POWER CONTROL pick method SSH and user  netscout-power.
2  Auto power-off DAILY at a set time (5-minute warning to logged-in users;
   on a Mac it uses the built-in power schedule).
3  Auto power-off after IDLE minutes: nobody logged in AND the machine not busy
   (load below 0.30 per CPU), checked every 5 minutes.
4  Create the shared account only (same name on every machine).
5  Status.   6  Remove auto power-off.
7  Turn OFF: removes the shutdown permission and NetScout's key(s); asks whether
   to delete the account too. SSH itself is left on (other tools may use it).

Company version: use the same account name on every machine and one key - the
NetScout PC's. GitHub version: identical; it's the same script.
