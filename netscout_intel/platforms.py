"""NetScout 5.0 platform layer: one interface for the operations that differ between Windows, Linux and macOS,
and an honest account of what works on THIS computer.

The engine (netscout.py) keeps a single function per operation with a small per-OS branch or dispatch table
(list_interfaces -> _ifaces_linux / _ifaces_mac / _ifaces_windows, net_info -> info_*, arp_table -> native
API, else arp / ip neigh ...). Adapter wraps those - callers never branch on the OS themselves - and
capabilities() says, per feature, whether it works here, how, and if not, why: an unsupported feature is
reported, never silently skipped.

MATRIX is the per-OS design table that COMPATIBILITY.md is generated from; `tested` records where each row
was actually executed (lab = this project's Linux test machine; recorded = parsers fed with captured
command output; native = run on that OS) - nothing is called tested on an OS it did not run on.
"""
from __future__ import annotations

import os
import shutil
import sys
from typing import Any, Dict, List, Optional, Tuple

PLAT = "Windows" if sys.platform == "win32" else "macOS" if sys.platform == "darwin" else \
    "Linux" if sys.platform.startswith("linux") else sys.platform

# feature: {OS: (how it is done, what it needs)} - "" how = not available on that OS
MATRIX: Dict[str, Dict[str, Tuple[str, str]]] = {
    "Interfaces & addresses": {"Windows": ("ipconfig /all (English, German)", "-"),
                               "Linux": ("ip -o link / ip -o addr", "iproute2"),
                               "macOS": ("ifconfig -a", "-")},
    "Gateway, mask, DHCP, DNS": {"Windows": ("route print + ipconfig /all", "-"),
                                 "Linux": ("ip route + ip addr + nmcli / leases / resolv.conf", "iproute2"),
                                 "macOS": ("route get + ifconfig + ipconfig getpacket + scutil --dns", "-")},
    "Neighbour (ARP) table": {"Windows": ("GetIpNetTable API", "-"), "Linux": ("/proc/net/arp", "-"),
                              "macOS": ("arp -a", "-")},
    "Ping (ICMP)": {"Windows": ("IcmpSendEcho API / ping.exe", "-"), "Linux": ("ping (setuid or ping group)", "-"),
                    "macOS": ("ping", "-")},
    "Traceroute": {"Windows": ("native ICMP, else tracert", "-"), "Linux": ("native ICMP (root), else traceroute",
                                                                           "root or traceroute"),
                   "macOS": ("native ICMP, else traceroute", "-")},
    "TCP port scan + service detection": {"Windows": ("TCP connect + svcprobe", "-"),
                                          "Linux": ("TCP connect + svcprobe", "-"),
                                          "macOS": ("TCP connect + svcprobe", "-")},
    "TCP stack fingerprint (OS detection)": {"Windows": ("", "Windows forbids raw TCP - TTL + services only"),
                                             "Linux": ("raw SYN (root) or TCP_INFO", "root for raw SYN"),
                                             "macOS": ("TCP_CONNECTION_INFO", "-")},
    "SNMP v2c / v3 (switches)": {"Windows": ("built-in (stdlib)", "-"), "Linux": ("built-in (stdlib)", "-"),
                                 "macOS": ("built-in (stdlib)", "-")},
    "LLDP/CDP listening": {"Windows": ("", "needs a capture driver (Npcap) - not bundled"),
                           "Linux": ("raw AF_PACKET socket", "root"), "macOS": ("", "needs BPF access")},
    "DHCP listening": {"Windows": ("UDP 67/68 receive", "ports 67/68 free"), "Linux": ("UDP 67/68 receive", "root"),
                       "macOS": ("UDP 67/68 receive", "root")},
    "Background service": {"Windows": ("Task Scheduler (at logon)", "-"), "Linux": ("systemd --user unit", "systemd"),
                           "macOS": ("LaunchAgent", "-")},
    "Secret storage": {"Windows": ("DPAPI", "-"), "Linux": ("Secret Service (secret-tool)", "libsecret-tools"),
                       "macOS": ("Keychain (security)", "-")},
    "Remote power (Company edition)": {"Windows": ("shutdown /m, WinRM", "admin on target"),
                                       "Linux": ("SSH key + sudo", "ssh"), "macOS": ("SSH key + sudo", "ssh")},
    "Wi-Fi scan": {"Windows": ("netsh wlan", "Location on (Windows 11)"), "Linux": ("nmcli", "NetworkManager"),
                   "macOS": ("airport (up to 14.3), else system_profiler SPAirPortDataType",
                             "Location Services for names and BSSIDs")},
}
# where each feature was really executed (updated with the evaluation; see docs/COMPATIBILITY.md)
TESTED: Dict[str, Dict[str, str]] = {f: {"Windows": "recorded", "Linux": "lab", "macOS": "recorded"}
                                     for f in MATRIX}
for _f in ("TCP stack fingerprint (OS detection)", "LLDP/CDP listening", "Remote power (Company edition)",
           "Wi-Fi scan", "Secret storage", "Background service", "DHCP listening", "SNMP v2c / v3 (switches)",
           "TCP port scan + service detection", "Ping (ICMP)", "Traceroute"):
    TESTED[_f].update({"Windows": "not tested", "macOS": "not tested"})
TESTED["TCP stack fingerprint (OS detection)"]["Windows"] = "n/a"
TESTED["LLDP/CDP listening"].update({"Windows": "n/a", "macOS": "n/a"})


def _which(*names: str) -> str:
    return next((n for n in names if shutil.which(n)), "")


def capabilities() -> List[Dict[str, Any]]:
    """[{"feature", "ok", "how", "why"}] for this computer, worked out now (binaries present, privileges)."""
    from netscout_intel import osprobe
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    out: List[Dict[str, Any]] = []

    def add(feature: str, ok: bool, how: str, why: str = "") -> None:
        out.append({"feature": feature, "ok": bool(ok), "how": how, "why": "" if ok else why})
    row = MATRIX
    if PLAT == "Linux":
        ip_tool = _which("ip")
        add("Interfaces & addresses", bool(ip_tool), row["Interfaces & addresses"]["Linux"][0],
            "the 'ip' command (iproute2) is not installed - interfaces and the gateway cannot be read")
        add("Gateway, mask, DHCP, DNS", bool(ip_tool), row["Gateway, mask, DHCP, DNS"]["Linux"][0],
            "needs the 'ip' command (iproute2)")
        add("Neighbour (ARP) table", os.path.exists("/proc/net/arp"), "/proc/net/arp", "/proc/net/arp is missing")
        add("Traceroute", root or bool(_which("traceroute", "tracepath")),
            "native ICMP" if root else f"system {_which('traceroute', 'tracepath') or 'traceroute'}",
            "needs root for the native trace, or the traceroute package")
        add("Background service", bool(_which("systemctl")), "systemd --user unit",
            "systemd is not available - start 'netscout.py service run' another way (cron @reboot, OpenRC ...)")
        add("Secret storage", bool(_which("secret-tool")), "Secret Service (secret-tool)",
            "secret-tool (libsecret-tools) is missing - saved passwords are then protected only by an "
            "owner-only file (mode 0600), not encrypted; install libsecret-tools to seal them")
        add("LLDP/CDP listening", root, "raw AF_PACKET socket", "needs root (sudo)")
        add("DHCP listening", root, "UDP 67/68 receive", "needs root to bind ports 67/68")
        add("Wi-Fi scan", bool(_which("nmcli")), "nmcli", "NetworkManager (nmcli) is not installed")
    elif PLAT == "Windows":
        add("Interfaces & addresses", True, row["Interfaces & addresses"]["Windows"][0])
        add("Gateway, mask, DHCP, DNS", True, row["Gateway, mask, DHCP, DNS"]["Windows"][0])
        add("Neighbour (ARP) table", True, "GetIpNetTable API")
        add("Traceroute", True, "native ICMP, else tracert")
        add("Background service", bool(_which("schtasks")), "Task Scheduler", "schtasks.exe not found")
        add("Secret storage", True, "DPAPI")
        add("LLDP/CDP listening", False, "", MATRIX["LLDP/CDP listening"]["Windows"][1])
        add("DHCP listening", True, "UDP 67/68 receive (only while no other program holds those ports)")
        add("Wi-Fi scan", bool(_which("netsh")), "netsh wlan", "netsh not found")
    elif PLAT == "macOS":
        for f in ("Interfaces & addresses", "Gateway, mask, DHCP, DNS"):
            add(f, True, row[f]["macOS"][0])
        add("Neighbour (ARP) table", bool(_which("arp")), "arp -a", "arp not found")
        add("Traceroute", True, "native ICMP, else traceroute")
        add("Background service", bool(_which("launchctl")), "LaunchAgent", "launchctl not found")
        add("Secret storage", bool(_which("security")), "Keychain", "the 'security' tool is missing")
        add("LLDP/CDP listening", False, "", MATRIX["LLDP/CDP listening"]["macOS"][1])
        add("DHCP listening", root, "UDP 67/68 receive", "needs sudo")
        add("Wi-Fi scan", True, "airport, else system_profiler (names need Location Services on macOS 14+)")
    caps = osprobe.capabilities()
    add("TCP stack fingerprint (OS detection)", caps["raw_syn"] or caps["tcp_info"],
        "raw SYN" if caps["raw_syn"] else "TCP_INFO (options only)" if caps["tcp_info"] else "",
        caps["raw_syn_why"] or caps["tcp_info_why"])
    add("TCP port scan + service detection", True, "TCP connect + svcprobe")
    add("SNMP v2c / v3 (switches)", True, "built-in (stdlib)")
    return out


def report_lines() -> List[str]:
    caps = capabilities()
    ok = sum(1 for c in caps if c["ok"])
    lines = [f"WHAT WORKS ON THIS COMPUTER ({PLAT}, Python {sys.version.split()[0]}): {ok} of {len(caps)} features", ""]
    for c in caps:
        lines.append(f"  {'OK ' if c['ok'] else 'NO '} {c['feature']:<38} "
                     + (c["how"] if c["ok"] else f"not available - {c['why']}"))
    lines += ["", "Unavailable features say so where they are used; nothing fails silently.",
              "Full table for all three systems: docs/COMPATIBILITY.md (also in the PDFs)."]
    return lines


def matrix_markdown(version: str = "") -> str:
    """docs/COMPATIBILITY.md - generated from MATRIX and TESTED, so the document cannot drift from the code."""
    mark = {"lab": "tested (Linux lab)", "recorded": "parser tested on recorded output", "native": "tested natively",
            "not tested": "not tested on this OS", "n/a": "-"}
    out = [f"# NetScout {version} - compatibility matrix".replace("  ", " "), "",
           "How each feature works on Windows, Linux and macOS, what it needs, and where it was actually tested. "
           "'Recorded output' means the parser was fed with captured command output from that OS - it proves the "
           "parsing, not every OS version's behaviour. Nothing is called tested on an OS it was not run on; native "
           "Windows and macOS runs are what the CI workflow (.github/workflows/netscout-ci.yml) is for.", "",
           "| Feature | Windows | Linux | macOS |", "|---|---|---|---|"]
    for f, per in MATRIX.items():
        cells = []
        for os_name in ("Windows", "Linux", "macOS"):
            how, needs = per[os_name]
            txt = (how if how else "not available") + (f" (needs: {needs})" if needs and needs != "-" else "")
            cells.append(f"{txt}<br>*{mark[TESTED[f][os_name]]}*")
        out.append(f"| {f} | " + " | ".join(cells) + " |")
    out += ["", "Run `netscout.py platform` (or View > What works on this computer) to see the same list for the "
            "computer you are on, with the reason for anything unavailable.", ""]
    return "\n".join(out)


class Adapter:
    """The operations that differ per OS, behind one interface (the engine holds the per-OS code)."""

    def __init__(self, ns: Any = None) -> None:
        if ns is None:
            import netscout as ns
        self.ns = ns
        self.os = PLAT

    def interfaces(self) -> List[Dict[str, Any]]:
        return self.ns.list_interfaces()

    def network(self) -> Dict[str, Any]:
        return self.ns.net_info()

    def neighbours(self) -> Dict[str, str]:
        return self.ns.arp_table()

    def ping(self, ip: str, wait_ms: int = 700) -> Tuple[bool, Optional[int], Optional[float]]:
        return self.ns.ping_rtt(ip, wait_ms)

    def traceroute(self, host: str, cancel: Any = None) -> Tuple[List[Dict[str, Any]], str, str]:
        hops, target, err = self.ns.traceroute_native(host, cancel=cancel)
        return hops, target, err

    def tcp_stack(self, ip: str, port: int, ttl: Optional[int] = None) -> Dict[str, Any]:
        from netscout_intel import osprobe
        return osprobe.observe(ip, port, ttl=ttl)

    def service_plan(self) -> Dict[str, Any]:
        from netscout_intel import service
        return service.install_plan()

    def secrets_secure(self) -> Tuple[bool, str]:
        return self.ns.credentials_secure()
