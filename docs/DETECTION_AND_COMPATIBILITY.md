# NetScout 5.0 — Detection, accuracy and compatibility

This document explains how NetScout 5.0 decides what a device runs, how far you can trust each answer, and
what works on Windows, macOS and Linux. Every figure comes from a measurement made for this release. The
lab, the scripts and the raw results ship in the dev kit (`tests/svclab.py`, `tests/eval_detection.py`,
`docs/eval/`).

## Identifying a service

NetScout asks each open port what it is, with probes that only read: they never log in, never send a password
and never change anything.

| Probe | Protocol | What it sends |
|---|---|---|
| `null` | TCP | connect and wait for the service to speak first |
| `http` | TCP | HTTP GET / (read-only) |
| `tls` | TCP | TLS handshake, read the certificate, then GET / or the greeting |
| `smb` | TCP | SMB2 NEGOTIATE, then the NTLM challenge (no credentials) |
| `nbss` | TCP | NetBIOS session request to *SMBSERVER |
| `rdp` | TCP | RDP X.224 connection request, then TLS for the certificate |
| `redis` | TCP | Redis PING, and INFO server when no password is set |
| `pgsql` | TCP | PostgreSQL SSLRequest |
| `dns-tcp` | TCP | DNS query version.bind CH TXT over TCP |
| `dns` | UDP | DNS query version.bind CH TXT |
| `snmp` | UDP | SNMPv3 engine discovery (RFC 3414) - no credentials |

**Intensity.**

- *Light* asks only what the port normally needs.
- *Standard* adds the general questions: greeting, HTTP, TLS.
- *Deep* adds RDP, SMB, Redis, PostgreSQL and DNS. These run side by side, so a silent port costs one
  timeout instead of five.

PORT SCAN uses *deep* for a single host and *standard* for more. `identify HOST` always uses *deep*.

**Answers.** Each port gets one of six statuses:

| Status | Meaning |
|---|---|
| confirmed | The protocol itself proved what it is (for example a valid SSH greeting, or an SMB2 negotiate reply). |
| probable | The answer matches a fingerprint, but the protocol check wasn't conclusive. |
| assumed | The port gave nothing to go on. Only its registered name is shown, at 20%. |
| unknown | The port answered, but nothing matches. NetScout doesn't invent a name. |
| unreachable | The connection itself failed (closed or filtered). |
| no-response | A UDP port that didn't answer. |

**Fingerprints.** The database holds 91 fingerprints for 14 services
(dns, ftp, http, imap, ipp, mysql, pop3, postgresql, redis, smtp, snmp, ssh, telnet, vnc).

- Each one lists its evidence and its known false positives.
- A version is reported only when the answer contains it.
- A distribution release is named only from that distribution's own package suffix. If one version ships in
  two releases, both are named (nginx 1.18.0 → "Ubuntu 20.04 LTS or 22.04 LTS").
- You can add your own fingerprints in `~/.netscout_fingerprints.json`. Errors in that file are reported.

**Unexpected services.** A service is flagged when it answers on a well-known port meant for something else
(SSH on 443, HTTP on 22). Only a curated port list counts, because the system's services file registers
obscure names for common alternative ports.

## Deciding the operating system

**Evidence classes.**

- **TTL** of the answers.
- **TCP/IP stack:** option order, window, don't-fragment flag, IP ID pattern. On Linux with administrator
  rights NetScout sends one SYN and reads the SYN/ACK. Elsewhere it reads what the OS reports for a normal
  connection.
- **Service banners:** OpenSSH, Apache, nginx, mail servers and package suffixes.
- **SMB/NTLM version:** the exact Windows build, for example *Windows 11 23H2 (build 22631)*.
- **Device APIs:** Roku, Cast, webOS, Tizen and others.
- **SNMP engine enterprise number.**

**Combining them.**

- Within a class, the strongest clue counts.
- Across classes, independent clues add up.
- Clues that point elsewhere lower the score.

The verdict is:

- **identified** at 70% or more;
- **probable** from 35%;
- **conflicting** when two families both pass 35% and are within 25 points of each other;
- **unknown** otherwise.

A name the device states about itself is shown as stated, and NetScout never makes up a version.

**Stack signatures.**

- Linux's was measured on a real kernel during this release.
- Windows, macOS, BSD and network-OS signatures come from published defaults. They are marked *unverified*
  in the evidence and count for less.

## Topology links

| Source | Layer | Status |
|---|---|---|
| LLDP / CDP neighbours on your switches | L2 | Confirmed |
| Switch MAC tables (a MAC on an edge port) | L2 | Inferred, or Unknown when the MAC appears on two edge ports |
| Default gateway | L3 | Inferred |
| Traceroute paths | L3 | Inferred |
| Recorded traffic between two devices | L4 | Inferred: a communication relationship, never a cable |

**How links are combined.**

- Links from several sources merge into one.
- Confidence grows with independent sources.
- An Unknown link never goes above 30%.

**Port roles.**

- uplink: an infrastructure neighbour, or more than 16 MACs;
- trunk: tagged VLANs;
- access: 1–2 MACs;
- shared: 3–16 MACs;
- LAG;
- idle.

Each map is saved as a snapshot, so you can compare two of them.

## Measured accuracy

**Setup.** Generated 2026-12-21T08:46:22 on Linux-6.18.44-fc-v3140-x86_64-with-glibc2.39, Python 3.13.18, 2 CPUs. The lab:
32 services on loopback addresses - 6 real server programs (Python http.server, Redis, Werkzeug, uvicorn, Node.js, OpenSSL s_server) and 26 protocol emulators, 2 of them UDP.

**Scoring.**

- *Wrongly named:* NetScout named a service and it was the wrong one.
- *Missed:* it didn't name the service.

| Intensity | Precision | Recall | Wrongly named | Missed | Product exact | Version exact | Invented versions | Time for the whole lab |
|---|---|---|---|---|---|---|---|---|
| light | 100.0% | 93.3% | 0 | 2 | 25/27 | 17/18 | 0 | 6.5 s |
| standard | 100.0% | 96.7% | 0 | 1 | 26/27 | 18/18 | 0 | 6.5 s |
| deep | 100.0% | 100.0% | 0 | 0 | 27/27 | 18/18 | 0 | 9.0 s |

- **Real server programs only:** at every intensity, 6 identified, 0 wrongly named and
  0 missed.
- **Per-service OS hints at deep:** family 16/16,
  distribution 9/9, release
  10/10.
- **Light and standard** miss SMB on an unusual port. That needs the deep SMB probe.
- **Memory and CPU:** peak memory of the measuring process (Python plus NetScout) was
  37 MB. CPU time for the whole lab was at most
  0.08 s: identification mostly waits for the network.

**Host OS verdicts.** Every lab address shares one Linux kernel, so a host is expected to read *Linux*. If the
lab also gives it Windows or other clues on purpose, the only honest answer is *conflicting*.

| Lab host | Open ports | NetScout's verdict | Status | Right answer? |
|---|---|---|---|---|
| 127.0.0.2 | 2 | Linux - Ubuntu 24.04 LTS | identified (96%) | yes - Linux expected, version one of ['24.04 LTS'] |
| 127.0.0.3 | 6 | Linux | identified (96%) | yes - Linux expected |
| 127.0.0.4 | 17 | Unknown (conflicting: Linux 40% / Windows 39%) | conflicting (40%) | yes - mixed evidence (Linux, Network OS, Windows, macOS) -> must not name one family |
| 127.0.0.5 | 6 | Unknown (conflicting: Linux 45% / Windows 37%) | conflicting (45%) | yes - mixed evidence (Linux, Windows) -> must not name one family |

**Scale.** 512 closed ports with 128 workers took 0.21 s and
38 MB. All were reported *unreachable*; none was given a service name.

**Limits.**

- **Loopback only:** no real latency, loss or firewalls.
- **Optimistic emulator scores:** the emulators were written by this project, like the fingerprints. That's
  why the real programs are counted separately.
- **Nmap:** Nmap comparison: blocked. Nmap is not installed on the test machine and the machine has no network access to install it, so there are no side-by-side numbers. NetScout does not claim Nmap parity.

**Bugs this evaluation found, all fixed with tests:**

- An open TLS port answered by another protocol was called *unreachable*.
- Deep probes on a silent port ran one after another: 9.0 s now, 19.0 s before.
- PORT SCAN's table crashed when one port answered on both TCP and UDP.

## Windows, macOS and Linux

The table below is generated from `netscout_intel/platforms.py`. NetScout shows the same information under
View › *What works on this computer…* and `netscout.py platform`, checked on the machine it runs on.
"Tested" says where each feature was actually run.

How each feature works on Windows, Linux and macOS, what it needs, and where it was actually tested. 'Recorded output' means the parser was fed with captured command output from that OS - it proves the parsing, not every OS version's behaviour. Nothing is called tested on an OS it was not run on; native Windows and macOS runs are what the CI workflow (.github/workflows/netscout-ci.yml) is for.

| Feature | Windows | Linux | macOS |
|---|---|---|---|
| Interfaces & addresses | ipconfig /all (English, German)<br>*parser tested on recorded output* | ip -o link / ip -o addr (needs: iproute2)<br>*tested (Linux lab)* | ifconfig -a<br>*parser tested on recorded output* |
| Gateway, mask, DHCP, DNS | route print + ipconfig /all<br>*parser tested on recorded output* | ip route + ip addr + nmcli / leases / resolv.conf (needs: iproute2)<br>*tested (Linux lab)* | route get + ifconfig + ipconfig getpacket + scutil --dns<br>*parser tested on recorded output* |
| Neighbour (ARP) table | GetIpNetTable API<br>*parser tested on recorded output* | /proc/net/arp<br>*tested (Linux lab)* | arp -a<br>*parser tested on recorded output* |
| Ping (ICMP) | IcmpSendEcho API / ping.exe<br>*not tested on this OS* | ping (setuid or ping group)<br>*tested (Linux lab)* | ping<br>*not tested on this OS* |
| Traceroute | native ICMP, else tracert<br>*not tested on this OS* | native ICMP (root), else traceroute (needs: root or traceroute)<br>*tested (Linux lab)* | native ICMP, else traceroute<br>*not tested on this OS* |
| TCP port scan + service detection | TCP connect + svcprobe<br>*not tested on this OS* | TCP connect + svcprobe<br>*tested (Linux lab)* | TCP connect + svcprobe<br>*not tested on this OS* |
| TCP stack fingerprint (OS detection) | not available (needs: Windows forbids raw TCP - TTL + services only)<br>*-* | raw SYN (root) or TCP_INFO (needs: root for raw SYN)<br>*tested (Linux lab)* | TCP_CONNECTION_INFO<br>*not tested on this OS* |
| SNMP v2c / v3 (switches) | built-in (stdlib)<br>*not tested on this OS* | built-in (stdlib)<br>*tested (Linux lab)* | built-in (stdlib)<br>*not tested on this OS* |
| LLDP/CDP listening | not available (needs: needs a capture driver (Npcap) - not bundled)<br>*-* | raw AF_PACKET socket (needs: root)<br>*tested (Linux lab)* | not available (needs: needs BPF access)<br>*-* |
| DHCP listening | UDP 67/68 receive (needs: ports 67/68 free)<br>*not tested on this OS* | UDP 67/68 receive (needs: root)<br>*tested (Linux lab)* | UDP 67/68 receive (needs: root)<br>*not tested on this OS* |
| Background service | Task Scheduler (at logon)<br>*not tested on this OS* | systemd --user unit (needs: systemd)<br>*tested (Linux lab)* | LaunchAgent<br>*not tested on this OS* |
| Secret storage | DPAPI<br>*not tested on this OS* | Secret Service (secret-tool) (needs: libsecret-tools)<br>*tested (Linux lab)* | Keychain (security)<br>*not tested on this OS* |
| Remote power (Company edition) | shutdown /m, WinRM (needs: admin on target)<br>*not tested on this OS* | SSH key + sudo (needs: ssh)<br>*tested (Linux lab)* | SSH key + sudo (needs: ssh)<br>*not tested on this OS* |
| Wi-Fi scan | netsh wlan (needs: Location on (Windows 11))<br>*not tested on this OS* | nmcli (needs: NetworkManager)<br>*tested (Linux lab)* | airport (up to 14.3), else system_profiler SPAirPortDataType (needs: Location Services for names and BSSIDs)<br>*not tested on this OS* |

Run `netscout.py platform` (or View > What works on this computer) to see the same list for the computer you are on, with the reason for anything unavailable.

**Where 5.0 was run:** Linux, full suite **470 passed, 1 skipped**. Windows and macOS were not run for this release.
`.github/workflows/netscout-ci.yml` runs the tests on all three systems once the code is on GitHub. No IPv6
network was available, so IPv6 handling is tested with simulated addresses.

## Safety of the probes

- Probes only read. They send no credentials, try no exploits and guess no passwords.
- SNMP uses only the community you type, or "public" if you switch that on.
- Concurrency is capped: 128 ports at once, and 48 deep probes across all ports.
- Every probe has connect and read timeouts, and Stop works within a fraction of a second.
- Use NetScout only on networks you own or are allowed to assess.
