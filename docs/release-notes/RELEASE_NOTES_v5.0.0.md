# NetScout 5.0.0 — Detection overhaul

**Released:** 21 December 2026 · **Platforms:** Windows, macOS, Linux · **Editions:** Company and GitHub

5.0 is about knowing exactly what answers on your network, and saying how sure NetScout is. Every open port is
now identified with safe, read-only probes. The operating system is decided from all the evidence at once,
and NetScout says "unknown" or "conflicting" when the evidence doesn't settle it. The topology map draws the
links NetScout can actually see. Every number in these notes was measured, and the limits are listed at the end.

![PORT SCAN identifying the test lab: product, version and how sure NetScout is, for every open port](../../screenshots/portscan-5.0.png)

## Highlights

- **Every open port is identified.** PORT SCAN and DEVICE SCAN ask each open port what it is, with read-only
  probes: wait for a greeting, HTTP GET, a TLS handshake (certificate included), SMB2 with the NTLM challenge,
  RDP, Redis, PostgreSQL, DNS over TCP and UDP, and SNMPv3 engine discovery. No probe ever sends a password.
    - New columns: **PRODUCT / VERSION** and **IDENTIFIED** (*confirmed*, *probable*, *assumed*, *unknown*).
    - 91 fingerprints for 14 services. A version is shown only when the answer
      contains it. A service nothing matches stays **unknown**: no guessed name.
    - A service on an unexpected port (SSH on 443, HTTP on 22) is flagged.
    - TLS certificates are read: subject, issuer, names, expiry, key and signature, with warnings for expired,
      self-signed or weak ones.
    - Your own fingerprints can go in `~/.netscout_fingerprints.json`. Mistakes in that file are reported, not
      ignored.
- **One OS verdict, with its evidence.** NetScout combines the TTL, the TCP/IP stack's answer, banners (for
  example Ubuntu's package suffixes), the SMB/NTLM version (exact Windows build), device APIs and the SNMP
  engine.
    - The verdict is *identified*, *probable*, *conflicting* or *unknown*, and every clue is listed for and
      against.
    - It never invents a version. nginx 1.18.0 ships with Ubuntu 20.04 *and* 22.04, so NetScout says exactly
      that.
    - The new CLI command `identify HOST` shows the whole reasoning.
- **Topology shows real links.**
    - LLDP/CDP neighbours are *Confirmed* links.
    - Switch MAC tables, the gateway, traceroute paths and recorded traffic are *Inferred*.
    - A MAC seen on two edge ports is *Unknown*, with a note.
    - Traffic between two devices is drawn as communication, never as a cable.
    - Switch ports get a role (uplink, trunk, access, shared, LAG, idle).
    - The map keeps snapshots, so you can see what changed.
- **SNMP no longer guesses passwords.** Earlier versions tried the community strings "public" and "private" on
  every device. 5.0 uses only the community you type, or "public" if you switch that on in NETWORK
  SECURITY › SNMP 'PUBLIC'.
- **What works on this computer.** View › *What works on this computer…* (or `netscout.py platform`) lists
  each feature for Windows, macOS and Linux, what it needs, and whether it was tested.

## Measured, not promised

Tested against a lab of 32 services on loopback addresses - 6 real server programs (Python http.server, Redis, Werkzeug, uvicorn, Node.js, OpenSSL s_server) and 26 protocol emulators, 2 of them UDP. All runs were repeated 3 times and gave the same answer each time.

| Intensity | Precision | Recall | Wrongly named | Missed | Product exact | Version exact | Invented versions | Time for the whole lab |
|---|---|---|---|---|---|---|---|---|
| light | 100.0% | 93.3% | 0 | 2 | 25/27 | 17/18 | 0 | 6.5 s |
| standard | 100.0% | 96.7% | 0 | 1 | 26/27 | 18/18 | 0 | 6.5 s |
| deep | 100.0% | 100.0% | 0 | 0 | 27/27 | 18/18 | 0 | 9.0 s |

- **Real server programs:** 6 of 6 identified, none wrongly, at every
  intensity.
- **Closed ports:** 512 of them, checked in 0.21 s. All 512 were
  reported *unreachable*, and none was given a service name.
- **OS verdicts:** 4 of 4 lab hosts got the right
  answer. That includes "conflicting" where a host deliberately mixes Windows and Linux clues.

**Nmap comparison: blocked.** Nmap is not installed on the test machine and the machine has no network access to install it, so there are no side-by-side numbers. NetScout does not claim Nmap parity. The full tables are in the **Detection and Compatibility** PDF.

## Fixed

Bugs found while building and measuring 5.0, each with a test:

- **PORT SCAN crashed when one port answered on both TCP and UDP** (DNS on 53). The table stopped half-filled
  and the tool never finished. Found by running the real app against the test lab.
- **A TLS port answered by another protocol was called "unreachable"** (SSH on 443, quick scans). Only a
  failed connection does that now, and the quick scan listens for the greeting instead.
- **Deep identification waited for each probe in turn** on a silent port. Identifying the whole lab took
  9.0 s instead of 19.0 s, with the same results.
- **IPv6 internal addresses were refused by PORT SCAN**, and mixed IPv4/IPv6 results could crash the sort.
  Tested with simulated addresses: the test machine has no IPv6.
- **German Windows:** the "Verbindungslokale IPv6-Adresse" line wasn't read. **Ping times** on French,
  Italian, Spanish and Portuguese Windows weren't read.
- **Failures that used to disappear are now visible:**
    - a failed anomaly check is listed in ANOMALIES;
    - a report says *unavailable* instead of "0 incidents" when the data couldn't be read;
    - a playbook records a note or evidence it couldn't save.
- **Device-stated OS names** such as "Roku OS 12.5.0" or "Windows 11 23H2 (build 22631)" are kept, no longer
  replaced by a family name.
- **SMB:** NetScout had two SMB/NTLM implementations. They're now one, shared by the port scan and the device
  check.
- **Outdated parts:**
    - Python 3.12's deprecated `utcnow()` is replaced.
    - The optional Bluetooth library is capped below its next major version (`bleak<4`).
    - Builds use PyInstaller 6.x (`>=6,<7`).

## Upgrading

- **Your data is upgraded automatically.** The 4.0 store moves to schema v9, which adds topology snapshots
  and recorded paths. A backup is taken first (`~/.netscout_intel.db.pre-v9.bak`). Settings files don't
  change.
- **If your switches answered only because NetScout tried "public" by itself**, type the community in SWITCH
  X-RAY, or allow "public" once in NETWORK SECURITY › SNMP 'PUBLIC'.

## Limits (the honest list)

- **TCP/IP stack signatures:** only Linux's was checked on a real system. Windows, macOS, BSD and network-OS
  signatures come from published defaults, are marked *unverified*, and count for less.
- **Raw-SYN stack checks** need Linux and administrator rights. Elsewhere NetScout uses what the OS reports
  for a normal connection.
- **Where it was tested:** all measurements ran on Linux over loopback, not over a real network. Windows and
  macOS weren't run for this release. A test workflow for all three is included, but it runs on GitHub only
  after the code is pushed.
- **No IPv6 test network** was available, so the IPv6 paths are tested with simulated addresses.
- **Saved passwords without an OS keyring:** where the OS has no secret store, they're kept in an owner-only
  file (mode 0600) and are **not encrypted**.

## Tests

Full suite on Linux: **470 passed, 1 skipped** (238.61s (0:03:58)).
New in 5.0: service detection against the lab, OS verdicts, topology links, the platform matrix, the map's
links, the port table, and the evaluation script (`tests/eval_detection.py`), which writes all the numbers
above.
