"""NetScout service fingerprint database (5.0).

Independently written for NetScout from protocol documentation and the identification strings the products
themselves send - NOT derived from Nmap's nmap-service-probes (whose licence does not allow reuse here).

Each entry:
  id               unique, stable name ("ssh-openssh-ubuntu")
  service          protocol / service it identifies ("ssh", "http", "smb" ...)
  vendor, product  who makes it and what it is
  probes           which probe answers it is matched against (see svcprobe.PROBES)
  match            list of [field, regex] - ALL must match; named groups become template variables
  version, extra   templates filled from those variables ("{version}")
  confidence       how sure a match makes us (0..1) of service + product
  evidence         what has to be seen for this entry to match
  false_positives  when the match could be wrong
  os               optional OS hint {family, distribution, version, netdev, confidence, release_map, field}

A user can add or override entries without changing the program: put a JSON list of entries in
~/.netscout_fingerprints.json (same keys). Bad entries are reported and skipped, never half-loaded.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

DB_VERSION = "5.0.0-1"
USER_DB = os.path.join(os.path.expanduser("~"), ".netscout_fingerprints.json")

SSH_FP = "Any server can send any identification line; product and version are what the server reports."
HTTP_FP = "The Server header is set by the operator and can be changed, removed or spoofed (proxies, CDNs)."
TITLE_FP = "A page title or body text can be copied by any web server; treat it as a hint."
BANNER_FP = "Greeting text is configurable on most servers; a reverse proxy can stand in front."

FINGERPRINTS: List[Dict[str, Any]] = [
    # ------------------------------------------------------------------------------------------- SSH
    {"id": "ssh-openssh-windows", "service": "ssh", "vendor": "Microsoft", "product": "OpenSSH for Windows",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-OpenSSH_for_Windows_(?P<version>[\w.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SSH identification line 'OpenSSH_for_Windows_*'",
     "false_positives": SSH_FP, "os": {"family": "Windows", "confidence": 0.85}},
    {"id": "ssh-openssh-ubuntu", "service": "ssh", "vendor": "OpenBSD project", "product": "OpenSSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-OpenSSH_(?P<version>[\w.]+) Ubuntu-(?P<pkg>\S+)"]],
     "version": "{version}", "extra": "Ubuntu package {pkg}", "confidence": 0.95,
     "evidence": "SSH identification line with an Ubuntu package suffix", "false_positives": SSH_FP,
     "os": {"family": "Linux", "distribution": "Ubuntu", "confidence": 0.8, "release_map": "ubuntu-openssh",
            "field": "version"}},
    {"id": "ssh-openssh-debian", "service": "ssh", "vendor": "OpenBSD project", "product": "OpenSSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-OpenSSH_(?P<version>[\w.]+) Debian-(?P<pkg>\S+)"]],
     "version": "{version}", "extra": "Debian package {pkg}", "confidence": 0.95,
     "evidence": "SSH identification line with a Debian package suffix", "false_positives": SSH_FP,
     "os": {"family": "Linux", "distribution": "Debian", "confidence": 0.8, "release_map": "debian-suffix",
            "field": "pkg"}},
    {"id": "ssh-openssh-raspbian", "service": "ssh", "vendor": "OpenBSD project", "product": "OpenSSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-OpenSSH_(?P<version>[\w.]+) Raspbian-(?P<pkg>\S+)"]],
     "version": "{version}", "extra": "Raspbian package {pkg}", "confidence": 0.95,
     "evidence": "SSH identification line with a Raspbian package suffix", "false_positives": SSH_FP,
     "os": {"family": "Linux", "distribution": "Raspberry Pi OS", "confidence": 0.8, "release_map": "debian-suffix",
            "field": "pkg"}},
    {"id": "ssh-openssh-freebsd", "service": "ssh", "vendor": "OpenBSD project", "product": "OpenSSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-OpenSSH_(?P<version>[\w.]+) FreeBSD-(?P<pkg>\d+)"]],
     "version": "{version}", "extra": "FreeBSD base {pkg}", "confidence": 0.95,
     "evidence": "SSH identification line with a FreeBSD base-system suffix", "false_positives": SSH_FP,
     "os": {"family": "BSD", "distribution": "FreeBSD", "confidence": 0.8}},
    {"id": "ssh-openssh", "service": "ssh", "vendor": "OpenBSD project", "product": "OpenSSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-OpenSSH_(?P<version>[\w.]+)(?: (?P<rest>.+))?"]],
     "version": "{version}", "extra": "{rest}", "confidence": 0.9,
     "evidence": "SSH identification line naming OpenSSH (no distribution suffix - macOS, RHEL, Arch, "
                 "Alpine and others all look like this)", "false_positives": SSH_FP},
    {"id": "ssh-dropbear", "service": "ssh", "vendor": "Matt Johnston", "product": "Dropbear SSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-dropbear(?:_(?P<version>[\w.]+))?"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SSH identification line naming dropbear",
     "false_positives": SSH_FP + " Dropbear is common on routers, NAS boxes and other embedded Linux.",
     "os": {"family": "Linux", "distribution": "embedded Linux", "confidence": 0.5}},
    {"id": "ssh-mikrotik", "service": "ssh", "vendor": "MikroTik", "product": "RouterOS SSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-ROSSSH"]], "confidence": 0.95,
     "evidence": "SSH identification line 'ROSSSH'", "false_positives": SSH_FP,
     "os": {"family": "Network OS", "netdev": "MikroTik RouterOS", "confidence": 0.9}},
    {"id": "ssh-cisco", "service": "ssh", "vendor": "Cisco", "product": "Cisco SSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-Cisco-(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SSH identification line 'Cisco-*'",
     "false_positives": SSH_FP, "os": {"family": "Network OS", "netdev": "Cisco IOS / IOS XE", "confidence": 0.85}},
    {"id": "ssh-huawei", "service": "ssh", "vendor": "Huawei", "product": "Huawei SSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-HUAWEI-(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SSH identification line 'HUAWEI-*'",
     "false_positives": SSH_FP, "os": {"family": "Network OS", "netdev": "Huawei VRP", "confidence": 0.8}},
    {"id": "ssh-comware", "service": "ssh", "vendor": "HPE / H3C", "product": "Comware SSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-Comware-(?P<version>[\w.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SSH identification line 'Comware-*'",
     "false_positives": SSH_FP, "os": {"family": "Network OS", "netdev": "HPE / H3C Comware", "confidence": 0.85}},
    {"id": "ssh-bitvise", "service": "ssh", "vendor": "Bitvise", "product": "Bitvise SSH Server",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-.*Bitvise SSH Server \(WinSSHD\)(?: (?P<version>[\w.]+))?"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SSH identification line naming Bitvise WinSSHD",
     "false_positives": SSH_FP, "os": {"family": "Windows", "confidence": 0.85}},
    {"id": "ssh-sun", "service": "ssh", "vendor": "Oracle / Sun", "product": "Sun SSH",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-Sun_SSH_(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SSH identification line 'Sun_SSH_*'",
     "false_positives": SSH_FP, "os": {"family": "Unix", "distribution": "Solaris", "confidence": 0.8}},
    {"id": "ssh-libssh", "service": "ssh", "vendor": "libssh project", "product": "libssh",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-libssh[_-](?P<version>[\w.]+)"]],
     "version": "{version}", "confidence": 0.9, "evidence": "SSH identification line 'libssh_*'",
     "false_positives": SSH_FP},
    {"id": "ssh-paramiko", "service": "ssh", "vendor": "Paramiko project", "product": "Paramiko (Python)",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-paramiko_(?P<version>[\w.]+)"]],
     "version": "{version}", "confidence": 0.9, "evidence": "SSH identification line 'paramiko_*'",
     "false_positives": SSH_FP},
    {"id": "ssh-go", "service": "ssh", "vendor": "Go project", "product": "Go x/crypto/ssh",
     "probes": ["null"], "match": [["banner", r"^SSH-[\d.]+-Go$"]], "confidence": 0.85,
     "evidence": "SSH identification line 'Go'", "false_positives": SSH_FP},

    # ------------------------------------------------------------------------------------------- FTP
    {"id": "ftp-vsftpd", "service": "ftp", "vendor": "Chris Evans", "product": "vsftpd",
     "probes": ["null"], "match": [["banner", r"^220[ -]\(vsFTPd (?P<version>[\d.]+\w*)\)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "FTP greeting '220 (vsFTPd x)'",
     "false_positives": BANNER_FP, "os": {"family": "Linux", "confidence": 0.5}},
    {"id": "ftp-proftpd", "service": "ftp", "vendor": "ProFTPD project", "product": "ProFTPD",
     "probes": ["null"],
     "match": [["banner", r"^220[ -]ProFTPD(?: (?P<version>\d[\w.]*))? Server(?: \((?P<name>[^)]*)\))?"]],
     "version": "{version}", "extra": "{name}", "confidence": 0.95, "evidence": "FTP greeting naming ProFTPD",
     "false_positives": BANNER_FP, "os": {"family": "Unix-like", "confidence": 0.5}},
    {"id": "ftp-pureftpd", "service": "ftp", "vendor": "Pure-FTPd project", "product": "Pure-FTPd",
     "probes": ["null"], "match": [["banner", r"^220[ -].*Pure-FTPd"]], "confidence": 0.9,
     "evidence": "FTP greeting naming Pure-FTPd", "false_positives": BANNER_FP,
     "os": {"family": "Unix-like", "confidence": 0.4}},
    {"id": "ftp-filezilla", "service": "ftp", "vendor": "FileZilla project", "product": "FileZilla Server",
     "probes": ["null"], "match": [["banner", r"^220[ -]FileZilla Server(?: version)? ?(?P<version>\d[\w.]*(?: beta)?)?"]],
     "version": "{version}", "confidence": 0.95, "evidence": "FTP greeting naming FileZilla Server",
     "false_positives": BANNER_FP, "os": {"family": "Windows", "confidence": 0.6}},
    {"id": "ftp-microsoft", "service": "ftp", "vendor": "Microsoft", "product": "Microsoft FTP Service (IIS)",
     "probes": ["null"], "match": [["banner", r"^220[ -].*Microsoft FTP Service"]], "confidence": 0.95,
     "evidence": "FTP greeting 'Microsoft FTP Service'", "false_positives": BANNER_FP,
     "os": {"family": "Windows", "confidence": 0.9}},
    {"id": "ftp-servu", "service": "ftp", "vendor": "SolarWinds", "product": "Serv-U",
     "probes": ["null"], "match": [["banner", r"Serv-U FTP Server v(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "FTP greeting naming Serv-U",
     "false_positives": BANNER_FP, "os": {"family": "Windows", "confidence": 0.6}},

    # ------------------------------------------------------------------------------------------ SMTP
    {"id": "smtp-postfix", "service": "smtp", "vendor": "Postfix project", "product": "Postfix",
     "probes": ["null"], "match": [["banner", r"^220[ -]\S+ E?SMTP Postfix(?: \((?P<os>[^)]+)\))?"]],
     "extra": "{os}", "confidence": 0.95, "evidence": "SMTP greeting 'ESMTP Postfix'",
     "false_positives": BANNER_FP, "os": {"family": "Unix-like", "confidence": 0.5, "from": "os"}},
    {"id": "smtp-exim", "service": "smtp", "vendor": "Exim project", "product": "Exim",
     "probes": ["null"], "match": [["banner", r"^220[ -]\S+ E?SMTP Exim (?P<version>[\d.]+(?:_\d+)?)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SMTP greeting 'ESMTP Exim x'",
     "false_positives": BANNER_FP, "os": {"family": "Unix-like", "confidence": 0.5}},
    {"id": "smtp-exchange", "service": "smtp", "vendor": "Microsoft", "product": "Microsoft Exchange / IIS SMTP",
     "probes": ["null"], "match": [["banner", r"^220[ -].*Microsoft ESMTP MAIL Service"]], "confidence": 0.95,
     "evidence": "SMTP greeting 'Microsoft ESMTP MAIL Service'", "false_positives": BANNER_FP,
     "os": {"family": "Windows", "confidence": 0.9}},
    {"id": "smtp-sendmail", "service": "smtp", "vendor": "Proofpoint", "product": "Sendmail",
     "probes": ["null"], "match": [["banner", r"^220[ -].*E?SMTP Sendmail (?P<version>[\d.]+\w*)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "SMTP greeting 'ESMTP Sendmail x'",
     "false_positives": BANNER_FP, "os": {"family": "Unix-like", "confidence": 0.5}},
    {"id": "smtp-opensmtpd", "service": "smtp", "vendor": "OpenBSD project", "product": "OpenSMTPD",
     "probes": ["null"], "match": [["banner", r"^220[ -].*E?SMTP OpenSMTPD"]], "confidence": 0.95,
     "evidence": "SMTP greeting 'ESMTP OpenSMTPD'", "false_positives": BANNER_FP,
     "os": {"family": "Unix-like", "confidence": 0.4}},
    {"id": "smtp-hmailserver", "service": "smtp", "vendor": "hMailServer project", "product": "hMailServer",
     "probes": ["null"], "match": [["banner", r"^220[ -].*hMailServer"]], "confidence": 0.9,
     "evidence": "SMTP greeting naming hMailServer", "false_positives": BANNER_FP,
     "os": {"family": "Windows", "confidence": 0.8}},

    # -------------------------------------------------------------------------------- POP3 / IMAP
    {"id": "pop3-dovecot", "service": "pop3", "vendor": "Dovecot", "product": "Dovecot",
     "probes": ["null"], "match": [["banner", r"^\+OK .*Dovecot"]], "confidence": 0.9,
     "evidence": "POP3 greeting naming Dovecot", "false_positives": BANNER_FP},
    {"id": "imap-dovecot", "service": "imap", "vendor": "Dovecot", "product": "Dovecot",
     "probes": ["null"], "match": [["banner", r"^\* OK .*Dovecot(?: \((?P<os>[^)]+)\))?"]], "extra": "{os}",
     "confidence": 0.9, "evidence": "IMAP greeting naming Dovecot", "false_positives": BANNER_FP,
     "os": {"family": "Unix-like", "confidence": 0.4, "from": "os"}},
    {"id": "imap-exchange", "service": "imap", "vendor": "Microsoft", "product": "Microsoft Exchange IMAP4",
     "probes": ["null"], "match": [["banner", r"^\* OK .*Microsoft Exchange"]], "confidence": 0.9,
     "evidence": "IMAP greeting naming Microsoft Exchange", "false_positives": BANNER_FP,
     "os": {"family": "Windows", "confidence": 0.85}},
    {"id": "imap-courier", "service": "imap", "vendor": "Courier project", "product": "Courier-IMAP",
     "probes": ["null"], "match": [["banner", r"^\* OK .*Courier-IMAP"]], "confidence": 0.9,
     "evidence": "IMAP greeting naming Courier-IMAP", "false_positives": BANNER_FP},

    # ------------------------------------------------------------------------------------------ HTTP
    {"id": "http-apache", "service": "http", "vendor": "Apache Software Foundation", "product": "Apache httpd",
     "probes": ["http"], "match": [["http.server", r"^Apache(?:/(?P<version>\d[\d.]*))?(?: \((?P<os>[^)]+)\))?"]],
     "version": "{version}", "extra": "{os}", "confidence": 0.9, "evidence": "HTTP Server header 'Apache[/x]'",
     "false_positives": HTTP_FP,
     "os": {"family": "", "confidence": 0.5, "from": "os", "release_map": "ubuntu-apache", "field": "version"}},
    {"id": "http-nginx", "service": "http", "vendor": "F5 / nginx", "product": "nginx",
     "probes": ["http"], "match": [["http.server", r"^nginx(?:/(?P<version>\d[\d.]*))?(?: \((?P<os>[^)]+)\))?"]],
     "version": "{version}", "extra": "{os}", "confidence": 0.9, "evidence": "HTTP Server header 'nginx[/x]'",
     "false_positives": HTTP_FP,
     "os": {"family": "", "confidence": 0.5, "from": "os", "release_map": "ubuntu-nginx", "field": "version"}},
    {"id": "http-iis", "service": "http", "vendor": "Microsoft", "product": "Microsoft IIS",
     "probes": ["http"], "match": [["http.server", r"^Microsoft-IIS/(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "HTTP Server header 'Microsoft-IIS/x'",
     "false_positives": HTTP_FP,
     "os": {"family": "Windows", "confidence": 0.85, "release_map": "iis", "field": "version"}},
    {"id": "http-httpapi", "service": "http", "vendor": "Microsoft", "product": "Microsoft HTTPAPI (http.sys)",
     "probes": ["http"], "match": [["http.server", r"^Microsoft-HTTPAPI/(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.9,
     "evidence": "HTTP Server header 'Microsoft-HTTPAPI' (WinRM, WSD, SSRS and other Windows services)",
     "false_positives": HTTP_FP, "os": {"family": "Windows", "confidence": 0.8}},
    {"id": "http-lighttpd", "service": "http", "vendor": "lighttpd project", "product": "lighttpd",
     "probes": ["http"], "match": [["http.server", r"^lighttpd(?:/(?P<version>[\d.]+))?"]],
     "version": "{version}", "confidence": 0.9, "evidence": "HTTP Server header 'lighttpd'",
     "false_positives": HTTP_FP},
    {"id": "http-openresty", "service": "http", "vendor": "OpenResty", "product": "OpenResty",
     "probes": ["http"], "match": [["http.server", r"^openresty(?:/(?P<version>[\d.]+))?"]],
     "version": "{version}", "confidence": 0.9, "evidence": "HTTP Server header 'openresty'",
     "false_positives": HTTP_FP},
    {"id": "http-caddy", "service": "http", "vendor": "Caddy project", "product": "Caddy",
     "probes": ["http"], "match": [["http.server", r"^Caddy\b"]], "confidence": 0.9,
     "evidence": "HTTP Server header 'Caddy'", "false_positives": HTTP_FP},
    {"id": "http-werkzeug", "service": "http", "vendor": "Pallets", "product": "Werkzeug (Flask dev server)",
     "probes": ["http"], "match": [["http.server", r"^Werkzeug/(?P<version>[\d.]+)(?: Python/(?P<py>[\d.]+))?"]],
     "version": "{version}", "extra": "Python {py}", "confidence": 0.95,
     "evidence": "HTTP Server header 'Werkzeug/x Python/y'", "false_positives": HTTP_FP},
    {"id": "http-uvicorn", "service": "http", "vendor": "Encode", "product": "Uvicorn",
     "probes": ["http"], "match": [["http.server", r"^uvicorn$"]], "confidence": 0.9,
     "evidence": "HTTP Server header 'uvicorn'", "false_positives": HTTP_FP},
    {"id": "http-gunicorn", "service": "http", "vendor": "Gunicorn project", "product": "Gunicorn",
     "probes": ["http"], "match": [["http.server", r"^gunicorn(?:/(?P<version>[\d.]+))?"]],
     "version": "{version}", "confidence": 0.9, "evidence": "HTTP Server header 'gunicorn'",
     "false_positives": HTTP_FP},
    {"id": "http-python", "service": "http", "vendor": "Python Software Foundation", "product": "Python http.server",
     "probes": ["http"], "match": [["http.server", r"^(?:SimpleHTTP|BaseHTTP)/(?P<version>[\d.]+) Python/(?P<py>[\d.]+)"]],
     "version": "{version}", "extra": "Python {py}", "confidence": 0.95,
     "evidence": "HTTP Server header 'SimpleHTTP/x Python/y'", "false_positives": HTTP_FP},
    {"id": "http-jetty", "service": "http", "vendor": "Eclipse", "product": "Jetty",
     "probes": ["http"], "match": [["http.server", r"^Jetty\((?P<version>[^)]+)\)"]],
     "version": "{version}", "confidence": 0.9, "evidence": "HTTP Server header 'Jetty(x)'",
     "false_positives": HTTP_FP},
    {"id": "http-tomcat", "service": "http", "vendor": "Apache Software Foundation", "product": "Apache Tomcat (Coyote)",
     "probes": ["http"], "match": [["http.server", r"^Apache-Coyote/(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.85, "evidence": "HTTP Server header 'Apache-Coyote'",
     "false_positives": HTTP_FP + " The Coyote version is the connector's, not Tomcat's release."},
    {"id": "http-kestrel", "service": "http", "vendor": "Microsoft", "product": "Kestrel (ASP.NET Core)",
     "probes": ["http"], "match": [["http.server", r"^Kestrel"]], "confidence": 0.9,
     "evidence": "HTTP Server header 'Kestrel'", "false_positives": HTTP_FP},
    {"id": "http-litespeed", "service": "http", "vendor": "LiteSpeed", "product": "LiteSpeed",
     "probes": ["http"], "match": [["http.server", r"^LiteSpeed"]], "confidence": 0.9,
     "evidence": "HTTP Server header 'LiteSpeed'", "false_positives": HTTP_FP},
    {"id": "http-cups", "service": "ipp", "vendor": "OpenPrinting", "product": "CUPS",
     "probes": ["http"], "match": [["http.server", r"^CUPS/(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.9, "evidence": "HTTP Server header 'CUPS/x'",
     "false_positives": HTTP_FP, "os": {"family": "Unix-like", "confidence": 0.5}},
    {"id": "http-boa", "service": "http", "vendor": "Boa project", "product": "Boa",
     "probes": ["http"], "match": [["http.server", r"^Boa/(?P<version>[\w.]+)"]], "version": "{version}",
     "confidence": 0.9, "evidence": "HTTP Server header 'Boa/x' (embedded devices)", "false_positives": HTTP_FP,
     "os": {"family": "Linux", "distribution": "embedded Linux", "confidence": 0.4}},
    {"id": "http-goahead", "service": "http", "vendor": "Embedthis", "product": "GoAhead",
     "probes": ["http"], "match": [["http.server", r"^GoAhead"]], "confidence": 0.85,
     "evidence": "HTTP Server header 'GoAhead-*' (embedded devices)", "false_positives": HTTP_FP},
    {"id": "http-rompager", "service": "http", "vendor": "Allegro Software", "product": "RomPager",
     "probes": ["http"], "match": [["http.server", r"RomPager/(?P<version>[\w.]+)"]], "version": "{version}",
     "confidence": 0.9, "evidence": "HTTP Server header 'RomPager/x' (embedded devices)",
     "false_positives": HTTP_FP},
    {"id": "http-minihttpd", "service": "http", "vendor": "ACME Labs", "product": "{p}",
     "probes": ["http"], "match": [["http.server", r"^(?P<p>mini_httpd|thttpd)/(?P<version>[\w.]+)"]],
     "version": "{version}", "confidence": 0.9, "evidence": "HTTP Server header 'mini_httpd' / 'thttpd'",
     "false_positives": HTTP_FP},
    {"id": "http-webmin", "service": "http", "vendor": "Webmin project", "product": "Webmin (MiniServ)",
     "probes": ["http"], "match": [["http.server", r"^MiniServ/(?P<version>[\d.]+)"]], "version": "{version}",
     "confidence": 0.9, "evidence": "HTTP Server header 'MiniServ/x'", "false_positives": HTTP_FP},
    {"id": "http-jenkins", "service": "http", "vendor": "Jenkins project", "product": "Jenkins",
     "probes": ["http"], "match": [["http.headers", r"(?im)^x-jenkins: *(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "HTTP header 'X-Jenkins: x'",
     "false_positives": HTTP_FP},
    {"id": "http-plex", "service": "http", "vendor": "Plex", "product": "Plex Media Server",
     "probes": ["http"], "match": [["http.headers", r"(?im)^x-plex-protocol:"]], "confidence": 0.9,
     "evidence": "HTTP header 'X-Plex-Protocol'", "false_positives": HTTP_FP},
    # device / appliance web interfaces - title or body, so lower confidence
    {"id": "http-title-mikrotik", "service": "http", "vendor": "MikroTik", "product": "RouterOS WebFig",
     "probes": ["http"], "match": [["http.title", r"(?i)RouterOS router configuration page|mikrotik"]],
     "confidence": 0.75, "evidence": "web page title naming RouterOS / MikroTik", "false_positives": TITLE_FP,
     "os": {"family": "Network OS", "netdev": "MikroTik RouterOS", "confidence": 0.7}},
    {"id": "http-title-pfsense", "service": "http", "vendor": "Netgate", "product": "pfSense web UI",
     "probes": ["http"], "match": [["http.title", r"(?i)pfSense"]], "confidence": 0.75,
     "evidence": "web page title naming pfSense", "false_positives": TITLE_FP,
     "os": {"family": "BSD", "distribution": "pfSense (FreeBSD)", "confidence": 0.7}},
    {"id": "http-title-opnsense", "service": "http", "vendor": "Deciso", "product": "OPNsense web UI",
     "probes": ["http"], "match": [["http.title", r"(?i)OPNsense"]], "confidence": 0.75,
     "evidence": "web page title naming OPNsense", "false_positives": TITLE_FP,
     "os": {"family": "BSD", "distribution": "OPNsense (FreeBSD)", "confidence": 0.7}},
    {"id": "http-title-proxmox", "service": "http", "vendor": "Proxmox", "product": "Proxmox VE web UI",
     "probes": ["http"], "match": [["http.title", r"(?i)Proxmox Virtual Environment"]], "confidence": 0.8,
     "evidence": "web page title 'Proxmox Virtual Environment'", "false_positives": TITLE_FP,
     "os": {"family": "Linux", "distribution": "Proxmox VE (Debian)", "confidence": 0.7}},
    {"id": "http-title-esxi", "service": "http", "vendor": "VMware", "product": "VMware ESXi web UI",
     "probes": ["http"], "match": [["http.title", r"(?i)VMware ESXi"]], "confidence": 0.8,
     "evidence": "web page title naming VMware ESXi", "false_positives": TITLE_FP,
     "os": {"family": "Hypervisor", "distribution": "VMware ESXi", "confidence": 0.75}},
    {"id": "http-title-synology", "service": "http", "vendor": "Synology", "product": "Synology DSM web UI",
     "probes": ["http"], "match": [["http.title", r"(?i)Synology|DiskStation"]], "confidence": 0.75,
     "evidence": "web page title naming Synology / DiskStation", "false_positives": TITLE_FP,
     "os": {"family": "Linux", "distribution": "Synology DSM", "confidence": 0.65}},
    {"id": "http-title-qnap", "service": "http", "vendor": "QNAP", "product": "QNAP QTS web UI",
     "probes": ["http"], "match": [["http.title", r"(?i)\bQNAP\b"]], "confidence": 0.7,
     "evidence": "web page title naming QNAP", "false_positives": TITLE_FP,
     "os": {"family": "Linux", "distribution": "QNAP QTS", "confidence": 0.6}},
    {"id": "http-title-unifi", "service": "http", "vendor": "Ubiquiti", "product": "UniFi web UI",
     "probes": ["http"], "match": [["http.title", r"(?i)\bUniFi\b"]], "confidence": 0.75,
     "evidence": "web page title naming UniFi", "false_positives": TITLE_FP},
    {"id": "http-title-fritzbox", "service": "http", "vendor": "AVM", "product": "FRITZ!Box web UI",
     "probes": ["http"], "match": [["http.title", r"FRITZ!Box"]], "confidence": 0.8,
     "evidence": "web page title 'FRITZ!Box'", "false_positives": TITLE_FP,
     "os": {"family": "Network OS", "netdev": "AVM FRITZ!OS", "confidence": 0.7}},
    {"id": "http-title-ilo", "service": "http", "vendor": "HPE", "product": "HPE iLO",
     "probes": ["http"], "match": [["http.title", r"(?i)\biLO\b"]], "confidence": 0.75,
     "evidence": "web page title naming iLO", "false_positives": TITLE_FP},
    {"id": "http-title-idrac", "service": "http", "vendor": "Dell", "product": "Dell iDRAC",
     "probes": ["http"], "match": [["http.title", r"(?i)\biDRAC"]], "confidence": 0.75,
     "evidence": "web page title naming iDRAC", "false_positives": TITLE_FP},
    {"id": "http-title-grafana", "service": "http", "vendor": "Grafana Labs", "product": "Grafana",
     "probes": ["http"], "match": [["http.title", r"^Grafana\b"]], "confidence": 0.8,
     "evidence": "web page title 'Grafana'", "false_positives": TITLE_FP},
    {"id": "http-title-homeassistant", "service": "http", "vendor": "Home Assistant project",
     "product": "Home Assistant", "probes": ["http"], "match": [["http.title", r"^Home Assistant\b"]],
     "confidence": 0.8, "evidence": "web page title 'Home Assistant'", "false_positives": TITLE_FP},
    {"id": "http-title-fortinet", "service": "http", "vendor": "Fortinet", "product": "FortiGate web UI",
     "probes": ["http"], "match": [["http.page", r"(?i)\bforti(?:gate|net|os)\b"]], "confidence": 0.65,
     "evidence": "web page naming FortiGate / Fortinet", "false_positives": TITLE_FP,
     "os": {"family": "Network OS", "netdev": "Fortinet FortiOS", "confidence": 0.6}},

    # ---------------------------------------------------------------------------- TLS certificates
    {"id": "tls-cert-fortinet", "service": "", "vendor": "Fortinet", "product": "FortiGate (certificate)",
     "probes": ["tls"], "match": [["tls.subject", r"(?i)\bO=Fortinet\b|\bCN=(?:FortiGate|FGT)"]],
     "confidence": 0.7, "evidence": "certificate subject issued by Fortinet's default CA",
     "false_positives": "Default certificates are often replaced; a replaced one says nothing.",
     "os": {"family": "Network OS", "netdev": "Fortinet FortiOS", "confidence": 0.65}},
    {"id": "tls-cert-vmware", "service": "", "vendor": "VMware", "product": "VMware (certificate)",
     "probes": ["tls"], "match": [["tls.subject", r"(?i)\bO=VMware\b"]], "confidence": 0.6,
     "evidence": "certificate subject O=VMware", "false_positives": "Any certificate can carry any subject.",
     "os": {"family": "Hypervisor", "distribution": "VMware ESXi / vCenter", "confidence": 0.5}},

    # --------------------------------------------------------------------------------- databases
    {"id": "mysql-mariadb", "service": "mysql", "vendor": "MariaDB Foundation", "product": "MariaDB",
     "probes": ["null"], "match": [["mysql.version", r"^(?:5\.5\.5-)?(?P<version>\d+\.\d+\.\d+)-MariaDB(?P<rest>\S*)"]],
     "version": "{version}", "extra": "{rest}", "confidence": 0.95, "evidence": "MySQL protocol handshake naming MariaDB",
     "false_positives": "The version string is what the server reports.",
     "os": {"family": "", "confidence": 0.6, "release_map": "pkg-suffix", "field": "rest"}},
    {"id": "mysql-mysql", "service": "mysql", "vendor": "Oracle", "product": "MySQL",
     "probes": ["null"], "match": [["mysql.version", r"^(?P<version>\d+\.\d+\.\d+)(?P<rest>(?!-MariaDB)\S*)$"]],
     "version": "{version}", "extra": "{rest}", "confidence": 0.85,
     "evidence": "MySQL protocol handshake (protocol 10) - MySQL or a compatible server (Percona, TiDB)",
     "false_positives": "MySQL-compatible servers send the same handshake.",
     "os": {"family": "", "confidence": 0.6, "release_map": "pkg-suffix", "field": "rest"}},
    {"id": "redis", "service": "redis", "vendor": "Redis Ltd", "product": "Redis",
     "probes": ["redis"], "match": [["redis.reply", r"^(?:\+PONG|-NOAUTH|-DENIED|-ERR)"]],
     "version": "{redis.version}", "confidence": 0.9, "evidence": "Redis RESP reply to PING",
     "false_positives": "Forks (Valkey, KeyDB) speak the same protocol; a fork's INFO says so."},
    {"id": "redis-valkey", "service": "redis", "vendor": "Linux Foundation", "product": "Valkey",
     "probes": ["redis"], "match": [["redis.info", r"(?m)^valkey_version:(?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "INFO 'valkey_version'",
     "false_positives": "-"},
    {"id": "pgsql", "service": "postgresql", "vendor": "PostgreSQL GDG", "product": "PostgreSQL",
     "probes": ["pgsql"], "match": [["pgsql.reply", r"^(?:ssl-yes|ssl-no|error)$"]], "confidence": 0.75,
     "evidence": "single-byte answer to PostgreSQL's SSLRequest (or a protocol error message)",
     "false_positives": "Other PostgreSQL-protocol servers (CockroachDB, Yugabyte, PgBouncer) answer the same."},

    # -------------------------------------------------------------------------- remote access
    {"id": "vnc-ard", "service": "vnc", "vendor": "Apple", "product": "Apple Remote Desktop / Screen Sharing",
     "probes": ["null"], "match": [["banner", r"^RFB 003\.889"]], "version": "3.889", "confidence": 0.9,
     "evidence": "RFB protocol version 003.889 (Apple's)", "false_positives": "-",
     "os": {"family": "macOS", "confidence": 0.85}},
    {"id": "vnc-realvnc5", "service": "vnc", "vendor": "RealVNC", "product": "RealVNC",
     "probes": ["null"], "match": [["banner", r"^RFB 005\.000"]], "version": "5.0", "confidence": 0.85,
     "evidence": "RFB protocol version 005.000 (RealVNC)", "false_positives": "-"},
    {"id": "vnc", "service": "vnc", "vendor": "", "product": "VNC server",
     "probes": ["null"], "match": [["banner", r"^RFB (?P<major>\d{3})\.(?P<minor>\d{3})"]],
     "version": "RFB {major}.{minor}", "confidence": 0.9, "evidence": "RFB protocol greeting",
     "false_positives": "-"},
    {"id": "telnet-cisco", "service": "telnet", "vendor": "Cisco", "product": "Cisco IOS telnet",
     "probes": ["null"], "match": [["banner", r"User Access Verification"]], "confidence": 0.85,
     "evidence": "telnet prompt 'User Access Verification'", "false_positives": BANNER_FP,
     "os": {"family": "Network OS", "netdev": "Cisco IOS / IOS XE", "confidence": 0.75}},
    {"id": "telnet-mikrotik", "service": "telnet", "vendor": "MikroTik", "product": "RouterOS telnet",
     "probes": ["null"], "match": [["banner", r"(?i)MikroTik"]], "confidence": 0.85,
     "evidence": "telnet banner naming MikroTik", "false_positives": BANNER_FP,
     "os": {"family": "Network OS", "netdev": "MikroTik RouterOS", "confidence": 0.75}},
    {"id": "telnet-windows", "service": "telnet", "vendor": "Microsoft", "product": "Microsoft Telnet Service",
     "probes": ["null"], "match": [["banner", r"Microsoft Telnet Service"]], "confidence": 0.9,
     "evidence": "telnet banner 'Microsoft Telnet Service'", "false_positives": BANNER_FP,
     "os": {"family": "Windows", "confidence": 0.85}},
    {"id": "telnet-busybox", "service": "telnet", "vendor": "BusyBox project", "product": "BusyBox telnetd",
     "probes": ["null"], "match": [["banner", r"(?i)BusyBox"]], "confidence": 0.8,
     "evidence": "telnet banner naming BusyBox", "false_positives": BANNER_FP,
     "os": {"family": "Linux", "distribution": "embedded Linux", "confidence": 0.6}},
    {"id": "telnet-issue-ubuntu", "service": "telnet", "vendor": "", "product": "telnetd",
     "probes": ["null"], "match": [["banner", r"Ubuntu (?P<rel>\d\d\.\d\d)(?:\.\d+)?(?: LTS)?"]], "confidence": 0.8,
     "evidence": "telnet login banner (/etc/issue) naming Ubuntu", "false_positives": BANNER_FP,
     "os": {"family": "Linux", "distribution": "Ubuntu", "version": "{rel}", "confidence": 0.75}},
    {"id": "telnet-issue-debian", "service": "telnet", "vendor": "", "product": "telnetd",
     "probes": ["null"], "match": [["banner", r"Debian GNU/Linux (?P<rel>\d+)"]], "confidence": 0.8,
     "evidence": "telnet login banner (/etc/issue) naming Debian", "false_positives": BANNER_FP,
     "os": {"family": "Linux", "distribution": "Debian", "version": "{rel}", "confidence": 0.75}},

    # --------------------------------------------------------------------------------------- DNS
    {"id": "dns-bind", "service": "dns", "vendor": "ISC", "product": "BIND",
     "probes": ["dns", "dns-tcp"], "match": [["dns.version", r"^(?P<version>9\.\d+\.\d+\S*)"]],
     "version": "{version}", "confidence": 0.9, "evidence": "version.bind answer '9.x.y'",
     "false_positives": "Operators often replace the version.bind text.",
     "os": {"family": "", "confidence": 0.5, "release_map": "pkg-suffix", "field": "version"}},
    {"id": "dns-dnsmasq", "service": "dns", "vendor": "Simon Kelley", "product": "dnsmasq",
     "probes": ["dns", "dns-tcp"], "match": [["dns.version", r"^dnsmasq-(?P<version>[\w.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "version.bind answer 'dnsmasq-x'",
     "false_positives": "Operators can change the version.bind text.",
     "os": {"family": "Linux", "confidence": 0.4}},
    {"id": "dns-unbound", "service": "dns", "vendor": "NLnet Labs", "product": "Unbound",
     "probes": ["dns", "dns-tcp"], "match": [["dns.version", r"^unbound (?P<version>[\d.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "version.bind answer 'unbound x'",
     "false_positives": "Operators can change the version.bind text."},
    {"id": "dns-powerdns", "service": "dns", "vendor": "PowerDNS", "product": "PowerDNS {kind}",
     "probes": ["dns", "dns-tcp"],
     "match": [["dns.version", r"PowerDNS (?P<kind>Authoritative Server|Recursor) (?P<version>[\w.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "version.bind answer naming PowerDNS",
     "false_positives": "Operators can change the version.bind text."},
    {"id": "dns-knot", "service": "dns", "vendor": "CZ.NIC", "product": "Knot DNS",
     "probes": ["dns", "dns-tcp"], "match": [["dns.version", r"^Knot DNS (?P<version>[\w.]+)"]],
     "version": "{version}", "confidence": 0.95, "evidence": "version.bind answer 'Knot DNS x'",
     "false_positives": "Operators can change the version.bind text."},

    # -------------------------------------------------------------------------------------- SNMP
    {"id": "snmp-engine", "service": "snmp", "vendor": "{snmp.vendor}", "product": "SNMPv3 agent",
     "probes": ["snmp"], "match": [["snmp.engine_id", r"."]], "confidence": 0.9,
     "evidence": "SNMPv3 engine-discovery report (RFC 3414) - no community string or user was sent",
     "false_positives": "The enterprise number names who wrote the SNMP agent (e.g. Net-SNMP on a Linux "
                        "box), not necessarily who built the device."},
]

# Distribution releases that a package version pins down. Only facts that do not change within a release:
# Ubuntu keeps the upstream version for the life of a release (fixes are back-ported), and Debian package
# suffixes "+debNNuM" name the Debian release directly.
RELEASE_MAPS: Dict[str, List[Tuple[str, str, str]]] = {
    # (regex on the field, distribution, release)
    "ubuntu-openssh": [(r"^7\.6p1$", "Ubuntu", "18.04 LTS"), (r"^8\.2p1$", "Ubuntu", "20.04 LTS"),
                       (r"^8\.9p1$", "Ubuntu", "22.04 LTS"), (r"^9\.6p1$", "Ubuntu", "24.04 LTS")],
    "ubuntu-apache": [(r"^2\.4\.29$", "Ubuntu", "18.04 LTS"), (r"^2\.4\.41$", "Ubuntu", "20.04 LTS"),
                      (r"^2\.4\.52$", "Ubuntu", "22.04 LTS"), (r"^2\.4\.58$", "Ubuntu", "24.04 LTS")],
    "ubuntu-nginx": [(r"^1\.14\.0$", "Ubuntu", "18.04 LTS"), (r"^1\.18\.0$", "Ubuntu", "20.04 LTS or 22.04 LTS"),
                     (r"^1\.24\.0$", "Ubuntu", "24.04 LTS")],
    "debian-suffix": [(r"\+deb9u", "Debian", "9 (stretch)"), (r"\+deb10u", "Debian", "10 (buster)"),
                      (r"\+deb11u", "Debian", "11 (bullseye)"), (r"\+deb12u", "Debian", "12 (bookworm)"),
                      (r"\+deb13u", "Debian", "13 (trixie)")],
    "pkg-suffix": [(r"ubuntu0\.(18\.04)", "Ubuntu", "18.04 LTS"), (r"ubuntu0\.(20\.04)", "Ubuntu", "20.04 LTS"),
                   (r"ubuntu0\.(22\.04)", "Ubuntu", "22.04 LTS"), (r"ubuntu0\.(24\.04)", "Ubuntu", "24.04 LTS"),
                   (r"\+deb10u", "Debian", "10 (buster)"), (r"\+deb11u", "Debian", "11 (bullseye)"),
                   (r"\+deb12u", "Debian", "12 (bookworm)"), (r"\+deb13u", "Debian", "13 (trixie)"),
                   (r"-Ubuntu$", "Ubuntu", ""), (r"-Debian$", "Debian", ""), (r"\.el(\d+)", "RHEL-compatible", "")],
    # IIS ships with Windows: the IIS version names the Windows generation, not the edition
    "iis": [(r"^10\.0$", "Windows", "Windows Server 2016 or later / Windows 10 or later"),
            (r"^8\.5$", "Windows", "Windows Server 2012 R2 / Windows 8.1"),
            (r"^8\.0$", "Windows", "Windows Server 2012 / Windows 8"),
            (r"^7\.5$", "Windows", "Windows Server 2008 R2 / Windows 7"),
            (r"^7\.0$", "Windows", "Windows Server 2008 / Windows Vista"),
            (r"^6\.0$", "Windows", "Windows Server 2003")],
}

# Words in a product's "(...)" OS comment and the family they mean
OS_WORDS = [(r"\bUbuntu\b", "Linux", "Ubuntu"), (r"\bDebian\b", "Linux", "Debian"),
            (r"\b(?:CentOS|Red Hat|RHEL|Rocky|AlmaLinux)\b", "Linux", "RHEL-compatible"),
            (r"\bFedora\b", "Linux", "Fedora"), (r"\bRaspbian\b", "Linux", "Raspberry Pi OS"),
            (r"\bFreeBSD\b", "BSD", "FreeBSD"), (r"\bOpenBSD\b", "BSD", "OpenBSD"),
            (r"\bWin(?:32|64)\b|\bWindows\b", "Windows", ""), (r"\bUnix\b", "Unix-like", "")]

# IANA private enterprise numbers seen in SNMPv3 engine IDs, and what they tell about the device
SNMP_ENTERPRISES = {
    9: ("Cisco", "Cisco network OS"), 11: ("HP", ""), 171: ("D-Link", ""), 311: ("Microsoft", ""),
    318: ("APC", ""), 674: ("Dell", ""), 890: ("Zyxel", ""), 1916: ("Extreme Networks", ""),
    1991: ("Brocade / Foundry", ""), 2011: ("Huawei", "Huawei VRP"), 2021: ("UC Davis (ucd-snmp)", ""),
    2620: ("Check Point", ""), 2636: ("Juniper", "Juniper Junos"), 3375: ("F5", "F5 BIG-IP TMOS"),
    4526: ("Netgear", ""), 6574: ("Synology", ""), 6876: ("VMware", ""), 8072: ("Net-SNMP", ""),
    8741: ("SonicWall", "SonicWall SonicOS"), 11863: ("TP-Link", ""), 12356: ("Fortinet", "Fortinet FortiOS"),
    14823: ("Aruba", ""), 14988: ("MikroTik", "MikroTik RouterOS"), 24681: ("QNAP", ""),
    25053: ("Ruckus", ""), 25461: ("Palo Alto Networks", "PAN-OS"), 25506: ("H3C", "HPE / H3C Comware"),
    30065: ("Arista", "Arista EOS"), 41112: ("Ubiquiti", ""),
}

# How each port is usually used (for "unexpected service" notes) - names normalised to svcprobe's
PORT_EXPECT = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 443: "https", 445: "smb", 465: "smtps", 587: "smtp", 993: "imaps", 995: "pop3s",
    1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 5985: "http", 5986: "https",
    6379: "redis", 8080: "http", 8443: "https",
}
# services that are the same thing for the mismatch check
SAME = {"https": "http", "http-tls": "http", "smtps": "smtp", "submission": "smtp", "imaps": "imap",
        "pop3s": "pop3", "microsoft-ds": "smb", "ms-wbt-server": "rdp", "domain": "dns", "www": "http",
        "http-alt": "http", "ipp": "http", "postgres": "postgresql"}


def _check(e: Dict[str, Any]) -> Optional[str]:
    """None if the entry is usable, else why not."""
    for k in ("id", "service", "match"):
        if k not in e:
            return f"missing '{k}'"
    if not isinstance(e["match"], list) or not e["match"]:
        return "'match' must be a non-empty list of [field, regex]"
    for m in e["match"]:
        if not (isinstance(m, (list, tuple)) and len(m) == 2 and all(isinstance(x, str) for x in m)):
            return "every match rule is [field, regex]"
        try:
            re.compile(m[1])
        except re.error as err:
            return f"bad regex {m[1]!r}: {err}"
    c = e.get("confidence", 0.8)
    if not isinstance(c, (int, float)) or not 0 < c <= 1:
        return "confidence must be a number in (0, 1]"
    return None


_cache: Dict[str, Any] = {}


def load(user_path: Optional[str] = None, refresh: bool = False) -> Dict[str, Any]:
    """The fingerprint list in use: built-in entries, then the user's file (same id = replaced).
    Returns {"entries": [...], "errors": [...], "user_file": path or "", "version": DB_VERSION}."""
    path = user_path if user_path is not None else USER_DB
    if _cache.get("path") == path and not refresh:
        return _cache["db"]
    entries = {e["id"]: dict(e) for e in FINGERPRINTS}
    errors: List[str] = []
    used = ""
    if path and os.path.isfile(path):
        used = path
        try:
            with open(path, encoding="utf-8") as fh:
                extra = json.load(fh)
            if not isinstance(extra, list):
                raise ValueError("the file must hold a JSON list of entries")
            for e in extra:
                why = _check(e) if isinstance(e, dict) else "not an object"
                if why:
                    errors.append(f"{(e or {}).get('id', '?') if isinstance(e, dict) else '?'}: {why}")
                    continue
                entries[e["id"]] = dict(e, user=True)
        except (OSError, ValueError) as err:
            errors.append(f"{path}: {err}")
    for e in entries.values():
        e["_re"] = [(f, re.compile(rx)) for f, rx in e["match"]]
    db = {"entries": list(entries.values()), "errors": errors, "user_file": used, "version": DB_VERSION}
    _cache.update(path=path, db=db)
    return db


def info() -> Dict[str, Any]:
    db = load()
    return {"version": db["version"], "entries": len(db["entries"]),
            "services": sorted({e["service"] for e in db["entries"] if e["service"]}),
            "user_file": db["user_file"], "errors": list(db["errors"])}
