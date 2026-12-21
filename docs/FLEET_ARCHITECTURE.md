# NetScout Fleet — architecture proposal (4.0 Phase 9, extended in 4.1 Phase 13)

**Status: proposal only. Nothing in NetScout 4.0 or 4.1 implements a fleet server, an uplink, or any remote
command channel.** This document describes how several NetScout installations could report to one central view
later, and the rules any implementation must keep.

## 1. Goal

A company with several sites (or several network engineers) runs NetScout on more than one computer. Each
installation already keeps its own store (`~/.netscout_intel.db`): assets, identity evidence, switch data,
performance, anomalies, vulnerabilities, playbooks. The fleet view would show all of them together: which
site has which devices, where monitors are failing, which known-exploited vulnerabilities are open where.

## 2. The non-negotiable rule: data flows UP, never commands DOWN

* Installations **send** summaries to a fleet server. The fleet server **never** sends anything that makes an
  installation act: no scans, no power actions, no switch changes, no playbook steps, no configuration.
* There is no remote shell, no "run on all", no remote command execution of any kind — not even for
  administrators. A compromised fleet server must not be able to touch a single network.
* Each installation decides **what** it shares (per category) and **when**; the operator at the site can stop
  sharing at any time, locally.

## 3. Components

| Component | Where | Does |
|---|---|---|
| NetScout installation | each site | collects as today; builds a signed **report bundle** on a schedule or on demand |
| Uplink (inside NetScout) | each site | pushes the bundle over HTTPS to the fleet server; retries with backoff; queue bounded on disk |
| Fleet server | central | verifies, stores and aggregates bundles; read-only web view; exports |
| Fleet viewer | browser | shows sites, freshness, rollups; links back to the site that owns each record |

## 4. The report bundle

* JSON, schema-versioned (like the 4.0 store's migrations): site id, NetScout version, generated time, data
  freshness per section, and only the categories the site enabled.
* Content is **derived summaries**, not raw stores: asset counts and identities (optionally pseudonymised MACs),
  monitor availability per hour, open anomalies, vulnerability records (CVE, priority, status — never exploit
  details), playbook run statuses.
* **Never included:** credentials of any kind (SNMP communities, SNMPv3 passwords, power/login secrets), audit
  log lines with operator notes unless the site enables it, packet captures, evidence files.
* Signed with a per-site Ed25519 key created at enrolment (the private key stays on the site, sealed with the
  OS secret store — DPAPI / Keychain / Secret Service, as NetScout already does for secrets). A future
  implementation may need a vetted crypto library for Ed25519; NetScout will not invent its own scheme.

## 5. Enrolment and trust

1. An administrator creates a site on the fleet server and gets a one-time enrolment code.
2. On the site, an admin (NetScout role `admin`) enters the code; NetScout generates its key pair and sends the
   public key. The site shows the fleet server's TLS certificate fingerprint for confirmation (pinning).
3. From then on, the server accepts bundles only when signed by that key, and only within the site's allowed
   categories. Revoking a site on either side ends it.

## 6. Transport

* HTTPS only, TLS certificate verified **and** pinned to the fingerprint accepted at enrolment.
* Outbound from the site; no inbound ports opened at any site.
* Offline sites queue bundles (bounded, oldest dropped first with a logged note) and say so locally.

## 7. Server storage and retention

* Per-site partitions; aggregated views computed from stored bundles.
* Retention per category (e.g. 13 months of hourly availability, vulnerability history until closed).
* Every bundle received, rejected (bad signature, wrong category, too old) or deleted is audit-logged.

## 8. Views

* Fleet overview: sites, last bundle age (fresh / stale / silent), counts per site.
* Vulnerabilities across sites by priority, with "confirmed / possible / unverified" kept exactly as the site
  stated it. Performance: availability per site and monitor. Anomalies: open by severity.
* Every number says which site and which time it comes from; stale data is labelled, missing data is shown as
  missing (never as zero or as an outage).

## 9. Threat model (summary)

| Threat | Mitigation |
|---|---|
| Fleet server compromised | It cannot command sites (no channel exists); it only holds summaries without credentials |
| Fake site injects data | Bundles must be signed by an enrolled key; categories enforced per site |
| Bundle tampering in transit | TLS + pinning + signature |
| Data leakage | Per-category opt-in; no credentials; optional MAC pseudonymisation |
| Replay | Bundle ids and generated-time windows; duplicates rejected and logged |

## 10. Nodes (4.1)

A **node** is one NetScout installation on one computer. Since 4.1 a node can run the **background monitoring
service** (`NetScout service run`): it keeps measuring when the app is closed, and it is the natural home of a
future uplink — the app itself would never need to stay open for a site to report.

* A site may have several nodes (several engineers, several buildings). Each node has its **own** key and
  identity; the server groups nodes into sites, it never merges their stores.
* A node is the source of truth for what it measured. The server holds copies of summaries and never edits them.
* Two nodes seeing the same device produce two records (one per node). The server may show them side by side and
  may *suggest* they are the same device (same MAC on the same site), but it never rewrites either node's
  identity verdict — exactly as a node keeps evidence instead of overwriting it today.

## 11. Authentication and authorisation

* **Nodes → server:** every bundle is signed with the node's Ed25519 key (section 4) and sent over pinned TLS. A
  node needs no password on the server; a stolen bundle cannot be replayed (bundle id + time window).
* **People → server:** named accounts only (no shared admin), with an optional company sign-in (OIDC/SAML) where
  the company has one; a second factor for every account with the `admin` role.
* **Roles on the server** mirror the app's: `viewer` (read the views), `analyst` (also export, annotate),
  `admin` (create sites, issue enrolment codes, revoke nodes, set retention). Visibility is per site: an engineer
  can be limited to the sites they look after.
* **No role can act on a site.** The most powerful server role can revoke a node and delete stored copies — it
  cannot make any node do anything. This is a property of the protocol (no message type exists), not of
  permissions that could be misconfigured.

## 12. Telemetry and node health

Every bundle carries a small health block, taken from what the node already records:

| Field | From |
|---|---|
| NetScout version, schema version | the node |
| Background service: running / stopped / not responding, heartbeat age, failing rounds, last error | the 4.1 service status |
| Monitors: how many, how many failing, readings in the last hour | the Observatory |
| Last scan, last switch poll, last backup (and whether it verified), store integrity | scans, switches, data care |
| Uplink queue depth and oldest queued bundle | the uplink |

The server turns this into one state per node: **fresh** (bundle within its expected interval), **stale** (late),
**silent** (no bundle for 3 intervals) and **unhealthy** (bundle arrives but reports problems). Silent is never
shown as "network down" — it means "we have not heard from this node".

## 13. Sync, ordering and conflicts

* Bundles are **append-only**: each has a node id, a sequence number and the generated time. The server stores
  every accepted bundle and computes views from the newest per node and category.
* **Idempotent:** a bundle re-sent after a timeout has the same id and is accepted once.
* **Ordering:** by sequence number, not by clock — a node with a wrong clock still reports in the right order;
  the server records both its receive time and the node's time and flags a skew above 5 minutes.
* **Gaps:** a missing sequence number is shown as a gap ("bundles 41–43 never arrived"), never filled in.
* **Conflicts:** there is nothing to merge — each record belongs to exactly one node. Cross-node views (a CVE
  open on 12 devices at 3 sites) are computed, labelled with their sources, and never written back.

## 14. Node lifecycle

1. **Enrol** — one-time code from the server, admin on the node, key pair generated on the node, server
   certificate fingerprint confirmed by a person (section 5).
2. **Report** — on the node's schedule (by the background service), per-category consent stored locally.
3. **Rotate** — the node can create a new key and send the new public key signed with the old one; the old key
   stays valid for a short overlap, then is retired.
4. **Pause** — the site operator stops sharing locally; the server shows the node as paused (by its last bundle),
   not as silent.
5. **Revoke** — from either side. A revoked node's bundles are rejected and logged; its stored copies are kept or
   deleted according to retention, with an audit entry.
6. **Decommission** — the node deletes its key; the server marks it retired. Nothing on the node's network is
   touched at any step.

## 15. Updates

* The server **never pushes software** to nodes — an update channel is a command channel by another name.
* NetScout is updated on each computer by its operator, as today (installers / packages, with the selftest).
* The server may *show* which nodes run an old version, and bundles are schema-versioned so a newer server can
  still read an older node (and an older server refuses, with a clear message, a bundle schema it does not know).

## 16. What the 4.1 code already provides for this

* A process that runs without the app (the background service) with heartbeat, status, bounded log and restart
  at login on every OS.
* Change-only configuration snapshots (drift), scheduled reports, verified backups and exports — the data model a
  bundle would summarise.
* No inbound ports anywhere: the service talks to the app through the user's own data file. An uplink would be
  outbound only.

## 17. What would be built, in order (not started)

1. Bundle schema + local export (`DATA & BACKUPS > EXPORT` already proves the data model).
2. Fleet server (read-only, separate program), enrolment, signature verification.
3. Uplink in NetScout with per-category consent, bounded queue, pinning.
4. Viewer.

Each step would ship with tests proving the "up only" rule: no message type from the server to a site exists in
the protocol at all.
