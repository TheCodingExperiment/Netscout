"""NetScout 4.0 - the network-intelligence layer.

The 1.x-3.x engine (netscout.py) does discovery, probing and the classic tools. This package adds what turns
those one-off observations into intelligence over time, in layers that only ever import DOWNWARDS:

    netscout_intel.store        one SQLite database (~/.netscout_intel.db), versioned migrations (backed up first)
    netscout_intel.scope        configured network ranges, scope enforcement, scan jobs (Phase 1)
    netscout_intel.assets       asset identity across IP/MAC/interface changes, the observation ledger (Phase 1)
    netscout_intel.fingerprint  evidence -> classification with confidence and an explanation (Phase 3)
    netscout_intel.infra        switch / router intelligence over SNMP (Phase 2)
    netscout_intel.observatory  scheduled latency / loss / DNS / service measurements (Phase 6)
    netscout_intel.baselines    Guardian 4.0: historical baselines and explainable anomalies (Phase 4)
    netscout_intel.vulns        vulnerability intelligence with evidence and match certainty (Phase 5)
    netscout_intel.playbooks    guided, auditable incident investigations (Phase 7)
    netscout_intel.reports      report builder: JSON / CSV / HTML / PDF from stored records (Phase 8)
    netscout_intel.datacare     backups, restore, integrity, retention (Phase 10)

Rules this package keeps: standard library only; nothing here touches the GUI; every fact keeps its source
and time; inferred attributes are stored apart from observed ones; nothing is ever invented to fill a gap.
"""

VERSION = "5.0.0"
