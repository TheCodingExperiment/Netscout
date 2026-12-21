"""NetScout 4.0 - reports from stored data: 10 report types, each as PDF, HTML, CSV or JSON.

Every report states when it was generated, what it covers (scope and period), how fresh the underlying data
is, and its limitations. Reports read the NetScout 4.0 store only - nothing is measured or invented while a
report is built - and no secret can appear in one: credentials are never read by this module.
"""
from __future__ import annotations

import csv
import datetime
import html
import ipaddress
import json
import os
from typing import Any, Callable, Dict, List, Optional, Tuple

import netscout as ns

from netscout_intel import store as st

MAX_ROWS = 20000


class ReportError(ValueError):
    pass


def _iso(dt: datetime.datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _period(days: Optional[float], start: Optional[str], end: Optional[str]) -> Tuple[str, str, str]:
    now = datetime.datetime.now()
    e = st.parse_ts(end) or now
    if start:
        s = st.parse_ts(start)
        if s is None:
            raise ReportError(f"'{start}' is not a date (YYYY-MM-DD)")
    else:
        s = e - datetime.timedelta(days=float(days or 30))
    if s > e:
        raise ReportError("the period starts after it ends")
    return _iso(s), _iso(e), f"{s:%Y-%m-%d %H:%M} to {e:%Y-%m-%d %H:%M}"


def _base(kind: str, title: str, scope: str, period: str, freshness: str, limitations: List[str]) -> Dict[str, Any]:
    return {"type": kind, "title": title, "generated": st.now_iso(), "tool": f"NetScout {ns.VERSION}", "scope": scope,
            "period": period, "freshness": freshness, "limitations": limitations, "summary": [], "sections": []}


def _section(rep, title, columns=None, rows=None, text=None):
    rows = rows or []
    sec = {"title": title, "text": list(text or [])}
    if columns is not None:
        if len(rows) > MAX_ROWS:
            sec["text"].append(f"Showing the first {MAX_ROWS} of {len(rows)} rows - use CSV/JSON with a filter for the rest.")
            rows = rows[:MAX_ROWS]
        sec["table"] = {"columns": list(columns), "rows": [["" if v is None else str(v) for v in r] for r in rows]}
    rep["sections"].append(sec)


def _age(ts: Optional[str]) -> str:
    t = st.parse_ts(ts)
    if not t:
        return "never"
    d = datetime.datetime.now() - t
    return f"{int(d.total_seconds() // 60)} min ago" if d < datetime.timedelta(hours=2) else (
        f"{int(d.total_seconds() // 3600)} h ago" if d < datetime.timedelta(days=2) else f"{d.days} days ago")


# ---------------------------------------------------------------- the 10 report types
def r_assets(f: Dict[str, Any], path=None) -> Dict[str, Any]:
    from netscout_intel import assets as am
    from netscout_intel import fingerprint as fp
    with st.Store(path) as conn:
        rows_ = am.list_assets(conn, cidr=f.get("cidr", ""), state=f.get("state", ""), search=f.get("search", ""),
                               limit=MAX_ROWS + 1)
        idn = {a["id"]: fp.identity(conn, a["id"]) for a in rows_[:MAX_ROWS]}
        last = st.one(conn, "SELECT MAX(ended) AS t FROM jobs WHERE status IN ('completed', 'partial')")
    rep = _base("assets", "Asset inventory", "assets in the store" + (f", range {f['cidr']}" if f.get("cidr") else "")
                + (f", state {f['state']}" if f.get("state") else ""), "current state",
                f"last completed scan: {(last or {}).get('t') or 'none'} ({_age((last or {}).get('t'))})",
                ["Only devices that answered a scan are listed; devices that never answered are unknown to NetScout.",
                 "Identity is an inference with a confidence level - see the Device identity report."])
    by = {}
    for a in rows_:
        by[a["state"]] = by.get(a["state"], 0) + 1
    rep["summary"] = [("Devices", str(len(rows_)))] + [(k.replace("_", " "), str(v)) for k, v in sorted(by.items())]
    _section(rep, "Devices", ["IP", "MAC", "Name", "Type", "Confidence", "Vendor", "State", "First seen", "Last seen", "Range"],
             [[a["last_ip"], a["last_mac"] or "", a["name"], idn.get(a["id"], {}).get("type", {}).get("value", ""),
               idn.get(a["id"], {}).get("type", {}).get("level", ""), idn.get(a["id"], {}).get("vendor", {}).get("value", ""),
               a["state"], a["first_seen"][:16], a["last_seen"][:16], a["last_range"]] for a in rows_])
    return rep


def r_coverage(f, path=None):
    from netscout_intel import scope as sc
    s, e, label = _period(f.get("days"), f.get("start"), f.get("end"))
    rs = sc.list_ranges(path=path)
    with st.Store(path) as conn:
        jobs = st.rows(conn, "SELECT * FROM jobs WHERE created >= ? AND created <= ? ORDER BY id DESC", (s, e))
    rep = _base("coverage", "Subnet and scan coverage", "every configured range", label,
                f"{len(jobs)} scan job(s) in the period",
                ["A range counts as covered only by COMPLETE scans; stopped or failed ranges are listed as such."])
    rep["summary"] = [("Configured ranges", str(len(rs))), ("Enabled", str(sum(1 for r in rs if r["enabled"]))),
                      ("Jobs in period", str(len(jobs))),
                      ("Jobs completed", str(sum(1 for j in jobs if j["status"] == "completed")))]
    _section(rep, "Ranges", ["Range", "Name", "On", "Devices", "Online", "Unconfirmed", "Likely offline", "New 24h",
                             "Last scan", "Result"],
             [[r["cidr"], r["label"], "yes" if r["enabled"] else "no", r["counts"]["total"], r["counts"]["online"],
               r["counts"]["unconfirmed"], r["counts"]["offline_likely"], r["counts"]["new_24h"],
               (r["last_job"] or {}).get("ended", "")[:16] if r["last_job"] else "never",
               (r["last_job"] or {}).get("status", "") if r["last_job"] else ""] for r in rs])
    _section(rep, "Scan jobs", ["Job", "Started", "Status", "Found", "New", "Ranges", "Error"],
             [[j["id"], (j["started"] or j["created"])[:16], j["status"], st.jload(j["stats"], {}).get("found", ""),
               st.jload(j["stats"], {}).get("new", ""), ", ".join(x["cidr"] for x in st.jload(j["scope"], [])),
               j["error"][:80]] for j in jobs])
    return rep


def r_identity(f, path=None):
    from netscout_intel import assets as am
    from netscout_intel import fingerprint as fp
    with st.Store(path) as conn:
        summ = fp.summary(conn)
        weak = []
        for a in am.list_assets(conn):
            t = fp.identity(conn, a["id"])["type"]
            if t["origin"] != "corrected" and t["level"] in ("low", "unknown"):
                weak.append([a["last_ip"], a["last_mac"] or "", a["name"], t["value"], t["level"],
                             "; ".join(e.get("detail", "") for e in t["evidence"][:2])])
        cors = st.rows(conn, "SELECT c.*, a.last_ip FROM corrections c LEFT JOIN assets a ON a.id = c.asset_id ORDER BY c.id DESC")
    rep = _base("identity", "Device identity confidence", "every asset", "current state",
                "inferences as of each device's last scan",
                ["Confidence reflects the evidence NetScout observed; 'unknown' means no evidence, not 'nothing there'."])
    rep["summary"] = [(k, str(v)) for k, v in summ.items()]
    _section(rep, "Devices with weak or no identity", ["IP", "MAC", "Name", "Type", "Level", "Evidence"], weak)
    _section(rep, "Operator corrections", ["IP", "Attribute", "Value", "By", "When", "Reason", "Active"],
             [[c["last_ip"], c["attr"], c["value"], c["actor"], c["created"][:16], c["reason"], "yes" if c["active"] else
               "withdrawn"] for c in cors])
    return rep


def r_switches(f, path=None):
    from netscout_intel import infra
    devs = infra.list_devices(path=path)
    rows, issues = [], []
    unavailable = set()
    for d in devs:
        try:
            v = infra.ports(d["id"], path=path)
        except infra.InfraError:
            continue
        unavailable |= set(v["unavailable"])
        ps = v["ports"]
        rows.append([d["ip"], d.get("sysname") or d.get("label"), "v" + d["snmp_version"] + (" (INSECURE)" if d["insecure"] else ""),
                     v["age"], sum(1 for p in ps if p["oper"] == "up"), sum(1 for p in ps if p["oper"] != "up"),
                     sum(1 for p in ps if (p["err_delta"] or 0) > 0), sum(1 for p in ps if p["duplex"] == "half"),
                     "stale" if v["stale"] else "fresh", d.get("last_error", "")[:60]])
        for p in ps:
            if (p["err_delta"] or 0) > 0 or p["duplex"] == "half" or (p["util_in"] or 0) > 80 or (p["util_out"] or 0) > 80:
                issues.append([d.get("sysname") or d["ip"], p["name"], p["oper"], p["duplex"] or "n/a", p["err_delta"],
                               f"{p['util_in']:.0f}%" if p["util_in"] is not None else "n/a",
                               f"{p['util_out']:.0f}%" if p["util_out"] is not None else "n/a"])
    rep = _base("switches", "Switches and ports", "every registered switch / router / AP", "as of each device's last poll",
                f"{len(devs)} device(s); see the AGE column", [
                    "Read-only SNMP. Fields a device does not offer are reported as unavailable, not as zero.",
                    "SNMPv1/v2c devices are marked INSECURE (clear-text community)."]
                + ([f"Unavailable on at least one device: {', '.join(sorted(unavailable))}"] if unavailable else []))
    rep["summary"] = [("Devices", str(len(devs))), ("Insecure (v1/v2c)", str(sum(1 for d in devs if d["insecure"]))),
                      ("Ports with issues", str(len(issues)))]
    _section(rep, "Devices", ["IP", "Name", "SNMP", "Age", "Up", "Down", "Errors", "Half duplex", "Data", "Last error"], rows)
    _section(rep, "Ports needing attention", ["Device", "Port", "Status", "Duplex", "New errors", "In util", "Out util"], issues)
    return rep


def r_performance(f, path=None):
    from netscout_intel import observatory as ob
    s, e, label = _period(f.get("days"), f.get("start"), f.get("end"))
    hours = (st.parse_ts(e) - st.parse_ts(s)).total_seconds() / 3600
    ts = ob.list_targets(path)
    rows = []
    for t in ts:
        x = ob.stats(t["id"], hours=hours, now=st.parse_ts(e), path=path)
        rows.append([t["label"] or t["target"], t["kind"], t["target"] + (f":{t['port']}" if t["port"] else ""),
                     ob.status_of(t), x.get("availability"), x.get("avg"), x.get("p95"), x.get("min"), x.get("max"),
                     x.get("unit"), x.get("samples")])
    with st.Store(path) as conn:
        evs = st.rows(conn, "SELECT e.*, t.label, t.target FROM perf_events e LEFT JOIN perf_targets t ON t.id = e.target_id "
                            "WHERE e.ts >= ? AND e.ts <= ? ORDER BY e.ts", (s, e))
    rep = _base("performance", "Network performance", "every performance monitor", label,
                "statistics from raw readings (48 h) and hourly summaries (older)",
                ["Availability counts only checks that ran; periods when monitors were stopped are excluded, not "
                 "counted as down.", "p95 is computed from raw readings only (the last 48 hours of the period)."])
    rep["summary"] = [("Monitors", str(len(ts))), ("State changes in period", str(len(evs)))]
    _section(rep, "Monitors", ["Monitor", "Kind", "Target", "Now", "Avail %", "Avg", "p95", "Min", "Max", "Unit", "Readings"], rows)
    _section(rep, "State changes", ["When", "Monitor", "From", "To", "Detail"],
             [[x["ts"][:16], x["label"] or x["target"], x["old"], x["new"], x["detail"]] for x in evs])
    return rep


def r_anomalies(f, path=None):
    s, e, label = _period(f.get("days"), f.get("start"), f.get("end"))
    with st.Store(path) as conn:
        rows = st.rows(conn, "SELECT * FROM anomalies WHERE last_seen >= ? AND first_seen <= ? ORDER BY first_seen", (s, e))
    rep = _base("anomalies", "Anomalies", "every anomaly active in the period", label,
                "as recorded by the Guardian baselines", [
                    "An anomaly is a measurement far from this network's own history - not a diagnosis.",
                    "Monitors still in their learning period raise nothing and are not listed."])
    by = {}
    for a in rows:
        by[a["severity"]] = by.get(a["severity"], 0) + 1
    rep["summary"] = [("Anomalies", str(len(rows)))] + [(k, str(v)) for k, v in sorted(by.items())]
    _section(rep, "Anomalies", ["#", "First", "Last", "Severity", "Confidence", "Status", "Count", "Subject", "Explanation"],
             [[a["id"], a["first_seen"][:16], a["last_seen"][:16], a["severity"], a["confidence"], a["status"], a["count"],
               a["subject"], a["explanation"]] for a in rows])
    return rep


def r_vulns(f, path=None):
    from netscout_intel import vulns as vu
    rows = vu.worklist(include_closed=bool(f.get("include_closed")), status=f.get("status", ""), path=path)
    mp = float(f.get("min_priority") or 0)
    rows = [r for r in rows if (r["priority"] or 0) >= mp]
    summ = vu.summary(path)
    last = (summ.get("last_run") or {}).get("ended")
    rep = _base("vulnerabilities", "Vulnerabilities", "every asset's observed software" + (f", priority >= {mp:g}" if mp else ""),
                "current state", f"last assessment: {last or 'never'} ({_age(last)})", [
                    "'possible' = version from a banner (not proof; fixes may be back-ported).",
                    "End-of-life status only where lifecycle data was imported.",
                    "No exploit code or exploit details are included - KEV status and CISA's required action only."])
    rep["summary"] = [("Records", str(len(rows))), ("Actively exploited (KEV) open", str(summ["kev_open"]))] + [
        (f"confidence {k}", str(v)) for k, v in sorted(summ["by_confidence"].items())]
    _section(rep, "Worklist (highest priority first)", ["Priority", "CVE", "Software", "Version", "Device", "Confidence",
                                                         "Severity", "KEV", "Status", "Why"],
             [[r["priority"], r["cve"], r["name"], r["version"], r.get("last_ip") or "", r["confidence"], r["severity"],
               "yes" if r["kev"] else "", r["status"], "; ".join(r["reasons"])] for r in rows])
    return rep


def r_remediation(f, path=None):
    from netscout_intel import vulns as vu
    s, e, label = _period(f.get("days"), f.get("start"), f.get("end"))
    rows = vu.worklist(include_closed=True, path=path)
    events = []
    for r in rows:
        for h in r["history"]:
            if s <= h["ts"] <= e and any(w in h["text"] for w in ("VERIFIED FIXED", "remediat", "NOT effective", "accepted",
                                                                  "false positive", "not applicable", "reopened")):
                events.append([h["ts"][:16], r["cve"], r.get("last_ip") or "", r["name"], h["text"]])
    events.sort()
    by = {}
    for r in rows:
        by[r["status"]] = by.get(r["status"], 0) + 1
    rep = _base("remediation", "Remediation progress", "every vulnerability record", label,
                "verification results from the assessments in the period",
                ["'Verified fixed' means a later assessment OBSERVED a version outside the affected range - a record "
                 "marked remediated is not counted as fixed until then."])
    rep["summary"] = [(k.replace("_", " "), str(v)) for k, v in sorted(by.items())]
    _section(rep, "Remediation events", ["When", "CVE", "Device", "Software", "What happened"], events)
    _section(rep, "Still open", ["Priority", "CVE", "Device", "Status", "Remediated at"],
             [[r["priority"], r["cve"], r.get("last_ip") or "", r["status"], (r["remediated_at"] or "")[:16]]
              for r in rows if r["status"] in ("open", "remediation_pending", "still_vulnerable")])
    return rep


def r_playbooks(f, path=None):
    from netscout_intel import playbooks as pb
    s, e, label = _period(f.get("days"), f.get("start"), f.get("end"))
    runs = [pb.get(r["id"], path) for r in pb.list_runs(path, limit=MAX_ROWS) if s <= r["started"] <= e]
    rep = _base("playbooks", "Incident playbooks", "playbook runs started in the period", label, "as recorded",
                ["NetScout never performs disruptive actions; ACTION steps record what the operator approved and did."])
    rep["summary"] = [("Runs", str(len(runs)))] + [(k, str(v)) for k, v in sorted(
        {r["status"]: sum(1 for x in runs if x["status"] == r["status"]) for r in runs}.items())]
    _section(rep, "Runs", ["#", "Playbook", "Target", "Status", "Started", "Ended", "Incident"],
             [[r["id"], r["playbook"], pb.target_text(r["subject"]), r["status"], r["started"][:16], (r["ended"] or "")[:16],
               r["incident_id"]] for r in runs])
    tl = [[r["id"], t["ts"][:16], t["actor"], {None: "", 1: "ok", 0: "FAILED"}[t["ok"]], t["text"]] for r in runs for t in r["timeline"]]
    _section(rep, "Timeline", ["Run", "When", "Who", "Result", "What"], tl)
    return rep


def r_datahealth(f, path=None):
    from netscout_intel import datacare
    h = datacare.health(path=path)
    rep = _base("datahealth", "Data health", "the NetScout 4.0 store and its backups", "current state",
                f"integrity checked {h['checked']}", ["Sizes are on-disk sizes; the store also has WAL files while open."])
    rep["summary"] = [("Store", h["path"]), ("Schema version", str(h["schema"])), ("Size", h["size_text"]),
                      ("Integrity", h["integrity"]), ("Backups", str(len(h["backups"]))),
                      ("Newest verified backup", h["newest_backup"] or "none")]
    _section(rep, "Tables", ["Table", "Rows"], [[k, v] for k, v in h["tables"].items()])
    _section(rep, "Backups", ["File", "Created", "Size", "Verified", "Kind"],
             [[b["name"], b["created"][:16], b["size_text"], b["verified"], b["kind"]] for b in h["backups"]])
    _section(rep, "Retention", ["Data", "Kept"], [[k, v] for k, v in h["retention"].items()])
    return rep


def r_comparison(f, path=None):
    """4.1: this period against the one before it, from NetScout's own records: devices, anomalies,
    vulnerabilities, configuration changes and every monitor's median and availability."""
    from netscout_intel import baselines as bl
    days = float(f.get("days") or 7)
    now = st.parse_ts(f.get("end")) or datetime.datetime.now()
    b1, e1 = now - datetime.timedelta(days=days), now
    b0, e0 = b1 - datetime.timedelta(days=days), b1
    P = [(_iso(b0), _iso(e0)), (_iso(b1), _iso(e1))]
    label = f"{b1:%Y-%m-%d %H:%M} to {e1:%Y-%m-%d %H:%M}, compared with the {days:g} day(s) before"
    rep = _base("comparison", "Then and now", "this period against the one before it", label,
                "from NetScout's own records (nothing is measured while the report is built)", [
                    "A device counts as present in a period if any scan saw it then; a period with fewer scans can "
                    "show fewer devices without any change on the network.",
                    "Monitor figures cover only the time the monitors were running (in the app or the background "
                    "service); availability excludes time they were off.",
                    "Differences are facts about the records, not diagnoses."])

    def chg(a, b):
        if a is None or b is None:
            return "-"
        d = b - a
        return f"{d:+g}" + (f" ({100.0 * d / a:+.0f}%)" if a else "")
    with st.Store(path) as conn:
        def count(sql, args=()):
            return [conn.execute(sql, (lo, hi) + tuple(args)).fetchone()[0] for lo, hi in P]
        seen = count("SELECT COUNT(DISTINCT asset_id) FROM sightings WHERE ts >= ? AND ts < ?")
        scans = count("SELECT COUNT(*) FROM jobs WHERE kind = 'scan' AND started >= ? AND started < ?")
        new = count("SELECT COUNT(*) FROM assets WHERE first_seen >= ? AND first_seen < ? AND merged_into IS NULL")
        gone = conn.execute("SELECT COUNT(DISTINCT asset_id) FROM sightings WHERE ts >= ? AND ts < ? AND asset_id NOT IN "
                            "(SELECT asset_id FROM sightings WHERE ts >= ? AND ts < ?)", P[0] + P[1]).fetchone()[0]
        an = count("SELECT COUNT(*) FROM anomalies WHERE first_seen >= ? AND first_seen < ?")
        an_hi = count("SELECT COUNT(*) FROM anomalies WHERE first_seen >= ? AND first_seen < ? AND severity = 'high'")
        vn = count("SELECT COUNT(*) FROM vulns WHERE first_seen >= ? AND first_seen < ?")
        vf = count("SELECT COUNT(*) FROM vulns WHERE verified_at >= ? AND verified_at < ?")
        try:
            cfg = count("SELECT COUNT(*) FROM config_snapshots s WHERE ts >= ? AND ts < ? AND EXISTS (SELECT 1 FROM "
                        "config_snapshots p WHERE p.kind = s.kind AND p.subject = s.subject AND p.id < s.id)")
        except Exception:
            cfg = [None, None]
        rows = [["Scans", scans[0], scans[1], chg(*scans)], ["Devices seen", seen[0], seen[1], chg(*seen)],
                ["Devices seen for the first time", new[0], new[1], chg(*new)],
                ["Devices seen before but not now", "", gone, ""],
                ["New anomalies", an[0], an[1], chg(*an)], ["...of them high severity", an_hi[0], an_hi[1], chg(*an_hi)],
                ["New vulnerability records", vn[0], vn[1], chg(*vn)], ["Fixes verified", vf[0], vf[1], chg(*vf)],
                ["Configuration changes", cfg[0], cfg[1], chg(*cfg) if None not in cfg else "-"]]
        try:
            irm = ns.IncidentResponseManager()
            inc = [sum(1 for i in irm.all() if lo <= (i.get("created") or "") < hi) for lo, hi in P]
            rows.append(["Incidents opened", inc[0], inc[1], chg(*inc)])
        except Exception as e:                       # reports use real data - a gap is shown as a gap
            rows.append(["Incidents opened", "unavailable", "unavailable", f"({type(e).__name__})"])
        rep["summary"] = [("Period", f"{days:g} day(s)"), ("Devices seen", f"{seen[1]} (before: {seen[0]})"),
                          ("New anomalies", f"{an[1]} (before: {an[0]})"), ("Fixes verified", f"{vf[1]} (before: {vf[0]})")]
        _section(rep, "What changed", ["Measure", "Before", "Now", "Change"], rows)
        perf = []
        for t in st.rows(conn, "SELECT id, kind, target, port, label FROM perf_targets ORDER BY id"):
            from netscout_intel import observatory as ob
            metric = ob.PRIMARY.get(t["kind"])
            if not metric:
                continue
            series = f"perf:{t['id']}:{metric}"
            vals, avail = [], []
            for lo, hi in ((b0, e0), (b1, e1)):
                v = [x for _t, x in bl.hourly(conn, series, lo, hi)]
                ch = bl.hourly_checks(conn, series, lo, hi)
                n_, f_ = sum(a for a, _b in ch.values()), sum(b for _a, b in ch.values())
                vals.append(round(bl.median(v), 2) if v else None)
                avail.append(round(100.0 * (n_ - f_) / n_, 2) if n_ else None)
            if vals == [None, None] and avail == [None, None]:
                continue
            unit = ob.UNITS.get(metric, "")
            name = (t["label"] or t["target"]) + f" ({t['kind']})"
            perf.append([name, f"{vals[0] if vals[0] is not None else '-'} {unit}".strip(),
                         f"{vals[1] if vals[1] is not None else '-'} {unit}".strip(), chg(*vals),
                         "-" if avail[0] is None else f"{avail[0]}%", "-" if avail[1] is None else f"{avail[1]}%"])
        _section(rep, "Monitors (median of hourly means, availability)",
                 ["Monitor", "Median before", "Median now", "Change", "Available before", "Available now"], perf,
                 text=[] if perf else ["No monitor has readings in these periods."])
    return rep


REPORTS: Dict[str, Tuple[str, Callable[..., Dict[str, Any]]]] = {
    "assets": ("Asset inventory", r_assets), "coverage": ("Subnet and scan coverage", r_coverage),
    "identity": ("Device identity confidence", r_identity), "switches": ("Switches and ports", r_switches),
    "performance": ("Network performance", r_performance), "anomalies": ("Anomalies", r_anomalies),
    "vulnerabilities": ("Vulnerabilities", r_vulns), "remediation": ("Remediation progress", r_remediation),
    "playbooks": ("Incident playbooks", r_playbooks), "datahealth": ("Data health", r_datahealth),
    "comparison": ("Then and now (period comparison)", r_comparison)}
FORMATS = ("pdf", "html", "csv", "json")


def build(kind: str, filters: Optional[Dict[str, Any]] = None, path: Optional[str] = None) -> Dict[str, Any]:
    if kind not in REPORTS:
        raise ReportError(f"unknown report '{kind}' - use {', '.join(REPORTS)}")
    f = dict(filters or {})
    if f.get("cidr"):
        try:
            f["cidr"] = str(ipaddress.ip_network(f["cidr"], strict=False))
        except ValueError:
            raise ReportError(f"'{f['cidr']}' is not a network")
    return REPORTS[kind][1](f, path=path)


# ---------------------------------------------------------------- rendering
def _csv_cell(v: Any) -> str:
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@") else v


def render(rep: Dict[str, Any], fmt: str, dest: str) -> Dict[str, Any]:
    fmt = fmt.lower()
    if fmt not in FORMATS:
        raise ReportError(f"format must be one of {', '.join(FORMATS)}")
    tmp = dest + ".tmp"
    if fmt == "json":
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=1)
    elif fmt == "csv":
        with open(tmp, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow([f"# {rep['title']} - {rep['tool']} - generated {rep['generated']}"])
            w.writerow([f"# scope: {rep['scope']} | period: {rep['period']} | data: {rep['freshness']}"])
            for lim in rep["limitations"]:
                w.writerow([f"# limitation: {lim}"])
            for sec in rep["sections"]:
                if "table" not in sec:
                    continue
                w.writerow([])
                w.writerow([f"# {sec['title']}"])
                w.writerow(sec["table"]["columns"])
                for r in sec["table"]["rows"]:
                    w.writerow([_csv_cell(c) for c in r])
    elif fmt == "html":
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(to_html(rep))
    else:
        from netscout_intel import pdfwriter as pw
        pdf = pw.PDF(rep["title"], footer=f"{rep['tool']}  -  {rep['title']}  -  generated {rep['generated'].replace('T', ' ')}")
        pdf.banner(rep["title"], [f"Generated {rep['generated'].replace('T', ' ')}  -  {rep['tool']}",
                                  f"Scope: {rep['scope']}  -  Period: {rep['period']}"])
        pdf.heading("About this report")
        pdf.kv([("Data freshness", rep["freshness"])] + list(rep["summary"]))
        for sec in rep["sections"]:
            pdf.heading(sec["title"])
            for t in sec["text"]:
                pdf.para(t)
            if "table" in sec:
                if sec["table"]["rows"]:
                    pdf.table(sec["table"]["columns"], sec["table"]["rows"])
                else:
                    pdf.para("Nothing to show.", color=(0.45, 0.45, 0.5))
        pdf.heading("Limitations")
        for lim in rep["limitations"] + ["Long table cells are shortened in the PDF (marked ~); CSV and JSON have them in full."]:
            pdf.para("- " + lim)
        pdf.save(tmp)
    os.replace(tmp, dest)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    ns.audit_log("report generated", target=os.path.basename(dest), method=fmt, command=rep["type"], ok=True)
    return {"path": dest, "format": fmt, "bytes": os.path.getsize(dest), "rows": sum(len(s.get("table", {}).get("rows", []))
                                                                                    for s in rep["sections"])}


def to_html(rep: Dict[str, Any]) -> str:
    e = html.escape
    out = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'>",
           f"<title>{e(rep['title'])} - NetScout</title><style>",
           "body{font:14px/1.45 -apple-system,Segoe UI,Inter,Helvetica,Arial,sans-serif;margin:0;background:#f6f6f8;color:#18181c}"
           "header{background:#121216;color:#f2f2f5;padding:26px 36px;border-bottom:3px solid #d81f2a}"
           "header .brand{font-weight:800;letter-spacing:.08em}header .brand b{color:#e5262f}"
           "h1{margin:6px 0 4px;font-size:24px}header p{margin:2px 0;color:#b4b4bc;font-size:12px}"
           "main{padding:18px 36px 40px;max-width:1400px}h2{color:#b0161f;text-transform:uppercase;font-size:13px;"
           "letter-spacing:.06em;border-bottom:1.5px solid #d81f2a;padding-bottom:4px;margin-top:28px}"
           "table{border-collapse:collapse;width:100%;font-size:12.5px;background:#fff}th{background:#ececf0;text-align:left}"
           "th,td{padding:5px 8px;border-bottom:1px solid #e3e3e8;vertical-align:top}tr:nth-child(even) td{background:#fafafb}"
           "dl{display:grid;grid-template-columns:220px 1fr;gap:4px 12px}dt{font-weight:600}dd{margin:0}"
           ".lim{color:#55555e}footer{color:#777;font-size:11px;padding:0 36px 30px}</style></head><body>",
           f"<header><div class='brand'>NET<b>SCOUT</b></div><h1>{e(rep['title'])}</h1>",
           f"<p>Generated {e(rep['generated'].replace('T', ' '))} &middot; {e(rep['tool'])}</p>",
           f"<p>Scope: {e(rep['scope'])} &middot; Period: {e(rep['period'])}</p></header><main>",
           "<h2>About this report</h2><dl>", f"<dt>Data freshness</dt><dd>{e(rep['freshness'])}</dd>"]
    out += [f"<dt>{e(str(k))}</dt><dd>{e(str(v))}</dd>" for k, v in rep["summary"]]
    out.append("</dl>")
    for sec in rep["sections"]:
        out.append(f"<h2>{e(sec['title'])}</h2>")
        out += [f"<p>{e(t)}</p>" for t in sec["text"]]
        if "table" in sec:
            if not sec["table"]["rows"]:
                out.append("<p class='lim'>Nothing to show.</p>")
                continue
            out.append("<table><thead><tr>" + "".join(f"<th>{e(c)}</th>" for c in sec["table"]["columns"]) + "</tr></thead><tbody>")
            out += ["<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in sec["table"]["rows"]]
            out.append("</tbody></table>")
    out.append("<h2>Limitations</h2><ul class='lim'>" + "".join(f"<li>{e(x)}</li>" for x in rep["limitations"]) + "</ul>")
    out.append(f"</main><footer>{e(rep['tool'])} &middot; {e(rep['title'])} &middot; generated "
               f"{e(rep['generated'].replace('T', ' '))}</footer></body></html>")
    return "\n".join(out)


# ---------------------------------------------------------------- 4.1: scheduled reports
MIN_EVERY_H, MAX_EVERY_H = 1, 24 * 31


def _sched_file(dest_dir: str, kind: str, fmt: str, now: datetime.datetime) -> str:
    """A new file name every time - a scheduled report never overwrites anything."""
    base = os.path.join(dest_dir, f"NetScout_{kind}_{now:%Y%m%d_%H%M}")
    p, n = f"{base}.{fmt}", 2
    while os.path.exists(p):
        p, n = f"{base}_{n}.{fmt}", n + 1
    return p


def add_schedule(kind: str, fmt: str, every_hours: float, dest_dir: str, filters: Optional[Dict[str, Any]] = None,
                 path: Optional[str] = None, first_run: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    if kind not in REPORTS:
        raise ReportError(f"unknown report '{kind}' - use {', '.join(REPORTS)}")
    if fmt not in FORMATS:
        raise ReportError(f"format must be one of {', '.join(FORMATS)}")
    try:
        every = float(every_hours)
    except (TypeError, ValueError):
        raise ReportError("every how many hours? (a number)")
    if not MIN_EVERY_H <= every <= MAX_EVERY_H:
        raise ReportError(f"every {MIN_EVERY_H} to {MAX_EVERY_H} hours")
    dest_dir = os.path.abspath(os.path.expanduser(str(dest_dir or "")))
    if not os.path.isdir(dest_dir) or not os.access(dest_dir, os.W_OK):
        raise ReportError(f"'{dest_dir}' is not a folder NetScout can write to")
    build(kind, filters, path=path)                   # the filters must work now, not fail at 3 am
    now = first_run or datetime.datetime.now()
    with st.Store(path) as conn:
        cur = conn.execute("INSERT INTO report_schedules (kind, fmt, every_hours, dest_dir, filters, enabled, created, "
                           "next_run) VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
                           (kind, fmt, every, dest_dir, st.jdump(filters or {}), st.now_iso(), _iso(now)))
        sid = int(cur.lastrowid or 0)
    ns.audit_log("report scheduled", target=f"schedule #{sid}", method="netscout 4.1 reports",
                 command=f"{kind} as {fmt} every {every:g} h into {dest_dir}", ok=True)
    return {"id": sid, "kind": kind, "fmt": fmt, "every_hours": every, "dest_dir": dest_dir}


def list_schedules(path: Optional[str] = None) -> List[Dict[str, Any]]:
    with st.Store(path) as conn:
        rows = st.rows(conn, "SELECT * FROM report_schedules ORDER BY id")
    for r in rows:
        r["filters"] = st.jload(r["filters"], {})
    return rows


def remove_schedule(sid: int, path: Optional[str] = None) -> bool:
    with st.Store(path) as conn:
        n = conn.execute("DELETE FROM report_schedules WHERE id = ?", (int(sid),)).rowcount
    if n:
        ns.audit_log("report schedule removed", target=f"schedule #{sid}", method="netscout 4.1 reports", ok=True)
    return bool(n)


def set_schedule_enabled(sid: int, on: bool, path: Optional[str] = None) -> bool:
    with st.Store(path) as conn:
        return bool(conn.execute("UPDATE report_schedules SET enabled = ? WHERE id = ?", (1 if on else 0, int(sid))).rowcount)


def run_due_schedules(now: Optional[datetime.datetime] = None, path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Build and save every report that is due. Each run writes a NEW file; a failure is recorded on the
    schedule (and retried within the hour) instead of being lost."""
    now = now or datetime.datetime.now()
    out = []
    with st.Store(path) as conn:
        due = st.rows(conn, "SELECT * FROM report_schedules WHERE enabled = 1 AND next_run <= ? ORDER BY next_run",
                      (_iso(now),))
    for r in due:
        try:
            if not os.path.isdir(r["dest_dir"]):
                raise ReportError(f"the folder {r['dest_dir']} is no longer there")
            rep_ = build(r["kind"], st.jload(r["filters"], {}), path=path)
            dest = _sched_file(r["dest_dir"], r["kind"], r["fmt"], now)
            render(rep_, r["fmt"], dest)
            res = {"id": r["id"], "file": dest}
            nxt = now + datetime.timedelta(hours=float(r["every_hours"]))
            result = f"ok: {os.path.basename(dest)}"
        except Exception as e:
            res = {"id": r["id"], "error": f"{type(e).__name__}: {e}"}
            nxt = now + datetime.timedelta(hours=min(1.0, float(r["every_hours"])))
            result = f"failed: {res['error']}"[:300]
        with st.Store(path) as conn:
            conn.execute("UPDATE report_schedules SET last_run = ?, last_result = ?, next_run = ? WHERE id = ?",
                         (_iso(now), result, _iso(nxt), r["id"]))
        ns.audit_log("scheduled report", target=f"schedule #{r['id']}", method="netscout 4.1 reports",
                     command=f"{r['kind']} as {r['fmt']}", ok="file" in res, detail=result)
        out.append(res)
    return out
