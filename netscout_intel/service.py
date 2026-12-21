"""NetScout 4.1 - the background monitoring service.

`NetScout service run` (or `python netscout.py service run`) is a separate process that keeps measuring when the
app is closed: the Observatory monitors, the Guardian analysis (anomalies, drift), due switch polls, the
automatic backup and scheduled reports. It is the same code the app uses - nothing is measured differently.

Talking to it
  There is no network socket. The service and the app share the local NetScout data store (a file only this
  user can read): the service writes its status and heartbeat there, and the app writes requests there ("stop",
  "reload"). Nothing outside this user account can reach it - secure by construction, no port, no password.

Safety
  It is read-only toward the network in exactly the way the app is: monitors, SNMP reads, scans of nothing it
  was not told to watch. It never powers off, blocks or reconfigures anything - those actions stay in the app,
  behind the operator's confirmation. One instance per user (a lock file + a live heartbeat); a stale lock left
  by a crash is taken over and the takeover is recorded.

Resources
  Low process priority (nice 10 / below-normal), a small fixed worker pool (1-8 threads), bounded queues; it
  sleeps between ticks. Errors in one round are recorded and retried with a growing pause (up to 5 minutes)
  instead of crashing; if the process itself dies, the OS restarts it (systemd / launchd / Task Scheduler).

Installing it to start at login is a separate, explicit step (install_plan() shows every file and command
first). Linux: a systemd USER unit (runs while you are logged in unless your admin enables lingering). macOS: a
LaunchAgent. Windows: a Task Scheduler task at log-on for this user (no administrator rights).
"""
import datetime
import json
import os
import secrets
import shlex
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import netscout as ns

from . import store as st

STATUS_KEY, REQUEST_KEY, CONFIG_KEY = "service_status", "service_request", "service_config"
HEARTBEAT_S = 15
STALE_AFTER_S = 90                      # no heartbeat for this long = not responding
REQUEST_POLL_S = 2
BACKOFF_MAX_S = 300
HOME = os.path.expanduser("~")
LOCK_FILE = os.path.join(HOME, ".netscout_service.lock")
LOG_FILE = os.path.join(HOME, ".netscout_service.log")
LOG_MAX_BYTES = 1024 * 1024
TASK_NAME = "NetScout Monitor"
UNIT_NAME = "netscout-monitor.service"
AGENT_LABEL = "ch.netscout.monitor"
DEFAULTS: Dict[str, Any] = {"version": 1, "analyze_every_min": 5, "backup_every_hours": 24, "switch_polls": True,
                            "reports": True, "workers": 2, "low_priority": True, "alerts": True}
LIMITS = {"analyze_every_min": (1, 120), "backup_every_hours": (0, 24 * 14), "workers": (1, 8)}


class ServiceError(Exception):
    pass


# ---------------------------------------------------------------- shared state (in the data store)
def _meta_get(conn, key: str, default: Any) -> Any:
    r = st.one(conn, "SELECT value FROM meta WHERE key = ?", (key,))
    return st.jload((r or {}).get("value"), default) if r else default


def _meta_put(conn, key: str, value: Any) -> None:
    conn.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                 (key, st.jdump(value)))


def config(path: Optional[str] = None) -> Dict[str, Any]:
    with st.Store(path) as conn:
        cfg = dict(DEFAULTS)
        cfg.update({k: v for k, v in (_meta_get(conn, CONFIG_KEY, {}) or {}).items() if k in DEFAULTS})
    return _clamp(cfg)


def _clamp(cfg: Dict[str, Any]) -> Dict[str, Any]:
    for k, (lo, hi) in LIMITS.items():
        try:
            cfg[k] = max(lo, min(hi, int(cfg[k])))
        except (TypeError, ValueError):
            cfg[k] = DEFAULTS[k]
    for k in ("switch_polls", "reports", "low_priority", "alerts"):
        cfg[k] = bool(cfg[k])
    cfg["version"] = DEFAULTS["version"]
    return cfg


def set_config(path: Optional[str] = None, **changes: Any) -> Dict[str, Any]:
    bad = [k for k in changes if k not in DEFAULTS or k == "version"]
    if bad:
        raise ServiceError(f"unknown setting(s): {', '.join(bad)}")
    with st.Store(path) as conn:
        cur = dict(DEFAULTS)
        cur.update(_meta_get(conn, CONFIG_KEY, {}) or {})
        cur.update(changes)
        cur = _clamp(cur)
        _meta_put(conn, CONFIG_KEY, cur)
    ns.audit_log("background service settings changed", target="service", method="netscout 4.1 service",
                 command=", ".join(f"{k}={v}" for k, v in sorted(changes.items())), ok=True)
    request("reload", path)
    return cur


def request(cmd: str, path: Optional[str] = None) -> Dict[str, Any]:
    """Ask the running service to 'stop' or 'reload' (it checks every few seconds)."""
    if cmd not in ("stop", "reload"):
        raise ServiceError("the service understands 'stop' and 'reload'")
    req = {"cmd": cmd, "ts": st.now_iso(), "id": secrets.token_hex(8)}
    with st.Store(path) as conn:
        _meta_put(conn, REQUEST_KEY, req)
    return req


def status(path: Optional[str] = None, now: Optional[float] = None) -> Dict[str, Any]:
    """What the app shows: running / not responding / stopped / never started - from the heartbeat."""
    now = time.time() if now is None else now
    with st.Store(path) as conn:
        s = _meta_get(conn, STATUS_KEY, {}) or {}
    if not s:
        return {"state": "never started", "running": False}
    age = now - float(s.get("heartbeat_epoch") or 0)
    if s.get("state") == "stopped":
        state = "stopped"
    elif age <= STALE_AFTER_S:
        state = "running"
    else:
        state = "not responding"
    return dict(s, state=state, running=state == "running", age_s=round(age, 1))


# ---------------------------------------------------------------- one instance per user
def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if ns.OS == "Windows":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.OpenProcess(0x1000, False, int(pid))            # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return False
            code = ctypes.c_ulong()
            ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
            k32.CloseHandle(h)
            return bool(ok) and code.value == 259                    # STILL_ACTIVE
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class Lock:
    def __init__(self, path: str = LOCK_FILE, alive: Callable[[int], bool] = _pid_alive):
        self.path, self.alive, self.held, self.took_over = path, alive, False, ""

    def acquire(self) -> None:
        for _ in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                try:
                    with open(self.path, encoding="utf-8") as f:
                        other = json.load(f)
                except (OSError, ValueError):
                    other = {}
                pid = int(other.get("pid") or 0)
                if pid and pid != os.getpid() and self.alive(pid):
                    raise ServiceError(f"the background service is already running (process {pid}) - "
                                       "one per user")
                self.took_over = f"a stale lock from process {pid or '?'} ({other.get('started', '?')})"
                try:
                    os.remove(self.path)
                except OSError:
                    pass
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"pid": os.getpid(), "started": st.now_iso()}, f)
            self.held = True
            return
        raise ServiceError("could not take the service lock")

    def release(self) -> None:
        if self.held:
            try:
                os.remove(self.path)
            except OSError:
                pass
            self.held = False


def _lower_priority() -> str:
    try:
        if ns.OS == "Windows":
            import ctypes
            ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x4000)
            return "below normal"
        os.nice(10)
        return "nice 10"
    except Exception:
        return "unchanged"


# ---------------------------------------------------------------- the service loop
class Service:
    def __init__(self, path: Optional[str] = None, clock: Callable[[], float] = time.time,
                 observatory_factory: Optional[Callable[..., Any]] = None, lock: Optional[Lock] = None,
                 log: Optional[Callable[[str], None]] = None, tick_s: float = 1.0):
        self.path, self.clock, self.tick_s = path, clock, tick_s
        self.observatory_factory = observatory_factory
        self.lock = lock or Lock()
        self.log = log or _log
        self.stop_event = threading.Event()
        self.cfg = dict(DEFAULTS)
        self.obs: Any = None
        self.started = ""
        self.counters: Dict[str, int] = {"analyses": 0, "alerts": 0, "backups": 0, "switch_polls": 0, "reports": 0,
                                         "errors": 0}
        self.last: Dict[str, str] = {}
        self.last_error = ""
        self._fails = 0
        self._next_try = 0.0
        self._last_beat = 0.0
        self._last_req = 0.0
        self._seen_req = ""
        self._last_backup_check = 0.0
        self._last_switch_check = 0.0
        self._last_report_check = 0.0

    # -- lifecycle
    def run(self, max_ticks: Optional[int] = None) -> int:
        self.lock.acquire()
        self.started = st.now_iso()
        prio = _lower_priority() if config(self.path)["low_priority"] else "unchanged"
        self.log(f"NetScout service {ns.VERSION} started (process {os.getpid()}, priority {prio})"
                 + (f" - took over {self.lock.took_over}" if self.lock.took_over else ""))
        ns.audit_log("background service started", target="service", method="netscout 4.1 service", ok=True,
                     detail=(f"took over {self.lock.took_over}" if self.lock.took_over else f"process {os.getpid()}"))
        with st.Store(self.path) as conn:                 # a request left from before this start is not for us
            self._seen_req = (_meta_get(conn, REQUEST_KEY, {}) or {}).get("id", "")
        self._install_signals()
        ticks = 0
        try:
            self._reload()
            self._beat(force=True)
            while not self.stop_event.is_set():
                self.round()
                ticks += 1
                if max_ticks is not None and ticks >= max_ticks:
                    break
                self.stop_event.wait(self.tick_s)
        finally:
            self._shutdown()
        return 0

    def stop(self) -> None:
        self.stop_event.set()

    def _install_signals(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        for name in ("SIGTERM", "SIGINT", "SIGBREAK", "SIGHUP"):
            sig = getattr(signal, name, None)
            if sig is not None:
                try:
                    signal.signal(sig, lambda *_a: self.stop())
                except (OSError, ValueError):
                    pass

    def _reload(self) -> None:
        self.cfg = config(self.path)
        if self.obs is None:
            make = self.observatory_factory
            if make is None:
                from netscout_intel import observatory as ob
                make = ob.Observatory
            self.obs = make(path=self.path, workers=self.cfg["workers"], on_event=self._on_event)
            self.obs.start()
        self.obs.detect_every = self.cfg["analyze_every_min"] * 60.0

    def _shutdown(self) -> None:
        try:
            if self.obs is not None:
                self.obs.stop(timeout=10)
        except Exception:
            pass
        try:
            self._beat(force=True, state="stopped")
        except Exception:
            pass
        self.lock.release()
        self.log("NetScout service stopped")
        try:
            ns.audit_log("background service stopped", target="service", method="netscout 4.1 service", ok=True)
        except Exception:
            pass

    # -- one round
    def round(self) -> None:
        now = self.clock()
        if now - self._last_req >= REQUEST_POLL_S:
            self._last_req = now
            self._check_request()
        if self.stop_event.is_set():
            return
        if now >= self._next_try:
            try:
                self._due_work(now)
                self._fails = 0
            except Exception as e:                     # recorded, retried later with a growing pause
                self._fails += 1
                self.counters["errors"] += 1
                self.last_error = f"{st.now_iso()}: {type(e).__name__}: {e}"[:300]
                pause = min(BACKOFF_MAX_S, 5 * 2 ** min(6, self._fails - 1))
                self._next_try = now + pause
                self.log(f"error (retry in {pause} s): {type(e).__name__}: {e}")
        self._beat()

    def _check_request(self) -> None:
        with st.Store(self.path) as conn:
            req = _meta_get(conn, REQUEST_KEY, {}) or {}
        if not req or req.get("id") == self._seen_req:
            return
        self._seen_req = req.get("id", "")
        if req.get("cmd") == "stop":
            self.log("stop requested by the app")
            self.stop()
        elif req.get("cmd") == "reload":
            self.log("settings reloaded")
            self._reload()

    def _due_work(self, now: float) -> None:
        if self.cfg["backup_every_hours"] and now - self._last_backup_check >= 600:
            self._last_backup_check = now
            from netscout_intel import datacare
            from netscout_intel import store as _st
            if os.path.exists(self.path or _st.DB_PATH):
                newest = next((b for b in datacare.list_backups() if b["verified"] == "yes"), None)
                age_h = ((datetime.datetime.now() - (st.parse_ts(newest["created"]) or datetime.datetime.now()))
                         .total_seconds() / 3600) if newest else None
                if age_h is None or age_h >= self.cfg["backup_every_hours"]:
                    man = datacare.backup("auto", path=self.path)
                    datacare.prune()
                    self.counters["backups"] += 1
                    self.last["backup"] = st.now_iso()
                    self.log(f"automatic backup: {man.get('name', man.get('path', ''))}")
        if self.cfg["switch_polls"] and now - self._last_switch_check >= 60:
            self._last_switch_check = now
            self._poll_switches()
        if self.cfg["reports"] and now - self._last_report_check >= 60:
            self._last_report_check = now
            from netscout_intel import reports
            run_due = getattr(reports, "run_due_schedules", None)
            if run_due is not None:
                for r in run_due(path=self.path) or []:
                    self.counters["reports"] += 1
                    self.last["report"] = st.now_iso()
                    self.log(f"scheduled report: {r.get('file') or r.get('error')}")

    def _poll_switches(self) -> None:
        from netscout_intel import infra
        nowdt = datetime.datetime.now()
        with st.Store(self.path) as conn:
            devs = st.rows(conn, "SELECT id, ip, poll_minutes, last_poll FROM infra_devices WHERE enabled = 1")
        for d in devs:
            last = st.parse_ts(d["last_poll"])
            if last and nowdt - last < datetime.timedelta(minutes=int(d["poll_minutes"] or 15)):
                continue
            if self.stop_event.is_set():
                return
            try:
                infra.poll(d["id"], cancel=self.stop_event)
                self.counters["switch_polls"] += 1
                self.last["switch_poll"] = st.now_iso()
            except Exception as e:
                self.log(f"switch {d['ip']}: {type(e).__name__}: {e}")

    def _on_event(self, kind: str, target: Dict[str, Any], detail: Dict[str, Any]) -> None:
        """Called from Observatory threads: credible anomalies go out through the alert channels."""
        if kind != "anomaly":
            return
        self.counters["analyses"] += 1
        if not self.cfg.get("alerts"):
            return
        try:
            res = ns.guardian_dispatch([{"severity": "alert", "text": f"{detail.get('subject')}: "
                                                                     f"{str(detail.get('explanation', ''))[:240]}"}])
            if res:
                self.counters["alerts"] += 1
                self.last["alert"] = st.now_iso()
        except Exception as e:
            self.log(f"alert not sent: {e}")

    def _beat(self, force: bool = False, state: str = "running") -> None:
        now = self.clock()
        if not force and now - self._last_beat < HEARTBEAT_S:
            return
        self._last_beat = now
        obs = self.obs
        s = {"state": state, "pid": os.getpid(), "version": ns.VERSION, "started": self.started,
             "heartbeat": st.now_iso(), "heartbeat_epoch": time.time(), "host": ns.platform.node() if hasattr(ns, "platform") else "",
             "config": self.cfg, "counters": dict(self.counters), "last": dict(self.last),
             "last_error": self.last_error, "failing_rounds": self._fails,
             "monitor_runs": getattr(obs, "runs", 0), "monitor_errors": getattr(obs, "errors", 0),
             "observatory": bool(obs is not None and getattr(obs, "running", False))}
        with st.Store(self.path) as conn:
            _meta_put(conn, STATUS_KEY, s)


# ---------------------------------------------------------------- logging (bounded)
def _log(msg: str) -> None:
    line = f"{st.now_iso()}  {msg}\n"
    try:
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > LOG_MAX_BYTES:
            os.replace(LOG_FILE, LOG_FILE + ".1")
        fd = os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        pass


def log_tail(lines: int = 40) -> List[str]:
    try:
        with open(LOG_FILE, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()[-lines:]
    except OSError:
        return []


# ---------------------------------------------------------------- starting it, installing it
def command(frozen: Optional[bool] = None) -> List[str]:
    """The command that runs the service: the built program, or this Python with netscout.py."""
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    if frozen:
        return [sys.executable, "service", "run"]
    py = sys.executable
    if ns.OS == "Windows" and py.lower().endswith("python.exe"):
        w = py[:-10] + "pythonw.exe"
        if os.path.exists(w):
            py = w                                   # no console window
    return [py, os.path.abspath(ns.__file__), "service", "run"]


def start_detached(path: Optional[str] = None) -> Tuple[bool, str]:
    """Start the service now, in the background, until log-out or STOP (not at the next login)."""
    if status(path)["running"]:
        return False, "The background service is already running."
    argv = command()
    kw: Dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
                          "close_fds": True}
    if ns.OS == "Windows":
        kw["creationflags"] = 0x00000008 | 0x00000200 | 0x08000000   # DETACHED | NEW_PROCESS_GROUP | NO_WINDOW
    else:
        kw["start_new_session"] = True
    try:
        p = subprocess.Popen(argv, **kw)
    except OSError as e:
        return False, f"Could not start it: {e}"
    ns.audit_log("background service start requested", target="service", method="netscout 4.1 service", ok=True,
                 detail=f"process {p.pid}")
    return True, f"Started (process {p.pid}). It keeps measuring when NetScout is closed, until you log out or STOP it."


def install_plan(os_name: Optional[str] = None, argv: Optional[List[str]] = None, home: str = HOME) -> Dict[str, Any]:
    """Every file and command that installing 'start at login' would write and run - shown before doing it."""
    os_name = os_name or ns.OS
    argv = argv or command()
    if os_name == "Linux":
        unit_path = os.path.join(home, ".config", "systemd", "user", UNIT_NAME)
        unit = ("[Unit]\nDescription=NetScout background monitoring (read-only network monitors)\n"
                "After=network-online.target\n\n[Service]\nType=simple\n"
                f"ExecStart={' '.join(shlex.quote(a) for a in argv)}\n"
                "Restart=on-failure\nRestartSec=30\nNice=10\nIOSchedulingClass=idle\n\n"
                "[Install]\nWantedBy=default.target\n")
        return {"os": os_name, "files": {unit_path: unit},
                "commands": [["systemctl", "--user", "daemon-reload"],
                             ["systemctl", "--user", "enable", "--now", UNIT_NAME]],
                "uninstall": [["systemctl", "--user", "disable", "--now", UNIT_NAME]], "remove": [unit_path],
                "note": "A systemd USER service: it runs while you are logged in. To keep it running after log-out, "
                        "an administrator can run 'loginctl enable-linger <you>' (NetScout does not do that)."}
    if os_name == "Darwin":
        plist_path = os.path.join(home, "Library", "LaunchAgents", AGENT_LABEL + ".plist")
        args = "".join(f"\n        <string>{_xml(a)}</string>" for a in argv)
        plist = ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                 '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n'
                 f"    <key>Label</key>\n    <string>{AGENT_LABEL}</string>\n"
                 f"    <key>ProgramArguments</key>\n    <array>{args}\n    </array>\n"
                 "    <key>RunAtLoad</key>\n    <true/>\n"
                 "    <key>KeepAlive</key>\n    <dict>\n        <key>SuccessfulExit</key>\n        <false/>\n    </dict>\n"
                 "    <key>ThrottleInterval</key>\n    <integer>30</integer>\n"
                 "    <key>ProcessType</key>\n    <string>Background</string>\n"
                 "    <key>Nice</key>\n    <integer>10</integer>\n</dict>\n</plist>\n")
        return {"os": os_name, "files": {plist_path: plist},
                "commands": [["launchctl", "load", "-w", plist_path]],
                "uninstall": [["launchctl", "unload", "-w", plist_path]], "remove": [plist_path],
                "note": "A LaunchAgent: it starts when you log in and is restarted by macOS if it stops unexpectedly."}
    if os_name == "Windows":
        xml_path = os.path.join(home, "AppData", "Local", "NetScout", "netscout-monitor-task.xml")
        exe, rest = argv[0], " ".join(f'"{a}"' if " " in a else a for a in argv[1:])
        xml = ('<?xml version="1.0" encoding="UTF-16"?>\n'
               '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
               "  <RegistrationInfo><Description>NetScout background monitoring (read-only network monitors)"
               "</Description></RegistrationInfo>\n"
               "  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\n"
               "  <Principals><Principal id=\"Author\"><LogonType>InteractiveToken</LogonType>"
               "<RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n"
               "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
               "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
               "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
               "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority>"
               "<RestartOnFailure><Interval>PT1M</Interval><Count>10</Count></RestartOnFailure></Settings>\n"
               f"  <Actions Context=\"Author\"><Exec><Command>{_xml(exe)}</Command><Arguments>{_xml(rest)}"
               "</Arguments></Exec></Actions>\n</Task>\n")
        return {"os": os_name, "files": {xml_path: xml},
                "commands": [["schtasks", "/Create", "/TN", TASK_NAME, "/XML", xml_path, "/F"],
                             ["schtasks", "/Run", "/TN", TASK_NAME]],
                "uninstall": [["schtasks", "/End", "/TN", TASK_NAME], ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"]],
                "remove": [xml_path],
                "note": "A Task Scheduler task for your account at log-on, below-normal priority, restarted if it "
                        "fails. No administrator rights are needed."}
    raise ServiceError(f"installing the service is not supported on {os_name}")


def _xml(s: str) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _run_all(cmds: List[List[str]], runner: Callable[..., Any]) -> List[Tuple[str, bool, str]]:
    out = []
    for c in cmds:
        try:
            r = runner(c, capture_output=True, text=True, errors="replace", timeout=60, **ns.NOWIN)
            out.append((" ".join(c), r.returncode == 0, (r.stderr or r.stdout or "").strip()[:200]))
        except (OSError, subprocess.SubprocessError) as e:
            out.append((" ".join(c), False, str(e)[:200]))
    return out


def install(confirm: bool, plan: Optional[Dict[str, Any]] = None,
            runner: Callable[..., Any] = subprocess.run) -> Dict[str, Any]:
    """Write the plan's files and run its commands - only with confirm=True (the operator saw install_plan())."""
    if not confirm:
        raise ServiceError("installing needs the operator's confirmation")
    plan = plan or install_plan()
    for p, text in plan["files"].items():
        os.makedirs(os.path.dirname(p), exist_ok=True)
        enc = "utf-16" if p.endswith(".xml") else "utf-8"
        with open(p, "w", encoding=enc, newline="\n" if enc == "utf-8" else None) as f:
            f.write(text)
    res = _run_all(plan["commands"], runner)
    ok = all(r[1] for r in res)
    ns.audit_log("background service installed (start at login)", target="service", method=plan["os"], ok=ok,
                 command="; ".join(r[0] for r in res), detail="; ".join(r[2] for r in res if not r[1])[:300])
    return {"ok": ok, "steps": res, "note": plan["note"]}


def uninstall(confirm: bool, plan: Optional[Dict[str, Any]] = None,
              runner: Callable[..., Any] = subprocess.run) -> Dict[str, Any]:
    if not confirm:
        raise ServiceError("removing needs the operator's confirmation")
    plan = plan or install_plan()
    res = _run_all(plan["uninstall"], runner)
    for p in plan["remove"]:
        try:
            os.remove(p)
        except OSError:
            pass
    ns.audit_log("background service removed from login", target="service", method=plan["os"], ok=True,
                 command="; ".join(r[0] for r in res))
    return {"ok": True, "steps": res}


# ---------------------------------------------------------------- command line
def cli(action: str, path: Optional[str] = None) -> int:
    """service run | start | stop | status | install | uninstall (install/uninstall print the plan; they need --yes)."""
    if action == "run":
        try:
            return Service(path).run()
        except ServiceError as e:
            print(f"NetScout service: {e}")
            return 3
    if action == "start":
        ok, msg = start_detached(path)
        print(msg)
        return 0 if ok else 1
    if action == "stop":
        request("stop", path)
        print("Stop requested - the service stops within a few seconds.")
        return 0
    if action == "status":
        s = status(path)
        print(f"state: {s['state']}")
        for k in ("pid", "version", "started", "heartbeat", "last_error"):
            if s.get(k):
                print(f"{k}: {s[k]}")
        for k, v in (s.get("counters") or {}).items():
            print(f"{k}: {v}")
        return 0 if s.get("running") else 1
    raise ServiceError(f"unknown action {action!r}")
