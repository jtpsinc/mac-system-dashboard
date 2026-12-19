"""More dashboard features: memory growth, quitting apps, disk breakdown, data usage,
Time Machine, remote access, crash log, devices on the network, and home-screen icons."""
import ipaddress, json, os, re, socket, struct, subprocess, threading, time, zlib
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import features as F

HOME = os.path.expanduser("~")
lock = threading.Lock()
state = {"mem_growth": {"watching_since": time.time(), "apps": []}, "disk": {"status": "waiting"},
         "usage": {}, "timemachine": {}, "ups": None, "remote": {}, "crashes": [], "lan": {"status": "waiting"}}
run = F.run


def db():
    c = F.conn
    with F.db_lock:
        c.execute("CREATE TABLE IF NOT EXISTS usage (day TEXT, app TEXT, rx INTEGER, tx INTEGER, PRIMARY KEY (day, app))")
        c.execute("CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, name TEXT, first_seen INTEGER, last_seen INTEGER)")
        c.commit()
    return c


# ======================= memory growth (possible leaks) =======================
mem_series = {}            # pid -> {"name", "pts": deque[(t, bytes)]}
_mem = {"last": 0, "notified": set()}
known_pids = {}            # pid -> name, from the latest process list


def track_memory(rows):
    known_pids.clear()
    known_pids.update({r["pid"]: r["name"] for r in rows})
    t = time.time()
    if t - _mem["last"] < 60:
        return
    _mem["last"] = t
    seen = set()
    for r in rows:
        e = mem_series.setdefault(r["pid"], {"name": r["name"], "pts": deque(maxlen=360)})   # 6 hours
        e["name"] = r["name"]
        e["pts"].append((t, r["mem"]))
        seen.add(r["pid"])
    for pid in list(mem_series):
        if pid not in seen:
            del mem_series[pid]
    apps = []
    for pid, e in mem_series.items():
        pts = list(e["pts"])
        if len(pts) < 20:
            continue
        n = len(pts)
        xs = [p[0] - pts[0][0] for p in pts]
        ys = [p[1] for p in pts]
        mx, my = sum(xs) / n, sum(ys) / n
        sxx = sum((x - mx) ** 2 for x in xs) or 1
        sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
        syy = sum((y - my) ** 2 for y in ys) or 1
        slope = sxy / sxx * 3600                      # bytes per hour
        r2 = sxy * sxy / (sxx * syy)
        growth = ys[-1] - min(ys)
        span = xs[-1]
        if slope < 50e6 or growth < 100e6:
            continue
        leak = span >= 3600 and slope >= 100e6 and growth >= 300e6 and r2 >= 0.8 and ys[-1] >= 300e6
        apps.append({"pid": pid, "name": e["name"], "now": ys[-1], "growth": growth, "per_hour": slope,
                     "minutes": round(span / 60), "steady": round(r2, 2), "leak": leak})
        if leak and pid not in _mem["notified"] and F.config["watch"].get("leak"):
            _mem["notified"].add(pid)
            F.notice("leak", "warning", f"{e['name']} keeps using more memory ({ys[-1] / 1e9:.1f} GB, "
                     f"+{slope / 1e6:.0f} MB an hour). Quitting and reopening it should free that memory.")
    apps.sort(key=lambda a: -a["per_hour"])
    with lock:
        state["mem_growth"] = {"watching_since": state["mem_growth"]["watching_since"], "apps": apps[:10]}


# ======================= quit apps =======================
NEVER_QUIT = {"kernel_task", "launchd", "WindowServer", "loginwindow", "python3", "Python", "sysdash-helper"}


def quit_app(pid, force=False):
    name = known_pids.get(pid)
    if name is None:
        return False, "That app isn't running any more."
    if name in NEVER_QUIT or pid in (os.getpid(), 0, 1):
        return False, f"{name} is part of macOS (or this dashboard) and can't be quit from here."
    out = run([F.HELPER, "quit", str(pid)] + (["force"] if force else []), timeout=10)
    try:
        r = json.loads(out)
    except ValueError:
        return False, "The quit helper didn't answer."
    if r.get("ok"):
        verb = "Force quit" if force else "Asked to quit"
        return True, f"{verb}: {name}." + ("" if force else " If it has unsaved work it may ask you first.")
    if r.get("error") == "EPERM":
        return False, f"{name} belongs to macOS or another user, so it can't be quit from here."
    return False, f"Couldn't quit {name}."


# ======================= disk breakdown =======================
PROTECTED = ["Desktop", "Documents", "Downloads", "Pictures", "Movies", "Music", "Library/Containers",
             "Library/Group Containers", "Library/Mobile Documents", "Library/Mail", "Library/Messages",
             "Library/Safari", "Library/Application Support/MobileSync", "Library/Photos", "Library/CloudStorage"]
CLEANUP = [
    ("Library/Caches", "App caches", "Safe to delete. Apps rebuild them, so this space slowly comes back."),
    (".Trash", "Trash", "Empty the Trash in Finder to get this back."),
    ("Downloads", "Downloads folder", "Old installers and disk images often pile up here."),
    ("Library/Developer/Xcode/DerivedData", "Xcode build files", "Safe to delete. Xcode rebuilds them."),
    ("Library/Developer/CoreSimulator", "iOS simulators", "Delete unused simulators in Xcode, or run: xcrun simctl delete unavailable"),
    ("Library/Developer/Xcode/iOS DeviceSupport", "Xcode device support", "Safe to delete for iOS versions you no longer use."),
    ("Library/Application Support/MobileSync/Backup", "iPhone/iPad backups", "Manage in Finder: select the device, then Manage Backups."),
    ("Library/Logs", "Logs", "Usually safe to delete."),
    ("Library/Application Support/Steam/steamapps", "Steam games", "Uninstall games you don't play from Steam."),
]
_disk_req = threading.Event()


def _protected(rel):
    return any(rel == p or rel.startswith(p + "/") for p in PROTECTED)


def _du_children(path):
    """Sizes of path's direct children and the total, in one `du` pass."""
    out = run(["nice", "-n", "15", "du", "-k", "-x", "-d", "1", path], timeout=1800)
    kids, total = {}, 0
    for line in out.splitlines():
        size, _, p = line.partition("\t")
        if not size.isdigit():
            continue
        if p.rstrip("/") == path.rstrip("/"):
            total = int(size) * 1024
        else:
            kids[p] = int(size) * 1024
    return kids, total


def disk_scan():
    allow = F.config.get("disk_protected")
    with lock:
        state["disk"] = dict(state["disk"], status="scanning", started=time.time())
    folders, groups, skipped = [], {}, []

    def measure(path, group, label=None):
        rel = os.path.relpath(path, HOME) if path.startswith(HOME) else path
        if path.startswith(HOME) and _protected(rel) and not allow:
            skipped.append(rel)
            return
        if os.path.islink(path):
            return
        if os.path.isdir(path):
            kids, total = _du_children(path)
            for k, v in kids.items():
                krel = os.path.relpath(k, HOME) if k.startswith(HOME) else k
                if v >= 200e6:
                    folders.append({"path": k, "label": krel, "bytes": v, "group": group})
        else:
            try:
                total = os.lstat(path).st_size
            except OSError:
                return
        groups[group] = groups.get(group, 0) + total
        if total >= 200e6:
            folders.append({"path": path, "label": label or rel, "bytes": total, "group": group, "top": True})

    measure("/Applications", "Apps")
    for name in sorted(os.listdir(HOME)):
        if name == "Library":
            continue
        measure(os.path.join(HOME, name), "Your files" if not name.startswith(".") else "Hidden files in your home folder")
    lib = os.path.join(HOME, "Library")
    for name in sorted(os.listdir(lib)):
        measure(os.path.join(lib, name), "App data (your Library folder)")
    for p in ("/Library", "/Users/Shared", "/usr/local", "/opt"):
        if os.path.exists(p):
            measure(p, "Shared app data & tools")
    try:
        groups["Swap & sleep files"] = sum(os.lstat(os.path.join("/private/var/vm", f)).st_size
                                           for f in os.listdir("/private/var/vm"))
    except OSError:
        pass

    # cleanup candidates
    cleanup = []
    for rel, label, hint in CLEANUP:
        p = os.path.join(HOME, rel)
        if not os.path.exists(p) or (_protected(rel) and not allow):
            continue
        out = run(["nice", "-n", "15", "du", "-sk", "-x", p], timeout=900).split("\t")[0]
        if out.isdigit() and int(out) * 1024 >= 50e6:
            cleanup.append({"path": p, "label": label, "bytes": int(out) * 1024, "hint": hint})
    cleanup.sort(key=lambda c: -c["bytes"])

    # big files (Spotlight index; skips folders macOS protects unless allowed)
    files = []
    for line in run(["mdfind", "-onlyin", HOME, "kMDItemFSSize > 1000000000"], timeout=120).splitlines():
        rel = os.path.relpath(line, HOME)
        if _protected(rel) and not allow:
            continue
        try:
            st = os.stat(line)
            files.append({"path": line, "label": rel, "bytes": st.st_size, "modified": st.st_mtime})
        except OSError:
            pass
    files.sort(key=lambda f: -f["bytes"])

    usage = os.statvfs("/System/Volumes/Data")
    total = usage.f_blocks * usage.f_frsize
    used = total - usage.f_bavail * usage.f_frsize
    measured = sum(groups.values())
    cats = sorted(({"name": k, "bytes": v} for k, v in groups.items() if v > 0), key=lambda c: -c["bytes"])
    cats.append({"name": "macOS & everything else" if allow else "Protected folders, macOS & everything else",
                 "bytes": max(used - measured, 0)})
    # folders: drop parents whose children are also listed, keep the 20 biggest
    folders.sort(key=lambda f: -f["bytes"])
    shown = []
    for f in folders:
        if any(o["path"].startswith(f["path"].rstrip("/") + "/") for o in folders if o is not f) and f.get("top"):
            continue
        shown.append(f)
    with lock:
        state["disk"] = {"status": "done", "time": time.time(), "total": total, "used": used,
                         "categories": cats, "folders": shown[:20], "files": files[:15], "cleanup": cleanup,
                         "skipped": sorted(set(skipped)), "protected_allowed": bool(allow)}


def disk_loop():
    time.sleep(90)
    while True:
        try:
            disk_scan()
        except Exception as e:
            with lock:
                state["disk"] = {"status": "error", "error": str(e)}
        _disk_req.wait(12 * 3600)
        _disk_req.clear()


def request_disk_scan():
    if state["disk"].get("status") == "scanning":
        return False
    _disk_req.set()
    return True


def reveal(path):
    d = state["disk"]
    allowed = {x["path"] for k in ("folders", "files", "cleanup") for x in d.get(k, [])}
    if path not in allowed:
        return False
    subprocess.Popen(["open", "-R", path])
    return True


# ======================= data usage totals =======================
_usage_buf, _usage_lock = {}, threading.Lock()


def add_usage(items):
    """items: [(app, bytes_down, bytes_up)] for the last second."""
    day = time.strftime("%Y-%m-%d")
    with _usage_lock:
        for app, rx, tx in items:
            b = _usage_buf.setdefault((day, app), [0, 0])
            b[0] += rx
            b[1] += tx


def usage_loop():
    c = db()
    while True:
        time.sleep(60)
        with _usage_lock:
            buf = dict(_usage_buf)
            _usage_buf.clear()
        with F.db_lock:
            for (day, app), (rx, tx) in buf.items():
                c.execute("INSERT INTO usage VALUES (?, ?, ?, ?) ON CONFLICT(day, app) DO UPDATE SET "
                          "rx = rx + excluded.rx, tx = tx + excluded.tx", (day, app, int(rx), int(tx)))
            c.commit()
            today = time.strftime("%Y-%m-%d")
            month = time.strftime("%Y-%m")
            prev_m = time.strftime("%Y-%m", time.localtime(time.mktime(time.strptime(month + "-01", "%Y-%m-%d")) - 86400))
            since = time.strftime("%Y-%m-%d", time.localtime(time.time() - 29 * 86400))
            days = c.execute("SELECT day, SUM(rx), SUM(tx) FROM usage WHERE day >= ? GROUP BY day ORDER BY day", (since,)).fetchall()
            tot = lambda where, arg: c.execute(f"SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM usage WHERE {where}", (arg,)).fetchone()
            apps = c.execute("SELECT app, SUM(rx), SUM(tx) FROM usage WHERE day LIKE ? GROUP BY app "
                             "ORDER BY SUM(rx) + SUM(tx) DESC LIMIT 10", (month + "%",)).fetchall()
            first = c.execute("SELECT MIN(day) FROM usage").fetchone()[0]
            summary = {"today": tot("day = ?", today), "month": tot("day LIKE ?", month + "%"),
                       "last_month": tot("day LIKE ?", prev_m + "%"), "last_month_name": prev_m,
                       "days": [{"day": d, "down": rx, "up": tx} for d, rx, tx in days],
                       "apps": [{"name": a, "down": rx, "up": tx} for a, rx, tx in apps], "since": first}
            c.execute("DELETE FROM usage WHERE day < ?", (time.strftime("%Y-%m-%d", time.localtime(time.time() - 400 * 86400)),))
        with lock:
            state["usage"] = summary


# ======================= Time Machine =======================
def timemachine():
    info = run(["tmutil", "destinationinfo"])
    if "No destinations" in info or not info.strip():
        return {"configured": False}
    dests, cur = [], {}
    for line in info.splitlines():
        if line.startswith("===") or line.startswith(">>>"):
            if cur:
                dests.append(cur)
            cur = {}
        k, sep, v = line.partition(":")
        if sep:
            cur[k.strip()] = v.strip()
    if cur:
        dests.append(cur)
    st = run(["tmutil", "status"])
    running = "Running = 1" in st
    pct = re.search(r'Percent = "?([\d.]+)', st)
    phase = re.search(r'BackupPhase = (\w+)', st)
    last = None
    try:
        import plistlib
        with open("/Library/Preferences/com.apple.TimeMachine.plist", "rb") as f:
            pl = plistlib.load(f)
        auto = pl.get("AutoBackup")
        for d in pl.get("Destinations", []):
            for s in d.get("SnapshotDates", []) or []:
                ts = s.timestamp()
                last = max(last or 0, ts)
    except Exception:
        auto = None
    lb = run(["tmutil", "latestbackup"]).strip()
    m = re.search(r"(\d{4}-\d{2}-\d{2}-\d{6})", lb)
    if m:
        last = max(last or 0, time.mktime(time.strptime(m.group(1), "%Y-%m-%d-%H%M%S")))
    out = []
    for d in dests:
        e = {"name": d.get("Name"), "kind": d.get("Kind"), "mount": d.get("Mount Point")}
        if e["mount"] and os.path.exists(e["mount"]):
            try:
                v = os.statvfs(e["mount"])
                e["total"], e["free"] = v.f_blocks * v.f_frsize, v.f_bavail * v.f_frsize
            except OSError:
                pass
        out.append(e)
    snaps = [l for l in run(["tmutil", "listlocalsnapshotdates", "/"]).splitlines()[1:] if l.strip()]
    return {"configured": True, "destinations": out, "running": running,
            "percent": round(float(pct.group(1)) * 100) if pct and running and 0 <= float(pct.group(1)) <= 1 else None,
            "phase": phase.group(1) if phase else None, "last": last, "auto": auto, "local_snapshots": len(snaps)}


# ======================= remote access =======================
def _listening(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def remote():
    ard = bool(run(["pgrep", "-x", "ARDAgent"]).strip())
    screen = _listening(5900)
    crd_enabled = os.path.exists("/Library/PrivilegedHelperTools/org.chromium.chromoting.me2me_enabled")
    crd_installed = os.path.exists("/Library/PrivilegedHelperTools/ChromeRemoteDesktopHost.app")
    crd_host = bool(run(["pgrep", "-f", "remoting_me2me_host"]).strip())
    services = [
        {"key": "ssh", "name": "Remote Login (SSH)", "on": _listening(22), "where": "System Settings → General → Sharing → Remote Login"},
        {"key": "screen", "name": "Screen Sharing", "on": screen and not ard, "locked": ard,
         "detail": "handled by Remote Management" if ard else None,
         "where": "System Settings → General → Sharing → Screen Sharing"},
        {"key": "ard", "name": "Remote Management", "on": ard, "where": "System Settings → General → Sharing → Remote Management"},
        {"name": "Chrome Remote Desktop", "on": crd_enabled and crd_installed, "installed": crd_installed,
         "detail": ("online and ready" if crd_host else "enabled, host not running") if crd_enabled else "installed, turned off",
         "where": "remotedesktop.google.com/access"},
    ]
    sessions = []
    for line in run(["netstat", "-an", "-p", "tcp"]).splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[-1] == "ESTABLISHED":
            local, peer = parts[3], parts[4]
            port = local.rsplit(".", 1)[-1]
            ip = peer.rsplit(".", 1)[0]
            if port in ("22", "5900") and not ip.startswith("127.") and ip != "::1":
                sessions.append({"service": "SSH" if port == "22" else "Screen Sharing", "from": ip})
    logins = []
    for line in run(["last", "-30"]).splitlines():
        if not line.strip() or line.startswith(("reboot", "shutdown", "wtmp")) or line.split()[0] == "root":
            continue
        m = re.match(r"(\S+)\s+(\S+)\s+(\S+)?\s*(\w{3} \w{3}\s+\d+ \d+:\d+)\s+(.*)$", line)
        if m:
            user, tty, host, when, rest = m.groups()
            if host and re.match(r"\w{3}$", host):     # no host column: it was the weekday
                host = None
            rest = rest.strip()
            d = re.search(r"\((?:(\d+)\+)?(\d+):(\d+)\)", rest)
            length = ("still logged in" if "still" in rest else
                      " ".join(x for x in ((d.group(1) + "d") if d.group(1) else "", str(int(d.group(2))) + "h" if int(d.group(2)) else "",
                                           str(int(d.group(3))) + "m") if x) if d else rest)
            logins.append({"user": user, "how": "At the Mac" if tty == "console" else ("Remote" if host else "Terminal / SSH"),
                           "from": host, "when": when, "length": length})
    host = run(["scutil", "--get", "LocalHostName"]).strip()
    return {"services": services, "sessions": sessions, "logins": logins[:12],
            "control": {"host": (host + ".local") if host else None, "screen_on": screen,
                        "user": os.environ.get("USER"), "ready": remote_ready(),
                        "setup": REMOTE_SETUP_CMD, "undo": REMOTE_UNDO_CMD, "windows": windows_info()}}


# ======================= remote control =======================
REMOTE_BIN = "/usr/local/libexec/sysdash-remote"
_REMOTE_SUDOERS = f"{os.environ.get('USER', 'you')} ALL=(root) NOPASSWD: {REMOTE_BIN}"
REMOTE_SETUP_CMD = (f"sudo mkdir -p /usr/local/libexec && sudo install -o root -g wheel -m 755 '{os.path.join(F.HERE, 'remotectl.sh')}' {REMOTE_BIN}"
                    f" && echo '{_REMOTE_SUDOERS}' | sudo tee /etc/sudoers.d/sysdash-remote >/dev/null && sudo chmod 440 /etc/sudoers.d/sysdash-remote")
REMOTE_UNDO_CMD = f"sudo rm {REMOTE_BIN} /etc/sudoers.d/sysdash-remote"
_remote_ready = {"ok": None, "t": 0}
POWER_WORDS = {"bootcamp": "Restarted the Mac in Windows (Boot Camp)", "sleep": "Put the Mac to sleep", "lock": "Locked the screen", "restart": "Restarted the Mac", "shutdown": "Shut down the Mac"}
SHARE_NAMES = {"ssh": "Remote Login (SSH)", "screen": "Screen Sharing", "ard": "Remote Management"}


_win = {"t": 0, "v": None}


def windows_info():
    """Is there a Boot Camp Windows partition, and does the installed root tool know how to start it?"""
    if time.time() - _win["t"] > 300 or _win["v"] is None:
        found = bool(re.search(r"Microsoft Basic Data\s+BOOTCAMP", run(["diskutil", "list", "internal"])))
        try:
            tool = "bootcamp" in open(REMOTE_BIN).read()
        except OSError:
            tool = False
        _win.update(t=time.time(), v={"found": found, "tool": tool})
    return _win["v"]


def remote_ready():
    if _remote_ready["ok"] is None or time.time() - _remote_ready["t"] > 30:
        ok = os.path.exists(REMOTE_BIN) and subprocess.run(["sudo", "-n", "-l", REMOTE_BIN], capture_output=True).returncode == 0
        _remote_ready.update(ok=ok, t=time.time())
    return _remote_ready["ok"]


def power(action, who):
    """Sleep and lock need no special rights; restart and shut down go through the root tool.
    Everything runs a second later so the page gets its answer first."""
    if action not in POWER_WORDS:
        return False, "Unknown action."
    if action in ("restart", "shutdown") and not remote_ready():
        return False, "Restart and shut down need the one-time setup first."
    if action == "bootcamp":
        # With System Integrity Protection on, macOS only lets Startup Disk settings (which asks for an
        # administrator password) choose Windows; command-line tools are refused. So open it, on the Mac's screen.
        if not windows_info()["found"]:
            return False, "There's no Boot Camp Windows partition on this Mac."
        subprocess.run(["open", "x-apple.systempreferences:com.apple.Startup-Disk-Settings.extension"], capture_output=True)
        F.log_event("power", f"Opened Startup Disk settings to start Windows ({who})")
        return True, "Startup Disk settings is open on the Mac's screen: choose BOOTCAMP (Windows), click Restart, and enter your password."
    cmd = {"sleep": ["pmset", "sleepnow"], "lock": [F.HELPER, "lock"],
           "restart": ["sudo", "-n", REMOTE_BIN, "restart"], "shutdown": ["sudo", "-n", REMOTE_BIN, "shutdown"]}[action]
    F.log_event("power", f"{POWER_WORDS[action]} from the dashboard ({who})")
    threading.Timer(1.5, lambda: subprocess.run(cmd, capture_output=True)).start()
    return True, {"sleep": "Going to sleep…", "lock": "Locking the screen…",
                  "restart": "Restarting…", "shutdown": "Shutting down…"}[action]


def sharing(service, on, who):
    if service not in SHARE_NAMES:
        return False, "Unknown service."
    if not remote_ready():
        return False, "These switches need the one-time setup first."
    r = subprocess.run(["sudo", "-n", REMOTE_BIN, service, "on" if on else "off"], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip() or "macOS didn't accept the change."
    F.log_event("sharing", f"Turned {SHARE_NAMES[service]} {'on' if on else 'off'} from the dashboard ({who})")
    return True, f"{SHARE_NAMES[service]} is now {'on' if on else 'off'}."


# ======================= crash log =======================
REPORT_DIRS = [os.path.join(HOME, "Library/Logs/DiagnosticReports"), "/Library/Logs/DiagnosticReports"]
_crash = {"seen": None}


def _classify(path):
    name = os.path.basename(path)
    low = name.lower()
    app = re.match(r"(.+?)[-_]\d{4}-\d{2}-\d{2}", name)
    app = app.group(1) if app else name.rsplit(".", 1)[0]
    info = {"file": name, "app": app, "t": os.path.getmtime(path)}
    if "panic" in low:
        return dict(info, kind="Kernel panic", level="critical", app="macOS", detail="The Mac restarted after a serious error.")
    if low.endswith(".diag"):
        what = ("used a lot of CPU for a long time" if "cpu_resource" in low else
                "wrote a lot to the disk" if "diskwrites" in low else
                "woke the CPU too often" if "wakeups" in low else "used too many resources")
        return dict(info, kind="Heavy resource use", level="info", detail=f"{app} {what}.")
    if low.endswith((".hang", ".spin")):
        return dict(info, kind="Froze", level="warning", detail=f"{app} stopped responding.")
    if not low.endswith(".ips"):
        return None
    try:
        with open(path) as f:
            head = json.loads(f.readline())
            bt = str(head.get("bug_type"))
            if bt == "298":
                body = json.loads(f.read())
                big = body.get("largestProcess")
                return dict(info, kind="Low memory", level="warning", app="macOS",
                            detail="Memory ran out, so macOS closed apps" + (f" (the biggest was {big})." if big else "."))
            if bt in ("309", "109"):
                app = head.get("app_name") or head.get("name") or app
                return dict(info, kind="Crashed", level="warning", app=app, detail=f"{app} quit unexpectedly.")
            if bt == "210":
                return dict(info, kind="Kernel panic", level="critical", app="macOS", detail="The Mac restarted after a serious error.")
            if bt in ("288", "409", "385"):
                return dict(info, kind="Froze", level="warning", detail=f"{app} stopped responding.")
    except (OSError, ValueError):
        return None
    return None


def crash_scan():
    found = []
    cutoff = time.time() - 30 * 86400
    for d in REPORT_DIRS:
        for sub in (d, os.path.join(d, "Retired")):
            try:
                names = os.listdir(sub)
            except OSError:
                continue
            for n in names:
                p = os.path.join(sub, n)
                try:
                    if os.path.isfile(p) and os.path.getmtime(p) >= cutoff:
                        c = _classify(p)
                        if c:
                            found.append(c)
                except OSError:
                    pass
    found.sort(key=lambda c: -c["t"])
    if _crash["seen"] is not None and F.config["watch"].get("crash"):
        for c in found:
            if c["file"] not in _crash["seen"] and c["level"] in ("warning", "critical") and c["kind"] != "Froze":
                F.notice("crash", c["level"], c["detail"], title=f"{F.MAC_NAME}: {c['kind']}")
    _crash["seen"] = {c["file"] for c in found}
    return found


# ======================= devices on the network =======================
_names = {}
_lan_req = threading.Event()


def _iface_net(iface):
    out = run(["ifconfig", iface])
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask 0x([0-9a-f]+)", out)
    mac = re.search(r"ether ([0-9a-f:]+)", out)
    if not m:
        return None, None, None
    mask = socket.inet_ntoa(struct.pack(">I", int(m.group(2), 16)))
    return m.group(1), ipaddress.ip_network(f"{m.group(1)}/{mask}", strict=False), mac.group(1) if mac else None


def _gateway():
    m = re.search(r"gateway: (\S+)", run(["route", "-n", "get", "default"]))
    return m.group(1) if m else None


def _name(ip, gw):
    for cmd in (["dig", "-x", ip, "@224.0.0.251", "-p", "5353", "+short", "+time=1", "+tries=1"],
                ["dig", "-x", ip, "@" + gw, "+short", "+time=1", "+tries=1"] if gw else None):
        if not cmd:
            continue
        out = run(cmd, timeout=4).strip().splitlines()
        out = [o for o in out if o and not o.startswith(";")]
        if out:
            n = out[0].rstrip(".")
            return re.sub(r"\.(local|localdomain|lan|home)$", "", n)
    return None


def _norm_mac(m):
    return ":".join(x.zfill(2) for x in m.lower().split(":"))


def lan_scan(iface):
    my_ip, net, my_mac = _iface_net(iface)
    if not net:
        return {"status": "error", "error": "No network address"}
    hosts = list(net.hosts()) if net.num_addresses <= 1024 else list(ipaddress.ip_network(f"{my_ip}/24", strict=False).hosts())
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(lambda ip: subprocess.run(["ping", "-c", "1", "-W", "500", "-q", str(ip)],
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), hosts))
    found = {}
    for line in run(["arp", "-an", "-i", iface]).splitlines():
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]+) ", line)
        if m and ipaddress.ip_address(m.group(1)) in net and m.group(2) != "ff:ff:ff:ff:ff:ff":
            found[_norm_mac(m.group(2))] = m.group(1)
    if my_mac:
        found[_norm_mac(my_mac)] = my_ip
    gw = _gateway()
    with ThreadPoolExecutor(16) as ex:
        names = dict(zip(found, ex.map(lambda mac: _names.get(mac) or _name(found[mac], gw), found)))
    _names.update({k: v for k, v in names.items() if v})
    c, t = db(), int(time.time())
    with F.db_lock:
        baseline = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
        known = {r[0] for r in c.execute("SELECT mac FROM devices")}
        for mac, ip in found.items():
            c.execute("INSERT INTO devices VALUES (?, ?, ?, ?, ?) ON CONFLICT(mac) DO UPDATE SET ip = excluded.ip, "
                      "name = COALESCE(excluded.name, name), last_seen = excluded.last_seen",
                      (mac, ip, names.get(mac), t, t))
        c.commit()
        rows = c.execute("SELECT mac, ip, name, first_seen, last_seen FROM devices WHERE last_seen >= ? "
                         "ORDER BY last_seen = ? DESC, ip", (t - 30 * 86400, t)).fetchall()
    new = [m for m in found if m not in known]
    if not baseline and F.config["watch"].get("new_device"):
        for m in new:
            label = names.get(m) or found[m]
            F.notice("new_device", "warning", f"A new device joined your network: {label} ({found[m]}, {m}).")
    devices = []
    for mac, ip, name, first, lastseen in rows:
        devices.append({"mac": mac, "ip": ip, "name": name, "first": first, "last": lastseen, "online": lastseen == t,
                        "private": mac[1] in "26ae", "this_mac": mac == _norm_mac(my_mac or ""),
                        "router": ip == gw, "new": mac in new and not baseline})
    devices.sort(key=lambda d: (not d["online"], tuple(int(x) for x in d["ip"].split("."))))
    return {"status": "done", "time": t, "network": str(net), "devices": devices,
            "online": sum(d["online"] for d in devices), "baseline": baseline}


def lan_loop(get_iface):
    time.sleep(20)
    while True:
        iface = get_iface()
        if iface:
            try:
                r = lan_scan(iface)
            except Exception as e:
                r = {"status": "error", "error": str(e)}
            with lock:
                state["lan"] = r
        _lan_req.wait(600)
        _lan_req.clear()


def request_lan_scan():
    _lan_req.set()


# ======================= slow loop: Time Machine, remote access, crashes =======================
_remote_seen = {"set": None}


def slow_loop():
    n = 0
    while True:
        try:
            r = remote()
            cur = {(s["service"], s["from"]) for s in r["sessions"]}
            if _remote_seen["set"] is not None and F.config["watch"].get("remote"):
                for svc, ip in cur - _remote_seen["set"]:
                    F.notice("remote", "warning", f"Someone connected to this Mac by {svc} from {ip}.",
                             title=F.MAC_NAME + ": Remote connection")
            _remote_seen["set"] = cur
            with lock:
                state["remote"] = r
            if n % 6 == 0:          # every minute
                crashes = crash_scan()
                tm = timemachine()
                with lock:
                    state["crashes"], state["timemachine"] = crashes[:40], tm
                days = F.config["alerts"].get("backup_days", 7)
                if tm.get("configured") and tm.get("last") and time.time() - tm["last"] > days * 86400:
                    F.raise_alert("backup", "warning", f"Time Machine hasn't backed up for "
                                  f"{(time.time() - tm['last']) / 86400:.0f} days.")
                elif tm.get("configured") and tm.get("last"):
                    F.clear_alert("backup", "Time Machine backed up again.")
        except Exception as e:
            print("slow_loop error:", e, flush=True)
        n += 1
        time.sleep(10)


# ======================= UPS details (read straight from the UPS over USB) =======================
ups_hist = deque(maxlen=150)      # (t, load_w, input_v) every 2 s = 5 minutes
TEST_RESULT = {1: ("good", "Passed"), 2: ("warning", "Passed with a warning"), 3: ("critical", "Failed"),
               4: ("warning", "Stopped before finishing"), 5: (None, "Running now"), 6: (None, "Not run since the UPS last started")}


def _hid_date(v):
    """HID dates pack year-1980, month and day into 16 bits."""
    if not v or v <= 0:
        return None
    y, mo, d = 1980 + (v >> 9), (v >> 5) & 15, v & 31
    if not (1 <= mo <= 12 and 1 <= d <= 31):
        return None
    return f"{y:04d}-{mo:02d}-{d:02d}"


def parse_ups(dev):
    els = dev["el"]

    def get(page, usage, parents=None, scale=False):
        best = None
        for p_, u, par, typ, val, exp, unit in els:
            if p_ == page and u == usage and (parents is None or par in parents):
                if best is None or (typ == 257 and best[3] != 257):     # prefer feature reports
                    best = (p_, u, par, typ, val, exp, unit)
        if best is None:
            return None
        val, exp, unit = best[4], best[5], best[6]
        if scale and unit:
            e = exp - 16 if exp >= 8 else exp
            return round(val * 10 ** (e - 7), 2)              # volts / watts: SI base exponent is 7
        return val

    flags = {name: get(pg, u, {2}) for name, pg, u in (
        ("ac_present", 0x85, 0xD0), ("battery_present", 0x85, 0xD1), ("charging", 0x85, 0x44),
        ("discharging", 0x85, 0x45), ("overload", 0x84, 0x65), ("shutdown_imminent", 0x84, 0x69),
        ("comm_lost", 0x84, 0x73), ("replace_battery", 0x85, 0x4B), ("below_limit", 0x85, 0x42),
        ("time_limit_expired", 0x85, 0x43), ("not_regulated", 0x85, 0xDB))}
    load_pct, nominal_w = get(0x84, 0x35), get(0x84, 0x44, scale=True)
    test = get(0x84, 0x58)
    batt_date = _hid_date(get(0x85, 0x85, {0x12})) or _hid_date(get(0x85, 0x85))
    return {
        "product": re.sub(r"\s*FW:.*$", "", dev.get("product") or ""), "firmware": (re.search(r"FW:(\S+)", dev.get("product") or "") or [None, None])[1],
        "manufacturer": dev.get("manufacturer"), "serial": dev.get("serial"),
        "charge": get(0x85, 0x66), "runtime_s": get(0x85, 0x68),
        "load_pct": load_pct, "nominal_w": nominal_w,
        "load_w": round(load_pct * nominal_w / 100) if load_pct is not None and nominal_w else None,
        "input_v": get(0x84, 0x30, {0x1A}, True), "input_nominal_v": get(0x84, 0x40, {0x1A}, True),
        "output_v": get(0x84, 0x30, {0x1C}, True),
        "transfer_low_v": get(0x84, 0x53, {0x1A}, True), "transfer_high_v": get(0x84, 0x54, {0x1A}, True),
        "battery_v": get(0x84, 0x30, {0x12}, True) or get(0x84, 0x30, {0x24}, True),
        "battery_nominal_v": get(0x84, 0x40, {0x12}, True) or get(0x84, 0x40, {0x24}, True),
        "battery_date": batt_date,
        "test": test, "test_level": TEST_RESULT.get(test, (None, None))[0], "test_text": TEST_RESULT.get(test, (None, None))[1],
        "low_limit_pct": get(0x85, 0x29), "warning_limit_pct": get(0x85, 0x8C), "low_time_s": get(0x85, 0x2A),
        "flags": flags,
    }


def mac_shutdown_rules():
    out, rules = run(["pmset", "-g", "ups"]), {}
    for key in ("haltlevel", "haltafter", "haltremain"):
        m = re.search(rf"{key}\s+(on|off)\s+(\d+)", out)
        if m:
            rules[key] = {"on": m.group(1) == "on", "value": int(m.group(2))}
    return rules


def ups_loop():
    n = 0
    while True:
        p = subprocess.Popen([F.HELPER, "ups", "2"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        for line in p.stdout:
            try:
                devs = json.loads(line).get("devices") or []
            except ValueError:
                continue
            u = parse_ups(devs[0]) if devs else None
            if n % 30 == 0:
                rules = mac_shutdown_rules()
            n += 1
            if u:
                u["mac_rules"] = rules
                ups_hist.append((time.time(), u["load_w"], u["input_v"]))
                ups_alerts(u)
            with lock:
                state["ups"] = u
        p.kill()
        time.sleep(10)


_ups_test = {"prev": None, "started": None}


def ups_self_test(action):
    u = state.get("ups")
    if not u:
        return False, "No battery backup found."
    if action == "stop":
        out = run([F.HELPER, "ups-test", "stop"], timeout=10)
        ok = '"ok":true' in out
        return ok, "Asked the UPS to stop the test." if ok else "The UPS didn't accept the stop command."
    f = u["flags"]
    if not f.get("ac_present") or f.get("discharging"):
        return False, "The UPS is running on battery right now, so a test isn't safe."
    if (u.get("charge") or 0) < 90:
        return False, f"The battery is only {u.get('charge')}% charged. Wait until it's nearly full before testing."
    if u.get("test") == 5 or _ups_test["started"] and time.time() - _ups_test["started"] < 60:
        return False, "A self-test is already running."
    out = run([F.HELPER, "ups-test", "quick"], timeout=10)
    try:
        r = json.loads(out)
    except ValueError:
        r = {"ok": False, "error": "no answer"}
    if not r.get("ok"):
        return False, f"The UPS didn't start the test ({r.get('error')})."
    _ups_test["started"] = time.time()
    F.log_event("ups_test", "UPS self-test started from the dashboard")
    return True, "Self-test started. The UPS switches to battery for a few seconds; the result appears here when it's done."


def ups_alerts(u):
    f = u["flags"]
    t, prev = u.get("test"), _ups_test["prev"]
    if prev is not None and t != prev and t in (1, 2, 3, 4) and (prev == 5 or _ups_test["started"]):
        level, text = TEST_RESULT[t]
        F.log_event("ups_test", f"UPS self-test: {text}")
        if t == 1:
            F.clear_alert("ups_test")
            F.notice("ups_test", "info", "The battery backup passed its self-test.", title=F.MAC_NAME + ": UPS self-test")
        elif t == 4:
            F.notice("ups_test", "warning", "The battery backup's self-test was stopped before it finished.", title=F.MAC_NAME + ": UPS self-test")
        _ups_test["started"] = None
    _ups_test["prev"] = t
    u["test_started"] = _ups_test["started"]
    if f.get("overload"):
        F.raise_alert("ups_overload", "critical", "The battery backup is overloaded. Unplug something from its battery outlets.")
    else:
        F.clear_alert("ups_overload", "The battery backup is no longer overloaded.")
    if f.get("replace_battery"):
        F.raise_alert("ups_replace", "warning", "The battery backup says its battery needs replacing.")
    else:
        F.clear_alert("ups_replace", "The battery backup no longer says its battery needs replacing.")
    if u.get("test") in (2, 3):
        F.raise_alert("ups_test", "critical" if u["test"] == 3 else "warning",
                      f"The battery backup's self-test {'failed' if u['test'] == 3 else 'passed with a warning'}. The battery may need replacing.")
    if f.get("comm_lost"):
        F.raise_alert("ups_comm", "warning", "The Mac lost contact with the battery backup.")
    else:
        F.clear_alert("ups_comm")


def ups_avg(key, seconds=10):
    i = {"load_w": 1, "input_v": 2}[key]
    cut = time.time() - seconds
    vals = [r[i] for r in list(ups_hist) if r[0] >= cut and r[i] is not None]
    return sum(vals) / len(vals) if vals else None


# ======================= home-screen icon =======================
def _png(size):
    """A simple app icon: dark rounded square with three bars, drawn without any image library."""
    bg, fg = (25, 25, 25), [(51, 140, 237), (231, 102, 36), (0, 168, 136)]
    r = size * 0.22
    bars = [(0.24, 0.55), (0.43, 0.32), (0.62, 0.45)]       # (x, top) as fractions; bars end at 0.76
    bw = size * 0.14
    rows = []
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            # rounded-corner mask
            cx = min(max(x, r), size - 1 - r)
            cy = min(max(y, r), size - 1 - r)
            inside = (x - cx) ** 2 + (y - cy) ** 2 <= r * r
            px = bg if inside else (0, 0, 0)
            a = 255 if inside else 0
            if inside:
                for (fx, ft), col in zip(bars, fg):
                    x0, top, bot = fx * size, ft * size, 0.76 * size
                    if x0 <= x < x0 + bw and top <= y < bot:
                        # rounded top on the bar
                        if y < top + bw / 2:
                            ccx, ccy = x0 + bw / 2, top + bw / 2
                            if (x - ccx) ** 2 + (y - ccy) ** 2 > (bw / 2) ** 2:
                                continue
                        px = col
            row += bytes(px) + bytes([a])
        rows.append(bytes(row))
    raw = zlib.compress(b"".join(rows), 9)
    chunk = lambda tag, data: struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", raw) + chunk(b"IEND", b""))


_icons = {}


def icon(size):
    if size not in _icons:
        _icons[size] = _png(size)
    return _icons[size]


MANIFEST = {"name": "Mac System Dashboard", "short_name": "Dashboard", "start_url": "/", "display": "standalone",
            "background_color": "#111111", "theme_color": "#111111",
            "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
                      {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"}]}


# ======================= start / snapshot =======================
def start(get_iface):
    db()
    for fn, args in ((disk_loop, ()), (usage_loop, ()), (lan_loop, (get_iface,)), (slow_loop, ()), (ups_loop, ())):
        threading.Thread(target=fn, args=args, daemon=True).start()


def snapshot():
    with lock:
        d = json.loads(json.dumps(state))
        h = list(ups_hist)
    d["ups_hist"] = {"t": [r[0] for r in h], "load_w": [r[1] for r in h], "input_v": [r[2] for r in h]}
    return d
