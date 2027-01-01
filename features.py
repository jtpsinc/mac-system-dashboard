"""Extra dashboard features: sensors, SSD health, history, alerts, speed tests,
software updates, background items, network health, settings and access control."""
import base64, hmac, json, os, plistlib, re, secrets, sqlite3, ssl, statistics, subprocess, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("SYSDASH_DATA", os.path.expanduser("~/Library/Application Support/SystemDashboard"))
HELPER = os.path.join(HERE, "sysdash-helper")
os.makedirs(DATA_DIR, exist_ok=True)

lock = threading.Lock()
state = {"sensors": {}, "clocks": {"setup": None}, "nvme": {}, "software": {}, "bg_items": [],
         "net_health": {}, "speedtest": {"running": False, "error": None}}


def run(cmd, timeout=20):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


# The Mac's own name (System Settings > General > Sharing), used in notification titles.
MAC_NAME = run(["scutil", "--get", "ComputerName"]).strip() or "Mac"


# ======================= settings =======================
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
DEFAULTS = {"lan": False, "password": None, "notify": True,
            "fan_curve": {"on": False, "low": 70, "high": 90},
            "watch": {"new_device": True, "remote": True, "crash": True, "leak": True, "security": True},
            "disk_protected": False,
            "alerts": {"mem_free_pct": 20, "disk_free_pct": 10, "cpu_temp": 95, "ups_low_pct": 50,
                       "offline_checks": 5, "backup_days": 7}}


def load_config():
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        with open(CONFIG_PATH) as f:
            saved = json.load(f)
        cfg.update({k: v for k, v in saved.items() if k not in ("alerts", "fan_curve", "watch")})
        for k in ("alerts", "fan_curve", "watch"):
            cfg[k].update(saved.get(k, {}))
    except (OSError, ValueError):
        pass
    # Never reuse a password from a version that allowed plain HTTP on the LAN.
    if not cfg.get("password") or not cfg.get("https_password"):
        cfg["password"] = secrets.token_urlsafe(18)
        cfg["https_password"] = True
        save_config(cfg)
    return cfg


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


config = load_config()


def is_local(addr):
    return addr in ("127.0.0.1", "::1", "::ffff:127.0.0.1")


def authorized(handler):
    """Only the loopback listener grants password-free access."""
    if handler.local():
        return True
    if not config.get("lan") or not isinstance(handler.connection, ssl.SSLSocket):
        return False
    h = handler.headers.get("Authorization", "")
    if h.startswith("Basic "):
        try:
            _, _, pw = base64.b64decode(h[6:]).decode().partition(":")
            return hmac.compare_digest(pw, config["password"])
        except Exception:
            return False
    return False


def lan_urls(port):
    urls = []
    for iface in run(["ifconfig", "-l"]).split():
        ip = run(["ipconfig", "getifaddr", iface]).strip()
        if ip and not ip.startswith(("127.", "169.254.")) and not iface.startswith(("utun", "bridge")):
            urls.append(f"https://{ip}:{port}")
    host = run(["scutil", "--get", "LocalHostName"]).strip()
    if host:
        urls.append(f"https://{host}.local:{port}")
    return urls


# ======================= sensors (SMC) =======================
SENSOR_NAMES = {
    "TCXC": "CPU (PECI)", "TC0F": "CPU die", "TC0P": "CPU proximity", "TCaP": "CPU package",
    "TCSA": "CPU system agent", "TCGC": "GPU (in CPU)", "TPCD": "Platform controller", "TM0P": "Memory proximity",
    "TM0V": "Memory", "TH0F": "SSD", "TH0a": "SSD sensor A", "TH0b": "SSD sensor B", "TTTD": "Thunderbolt left",
    "TTXD": "Thunderbolt right", "TW0P": "Wi-Fi proximity", "TW1P": "Wi-Fi 2", "TW2P": "Wi-Fi 3",
    "TaLC": "Airflow left", "TaRC": "Airflow right", "TPSD": "Power supply", "TS0V": "Enclosure",
    "TIED": "Ethernet", "TA0V": "Ambient",
}
for i in range(1, 9):
    SENSOR_NAMES[f"TC{i}C"] = f"CPU core {i}"


def ensure_helper():
    src = os.path.join(HERE, "helper.c")
    if os.path.exists(HELPER) and (not os.path.exists(src) or os.path.getmtime(HELPER) >= os.path.getmtime(src)):
        return True
    if not os.path.exists(src):
        return False
    r = subprocess.run(["clang", "-O2", "-o", HELPER, src, "-framework", "IOKit", "-framework", "CoreFoundation", "-framework", "AppKit"],
                       capture_output=True, text=True)
    return r.returncode == 0


def parse_smc(raw):
    v = lambda k: raw.get(k, [None])[0]
    temps = []
    for k, (val, _t) in raw.items():
        if k.startswith("T") and 5 < val < 130 and k in SENSOR_NAMES:
            temps.append({"key": k, "name": SENSOR_NAMES[k], "c": round(val, 1)})
    temps.sort(key=lambda t: (not t["name"].startswith("CPU"), t["name"]))
    cores = [v(f"TC{i}C") for i in range(1, 9) if (v(f"TC{i}C") or 0) > 0]
    ssd = [x for x in (v("TH0F"), v("TH0a"), v("TH0b")) if x]
    fans = []
    for i in range(int(v("FNum") or 0)):
        fans.append({"rpm": v(f"F{i}Ac"), "min": v(f"F{i}Mn"), "max": v(f"F{i}Mx"), "target": v(f"F{i}Tg"),
                     "manual": bool(v(f"F{i}Md"))})
    return {
        "cpu": v("TCXC") or v("TC0F"), "cpu_hottest_core": max(cores) if cores else None, "cores": cores,
        "gpu": v("TCGC"), "ssd": max(ssd) if ssd else None, "memory": v("TM0P"),
        "fans": fans, "temps": temps,
        "power": {"cpu_package": v("PCPT"), "cpu_cores": v("PCPC"), "gpu": v("PCPG"),
                  "memory": v("PM0R"), "system": v("PSTR")},
        "time": time.time(),
    }


def smc_loop():
    if not ensure_helper():
        state["sensors"] = {"error": "Sensor helper could not be built"}
        return
    while True:
        p = subprocess.Popen([HELPER, "smc", "2"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        for line in p.stdout:
            try:
                raw = json.loads(line)
                if "error" in raw:
                    state["sensors"] = raw
                    break
                sensors = parse_smc(raw)
                with lock:
                    state["sensors"] = sensors
                fan_guard(sensors)
            except ValueError:
                pass
        p.kill()
        time.sleep(10)


def nvme_loop():
    while True:
        if ensure_helper():
            try:
                d = json.loads(run([HELPER, "nvme"]) or "{}")
                if "data_units_written" in d:
                    d["bytes_written"] = d["data_units_written"] * 512000
                    d["bytes_read"] = d["data_units_read"] * 512000
                d["time"] = time.time()
                with lock:
                    state["nvme"] = d
            except ValueError:
                pass
        time.sleep(600)


# ======================= fan control (optional, needs one admin step) =======================
# Writing to the SMC needs root. A tiny root-owned tool, allowed through one sudoers rule,
# does only this: "auto" or a speed in rpm, clamped to each fan's own range.
FAN_BIN = "/usr/local/libexec/sysdash-fan"
FAN_SUDOERS = f"{os.environ.get('USER', 'you')} ALL=(root) NOPASSWD: {FAN_BIN}"
FAN_SETUP_CMD = (f"sudo mkdir -p /usr/local/libexec && sudo install -o root -g wheel -m 755 '{os.path.join(HERE, 'sysdash-fan')}' {FAN_BIN}"
                 f" && echo '{FAN_SUDOERS}' | sudo tee /etc/sudoers.d/sysdash-fan >/dev/null && sudo chmod 440 /etc/sudoers.d/sysdash-fan")
FAN_UNDO_CMD = f"sudo rm {FAN_BIN} /etc/sudoers.d/sysdash-fan"
fan_state = {"by_dashboard": False, "target": None, "ready": None, "checked": 0, "other_app": False, "first": True}


def fan_ready():
    if time.time() - fan_state["checked"] > 30 or fan_state["ready"] is None:
        ok = os.path.exists(FAN_BIN) and subprocess.run(["sudo", "-n", "-l", FAN_BIN], capture_output=True).returncode == 0
        other = bool(subprocess.run(["pgrep", "-x", "Macs Fan Control"], capture_output=True).stdout)
        fan_state.update(ready=ok, checked=time.time(), other_app=other)
    return fan_state["ready"]


def set_fan(rpm=None, keep_curve=False):
    """rpm=None hands the fans back to macOS. Returns (ok, message)."""
    if not keep_curve and config["fan_curve"]["on"]:
        config["fan_curve"]["on"] = False
        save_config(config)
    if not keep_curve:
        fan_state["checked"] = 0
    if not fan_ready():
        return False, "Fan control isn't set up yet."
    arg = "auto" if rpm is None else str(int(rpm))
    r = subprocess.run(["sudo", "-n", FAN_BIN, arg], capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip() or "The fan didn't accept the change."
    fan_state.update(by_dashboard=rpm is not None, target=None if rpm is None else int(rpm))
    return True, r.stdout.strip()


_curve = {"temp": None}


def fan_curve_step(sensors, fans):
    """Smart curve: fan follows CPU temperature between the low and high points."""
    c = config["fan_curve"]
    raw = max([x for x in (sensors.get("cpu"), sensors.get("cpu_hottest_core")) if x] or [0])
    if not raw or not fans or not fans[0].get("max"):
        return
    if fan_state["target"] is not None and not any(x.get("manual") for x in fans):
        fan_state.update(by_dashboard=False, target=None)   # sleep/wake or another app reset it
    # smooth out spikes so the fan doesn't hunt up and down
    _curve["temp"] = raw if _curve["temp"] is None else 0.7 * _curve["temp"] + 0.3 * raw
    t, f = _curve["temp"], fans[0]
    frac = (t - c["low"]) / max(c["high"] - c["low"], 1)
    if frac <= 0:
        if fan_state["by_dashboard"] and t < c["low"] - 2:
            set_fan(None, keep_curve=True)
        return
    rpm = round((f["min"] + min(frac, 1) * (f["max"] - f["min"])) / 50) * 50
    cur = fan_state["target"]
    if cur is None or (rpm > cur and rpm - cur >= 100) or (rpm < cur and cur - rpm >= 250):
        set_fan(rpm, keep_curve=True)


def fan_guard(sensors):
    """If the dashboard is holding the fan and the CPU gets too hot, give control back to macOS."""
    fans = sensors.get("fans") or []
    if fan_state["first"]:   # the dashboard restarted while holding the fan: keep watching it
        fan_state["first"] = False
        fan_ready()
        if any(f.get("manual") for f in fans) and not fan_state["other_app"]:
            fan_state.update(by_dashboard=True, target=fans[0].get("target"))
    if config["fan_curve"]["on"] and fan_ready():
        fan_curve_step(sensors, fans)
        return
    if not fan_state["by_dashboard"]:
        return
    if fans and not any(f.get("manual") for f in fans):   # something else (or a restart) put it back
        fan_state.update(by_dashboard=False, target=None)
        return
    hot = max([x for x in (sensors.get("cpu"), sensors.get("cpu_hottest_core")) if x] or [0])
    if hot >= config["alerts"]["cpu_temp"]:
        ok, _ = set_fan(None)
        if ok:
            notify("Fan back on automatic", f"The CPU reached {hot:.0f}°C, so macOS is controlling the fan again.")


def set_curve(low, high):
    if not fan_ready():
        return False, "Fan control isn't set up yet."
    if not (40 <= low <= 95 and low + 5 <= high <= 100):
        return False, "The high point must be at least 5° above the low point (40–100°C)."
    config["fan_curve"] = {"on": True, "low": low, "high": high}
    save_config(config)
    _curve["temp"] = None
    fan_state["target"] = None    # re-apply on the next sensor reading
    return True, "Smart curve on."


def fan_info():
    return {"ready": fan_ready(), "by_dashboard": fan_state["by_dashboard"], "target": fan_state["target"],
            "curve": config["fan_curve"],
            "setup": FAN_SETUP_CMD, "undo": FAN_UNDO_CMD,
            "other_app": fan_state["other_app"]}


# ======================= CPU/GPU clocks (optional, needs one admin step) =======================
SUDOERS_LINE = f"{os.environ.get('USER', 'you')} ALL=(root) NOPASSWD: /usr/bin/powermetrics"
SETUP_CMD = f"echo '{SUDOERS_LINE}' | sudo tee /etc/sudoers.d/sysdash-powermetrics && sudo chmod 440 /etc/sudoers.d/sysdash-powermetrics"


def _find(obj, key, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key and isinstance(v, (int, float)):
                out.append(v)
            else:
                _find(v, key, out)
    elif isinstance(obj, list):
        for v in obj:
            _find(v, key, out)
    return out


def clocks_loop():
    # The text output is used because on Intel Macs the GPU clock only appears there.
    sys_re = re.compile(r"System Average frequency as fraction of nominal: [\d.]+% \(([\d.]+) Mhz\)")
    core_re = re.compile(r"^CPU Average frequency as fraction of nominal: [\d.]+% \(([\d.]+) Mhz\)", re.M)
    gpu_re = re.compile(r"GPU 0 average active frequency as fraction of nominal \([\d.]+Mhz\): [\d.]+% \(([\d.]+)Mhz\)")
    while True:
        try:
            r = subprocess.run(["sudo", "-n", "/usr/bin/powermetrics", "-n", "1", "-i", "700",
                                "--samplers", "cpu_power,gpu_power"], capture_output=True, text=True, timeout=15)
        except Exception:
            r = None
        if not r or r.returncode != 0 or not r.stdout:
            with lock:
                state["clocks"] = {"setup": False, "command": SETUP_CMD}
            time.sleep(60)
            continue
        out = r.stdout
        cores = [float(x) for x in core_re.findall(out)]
        avg, gpu = sys_re.search(out), gpu_re.search(out)
        with lock:
            state["clocks"] = {"setup": True,
                               "cpu_avg_mhz": round(float(avg.group(1))) if avg else (round(statistics.mean(cores)) if cores else None),
                               "cpu_max_mhz": round(max(cores)) if cores else None,
                               "cpu_cores_mhz": [round(c) for c in cores],
                               "gpu_mhz": round(float(gpu.group(1))) if gpu else None}
        time.sleep(2)


# ======================= history (SQLite) =======================
DB_PATH = os.path.join(DATA_DIR, "history.db")
COLS = ["cpu", "mem_used", "mem_comp", "swap", "gpu", "net_down", "net_up", "disk_r", "disk_w",
        "ping_r", "ping_i", "cpu_temp", "gpu_temp", "fan", "power", "ups", "ups_load", "ups_volts"]
RANGES = {"1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000}
db_lock = threading.Lock()


def db():
    c = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    c.execute(f"CREATE TABLE IF NOT EXISTS samples (t INTEGER PRIMARY KEY, {', '.join(c_ + ' REAL' for c_ in COLS)})")
    have = {r[1] for r in c.execute("PRAGMA table_info(samples)")}
    for col in COLS:                     # add columns introduced by newer versions
        if col not in have:
            c.execute(f"ALTER TABLE samples ADD COLUMN {col} REAL")
    c.execute("CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, t INTEGER, kind TEXT, level TEXT, "
              "message TEXT, cleared INTEGER)")
    c.execute("CREATE TABLE IF NOT EXISTS speedtests (t INTEGER PRIMARY KEY, down REAL, up REAL, rpm REAL, "
              "idle_ms REAL, raw TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS events (t INTEGER, kind TEXT, message TEXT)")
    return c


conn = db()


def record(sample):
    with db_lock:
        conn.execute(f"INSERT OR REPLACE INTO samples (t, {', '.join(COLS)}) VALUES (?{', ?' * len(COLS)})",
                     [int(sample["t"])] + [sample.get(k) for k in COLS])
        conn.commit()


def prune():
    with db_lock:
        conn.execute("DELETE FROM samples WHERE t < ?", (time.time() - 31 * 86400,))
        conn.execute("DELETE FROM events WHERE t < ?", (time.time() - 90 * 86400,))
        conn.commit()


def history(rng):
    span = RANGES.get(rng, 86400)
    bucket = max(10, span // 360)
    since = int(time.time()) - span
    q = (f"SELECT (t / {bucket}) * {bucket} AS b, " + ", ".join(f"AVG({c})" for c in COLS) +
         f", MAX(ping_i IS NULL) FROM samples WHERE t >= ? GROUP BY b ORDER BY b")
    with db_lock:
        rows = conn.execute(q, (since,)).fetchall()
        first = conn.execute("SELECT MIN(t) FROM samples").fetchone()[0]
    out = {"range": rng, "span": span, "bucket": bucket, "t": [r[0] for r in rows], "since": first}
    for i, c in enumerate(COLS):
        out[c] = [None if r[i + 1] is None else round(r[i + 1], 3) for r in rows]
    return out


# ======================= alerts =======================
active = {}           # kind -> {"t", "message", "level"}
_counters = {}
_prev = {}


def notify(title, message, sound=True):
    if not config.get("notify"):
        return
    esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
    script = f'display notification "{esc(message)}" with title "{esc(title)}"' + (' sound name "Basso"' if sound else "")
    subprocess.Popen(["osascript", "-e", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def log_event(kind, message):
    with db_lock:
        conn.execute("INSERT INTO events VALUES (?, ?, ?)", (int(time.time()), kind, message))
        conn.commit()


def raise_alert(kind, level, message):
    if kind in active:
        return
    active[kind] = {"t": time.time(), "message": message, "level": level}
    with db_lock:
        conn.execute("INSERT INTO alerts (t, kind, level, message, cleared) VALUES (?, ?, ?, ?, NULL)",
                     (int(time.time()), kind, level, message))
        conn.commit()
    notify(MAC_NAME + ": " + ("Problem" if level == "critical" else "Warning"), message)


def notice(kind, level, message, title=None):
    """A one-off event (new device, crash, remote login): logged in the alert list and notified, never 'active'."""
    t = int(time.time())
    with db_lock:
        conn.execute("INSERT INTO alerts (t, kind, level, message, cleared) VALUES (?, ?, ?, ?, ?)",
                     (t, kind, level, message, t))
        conn.commit()
    notify(title or MAC_NAME, message, sound=level == "critical")


def clear_alert(kind, message=None):
    a = active.pop(kind, None)
    if not a:
        return
    with db_lock:
        conn.execute("UPDATE alerts SET cleared = ? WHERE kind = ? AND cleared IS NULL", (int(time.time()), kind))
        conn.commit()
    if message:
        notify(MAC_NAME + ": Resolved", message, sound=False)


def sustained(kind, cond, n=3):
    """True once cond has held for n checks in a row."""
    _counters[kind] = _counters.get(kind, 0) + 1 if cond else 0
    return _counters[kind] >= n


def check_alerts(s):
    """s: snapshot of current readings from the server."""
    a = config["alerts"]
    ups = s.get("ups") or {}
    on_batt = "ups" in (ups.get("source") or "").lower()
    if on_batt:
        raise_alert("ups_battery", "critical", f"Power cut: running on battery backup ({ups.get('percent')}% left)")
    else:
        clear_alert("ups_battery", "Mains power is back. The battery backup is charging.")
    if on_batt and ups.get("percent") is not None and ups["percent"] < a["ups_low_pct"]:
        raise_alert("ups_low", "critical", f"Battery backup is down to {ups['percent']}%. Save your work.")
    elif not on_batt:
        clear_alert("ups_low")

    fp = s.get("mem_free_pct")
    if fp is not None and sustained("mem", fp < a["mem_free_pct"], 5):
        raise_alert("mem", "warning", f"Memory pressure is high (only {fp}% free). Quit apps you're not using.")
    elif fp is not None and fp >= a["mem_free_pct"] + 5:
        clear_alert("mem", "Memory pressure is back to normal.")

    low = [v for v in s.get("volumes") or [] if v.get("internal") and v.get("writable") and v.get("size")
           and 100 * v["free"] / v["size"] < a["disk_free_pct"]]
    if low:
        raise_alert("disk", "warning", f"{low[0]['name']} is almost full ({100 * low[0]['free'] / low[0]['size']:.0f}% free).")
    elif s.get("volumes"):
        clear_alert("disk", "Disk space is OK again.")

    if s.get("speed_limit") is not None and sustained("throttle", s["speed_limit"] < 100, 3):
        raise_alert("throttle", "warning", f"The CPU is being slowed to {s['speed_limit']}% because of heat.")
    elif s.get("speed_limit") == 100:
        clear_alert("throttle", "The CPU is back to full speed.")

    t = s.get("cpu_temp")
    if t is not None and sustained("cpu_temp", t > a["cpu_temp"], 5):
        raise_alert("cpu_temp", "warning", f"The CPU is very hot ({t:.0f}°C).")
    elif t is not None and t < a["cpu_temp"] - 10:
        clear_alert("cpu_temp", "CPU temperature is back to normal.")

    rec = s.get("gpu_recoveries")
    if rec is not None and _prev.get("gpu_rec") is not None and rec > _prev["gpu_rec"]:
        raise_alert("gpu_reset", "warning", "The graphics card had to reset (the screen may have frozen briefly).")
        log_event("gpu_reset", "GPU reset")
    if rec is not None:
        _prev["gpu_rec"] = rec

    nv = state.get("nvme") or {}
    if nv.get("critical_warning") or nv.get("media_errors"):
        raise_alert("ssd", "critical", "The internal SSD is reporting errors. Back up your files.")
    smart = s.get("smart")
    if smart and smart != "Verified":
        raise_alert("smart", "critical", f"The internal SSD health check says: {smart}. Back up your files.")

    off = s.get("ping_internet") is None and s.get("ping_router") is not None
    if sustained("offline", off, a["offline_checks"]):
        if "offline" not in active:
            log_event("outage_start", "Internet connection lost")
        raise_alert("offline", "warning", "The internet connection is down (your router is still reachable).")
    elif not off and "offline" in active:
        mins = (time.time() - active["offline"]["t"]) / 60
        log_event("outage_end", f"Internet back after {mins:.0f} min")
        clear_alert("offline", f"Internet is back (it was down for {mins:.0f} min).")


def recent_alerts(limit=30):
    with db_lock:
        rows = conn.execute("SELECT t, kind, level, message, cleared FROM alerts ORDER BY t DESC LIMIT ?",
                            (limit,)).fetchall()
    return [{"t": r[0], "kind": r[1], "level": r[2], "message": r[3], "cleared": r[4]} for r in rows]


def recent_events(kinds, since):
    with db_lock:
        rows = conn.execute(f"SELECT t, kind, message FROM events WHERE t >= ? AND kind IN ({','.join('?' * len(kinds))}) "
                            "ORDER BY t DESC LIMIT 50", [since] + list(kinds)).fetchall()
    return [{"t": r[0], "kind": r[1], "message": r[2]} for r in rows]


# ======================= speed test =======================
def _speedtest():
    try:
        out = run(["networkQuality", "-c"], timeout=120)
        d = json.loads(out)
        res = {"t": int(time.time()), "down": d.get("dl_throughput"), "up": d.get("ul_throughput"),
               "rpm": d.get("responsiveness"), "idle_ms": d.get("base_rtt")}
        with db_lock:
            conn.execute("INSERT OR REPLACE INTO speedtests VALUES (?, ?, ?, ?, ?, ?)",
                         (res["t"], res["down"], res["up"], res["rpm"], res["idle_ms"], out))
            conn.commit()
        state["speedtest"] = {"running": False, "error": None}
    except Exception as e:
        state["speedtest"] = {"running": False, "error": f"Speed test failed: {e}"}


def start_speedtest():
    if state["speedtest"].get("running"):
        return False
    state["speedtest"] = {"running": True, "started": time.time(), "error": None}
    threading.Thread(target=_speedtest, daemon=True).start()
    return True


def speedtests(limit=20):
    with db_lock:
        rows = conn.execute("SELECT t, down, up, rpm, idle_ms FROM speedtests ORDER BY t DESC LIMIT ?",
                            (limit,)).fetchall()
    return [{"t": r[0], "down": r[1], "up": r[2], "rpm": r[3], "idle_ms": r[4]} for r in rows]


# ======================= software updates & background items =======================
def software_loop():
    while True:
        try:
            out = subprocess.run(["softwareupdate", "-l"], capture_output=True, text=True, timeout=180)
            out = out.stdout + out.stderr
        except Exception:
            out = ""
        ups = []
        for m in re.finditer(r"\* Label: (.+)\n\s*Title: ([^,]+), Version: ([^,]+), Size: ([^,]+),"
                             r"(?: Recommended: (\w+),)?(?: Action: (\w+),?)?", out):
            ups.append({"label": m.group(1).strip(), "title": m.group(2).strip(), "version": m.group(3).strip(),
                        "size": m.group(4).strip(), "recommended": m.group(5) == "YES",
                        "restart": (m.group(6) or "").lower() == "restart"})
        with lock:
            state["software"] = {"updates": ups, "checked": time.time(),
                                 "ok": "No new software available" in out or bool(ups)}
        time.sleep(6 * 3600)


VENDORS = {"local.sysdash": "This dashboard", "com.google": "Google", "org.chromium": "Chrome Remote Desktop", "com.ea": "EA", "com.valvesoftware": "Steam",
           "com.nordvpn": "NordVPN", "com.crystalidea": "Macs Fan Control", "com.virtualdesktop": "Virtual Desktop",
           "jp.co.canon": "Canon", "com.attotech": "ATTO", "wifiman": "WiFiman", "com.microsoft": "Microsoft",
           "com.adobe": "Adobe", "com.docker": "Docker", "com.dropbox": "Dropbox", "us.zoom": "Zoom"}


def background_items():
    loaded = set(l.split("\t")[-1] for l in run(["launchctl", "list"]).splitlines()[1:])
    items = []
    for path, scope in ((os.path.expanduser("~/Library/LaunchAgents"), "Starts when you log in"),
                        ("/Library/LaunchAgents", "Starts when anyone logs in"),
                        ("/Library/LaunchDaemons", "Runs at startup (system helper)")):
        try:
            names = sorted(os.listdir(path))
        except OSError:
            continue
        for n in names:
            if not n.endswith(".plist"):
                continue
            label = n[:-6]
            try:
                with open(os.path.join(path, n), "rb") as f:
                    pl = plistlib.load(f)
                label = pl.get("Label", label)
                prog = pl.get("Program") or (pl.get("ProgramArguments") or [""])[0]
            except Exception:
                prog = ""
            vendor = next((v for k, v in VENDORS.items() if label.startswith(k)), label.split(".")[1] if label.count(".") else label)
            items.append({"label": label, "vendor": vendor, "program": os.path.basename(prog or ""), "scope": scope,
                          "running": label in loaded if path.startswith(os.path.expanduser("~")) else None})
    return items


# ======================= network health =======================
_link = {"status": None}


def net_health_loop(get_iface, get_pings):
    while True:
        iface = get_iface()
        h = {}
        if iface:
            row = [l.split() for l in run(["netstat", "-ibn", "-I", iface]).splitlines()[1:2]]
            if row and len(row[0]) >= 10:
                r = row[0]
                h.update({"in_errors": int(r[5]) if r[5].isdigit() else None,
                          "out_errors": int(r[8]) if r[8].isdigit() else None,
                          "collisions": int(r[10]) if len(r) > 10 and r[10].isdigit() else None})
            ifc = run(["ifconfig", iface])
            st = re.search(r"status: (\w+)", ifc)
            media = re.search(r"media: .*\((\S+)", ifc)
            status = (st.group(1) if st else "unknown") + (" " + media.group(1) if media else "")
            if _link["status"] is not None and status != _link["status"]:
                log_event("link", f"{iface}: {_link['status']} → {status}")
            _link["status"] = status
            h["link"] = status
        pr, pi = get_pings()
        win = [p for p in pi if p is not False]
        if win:
            lost = sum(1 for p in win if p is None)
            ok = [p for p in win if p is not None]
            h["loss_pct"] = round(100 * lost / len(win), 1)
            h["jitter_ms"] = round(statistics.mean(abs(a - b) for a, b in zip(ok, ok[1:])), 2) if len(ok) > 2 else None
            h["avg_ms"] = round(statistics.mean(ok), 1) if ok else None
            h["max_ms"] = round(max(ok), 1) if ok else None
        okr = [p for p in pr if p is not None]
        h["router_avg_ms"] = round(statistics.mean(okr), 2) if okr else None
        day = int(time.time()) - 7 * 86400
        h["events"] = recent_events(["link", "outage_start", "outage_end"], day)
        with lock:
            state["net_health"] = h
            state["bg_items"] = background_items() if int(time.time()) % 60 < 6 or not state["bg_items"] else state["bg_items"]
        time.sleep(5)


def start(get_iface, get_pings):
    for fn, args in ((smc_loop, ()), (nvme_loop, ()), (clocks_loop, ()), (software_loop, ()),
                     (net_health_loop, (get_iface, get_pings))):
        threading.Thread(target=fn, args=args, daemon=True).start()


def snapshot():
    with lock:
        d = json.loads(json.dumps(state))
    d["fan_control"] = fan_info()
    return d
