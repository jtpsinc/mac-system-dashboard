"""Security check: Apple's malware protection, startup items, unsigned programs, open ports,
failed remote logins, profiles/hosts/proxy changes, extensions. Read-only: it never changes anything."""
import calendar, glob, json, os, plistlib, re, subprocess, threading, time
import features as F

HOME = os.path.expanduser("~")
LOG = "/usr/bin/log"
lock = threading.Lock()
state = {"status": "waiting"}
run = F.run

# ---------- code signatures ----------
_sig_cache = {}
APPLE_DIRS = ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/Library/Apple/",
              "/System/Volumes/Preboot/Cryptexes/", "/private/var/db/com.apple", "/Library/Developer/CommandLineTools/")
SUSPICIOUS_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/private/var/folders/", "/Users/Shared/")


def signer(path):
    """(kind, who): kind is apple / appstore / developer / dev / adhoc / unsigned / missing."""
    try:
        st = os.stat(path)
    except OSError:
        return ("missing", None)
    key = (path, st.st_mtime, st.st_size)
    if key in _sig_cache:
        return _sig_cache[key]
    try:
        out = subprocess.run(["codesign", "-dv", "--verbose=2", path], capture_output=True, text=True, timeout=10).stderr
    except Exception:
        out = ""
    auth = re.findall(r"^Authority=(.+)$", out, re.M)
    if "not signed at all" in out:
        r = ("unsigned", None)
    elif "Signature=adhoc" in out:
        r = ("adhoc", None)
    elif auth and auth[0] == "Software Signing":
        r = ("apple", "Apple")
    elif auth and auth[0].startswith("Apple Mac OS Application Signing"):
        r = ("appstore", "Mac App Store")
    elif auth and auth[0].startswith("Developer ID Application:"):
        r = ("developer", re.sub(r"\s*\([A-Z0-9]+\)$", "", auth[0].split(":", 1)[1].strip()))
    elif auth and auth[0].startswith("Apple Development:"):
        r = ("dev", auth[0].split(":", 1)[1].strip())
    elif auth:
        r = ("developer", auth[0])
    else:
        r = ("unsigned", None)
    _sig_cache[key] = r
    return r


def suspicious_place(path):
    return path.startswith(SUSPICIOUS_DIRS) or (path.startswith(HOME) and "/." in path[len(HOME):] and "/.Trash" not in path)


SIG_TEXT = {"apple": "Apple", "appstore": "Mac App Store", "developer": "identified developer", "dev": "developer build",
            "adhoc": "not signed by a developer", "unsigned": "not signed", "missing": "program is missing"}


# ---------- remember what we've seen, to spot new things ----------
def _db():
    c = F.conn
    with F.db_lock:
        c.execute("CREATE TABLE IF NOT EXISTS security_seen (kind TEXT, key TEXT, first_seen INTEGER, PRIMARY KEY (kind, key))")
        c.commit()
    return c


def remember(kind, keys):
    """Returns (new_keys, first_time). first_time means nothing was stored for this kind yet (baseline)."""
    c, t = _db(), int(time.time())
    with F.db_lock:
        known = {r[0]: r[1] for r in c.execute("SELECT key, first_seen FROM security_seen WHERE kind = ?", (kind,))}
        first = not known
        new = [k for k in keys if k not in known]
        for k in new:
            c.execute("INSERT OR IGNORE INTO security_seen VALUES (?, ?, ?)", (kind, k, t))
        c.commit()
    return new, first, {**known, **{k: t for k in new}}


# ---------- individual checks ----------
def xprotect():
    v = run(["xprotect", "version"])
    m = re.search(r"Version:\s*(\S+)\s+Installed:\s*([\d-]+ [\d:]+)", v)
    st = run(["xprotect", "status"])
    installed = None
    if m:
        try:
            installed = calendar.timegm(time.strptime(m.group(2), "%Y-%m-%d %H:%M:%S"))   # reported in UTC
        except ValueError:
            pass
    return {"version": m.group(1) if m else None, "installed": installed,
            "launch_scans": "launch scans: enabled" in st, "background_scans": "background scans: enabled" in st}


def log_lines(predicate, last):
    out = run([LOG, "show", "--last", last, "--style", "compact", "--predicate", predicate], timeout=600)
    lines = []
    for l in out.splitlines():
        m = re.match(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.\d+\s+\S+\s+(\S+?)\[\d+:\w+\]\s+(.*)$", l)
        if m:
            try:
                t = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                continue
            lines.append({"t": t, "process": m.group(2), "message": m.group(3)[:400]})
    return lines


def malware_events():
    lines = log_lines('(process == "XprotectService" OR process BEGINSWITH "XProtect" OR subsystem BEGINSWITH "com.apple.XProtect" '
                      'OR subsystem == "com.apple.xprotect") AND (eventMessage CONTAINS[c] "malware" OR eventMessage CONTAINS[c] "detected" '
                      'OR eventMessage CONTAINS[c] "threat" OR eventMessage CONTAINS[c] "remediat")', "7d")
    # Routine scan results ("Status: NoThreatDetected") match the words above but mean the scan was clean.
    lines = [l for l in lines if not re.search(r"no\s*threats?\s*(detected|found)", l["message"], re.I)]
    last_scan = log_lines('process BEGINSWITH "XProtectRemediator"', "2d")
    return lines[-20:], (last_scan[-1]["t"] if last_scan else None)


def failed_logins():
    lines = log_lines('(process == "sshd" AND (eventMessage CONTAINS "Failed password" OR eventMessage CONTAINS "Invalid user" '
                      'OR eventMessage CONTAINS "authentication failure" OR eventMessage CONTAINS "maximum authentication attempts")) '
                      'OR (process == "screensharingd" AND eventMessage CONTAINS[c] "authentication" AND eventMessage CONTAINS[c] "fail")', "24h")
    out = []
    for l in lines:
        ip = re.search(r"from (\d+\.\d+\.\d+\.\d+|[0-9a-f:]{6,})", l["message"])
        user = re.search(r"(?:for (?:invalid user )?|Invalid user )(\S+)", l["message"])
        out.append({"t": l["t"], "how": "SSH" if l["process"] == "sshd" else "Screen Sharing",
                    "from": ip.group(1) if ip else None, "user": user.group(1) if user else None})
    return out


def startup_items():
    items = []
    for path, scope in ((os.path.join(HOME, "Library/LaunchAgents"), "you"), ("/Library/LaunchAgents", "all users"),
                        ("/Library/LaunchDaemons", "system")):
        for f in sorted(glob.glob(os.path.join(path, "*.plist"))):
            try:
                with open(f, "rb") as fh:
                    pl = plistlib.load(fh)
            except Exception:
                items.append({"label": os.path.basename(f)[:-6], "file": f, "scope": scope, "program": None,
                              "sig": "unreadable", "who": None, "suspicious": False})
                continue
            prog = pl.get("Program") or (pl.get("ProgramArguments") or [None])[0]
            kind, who = signer(prog) if prog and prog.startswith("/") else (("missing", None) if prog else ("unknown", None))
            if not prog and pl.get("BundleProgram"):
                kind = "unknown"
            if kind == "missing" and prog and prog.startswith("/usr/bin/"):
                kind, who = "apple", "Apple"
            items.append({"label": pl.get("Label", os.path.basename(f)[:-6]), "file": f, "scope": scope, "program": prog,
                          "sig": kind, "who": who, "suspicious": bool(prog and suspicious_place(prog))})
    return items


def unsigned_processes():
    out = run(["ps", "-axwwo", "pid=,comm="])
    seen, res = set(), []
    for line in out.splitlines():
        pid, _, path = line.strip().partition(" ")
        path = path.strip()
        if not path.startswith("/") or path.startswith(APPLE_DIRS) or path in seen or path.startswith(F.HERE) or path == F.FAN_BIN:
            continue
        seen.add(path)
        if os.path.isdir(path):
            continue
        kind, who = signer(path)
        if kind in ("unsigned", "adhoc"):
            res.append({"name": os.path.basename(path), "path": path, "sig": kind, "suspicious": suspicious_place(path)})
    return res


SHARING_PORTS = {22, 445, 548, 631, 3031, 3283, 5900}
KNOWN_PORTS = {631: "Printer Sharing", 3031: "Remote Apple Events", 22: "Remote Login (SSH)", 88: "Kerberos (screen sharing sign-in)", 445: "File Sharing (SMB)", 548: "File Sharing (AFP)",
               3283: "Remote Management (Apple Remote Desktop)", 3689: "Music/media sharing", 5000: "AirPlay receiver",
               7000: "AirPlay receiver", 5900: "Screen Sharing", 8765: "This dashboard", 49152: "Apple services"}


def listening_ports():
    names = {}
    for l in run(["lsof", "+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN"]).splitlines()[1:]:
        p = l.split()
        if len(p) >= 9:
            port = p[8].rsplit(":", 1)[-1]
            if port.isdigit():
                names.setdefault(int(port), p[0].replace("\\x20", " "))
    ports = {}
    for l in run(["netstat", "-an", "-p", "tcp"]).splitlines():
        p = l.split()
        if len(p) >= 6 and p[-1] == "LISTEN":
            addr = p[3]
            host, _, port = addr.rpartition(".")
            if not port.isdigit() or host.startswith(("127.", "::1", "fe80")) or host in ("::1",):
                continue
            ports[int(port)] = host
    res = []
    for port in sorted(ports):
        known = KNOWN_PORTS.get(port)
        proc = names.get(port)
        if proc and proc.lower().startswith("rapportd"):
            known = known or "Apple devices nearby (Continuity)"
        if proc and proc.lower().startswith(("python", "sysdash")) and port == 8765:
            known = "This dashboard"
        res.append({"port": port, "process": proc, "what": known or (proc and f"{proc}") or "Unknown (a system service)",
                    "known": bool(known), "all": ports[port] == "*"})
    return res


def browser_extensions():
    res = []
    for prof in glob.glob(os.path.join(HOME, "Library/Application Support/Google/Chrome/*/Extensions/*/*/manifest.json")):
        try:
            with open(prof) as f:
                m = json.load(f)
        except (OSError, ValueError):
            continue
        name = m.get("name", "")
        if name.startswith("__MSG_"):
            key = name[6:-2]
            loc = m.get("default_locale", "en")
            for lp in (os.path.join(os.path.dirname(prof), "_locales", loc, "messages.json"),
                       os.path.join(os.path.dirname(prof), "_locales", "en", "messages.json")):
                try:
                    with open(lp) as f:
                        msgs = {k.lower(): v for k, v in json.load(f).items()}
                    name = msgs.get(key.lower(), {}).get("message", name)
                    break
                except (OSError, ValueError):
                    pass
        perms = [p if isinstance(p, str) else "" for p in (m.get("permissions") or []) + (m.get("host_permissions") or [])]
        for cs in m.get("content_scripts") or []:
            perms += cs.get("matches") or []
        all_sites = any(p in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for p in perms)
        risky = sorted({p for p in perms if p in ("proxy", "webRequest", "webRequestBlocking", "nativeMessaging", "debugger",
                                                 "management", "cookies", "history")})
        ext_id = prof.split("/Extensions/")[1].split("/")[0]
        profile = prof.split("/Chrome/")[1].split("/")[0]
        if ext_id in {e["id"] for e in res}:
            continue
        res.append({"browser": "Chrome", "profile": profile, "id": ext_id, "name": name, "version": m.get("version"),
                    "all_sites": all_sites, "risky": risky})
    return sorted(res, key=lambda e: e["name"].lower())


def config_checks():
    hosts = []
    try:
        with open("/etc/hosts") as f:
            for l in f:
                l = l.split("#")[0].strip()
                if l and not re.match(r"^(127\.0\.0\.1\s+localhost|255\.255\.255\.255\s+broadcasthost|::1\s+localhost|fe80::1%lo0\s+localhost)$", l):
                    hosts.append(l)
    except OSError:
        pass
    proxy = run(["scutil", "--proxy"])
    proxies = [m for m in ("HTTPEnable : 1", "HTTPSEnable : 1", "SOCKSEnable : 1", "ProxyAutoConfigEnable : 1") if m in proxy]
    pac = re.search(r"ProxyAutoConfigURLString : (\S+)", proxy)
    profiles = run(["profiles", "list"])
    has_profiles = "There are no configuration profiles" not in profiles and profiles.strip() != ""
    try:
        sudoers = sorted(os.listdir("/etc/sudoers.d"))
    except OSError:
        sudoers = []
    cron = run(["crontab", "-l"]).strip()
    kexts = sorted({l.split()[5] for l in run(["kmutil", "showloaded", "--list-only"], timeout=60).splitlines()
                    if len(l.split()) > 6 and l.split()[0].isdigit() and not l.split()[5].startswith("com.apple")})
    sysext = [l.strip() for l in run(["systemextensionsctl", "list"]).splitlines() if "\t" in l and "enabled" in l]
    su = run(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate"])
    auto = {k: (re.search(rf"{k} = (\d)", su) or [None, None])[1] for k in ("CriticalUpdateInstall", "ConfigDataInstall", "AutomaticDownload")}
    return {"hosts": hosts, "proxies": [p.split(" ")[0].replace("Enable", "") for p in proxies], "pac": pac.group(1) if pac else None,
            "profiles": has_profiles, "profiles_text": profiles.strip()[:600] if has_profiles else None,
            "sudoers": sudoers, "cron": [l for l in cron.splitlines() if l and not l.startswith("#")] if "no crontab" not in cron else [],
            "kexts": kexts, "sysext": sysext, "auto_updates": auto}


def basics():
    return {"sip": "enabled" in run(["csrutil", "status"]), "filevault": "On" in run(["fdesetup", "status"]),
            "gatekeeper": "enabled" in run(["spctl", "--status"]),
            "firewall": "enabled" in run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])}


# ---------- put it together ----------
OURS = {"sysdash-fan", "sysdash-powermetrics", "sysdash-remote"}
_slow = {"t": 0, "malware": [], "last_scan": None, "logins": []}


def check():
    now = time.time()
    if now - _slow["t"] > 3 * 3600:       # log searches are slow: every 3 hours
        _slow["malware"], _slow["last_scan"] = malware_events()
        _slow["logins"] = failed_logins()
        _slow["t"] = now
    xp, cfg, base = xprotect(), config_checks(), basics()
    items, procs, ports, exts = startup_items(), unsigned_processes(), listening_ports(), browser_extensions()

    new_items, first_items, item_seen = remember("startup", [i["label"] for i in items])
    new_exts, first_exts, _ = remember("extension", [e["id"] for e in exts])
    new_ports, first_ports, _ = remember("port", [str(p["port"]) for p in ports])
    new_profiles, _, _ = remember("profiles", ["present"] if cfg["profiles"] else [])
    for i in items:
        i["first_seen"] = item_seen.get(i["label"])
        i["new"] = i["label"] in new_items and not first_items
    for e in exts:
        e["new"] = e["id"] in new_exts and not first_exts

    F_ = []   # findings

    def add(level, title, detail="", fix="", key=None):
        F_.append({"level": level, "title": title, "detail": detail, "fix": fix, "key": key or title})

    # Apple malware protection
    for ev in _slow["malware"]:
        add("critical", "Apple's malware protection reported something", f"{time.strftime('%b %d %H:%M', time.localtime(ev['t']))} · {ev['process']}: {ev['message']}",
            "macOS usually removes known malware by itself. Check this message, and restart the Mac.", key=f"malware:{ev['t']}")
    if not xp["background_scans"] or not xp["launch_scans"]:
        add("critical", "Apple's malware scanning is partly turned off", f"Launch scans: {'on' if xp['launch_scans'] else 'off'}, background scans: {'on' if xp['background_scans'] else 'off'}")
    if xp["installed"] and now - xp["installed"] > 45 * 86400:
        add("warning", "Malware definitions are out of date", f"Last updated {time.strftime('%b %d, %Y', time.localtime(xp['installed']))}",
            "Turn on System Settings → General → Software Update → Automatic Updates → Install Security Responses and system files.")
    au = cfg["auto_updates"]
    if au.get("CriticalUpdateInstall") == "0" or au.get("ConfigDataInstall") == "0":
        add("warning", "Automatic security updates are off", "", "System Settings → General → Software Update → Automatic Updates: turn on Install Security Responses and system files.")

    # basics
    if not base["sip"]:
        add("critical", "System Integrity Protection is off", "This protects macOS's own files from being changed.", "Turn it back on from Recovery mode: csrutil enable")
    if not base["gatekeeper"]:
        add("critical", "Gatekeeper is off", "Apps aren't checked before they open.", "Run: sudo spctl --global-enable")
    if not base["filevault"]:
        add("warning", "The disk isn't encrypted (FileVault is off)", "Anyone with the Mac in hand could read your files.", "System Settings → Privacy & Security → FileVault.")
    if not base["firewall"]:
        add("warning", "The firewall is off", "", "System Settings → Network → Firewall.")

    # persistence
    for i in items:
        if i["suspicious"]:
            add("critical", f"Startup item runs from an unusual place: {i['label']}", i["program"] or "",
                "Malware often hides in temporary or hidden folders. Look this up before allowing it to stay.", key=f"item:{i['label']}")
        elif i["sig"] in ("unsigned", "adhoc"):
            add("warning", f"Unsigned startup item: {i['label']}", f"{i['program']} is {SIG_TEXT[i['sig']]}.",
                "If you don't recognise it, remove it in System Settings → General → Login Items & Extensions.", key=f"item:{i['label']}")
        elif i["sig"] == "missing":
            add("info", f"Leftover startup item: {i['label']}", f"Its program ({i['program']}) no longer exists, probably from an app you removed.",
                f"Safe to delete: {i['file']}", key=f"item:{i['label']}")
        if i["new"]:
            add("warning", f"New startup item: {i['label']}", f"Added {time.strftime('%b %d %H:%M', time.localtime(i['first_seen']))} · signed by {i['who'] or SIG_TEXT.get(i['sig'], i['sig'])}",
                "If you didn't just install something that explains it, check it.", key=f"newitem:{i['label']}")

    # running programs
    for p in procs:
        if p["suspicious"]:
            add("critical", f"Unsigned program running from an unusual place: {p['name']}", p["path"],
                "Malware often runs from temporary or hidden folders. Look this up, and quit it if you don't recognise it.", key=f"proc:{p['path']}")

    # network
    sharing = [p["what"] for p in ports if p["port"] in SHARING_PORTS]
    if sharing:
        add("info", "Sharing services other devices can connect to", ", ".join(sharing),
            "Turn off any you don't use in System Settings → General → Sharing.", key="sharing")
    for p in ports:
        if not p["known"]:
            add("info", f"{p['what']} accepts connections on port {p['port']}", "Other devices on your network can connect to it.", key=f"port:{p['port']}")
        if str(p["port"]) in new_ports and not first_ports:
            add("warning", f"Something new is accepting connections: port {p['port']} ({p['what']})", "", "", key=f"newport:{p['port']}")
    fl = _slow["logins"]
    if fl:
        ips = sorted({x["from"] for x in fl if x["from"]})
        add("critical" if len(fl) >= 20 else "warning", f"{len(fl)} failed remote login attempt{'s' if len(fl) != 1 else ''} in the last 24 hours",
            ("From " + ", ".join(ips[:5]) + (" and others" if len(ips) > 5 else "")) if ips else "",
            "If this wasn't you, turn off Remote Login / Screen Sharing in System Settings → General → Sharing.", key="logins")

    # configuration tampering
    if cfg["hosts"]:
        add("warning", "Custom entries in the hosts file", "; ".join(cfg["hosts"][:5]), "Malware sometimes uses /etc/hosts to redirect websites. Check these entries.")
    if cfg["proxies"] or cfg["pac"]:
        add("warning", "A web proxy is turned on", ", ".join(cfg["proxies"]) + (f" · {cfg['pac']}" if cfg["pac"] else ""),
            "Adware often routes browsing through a proxy. If you didn't set this, turn it off in System Settings → Network → Details → Proxies.")
    if cfg["profiles"]:
        add("warning", "A configuration profile is installed", "Profiles can change settings and install certificates.",
            "Check System Settings → General → Device Management and remove any you don't recognise.")
    other_sudo = [s for s in cfg["sudoers"] if s not in OURS]
    if other_sudo:
        add("warning", "Extra administrator rules (sudoers)", ", ".join(other_sudo), "Check the files in /etc/sudoers.d")
    if cfg["cron"]:
        add("info", "Scheduled commands (cron)", "; ".join(cfg["cron"][:3]), "Check these are yours: crontab -l")
    for e in exts:
        if e["new"]:
            add("warning", f"New browser extension: {e['name']}", f"Chrome · {e['profile']}", "If you didn't add it, remove it at chrome://extensions", key=f"newext:{e['id']}")
        if "proxy" in e["risky"] or ("nativeMessaging" in e["risky"] and e["all_sites"]):
            add("info", f"Powerful browser extension: {e['name']}", "It can " + ", ".join(
                x for x in ("read and change every website" if e["all_sites"] else "", "route your browsing (proxy)" if "proxy" in e["risky"] else "",
                            "talk to programs on your Mac" if "nativeMessaging" in e["risky"] else "") if x) + ".",
                "Fine if you trust it. Remove any you don't recognise.", key=f"ext:{e['id']}")

    order = {"critical": 0, "warning": 1, "info": 2}
    F_.sort(key=lambda f: order[f["level"]])
    worst = F_[0]["level"] if F_ else "good"

    # notify about new serious findings (not on the very first run)
    new_find, first_find, _ = remember("finding", [f["key"] for f in F_ if f["level"] in ("critical", "warning")])
    if not first_find and F.config["watch"].get("security", True):
        for f in F_:
            if f["key"] in new_find:
                F.notice("security", f["level"], f["title"] + (f": {f['detail']}" if f["detail"] and len(f["detail"]) < 120 else ""),
                         title=F.MAC_NAME + ": Security")

    signed = {k: sum(1 for i in items if i["sig"] == k) for k in ("apple", "appstore", "developer", "dev", "adhoc", "unsigned", "missing")}
    res = {"status": "done", "time": now, "worst": worst, "findings": F_,
           "counts": {k: sum(1 for f in F_ if f["level"] == k) for k in order},
           "xprotect": dict(xp, last_scan=_slow["last_scan"], detections=len(_slow["malware"]), log_checked=_slow["t"]),
           "startup": items, "startup_signed": signed, "unsigned": procs, "ports": ports,
           "failed_logins": fl[-15:], "failed_count": len(fl), "extensions": exts, "config": cfg, "basics": base}
    with lock:
        state.clear()
        state.update(res)


_req = threading.Event()


def loop():
    time.sleep(30)
    while True:
        try:
            check()
        except Exception as e:
            with lock:
                state.update(status="error", error=str(e))
            print("security check error:", e, flush=True)
        _req.wait(1800)      # every 30 minutes, or when asked
        _req.clear()


def request_check():
    _slow["t"] = 0
    _req.set()


def start():
    threading.Thread(target=loop, daemon=True).start()


def snapshot():
    with lock:
        return json.loads(json.dumps(state))
