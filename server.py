#!/usr/bin/env python3
"""Live system dashboard for macOS. Standard library only.

Run:  python3 server.py   then open http://127.0.0.1:8765
Optional LAN access uses a separate HTTPS listener and a password
(SYSDASH_LOCAL_ONLY=1 keeps it on 127.0.0.1 whatever the setting).
"""
import ctypes, json, os, re, shutil, socket, ssl, subprocess, threading, time
from collections import deque
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import sys
import features as F
import extras as X
import security as SEC

PORT = int(os.environ.get("PORT", "8765"))
HOST = "127.0.0.1"
LAN_ADDRESS = ("0.0.0.0", 8766)
_own_name = F.run(["scutil", "--get", "LocalHostName"]).strip().lower()
LOCAL_NAMES = {"localhost", "127.0.0.1", "::1"} | ({_own_name + ".local"} if _own_name else set())
HISTORY = 300          # seconds of history kept (5 minutes at 1 s per point)
HERE = os.path.dirname(os.path.abspath(__file__))

lock = threading.Lock()
hist = {k: deque(maxlen=HISTORY) for k in (
    "t", "cpu_user", "cpu_sys", "mem_app", "mem_wired", "mem_comp", "mem_cache",
    "net_down", "net_up", "disk_read", "disk_write", "gpu",
    "gpu_e0", "gpu_e1", "gpu_e2", "gpu_e3", "gpu_mem", "gpu_cmds",
    "ping_router", "ping_internet", "tcp_conns", "open_files",
    "cpu_temp", "gpu_temp", "ssd_temp", "fan", "power_cpu", "power_sys")}
ping_log = deque(maxlen=150)   # (router, internet) for the last 5 minutes
extra = {}             # slower-changing details (devices, security, power...)
now = {}               # latest values of everything
static = {"loading": True}


def run(cmd, timeout=10):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def sysctl(name):
    return run(["sysctl", "-n", name]).strip()


# ---------- CPU: per-core ticks straight from the kernel (no subprocess) ----------
libc = ctypes.CDLL("/usr/lib/libSystem.dylib")
libc.mach_host_self.restype = ctypes.c_uint
task_self = ctypes.c_uint.in_dll(libc, "mach_task_self_")


def core_ticks():
    count = ctypes.c_uint(0)
    info = ctypes.POINTER(ctypes.c_int)()
    info_cnt = ctypes.c_uint(0)
    # flavor 2 = PROCESSOR_CPU_LOAD_INFO: user, system, idle, nice per core
    if libc.host_processor_info(libc.mach_host_self(), 2, ctypes.byref(count),
                                ctypes.byref(info), ctypes.byref(info_cnt)) != 0:
        return []
    out = [(info[i*4], info[i*4+1], info[i*4+2], info[i*4+3]) for i in range(count.value)]
    libc.vm_deallocate(task_self, ctypes.cast(info, ctypes.c_void_p),
                       ctypes.c_size_t(info_cnt.value * 4))
    return out


# ---------- helpers ----------
def parse_size(s):
    """top's sizes: 513M+, 4164K-, 1G, 12B -> bytes."""
    m = re.match(r"([\d.]+)([BKMGT]?)", s)
    if not m:
        return 0
    return float(m.group(1)) * {"": 1, "B": 1, "K": 1024, "M": 1024**2,
                                "G": 1024**3, "T": 1024**4}[m.group(2)]


def proc_names():
    names = {}
    for line in run(["ps", "-Ao", "pid=,comm="]).splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            base = os.path.basename(parts[1].rstrip("/"))
            if base and base != "MacOS":
                names[int(parts[0])] = base
    return names


def memory():
    out = run(["vm_stat"])
    page = int(re.search(r"page size of (\d+)", out).group(1)) if out else 4096
    v = {}
    for line in out.splitlines()[1:]:
        k, _, val = line.partition(":")
        try:
            v[k.strip().strip('"')] = int(val.strip().rstrip(".")) * page
        except ValueError:
            pass
    total = int(sysctl("hw.memsize") or 0)
    app = v.get("Anonymous pages", 0) - v.get("Pages purgeable", 0)
    wired = v.get("Pages wired down", 0)
    comp = v.get("Pages occupied by compressor", 0)
    cache = v.get("File-backed pages", 0) + v.get("Pages purgeable", 0)
    swap = sysctl("vm.swapusage")
    sm = re.search(r"total = ([\d.]+)M\s+used = ([\d.]+)M", swap)
    level = sysctl("kern.memorystatus_level")
    return {
        "total": total, "app": app, "wired": wired, "compressed": comp,
        "cache": cache, "used": app + wired + comp,
        "compressed_raw": v.get("Pages stored in compressor", 0),
        "swap_total": float(sm.group(1)) * 1024**2 if sm else 0,
        "swap_used": float(sm.group(2)) * 1024**2 if sm else 0,
        "free_pct": int(level) if level.isdigit() else None,
    }


def gpu_stats():
    """Everything the graphics driver reports about itself (no admin needed)."""
    out = run(["ioreg", "-r", "-d", "1", "-c", "IOAccelerator"])
    ps = re.search(r'"PerformanceStatistics" = \{([^}]*)\}', out)
    stats = {k: int(v) for k, v in re.findall(r'"([^"]+)"=(\d+)', ps.group(1))} if ps else {}
    agc = re.search(r'"AGCInfo" = \{([^}]*)\}', out)
    agc = dict(re.findall(r'"(\w+)"=(\w+)', agc.group(1))) if agc else {}
    g = lambda k: stats.get(k)
    return {
        "util": g("Device Utilization %"),
        "util_pstate": g("Device Utilization % at cur p-state"),
        "engines": [g(f"Device Unit {i} Utilization %") for i in range(4)],
        "mem_in_use": g("inUseSysMemoryBytes"),
        "mem_shared_alloc": g("clientSharedAllocatedBytes"),
        "gart_used": g("gartUsedBytes"), "gart_size": g("gartSizeBytes"),
        "gart_free": g("gartFreeBytes"), "gart_cache": g("gartCacheBytes"),
        "reusable_bytes": g("orphanedReusableSysMemoryBytes"),
        "textures": g("textureCount"), "surfaces": g("surfaceCount"),
        "ctx_2d": g("context2DCount"), "ctx_gl": g("contextGLCount"),
        "ctx_cl": g("contextCLCount"), "ctx_video": g("contextVideoCount"),
        "recoveries": g("recoveryCount"),
        "submissions": int(agc["fSubmissionsSinceLastCheck"]) if agc.get("fSubmissionsSinceLastCheck", "").isdigit() else None,
        "last_pid": int(agc["fLastSubmissionPID"]) if agc.get("fLastSubmissionPID", "").isdigit() else None,
        "powered_off": agc.get("poweredOffByAGC") == "Yes",
    }


def gpu_app_times():
    """Total GPU time (ns) each process has used, from its command queues."""
    out = run(["ioreg", "-r", "-c", "IntelAccelerator", "-d", "3", "-l"])
    times, apis = {}, {}
    # each "+-o Node" starts a block; fields inside can come in any order
    for block in re.split(r"\+-o ", out)[1:]:
        kind = block.split(None, 1)[0]
        m = re.search(r'"IOUserClientCreator" = "pid (\d+)', block)
        if not m:
            continue
        pid = int(m.group(1))
        api = re.search(r'"API" = "([^"]+)"', block)
        if api:
            apis.setdefault(pid, set()).add(api.group(1))
        t = re.search(r'"accumulatedGPUTime" = (\d+)', block)
        if t and "CommandQueue" in kind:
            times[pid] = times.get(pid, 0) + int(t.group(1))
    return times, {k: sorted(v) for k, v in apis.items()}


def video_codecs():
    """Ask VideoToolbox which formats this Mac decodes and encodes in hardware."""
    res = []
    try:
        vt = ctypes.CDLL("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox")
        vt.VTIsHardwareDecodeSupported.restype = ctypes.c_bool
        fourcc = lambda c: int.from_bytes(c, "big")
        try:
            vt.VTRegisterSupplementalVideoDecoderIfAvailable(fourcc(b"vp09"))
        except AttributeError:
            pass
        enc = run(["ioreg", "-r", "-d", "1", "-c", "IOAccelerator"])
        for name, code, enc_key in [("H.264", b"avc1", "IOGVAH264EncodeCapabilities"),
                                    ("HEVC (H.265)", b"hvc1", "IOGVAHEVCEncodeCapabilities"),
                                    ("VP9", b"vp09", None), ("AV1", b"av01", None),
                                    ("ProRes", b"apcn", None), ("MPEG-2", b"mp2v", None)]:
            res.append({"name": name, "decode": bool(vt.VTIsHardwareDecodeSupported(fourcc(code))),
                        "encode": bool(enc_key and enc_key in enc)})
    except OSError:
        pass
    return res


def disk_bytes():
    out = run(["ioreg", "-r", "-c", "IOBlockStorageDriver", "-k", "Statistics"])
    r = sum(int(x) for x in re.findall(r'"Bytes \(Read\)"=(\d+)', out))
    w = sum(int(x) for x in re.findall(r'"Bytes \(Write\)"=(\d+)', out))
    return r, w


def thermal():
    out = run(["pmset", "-g", "therm"])
    m = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", out)
    return int(m.group(1)) if m else 100


# ---------- sampler: every second ----------
def sampler():
    prev_cores = core_ticks()
    prev_disk = disk_bytes()
    prev_gpu_times, prev_subs = gpu_app_times()[0], None
    prev_t = time.time()
    slow_tick = 0
    while True:
        time.sleep(1)
        t = time.time()
        dt = max(t - prev_t, 0.001)
        cores = core_ticks()
        per_core, tu, ts, ttot = [], 0, 0, 0
        for a, b in zip(cores, prev_cores):
            d = [x - y for x, y in zip(a, b)]
            tot = sum(d) or 1
            u, s = d[0] + d[3], d[1]
            per_core.append(round(100 * (u + s) / tot, 1))
            tu, ts, ttot = tu + u, ts + s, ttot + tot
        prev_cores = cores
        cpu_user = 100 * tu / (ttot or 1)
        cpu_sys = 100 * ts / (ttot or 1)

        mem = memory()
        gs = gpu_stats()
        gpu = gs["util"]
        cur_times, apis = gpu_app_times()
        names = proc_names()
        gpu_apps = []
        for pid, ns in cur_times.items():
            d = ns - prev_gpu_times.get(pid, ns)
            if d > 0:
                gpu_apps.append({"pid": pid, "name": names.get(pid, str(pid)),
                                 "pct": min(100 * d / (dt * 1e9), 100), "api": "/".join(apis.get(pid, []))})
        gpu_apps.sort(key=lambda a: -a["pct"])
        gs["clients"] = len(apis)
        gs["last_name"] = names.get(gs["last_pid"]) if gs["last_pid"] else None
        prev_gpu_times = cur_times
        subs = gs["submissions"]
        gs["cmds_per_s"] = (subs - prev_subs) / dt if subs is not None and prev_subs is not None and subs >= prev_subs else None
        prev_subs = subs
        dr, dw = disk_bytes()
        rd, wr = max(dr - prev_disk[0], 0) / dt, max(dw - prev_disk[1], 0) / dt
        prev_disk, prev_t = (dr, dw), t

        slow = {}
        if slow_tick % 10 == 0:
            du = shutil.disk_usage("/System/Volumes/Data" if os.path.exists(
                "/System/Volumes/Data") else "/")
            slow = {"disk_total": du.total, "disk_used": du.used, "disk_free": du.free,
                     "speed_limit": thermal()}
        slow_tick += 1
        try:
            periodic(slow_tick, mem, gs)
        except Exception as e:
            print("periodic error:", e, flush=True)

        with lock:
            net = now.get("net", {"down": 0, "up": 0})
            hist["t"].append(round(t))
            hist["cpu_user"].append(round(cpu_user, 1))
            hist["cpu_sys"].append(round(cpu_sys, 1))
            hist["mem_app"].append(mem["app"])
            hist["mem_wired"].append(mem["wired"])
            hist["mem_comp"].append(mem["compressed"])
            hist["mem_cache"].append(mem["cache"])
            hist["net_down"].append(net["down"])
            hist["net_up"].append(net["up"])
            hist["disk_read"].append(rd)
            hist["disk_write"].append(wr)
            hist["gpu"].append(gpu)
            for i in range(4):
                hist[f"gpu_e{i}"].append(gs["engines"][i])
            hist["gpu_mem"].append(gs["mem_in_use"])
            hist["gpu_cmds"].append(gs["cmds_per_s"])
            live = extra.get("live", {})
            hist["ping_router"].append(live.get("ping_router"))
            hist["ping_internet"].append(live.get("ping_internet"))
            hist["tcp_conns"].append(live.get("tcp_conns"))
            hist["open_files"].append(live.get("open_files"))
            sn = F.state.get("sensors") or {}
            pw = sn.get("power") or {}
            fans = sn.get("fans") or [{}]
            hist["cpu_temp"].append(sn.get("cpu"))
            hist["gpu_temp"].append(sn.get("gpu"))
            hist["ssd_temp"].append(sn.get("ssd"))
            hist["fan"].append(fans[0].get("rpm") if fans else None)
            hist["power_cpu"].append(pw.get("cpu_package"))
            hist["power_sys"].append(pw.get("system"))
            now.update(slow)
            now.update({
                "time": t, "cpu_user": cpu_user, "cpu_sys": cpu_sys,
                "per_core": per_core, "load": os.getloadavg(), "mem": mem,
                "gpu": gpu, "gpu_detail": gs, "top_gpu": gpu_apps[:10], "disk_read": rd, "disk_write": wr,
            })


# ---------- alerts every 2 s, history every 10 s, cleanup hourly ----------
def _avg(key, n=10):
    vals = [v for v in list(hist[key])[-n:] if v is not None]
    return sum(vals) / len(vals) if vals else None


def periodic(tick, mem, gs):
    live = extra.get("live", {})
    if tick % 2 == 0:
        F.check_alerts({
            "ups": live.get("ups"), "mem_free_pct": mem.get("free_pct"), "volumes": extra.get("volumes"),
            "speed_limit": now.get("speed_limit"), "cpu_temp": (F.state.get("sensors") or {}).get("cpu"),
            "gpu_recoveries": gs.get("recoveries"), "smart": (extra.get("ssd") or [{}])[0].get("smart"),
            "ping_internet": live.get("ping_internet"), "ping_router": live.get("ping_router"),
        })
    if tick % 10 == 0:
        ups = live.get("ups") or {}
        cpu = [a + b for a, b in zip(list(hist["cpu_user"])[-10:], list(hist["cpu_sys"])[-10:])]
        F.record({
            "t": time.time(), "cpu": sum(cpu) / len(cpu) if cpu else None,
            "mem_used": mem["used"], "mem_comp": mem["compressed"], "swap": mem["swap_used"],
            "gpu": _avg("gpu"), "net_down": _avg("net_down"), "net_up": _avg("net_up"),
            "disk_r": _avg("disk_read"), "disk_w": _avg("disk_write"),
            "ping_r": _avg("ping_router"), "ping_i": _avg("ping_internet"),
            "cpu_temp": _avg("cpu_temp"), "gpu_temp": _avg("gpu_temp"), "fan": _avg("fan"),
            "power": _avg("power_sys"), "ups": ups.get("percent"),
            "ups_load": X.ups_avg("load_w"), "ups_volts": X.ups_avg("input_v"),
        })
    if tick % 3600 == 5:
        F.prune()


# ---------- processes: one long-running `top` stream ----------
def top_stream():
    cmd = ["top", "-l", "0", "-s", "2", "-n", "400", "-o", "cpu",
           "-stats", "pid,command,cpu,mem,cmprs,th,power"]
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        rows, header, first = [], {}, True
        for line in p.stdout:
            if line.startswith("Processes:"):
                if rows and not first:
                    publish_procs(rows, header)
                first = first and not rows
                rows, header = [], {}
                m = re.search(r"(\d+) total.*?(\d+) threads", line)
                if m:
                    header["procs"], header["threads"] = int(m.group(1)), int(m.group(2))
            elif re.match(r"\s*\d+\s", line):
                parts = line.split()
                # command may contain spaces: pid, cmd..., cpu, mem, cmprs, th, power
                try:
                    pid = int(parts[0])
                    th = parts[-2].split("/")[0]
                    rows.append({"pid": pid, "name": " ".join(parts[1:-5]),
                                 "cpu": float(parts[-5]), "mem": parse_size(parts[-4]),
                                 "cmprs": parse_size(parts[-3]), "threads": int(th),
                                 "power": float(parts[-1])})
                except (ValueError, IndexError):
                    pass
        p.wait()
        time.sleep(2)


def publish_procs(rows, header):
    names = proc_names()
    for r in rows:
        r["name"] = names.get(r["pid"], r["name"])
    X.track_memory(rows)
    by_cpu = sorted(rows, key=lambda r: -r["cpu"])[:10]
    by_mem = sorted(rows, key=lambda r: -r["mem"])[:10]
    by_power = sorted(rows, key=lambda r: -r["power"])[:10]
    with lock:
        now["top_cpu"], now["top_mem"], now["top_energy"] = by_cpu, by_mem, by_power
        now.update(header)


# ---------- network: per-app byte deltas from `nettop` ----------
# (Totals per app are used because some Ethernet adapter drivers, including
#  this Mac's Thunderbolt one, report zero incoming bytes on the interface.)
def net_snapshot():
    """Cumulative bytes in/out per process ("name.pid") from one quick nettop pass."""
    out = run(["nettop", "-P", "-x", "-J", "bytes_in,bytes_out", "-L", "1"])
    totals = {}
    for line in out.splitlines()[1:]:
        parts = line.split(",")
        if len(parts) >= 4:
            try:
                totals[parts[1]] = (int(parts[2]), int(parts[3]))
            except ValueError:
                pass
    return totals


def net_stream():
    prev, last = net_snapshot(), time.time()
    while True:
        time.sleep(1)
        cur, t = net_snapshot(), time.time()
        dt = max(t - last, 0.5)
        apps = []
        for key, (i, o) in cur.items():
            pi, po = prev.get(key, (i, o))   # new process: count from now on
            di, do = max(i - pi, 0) / dt, max(o - po, 0) / dt
            if di or do:
                apps.append((re.sub(r"\.\d+$", "", key), di, do, key.rsplit(".", 1)[-1]))
        prev, last = cur, t
        names = proc_names()
        apps = [(names.get(int(pid), n) if pid.isdigit() else n, i, o)
                for n, i, o, pid in apps]
        X.add_usage([(n, i * dt, o * dt) for n, i, o in apps])
        apps.sort(key=lambda r: -(r[1] + r[2]))
        with lock:
            now["net"] = {"down": sum(a[1] for a in apps), "up": sum(a[2] for a in apps)}
            now["top_net"] = [{"name": n, "down": i, "up": o} for n, i, o in apps[:8]]


# ---------- static facts, gathered once ----------
def gather_static():
    info = {}
    try:
        sp = json.loads(run(["system_profiler", "-json", "SPHardwareDataType",
                             "SPDisplaysDataType", "SPSoftwareDataType"], timeout=60))
        hw = sp["SPHardwareDataType"][0]
        sw = sp["SPSoftwareDataType"][0]
        info["model"] = hw.get("machine_name")
        info["model_id"] = hw.get("machine_model")
        info["os"] = sw.get("os_version")
        info["kernel"] = sw.get("kernel_version")
        info["host"] = sw.get("local_host_name")
        gpus, displays = [], []
        for g in sp.get("SPDisplaysDataType", []):
            gpus.append(g.get("sppci_model") or g.get("_name"))
            info["gpu_info"] = {
                "model": g.get("sppci_model"), "vendor": g.get("spdisplays_vendor", "").replace("sppci_vendor_", ""),
                "device_id": g.get("spdisplays_device-id"), "revision": g.get("spdisplays_revision-id"),
                "vram": g.get("_spdisplays_vram") or g.get("spdisplays_vram"),
                "bus": (g.get("sppci_bus") or "").replace("spdisplays_", "").replace("_", " "),
                "metal": (g.get("spdisplays_mtlgpufamilysupport") or "").replace("spdisplays_", "").replace("metal", "Metal "),
                "cores": g.get("sppci_cores"),
            }
            for d in g.get("spdisplays_ndrvs", []):
                res = d.get("_spdisplays_resolution") or d.get("spdisplays_resolution") or ""
                dp = d.get("_spdisplays_displayport_device") or {}
                clean = lambda v: str(v or "").replace("spdisplays_", "").replace("_", " ").strip()
                displays.append({
                    "name": d.get("_name"), "res": res.split(" @")[0],
                    "refresh": res.split("@ ")[1] if "@ " in res else "",
                    "pixels": d.get("_spdisplays_pixels"),
                    "depth": {"CGSThirtyBitColor": "30-bit (10 bpc)", "CGSThirtytwoBitColor": "32-bit (8 bpc)",
                              "CGSThirtytwoBitColorARGB8888": "32-bit (8 bpc)"}.get(d.get("spdisplays_depth"), clean(d.get("spdisplays_depth"))),
                    "connection": clean(d.get("spdisplays_connection_type")).replace("displayport dongletype ", "").upper(),
                    "main": d.get("spdisplays_main") == "spdisplays_yes",
                    "year": d.get("_spdisplays_display-year"),
                    "link": f'{dp.get("spdisplays_displayport_current_bandwidth", "").strip()} × {dp.get("spdisplays_displayport_current_lanes")} lanes, DP {dp.get("spdisplays_displayport_DPCD_version")}' if dp else None,
                    "lane_errors": sum(int(v) for k, v in dp.items() if "errors_lane" in k and str(v).isdigit()) if dp else None,
                })
        info["gpu"] = ", ".join(x for x in gpus if x)
        info["displays"] = displays
    except Exception:
        pass
    info["codecs"] = video_codecs()
    ioacc = run(["ioreg", "-r", "-d", "1", "-c", "IOAccelerator"])
    drv = re.search(r'"CFBundleIdentifier" = "([^"]+)"', ioacc)
    vram = re.search(r'"VRAM,totalMB" = (\d+)', ioacc)
    info.setdefault("gpu_info", {})
    info["gpu_info"]["driver"] = drv.group(1) if drv else None
    info["gpu_info"]["vram_mb"] = int(vram.group(1)) if vram else None
    info["cpu"] = sysctl("machdep.cpu.brand_string")
    info["cores"] = int(sysctl("hw.physicalcpu") or 0)
    info["threads"] = int(sysctl("hw.logicalcpu") or 0)
    info["ram"] = int(sysctl("hw.memsize") or 0)
    m = re.search(r"sec = (\d+)", sysctl("kern.boottime"))
    info["boot"] = int(m.group(1)) if m else None
    iface = re.search(r"interface: (\S+)", run(["route", "-n", "get", "default"]))
    if iface:
        iface = iface.group(1)
        info["iface"] = iface
        info["ip"] = run(["ipconfig", "getifaddr", iface]).strip()
        media = re.search(r"media: .*\((\S+)", run(["ifconfig", iface]))
        info["link"] = media.group(1) if media else None
        port = re.search(r"Hardware Port: (.+)\nDevice: " + re.escape(iface),
                         run(["networksetup", "-listallhardwareports"]))
        info["iface_name"] = port.group(1) if port else iface
    du = shutil.disk_usage("/System/Volumes/Data" if os.path.exists(
        "/System/Volumes/Data") else "/")
    info["disk_total"] = du.total
    static.clear()
    static.update(info)


# ---------- live extras: every 2 s (latency, UPS, what keeps the Mac awake) ----------
def ping(host):
    out = run(["ping", "-c", "1", "-W", "1000", "-t", "2", host], timeout=4)
    m = re.search(r"time=([\d.]+) ms", out)
    return float(m.group(1)) if m else None


def ups_status():
    out = run(["pmset", "-g", "batt"])
    src = re.search(r"drawing from '([^']+)'", out)
    m = re.search(r"-(.+?)\s+\(id=\d+\)\s+(\d+)%;\s*([^;]+);\s*([^\n]*?)\s*present: (\w+)", out)
    if not m:
        return {"source": src.group(1) if src else None}
    rest = m.group(4).strip().rstrip(";")
    return {"source": src.group(1) if src else None, "name": m.group(1).split(" FW:")[0].strip(),
            "percent": int(m.group(2)), "state": m.group(3).strip(), "detail": rest,
            "present": m.group(5) == "true"}


ASSERT_WORDS = {
    "NoIdleSleepAssertion": "Stops the Mac sleeping", "PreventUserIdleSystemSleep": "Stops the Mac sleeping",
    "PreventSystemSleep": "Stops the Mac sleeping", "NoDisplaySleepAssertion": "Keeps the display on",
    "PreventUserIdleDisplaySleep": "Keeps the display on", "UserIsActive": "You're using the Mac",
    "BackgroundTask": "Background task", "ExternalMedia": "External drive connected",
    "NetworkClientActive": "Network activity", "InternalPreventDisplaySleep": "Keeps the display on",
    "InternalPreventSleep": "Stops the Mac sleeping", "ApplePushServiceTask": "Push notifications",
}


def sleep_blockers():
    out = run(["pmset", "-g", "assertions"])
    res = []
    for m in re.finditer(r"pid (\d+)\((.+?)\): \[\w+\] (\d+:\d+:\d+) (\w+) named: \"(.*?)\"", out):
        reason = m.group(5)
        if "audio" in reason and "AppleGFXHDA" in reason:
            reason = "Sound is playing"
        elif "iohideventsystem" in reason:
            pm = re.search(r"product:(.+?) eventType", reason)
            reason = f"Input from {pm.group(1)}" if pm else "Keyboard or mouse input"
        res.append({"pid": int(m.group(1)), "app": m.group(2), "for": m.group(3),
                    "what": ASSERT_WORDS.get(m.group(4), m.group(4)), "reason": reason[:80]})
    return res


def live_loop():
    gw = None
    while True:
        if not gw:
            m = re.search(r"gateway: (\S+)", run(["route", "-n", "get", "default"]))
            gw = m.group(1) if m else None
        tcp = run(["netstat", "-an", "-p", "tcp"])
        live = {
            "gateway": gw,
            "ping_router": ping(gw) if gw else None,
            "ping_internet": ping("1.1.1.1"),
            "tcp_conns": tcp.count("ESTABLISHED"),
            "tcp_listen": tcp.count("LISTEN"),
            "open_files": int(sysctl("kern.num_files") or 0),
            "max_files": int(sysctl("kern.maxfiles") or 0),
            "ups": ups_status(),
            "awake": sleep_blockers(),
        }
        with lock:
            extra["live"] = live
            ping_log.append((live["ping_router"], live["ping_internet"]))
        time.sleep(2)


# ---------- details: every 60 s (devices, storage, security, power settings) ----------
USB_SPEED = {"super_speed_plus": "10 Gb/s", "super_speed": "5 Gb/s", "high_speed": "480 Mb/s",
             "full_speed": "12 Mb/s", "low_speed": "1.5 Mb/s"}


def _walk(items, out, depth=0):
    for it in items or []:
        out.append((it, depth))
        _walk(it.get("_items"), out, depth + 1)
    return out


def clean(v):
    return re.sub(r"^(spaudio_|coreaudio_device_type_|attrib_|thunderbolt_|spdisplays_)", "", str(v or "")).replace("_", " ").strip()


def details():
    d = {}
    try:
        sp = json.loads(run(["system_profiler", "-json", "SPNVMeDataType", "SPStorageDataType", "SPUSBDataType",
                             "SPThunderboltDataType", "SPBluetoothDataType", "SPAudioDataType",
                             "SPiBridgeDataType", "SPPowerDataType", "SPCameraDataType",
                             "SPPrintersDataType"], timeout=90) or "{}")
    except ValueError:
        sp = {}
    # SSD
    ssds = []
    for ctrl in sp.get("SPNVMeDataType", []):
        for x in ctrl.get("_items", []):
            ssds.append({"model": x.get("device_model"), "size": x.get("size_in_bytes"),
                         "smart": x.get("smart_status"), "trim": x.get("spnvme_trim_support"),
                         "link": f'PCIe {x.get("spnvme_linkspeed", "")} {x.get("spnvme_linkwidth", "")}'.strip(),
                         "firmware": x.get("device_revision")})
    d["ssd"] = ssds
    vols = []
    for v in sp.get("SPStorageDataType", []):
        pd = v.get("physical_drive", {})
        vols.append({"name": v.get("_name"), "fs": v.get("file_system"), "mount": v.get("mount_point"),
                     "size": v.get("size_in_bytes"), "free": v.get("free_space_in_bytes"),
                     "internal": pd.get("is_internal_disk") == "yes", "device": pd.get("device_name"),
                     "protocol": pd.get("protocol"), "smart": pd.get("smart_status"),
                     "writable": v.get("writable") == "yes"})
    d["volumes"] = vols
    # USB
    usb = []
    for bus in sp.get("SPUSBDataType", []):
        for it, depth in _walk(bus.get("_items"), []):
            if "hub" in it.get("_name", "").lower() and not it.get("Media"):
                kind = "Hub"
            else:
                kind = ""
            usb.append({"name": it.get("_name", "").split(" FW:")[0].strip(),
                        "maker": (it.get("manufacturer") or re.sub(r"^0x\w+\s*\(?|\)$", "", it.get("vendor_id", ""))).strip(),
                        "speed": USB_SPEED.get(it.get("device_speed"), clean(it.get("device_speed"))),
                        "power": it.get("bus_power_used"), "depth": depth, "kind": kind})
    d["usb"] = usb
    # Thunderbolt
    tb_ports, tb_devs = [], []
    for bus in sp.get("SPThunderboltDataType", []):
        for k, r in bus.items():
            if k.startswith("receptacle") and isinstance(r, dict):
                tb_ports.append({"speed": r.get("current_speed_key"),
                                 "connected": r.get("receptacle_status_key") == "receptacle_connected"})
        for it, depth in _walk(bus.get("_items"), []):
            tb_devs.append({"name": it.get("_name"), "vendor": it.get("vendor_name_key"),
                            "mode": clean(it.get("mode_key")).replace("two", "2").replace("three", "3").title(),
                            "depth": depth})
    d["tb_ports"], d["tb_devices"] = tb_ports, tb_devs
    # Bluetooth
    bt = (sp.get("SPBluetoothDataType") or [{}])[0]
    cp = bt.get("controller_properties", {})
    names = lambda lst: [list(x.keys())[0] for x in (lst or []) if isinstance(x, dict) and x]
    d["bluetooth"] = {"state": clean(cp.get("controller_state")), "chip": cp.get("controller_chipset"),
                      "firmware": cp.get("controller_firmwareVersion"),
                      "connected": names(bt.get("device_connected")),
                      "paired": names(bt.get("device_not_connected")) + names(bt.get("device_connected"))}
    # Audio, camera, printers
    audio = []
    for grp in sp.get("SPAudioDataType", []):
        for a in grp.get("_items", []):
            audio.append({"name": a.get("_name", "").strip(),
                          "dir": " + ".join(x for x, k in (("Output", "coreaudio_device_output"), ("Input", "coreaudio_device_input")) if a.get(k)),
                          "default": "Output" if a.get("coreaudio_default_audio_output_device") == "spaudio_yes" else
                                     "Input" if a.get("coreaudio_default_audio_input_device") == "spaudio_yes" else "",
                          "rate": a.get("coreaudio_device_srate"), "via": clean(a.get("coreaudio_device_transport")).upper()
                          if clean(a.get("coreaudio_device_transport")) in ("usb", "displayport", "hdmi") else clean(a.get("coreaudio_device_transport"))})
    d["audio"] = audio
    d["cameras"] = [c.get("_name") for c in sp.get("SPCameraDataType", [])]
    d["printers"] = [{"name": p.get("_name"), "default": p.get("default") == "yes",
                      "shared": p.get("printersharing") == "yes"} for p in sp.get("SPPrintersDataType", [])]
    t2 = (sp.get("SPiBridgeDataType") or [{}])[0]
    d["t2"] = {"model": t2.get("ibridge_model_name"), "build": t2.get("ibridge_build")}
    # power settings
    pw = {}
    for blk in sp.get("SPPowerDataType", []):
        if "AC Power" in blk:
            pw["ac"] = blk["AC Power"]
        if "UPS Power" in blk:
            pw["ups"] = blk["UPS Power"]
    d["power"] = pw
    # security
    sip = run(["csrutil", "status"])
    fv = run(["fdesetup", "status"])
    gk = run(["spctl", "--status"]) + run(["spctl", "--status"], timeout=5)
    fw = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    stealth = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"])
    d["security"] = {"sip": "enabled" in sip, "filevault": "On" in fv, "gatekeeper": "enabled" in gk,
                     "firewall": "enabled" in fw, "stealth": "on" in stealth.lower() and "off" not in stealth.lower()}
    # network extras
    dns = sorted(set(re.findall(r"nameserver\[\d+\] : (\S+)", run(["scutil", "--dns"]))))
    vpn = []
    for blk in re.split(r"\n(?=\S)", run(["ifconfig"])):
        if blk.startswith(("utun", "ipsec", "ppp")):
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", blk)
            if m:
                vpn.append({"iface": blk.split(":")[0], "ip": m.group(1)})
    d["net"] = {"dns": dns, "vpn": vpn}
    # CPU extras
    pst = re.findall(r'"Frequency"=(\d+)', run(["ioreg", "-l", "-w0", "-d", "6", "-k", "CPUPStates"]))
    feats = (sysctl("machdep.cpu.features") + " " + sysctl("machdep.cpu.leaf7_features")).split()
    notable = [f for f in ("AVX2", "AVX1.0", "FMA", "AES", "VMX", "SGX", "RDRAND", "BMI2") if f in feats]
    d["cpu"] = {"base_mhz": int(sysctl("hw.cpufrequency") or 0) // 1_000_000,
                "turbo_mhz": max(map(int, pst)) if pst else None,
                "l2_kb": int(sysctl("hw.l2cachesize") or 0) // 1024, "l3_mb": int(sysctl("hw.l3cachesize") or 0) / 1024 / 1024,
                "features": [{"AVX1.0": "AVX", "VMX": "VT-x (virtualization)", "AES": "AES (fast encryption)"}.get(f, f) for f in notable]}
    # restart history
    d["reboots"] = [ln.replace("reboot time", "").strip() for ln in run(["last", "reboot"]).splitlines()
                    if ln.startswith("reboot")][:5]
    return d


def details_loop():
    while True:
        try:
            dd = details()
            with lock:
                extra.update(dd)
        except Exception as e:  # keep the dashboard alive whatever happens
            print("details error:", e, flush=True)
        time.sleep(60)


class NetworkServer(ThreadingHTTPServer):
    """Require TLS on every connection, including connections from this Mac."""

    def finish_request(self, request, client_address):
        # Handshake in the request thread, so one slow client cannot block accept().
        request.settimeout(10)
        try:
            with self.context.wrap_socket(request, server_side=True) as secure:
                super().finish_request(secure, client_address)
        except (ssl.SSLError, ConnectionError, socket.timeout):
            # Plain HTTP and incomplete handshakes must never reach the handler.
            return


def network_server():
    """Return the optional HTTPS listener and a local-only status message."""
    if not F.config.get("lan"):
        return None, ""
    if os.environ.get("SYSDASH_LOCAL_ONLY"):
        return None, "Network access is disabled by SYSDASH_LOCAL_ONLY."
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        key = os.path.join(F.DATA_DIR, "lan-key.pem")
        if os.stat(key).st_mode & 0o077:
            return None, "Only this Mac can connect. Set permissions on lan-key.pem to 600 and restart."
        context.load_cert_chain(os.path.join(F.DATA_DIR, "lan-cert.pem"), key, password=b"")
    except (OSError, ValueError):
        return None, "Only this Mac can connect. Check lan-cert.pem and lan-key.pem in the data folder and restart."
    try:
        srv = NetworkServer(LAN_ADDRESS, Handler)
    except OSError:
        return None, f"Only this Mac can connect. Check that port {LAN_ADDRESS[1]} is free and restart."
    srv.context = context
    return srv, ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, body, ctype="application/json", code=200):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def deny(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Mac dashboard (any user name)"')
        self.end_headers()

    def local(self):
        return not isinstance(self.server, NetworkServer) and F.is_local(self.client_address[0])

    def host_ok(self):
        """Refuse a website's own name pointed at this Mac (DNS rebinding). Requests from the Mac itself
        skip the password, so for those only the Mac's own names are accepted."""
        host = re.sub(r":\d+$", "", self.headers.get("Host") or "").strip("[]").lower()
        if self.local():
            return host in LOCAL_NAMES
        return host == "localhost" or host.endswith(".local") or bool(re.fullmatch(r"[\d.]+|[0-9a-f:]+", host))

    def do_GET(self):
        u = urlparse(self.path)
        if self.local() and not self.host_ok():
            return self.send_error(403)
        # home-screen app files: harmless, and phones fetch them without the password
        if u.path == "/manifest.webmanifest":
            return self.send(json.dumps(X.MANIFEST).encode(), "application/manifest+json")
        m = re.fullmatch(r"/(?:icon-(192|512)|apple-touch-icon(?:-precomposed)?)\.png", u.path)
        if m:
            return self.send(X.icon(int(m.group(1) or 180)), "image/png")
        if not F.authorized(self):
            return self.deny()
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                self.send(f.read(), "text/html; charset=utf-8")
        elif u.path == "/api/stats":
            fs = F.snapshot()
            fs["more"] = X.snapshot()
            fs["security"] = SEC.snapshot()
            fs.update({"alerts_active": list(F.active.values()), "alerts": F.recent_alerts(15),
                       "speedtests": F.speedtests(10), "is_local": self.local()})
            if self.local():
                fs["settings"] = {"lan": F.config["lan"], "notify": F.config["notify"], "watch": F.config["watch"],
                                  "disk_protected": F.config.get("disk_protected", False),
                                  "password": F.config["password"], "alerts": F.config["alerts"],
                                  "urls": F.lan_urls(LAN_ADDRESS[1]) if self.server.lan_active else [],
                                  "listening_on_network": self.server.lan_active,
                                  "lan_error": self.server.lan_error,
                                  "data_dir": F.DATA_DIR}
            with lock:
                body = {"now": now, "hist": {k: list(v) for k, v in hist.items()},
                        "static": static, "extra": extra, "features": fs}
                data = json.dumps(body).encode()
            self.send(data)
        elif u.path == "/api/history":
            self.send(F.history(q.get("range", ["24h"])[0]))
        else:
            self.send_error(404)

    def do_POST(self):
        if not F.authorized(self):
            return self.deny()
        # Only our own page can send a JSON body; another website can't (the browser would ask first
        # and we never say yes), so it can't press these buttons behind your back.
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self.send_error(415)
        if not self.host_ok():
            return self.send_error(403)
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        except ValueError:
            body = {}
        if u.path == "/api/speedtest":
            self.send({"started": F.start_speedtest()})
        elif u.path == "/api/test-alert" and self.local():
            F.notify(F.MAC_NAME + " dashboard", "Test alert: notifications are working.")
            self.send({"ok": True})
        elif u.path == "/api/fan" and self.local():
            rpm = body.get("rpm")
            if body.get("mode") == "auto":
                ok, msg = F.set_fan(None)
            elif body.get("mode") == "curve":
                try:
                    ok, msg = F.set_curve(int(body.get("low")), int(body.get("high")))
                except (TypeError, ValueError):
                    ok, msg = False, "Send the low and high temperatures."
            elif isinstance(rpm, (int, float)) and 0 < rpm <= 20000:
                ok, msg = F.set_fan(rpm)
            else:
                ok, msg = False, "Send mode 'auto' or a speed in rpm."
            self.send({"ok": ok, "message": msg})
        elif u.path == "/api/quit" and self.local():
            pid = body.get("pid")
            ok, msg = X.quit_app(pid, bool(body.get("force"))) if isinstance(pid, int) else (False, "No app given.")
            self.send({"ok": ok, "message": msg})
        elif u.path == "/api/ups-test" and self.local():
            ok, msg = X.ups_self_test("stop" if body.get("action") == "stop" else "quick")
            self.send({"ok": ok, "message": msg})
        elif u.path == "/api/security-check" and self.local():
            SEC.request_check()
            self.send({"ok": True})
        elif u.path == "/api/disk-scan" and self.local():
            self.send({"ok": X.request_disk_scan()})
        elif u.path == "/api/reveal" and self.local():
            self.send({"ok": X.reveal(str(body.get("path", "")))})
        elif u.path == "/api/power":
            who = "on this Mac" if self.local() else "from " + self.client_address[0]
            ok, msg = X.power(str(body.get("action", "")), who)
            self.send({"ok": ok, "message": msg})
        elif u.path == "/api/sharing":
            who = "on this Mac" if self.local() else "from " + self.client_address[0]
            ok, msg = X.sharing(str(body.get("service", "")), bool(body.get("on")), who)
            if ok:
                X.state["remote"] = X.remote()
            self.send({"ok": ok, "message": msg})
        elif u.path == "/api/lan-scan":
            X.request_lan_scan()
            self.send({"ok": True})
        elif u.path == "/api/settings" and self.local():
            restart = "lan" in body and bool(body["lan"]) != bool(F.config["lan"])
            for k in ("lan", "notify", "disk_protected"):
                if k in body:
                    F.config[k] = bool(body[k])
            for k, v in (body.get("watch") or {}).items():
                if k in F.config["watch"]:
                    F.config["watch"][k] = bool(v)
            for k, v in (body.get("alerts") or {}).items():
                if k in F.config["alerts"] and isinstance(v, (int, float)):
                    F.config["alerts"][k] = v
            if body.get("new_password"):
                F.config["password"] = F.secrets.token_urlsafe(18)
            F.save_config(F.config)
            self.send({"ok": True, "restarting": restart})
            if restart:   # rebind to the new address: restart this process in place
                threading.Timer(0.5, lambda: os.execv(sys.executable, [sys.executable] + sys.argv)).start()
        else:
            self.send_error(403 if u.path.startswith("/api/") else 404)


if __name__ == "__main__":
    for fn in (gather_static, sampler, top_stream, net_stream, live_loop, details_loop):
        threading.Thread(target=fn, daemon=True).start()
    X.start(lambda: static.get("iface"))
    SEC.start()
    F.start(lambda: static.get("iface"),
            lambda: ([p[0] for p in ping_log], [p[1] for p in ping_log]))
    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    lan, srv.lan_error = network_server()
    srv.lan_active = lan is not None
    if lan:
        threading.Thread(target=lan.serve_forever, daemon=True).start()
    print(f"System dashboard running at http://127.0.0.1:{PORT}", flush=True)
    if srv.lan_error:
        print(srv.lan_error, file=sys.stderr, flush=True)
    srv.serve_forever()
