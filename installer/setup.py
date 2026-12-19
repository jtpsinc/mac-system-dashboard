"""Per-user installer for jtpsinc/mac-system-dashboard."""
import fcntl, os, plistlib, shutil, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path

SOURCE = Path(__file__).resolve().parent / "source"
LIB = Path.home() / "Library"
ROOT = LIB / "Application Support" / "SystemDashboard"
APP = ROOT / "app"
LABEL = "local.sysdash"
PLIST = LIB / "LaunchAgents" / (LABEL + ".plist")
DOMAIN = "gui/" + str(os.getuid())
URL = "http://127.0.0.1:8765"
LOG = ROOT / "server.log"
FILES = "server.py features.py extras.py security.py index.html helper.c fanctl.c remotectl.sh LICENSE".split()

def launch(*args, check=True):
    return subprocess.run(["/bin/launchctl", *args], check=check,
                          stdout=subprocess.DEVNULL, stderr=None if check else subprocess.DEVNULL).returncode

def loaded():
    return launch("print", DOMAIN + "/" + LABEL, check=False) == 0

def stop():
    if loaded():
        launch("bootout", DOMAIN + "/" + LABEL)
        for _ in range(50):
            if not loaded():
                return
            time.sleep(.1)
        raise RuntimeError("The previous dashboard is still running.")

def prepare(stage):
    stage.mkdir()
    for name in FILES:
        shutil.copyfile(SOURCE / name, stage / name)
        if name.endswith(".py"):
            compile((stage / name).read_bytes(), name, "exec")
    for name, out, frameworks in [
            ("helper.c", "sysdash-helper", ["IOKit","CoreFoundation","AppKit"]),
            ("fanctl.c", "sysdash-fan", ["IOKit"])]:
        cmd = ["/usr/bin/clang", "-O2", "-o", str(stage / out), str(stage / name)]
        for lib in frameworks:
            cmd.extend(["-framework",lib])
        subprocess.run(cmd, check=True)

def healthy():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    expected = (APP / "index.html").read_bytes()
    for _ in range(40):
        try:
            with opener.open(URL + "/", timeout=1) as r:
                if r.read() == expected and loaded():
                    return True
        except OSError:
            pass
        time.sleep(.5)
    return False

def install():
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    if APP.is_symlink() or PLIST.is_symlink() or (APP.exists() and not (APP/"server.py").is_file()):
        raise RuntimeError("Unexpected installation files. Check " + str(APP))
    if loaded() and not PLIST.exists():
        raise RuntimeError("A different local.sysdash service is already running.")
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        stage = Path(tmp) / "app"
        print("Checking dashboard files and compiling the two Mac helpers…", flush=True)
        prepare(stage)
        log = str(LOG)
        job = dict(Label=LABEL, ProgramArguments=["/usr/bin/python3",str(APP/"server.py")],
                   WorkingDirectory=str(APP), RunAtLoad=True, KeepAlive=True,
                   ThrottleInterval=10, StandardOutPath=log, StandardErrorPath=log,
                   EnvironmentVariables={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin",
                                         "SYSDASH_DATA":str(ROOT),"PORT":"8765"})
        new = Path(tmp) / "new.plist"
        new.write_bytes(plistlib.dumps(job))
        old = ROOT / ("backup-" + Path(tmp).name)
        previous = loaded()
        old.mkdir()
        stop()
        moved_app = moved_plist = installed = registered = False
        try:
            if APP.exists():
                APP.rename(old/"app")
                moved_app = True
            if PLIST.exists():
                PLIST.rename(old/PLIST.name)
                moved_plist = True
            stage.rename(APP)
            installed = True
            new.rename(PLIST)
            registered = True
            print("Starting the dashboard…", flush=True)
            launch("bootstrap", DOMAIN, str(PLIST))
            if not healthy():
                raise RuntimeError("Dashboard did not respond. Check port 8765 and " + log)
        except BaseException:
            print("Restoring the previous installation. Backup folder:", old)
            if registered:
                stop()
                PLIST.unlink()
            if installed:
                APP.rename(stage)
            if moved_app:
                (old/"app").rename(APP)
            if moved_plist:
                (old/PLIST.name).rename(PLIST)
            if previous:
                launch("bootstrap", DOMAIN, str(PLIST))
            raise
        if moved_app or moved_plist:
            print("Previous installation saved in", old)
        else:
            old.rmdir()
    print("Installed. Open", URL, " • Starts at login.")
    subprocess.run(["/usr/bin/open", URL], check=False)

def uninstall():
    if APP.is_symlink() or PLIST.is_symlink() or not (APP/"server.py").is_file() or not PLIST.is_file():
        raise RuntimeError("Could not identify a complete dashboard installation. No files removed.")
    if plistlib.loads(PLIST.read_bytes()).get("ProgramArguments") != ["/usr/bin/python3",str(APP/"server.py")]:
        raise RuntimeError("Unexpected login service. No files removed.")
    stop()
    PLIST.unlink()
    shutil.rmtree(APP)
    print("Dashboard removed. History, settings, logs and backups remain in", ROOT)
    print("Any separately installed admin helpers and sudoers rules remain unchanged.")

if __name__ == "__main__":
    if sys.platform != "darwin" or os.getuid() == 0:
        sys.exit("Run this on your Mac as your regular user without sudo.")
    os.umask(0o077)
    ROOT.mkdir(parents=True, exist_ok=True)
    with (ROOT / ".install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        {"install":install,"uninstall":uninstall}[sys.argv[1]]()
