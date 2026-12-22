"""Run from the repository root on macOS with python3 -m unittest discover -s tests."""
import base64
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # features opens the settings file and history database at import time.
        data = tempfile.TemporaryDirectory()
        cls.addClassCleanup(data.cleanup)
        env = patch.dict(os.environ, {"SYSDASH_DATA": data.name, "PORT": "8765"})
        env.start()
        cls.addClassCleanup(env.stop)
        os.environ.pop("SYSDASH_LOCAL_ONLY", None)
        import features
        cls.features = features
        cls.addClassCleanup(features.conn.close)
        cls.server = load_module("dashboard", ROOT / "server.py")

    def test_fresh_install_is_local(self):
        self.assertFalse(self.features.config["lan"])
        self.assertEqual(self.server.HOST, "127.0.0.1")
        self.assertTrue(self.features.config["password"])
        self.assertEqual(stat.S_IMODE(os.stat(self.features.CONFIG_PATH).st_mode), 0o600)

    def test_local_only_overrides_saved_network_access(self):
        with patch.dict(self.features.config, lan=True):
            self.assertEqual(load_module("network", ROOT / "server.py").HOST, "0.0.0.0")
            with patch.dict(os.environ, SYSDASH_LOCAL_ONLY="1"):
                self.assertEqual(load_module("local", ROOT / "server.py").HOST, "127.0.0.1")

    def test_network_access_requires_opt_in_and_password(self):
        peer = SimpleNamespace(client_address=("192.0.2.1", 12345), headers={})
        password = self.features.config["password"]
        encoded = base64.b64encode(("user:" + password).encode()).decode()
        peer.headers["Authorization"] = "Basic " + encoded
        self.assertFalse(self.features.authorized(peer))
        with patch.dict(self.features.config, lan=True):
            self.assertTrue(self.features.authorized(peer))
            peer.headers.clear()
            self.assertFalse(self.features.authorized(peer))

    def test_only_local_hosts_are_trusted_on_loopback(self):
        handler = self.server.Handler.__new__(self.server.Handler)
        handler.client_address = ("127.0.0.1", 12345)
        for name, allowed in [("localhost:8765", True), ("127.0.0.1", True),
                              ("untrusted.example", False), ("", False)]:
            with self.subTest(host=name):
                handler.headers = {"Host": name}
                self.assertEqual(handler.host_ok(), allowed)


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        with patch.object(Path, "home", return_value=Path(home.name)):
            self.setup = load_module("setup", ROOT / "installer" / "setup.py")
        app = self.setup
        self.assertIn(Path(home.name), app.ROOT.parents)
        self.assertIn(Path(home.name), app.PLIST.parents)
        app.SOURCE = ROOT
        app.APP.mkdir(parents=True)
        app.PLIST.parent.mkdir(parents=True)
        app.PLIST.write_bytes(b"previous launch agent")
        (app.APP / "server.py").write_bytes(b"previous app")
        self.saved = {"config.json": b'{"lan": false}', "history.db": b"previous history"}
        for name, content in self.saved.items():
            (app.ROOT / name).write_bytes(content)
        # Never contact launchd, start the app, open a browser or run a compiler.
        for target, method in [(app, "launch"), (app, "stop"), (app.subprocess, "run")]:
            stub = patch.object(target, method)
            stub.start()
            self.addCleanup(stub.stop)

    def assert_user_data_intact(self):
        for name, content in self.saved.items():
            self.assertEqual((self.setup.ROOT / name).read_bytes(), content)

    def test_upgrade_keeps_settings_and_history(self):
        app = self.setup
        with patch.object(app, "loaded", return_value=True), patch.object(app, "healthy", return_value=True):
            app.install()
        for name in app.FILES:
            self.assertEqual((app.APP / name).read_bytes(), (ROOT / name).read_bytes())
        self.assert_user_data_intact()
        app.launch.assert_called_once_with("bootstrap", app.DOMAIN, str(app.PLIST))

    def test_failed_upgrade_restores_previous_installation(self):
        app = self.setup
        with patch.object(app, "loaded", return_value=True), patch.object(app, "healthy", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "Dashboard did not respond"):
                app.install()
        self.assertEqual((app.APP / "server.py").read_bytes(), b"previous app")
        self.assertEqual(app.PLIST.read_bytes(), b"previous launch agent")
        self.assert_user_data_intact()
        self.assertEqual(app.launch.call_count, 2)
