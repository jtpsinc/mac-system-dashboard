"""Run from the repository root on macOS with python3 -m unittest discover -s tests."""
import base64
import http.client
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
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

    def test_old_password_is_replaced_only_once(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text(json.dumps({"lan": True, "password": "legacy"}))
            with patch.object(self.features, "CONFIG_PATH", str(path)):
                upgraded = self.features.load_config()
                self.assertTrue(upgraded["lan"])
                self.assertNotEqual(upgraded["password"], "legacy")
                self.assertEqual(upgraded, self.features.load_config())

    def test_local_only_and_missing_or_invalid_credentials(self):
        s = self.server
        self.assertEqual(s.network_server(), (None, ""))
        with patch.dict(self.features.config, lan=True), tempfile.TemporaryDirectory() as folder, \
                patch.object(self.features, "DATA_DIR", folder):
            self.assertEqual(load_module("network", ROOT / "server.py").HOST, "127.0.0.1")
            with patch.dict(os.environ, SYSDASH_LOCAL_ONLY="1"):
                self.assertIn("SYSDASH_LOCAL_ONLY", s.network_server()[1])
            for invalid in (False, True):
                if invalid:
                    for name in ("lan-cert.pem", "lan-key.pem"):
                        path = Path(folder) / name
                        path.write_text("invalid")
                        path.chmod(0o600)
                listener, error = s.network_server()
                self.assertIsNone(listener)
                self.assertIn("lan-cert.pem", error)

    def test_lan_addresses_are_https(self):
        with patch.object(self.features, "run", side_effect=["en0", "192.0.2.1", "test"]):
            self.assertEqual(self.features.lan_urls(8766),
                             ["https://192.0.2.1:8766", "https://test.local:8766"])

    def test_network_listener_requires_tls_and_password_even_from_loopback(self):
        s = self.server
        with tempfile.TemporaryDirectory() as folder, patch.object(self.features, "DATA_DIR", folder), \
                patch.dict(self.features.config, lan=True), patch.object(s, "LAN_ADDRESS", ("127.0.0.1", 0)):
            cert, key = Path(folder) / "lan-cert.pem", Path(folder) / "lan-key.pem"
            cfg = Path(folder) / "test.cnf"
            cfg.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\n"
                           "[dn]\n[ext]\nsubjectAltName=IP:127.0.0.1\n")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", str(key), "-out", str(cert), "-days", "1",
                            "-subj", "/CN=localhost", "-config", str(cfg)], check=True, capture_output=True)
            if os.name == "posix":
                key.chmod(0o644)
                self.assertIn("600", s.network_server()[1])
            key.chmod(0o600)
            listener, error = s.network_server()
            self.assertEqual(error, "")
            with listener, patch.object(self.features, "fan_info", return_value={}):
                thread = threading.Thread(target=listener.serve_forever, daemon=True)
                thread.start()
                try:
                    host, port = listener.server_address
                    with socket.create_connection((host, port), timeout=5) as plain:
                        try:
                            plain.sendall(b"GET / HTTP/1.0\r\n\r\n")
                            self.assertFalse(plain.recv(128).startswith(b"HTTP/"))
                        except ConnectionError:
                            pass
                    context = ssl.create_default_context(cafile=str(cert))
                    for password, status in [(None, 401), ("incorrect", 401),
                                             (self.features.config["password"], 200)]:
                        conn = http.client.HTTPSConnection(host, port, context=context, timeout=5)
                        try:
                            headers = {}
                            if password:
                                token = base64.b64encode(("user:" + password).encode()).decode()
                                headers["Authorization"] = "Basic " + token
                            conn.request("GET", "/api/stats", headers=headers)
                            response = conn.getresponse()
                            self.assertEqual(response.status, status)
                            if status == 200:
                                data = json.loads(response.read())["features"]
                                self.assertFalse(data["is_local"])
                                self.assertNotIn("settings", data)
                        finally:
                            conn.close()
                finally:
                    listener.shutdown()
                    thread.join()

    def test_only_local_hosts_are_trusted_on_loopback(self):
        handler = self.server.Handler.__new__(self.server.Handler)
        handler.server = object()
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
