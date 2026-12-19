import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import first_run as setup


class FirstRunTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.config = self.home / ".config/multipassport2"
        self.calls = []

        def manager(*args):
            self.calls.append(args)
            if args[0] == "show":
                return {"FragmentPath": "/usr/lib/systemd/user/" + setup.UNIT,
                        "DropInPaths": "", "UnitFileState": "disabled", "ActiveState": "inactive"}[args[2]]
            return ""

        for mock in (patch.object(Path, "home", return_value=self.home),
                     patch.object(setup, "CONFIG", self.config), patch.object(setup, "systemctl", manager),
                     patch.object(setup, "run"), patch.object(setup, "addresses", return_value={"127.0.0.1": "test"})):
            mock.start()
            self.addCleanup(mock.stop)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]

    def setup_server(self, auto=True):
        setup.create("My Server", "127.0.0.1", self.port, "", auto)

    def test_no_vpn_or_autostart(self):
        self.setup_server(False)
        self.assertNotIn(("enable", setup.UNIT), self.calls)
        self.assertIn(("start", setup.UNIT), self.calls)
        self.assertEqual((self.config / "listener.env").read_text(), f"MP_LISTEN=127.0.0.1:{self.port}\n")
        profile = json.loads((self.config / "exits.json").read_text())
        self.assertEqual(profile["groups"], {"default": ["path-1"]})
        self.assertEqual(profile["routing"]["names"]["default"], "Физическая сеть")
        self.assertEqual(profile["routing"]["chains"]["path-1"], ["direct"])
        self.assertTrue(profile["firstRun"])
        self.assertEqual(profile["rules"], [])
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o700)

    def test_legacy_check_is_explicit(self):
        setup.create("Old clients", "127.0.0.1", self.port, "", False, True)
        profile = json.loads((self.config / "exits.json").read_text())
        self.assertEqual(profile["rules"], [{"match": "example.org", "port": 443, "via": "default"}])

    def test_existing_identity_preserved(self):
        self.setup_server()
        key = self.config / "clients.pem"
        key.write_text("test")
        self.calls.clear()
        with self.assertRaises(setup.SetupError):
            self.setup_server()
        self.assertEqual(key.read_text(), "test")
        self.assertFalse(self.calls)

    def test_legacy_unit_preserved(self):
        old = self.home / ".config/systemd/user" / setup.UNIT
        old.parent.mkdir(parents=True)
        old.touch()
        with self.assertRaises(setup.SetupError):
            self.setup_server()
        self.assertFalse(self.config.exists())

    def test_not_local_or_privileged(self):
        for addr, port in [("0.0.0.0", 18784), ("127.0.0.1", 22), ("127.0.0.1", 65536)]:
            with self.assertRaises(setup.SetupError):
                setup.create("My Server", addr, port, "", True)
        self.assertFalse(self.config.exists())

    def test_busy(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", self.port))
            with self.assertRaises(setup.SetupError):
                self.setup_server()
        self.assertFalse(self.calls)

    def test_check_failure_before_writes(self):
        setup.run.side_effect = setup.SetupError("check")
        with self.assertRaisesRegex(setup.SetupError, "check"):
            self.setup_server()
        self.assertFalse(self.config.exists())
        self.assertNotIn(("enable", setup.UNIT), self.calls)

    def test_failed_start_allows_retry(self):
        original = setup.systemctl

        def fail(*args):
            if args[0] == "start":
                raise setup.SetupError("start")
            return original(*args)

        with patch.object(setup, "systemctl", fail), self.assertRaisesRegex(setup.SetupError, "start"):
            self.setup_server()
        self.assertIn(("disable", "--now", setup.UNIT), self.calls)
        self.assertFalse(self.config.exists())
        self.setup_server()

    @patch("first_run.subprocess.run")
    def test_synthetic_dns(self, execute):
        execute.return_value.stdout = "198.19.0.7  STREAM example.org"
        self.assertIn("Fake IP", setup.dns_warning())
        execute.return_value.stdout += "\n1.1.1.1  STREAM"
        self.assertEqual(setup.dns_warning(), "")
        execute.return_value.stdout = ""
        self.assertIn("DNS", setup.dns_warning())

    def test_cancel(self):
        with patch("builtins.input", return_value=""), patch("builtins.print"):
            setup.terminal()
        self.assertFalse(self.config.exists())
        self.assertFalse(self.calls)


class NetworkTests(unittest.TestCase):
    @patch("first_run.run")
    def test_private_addresses_in_route_order(self, execute):
        routes = [{"dev": "wifi", "metric": 20}, {"dev": "lan", "metric": 10},
                  {"dev": "vpn"}, {"dev": "wan"}, {"dev": "down", "flags": ["linkdown"]}]
        ips = {"wifi": "192.168.1.4", "lan": "172.20.0.4", "vpn": "10.4.0.5",
               "wan": "203.0.113.8", "down": "10.1.1.1"}
        ifaces = [{"ifname": name, "flags": ["LOWER_UP"], "addr_info": [{"local": ip}]}
                  for name, ip in ips.items()]
        execute.side_effect = [json.dumps(routes), json.dumps(ifaces)]
        with patch.object(Path, "exists", autospec=True, side_effect=lambda p: p.parent.name != "vpn"):
            self.assertEqual(list(setup.addresses().items()), [("172.20.0.4", "lan"), ("192.168.1.4", "wifi")])

    @patch("first_run.run", return_value="[]")
    def test_missing_network(self, execute):
        with self.assertRaisesRegex(setup.SetupError, "LAN"):
            setup.addresses()
