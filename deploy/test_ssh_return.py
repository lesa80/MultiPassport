import unittest
from unittest.mock import Mock

import ssh_return as ssh


class ReturnRouteTests(unittest.TestCase):
    def setUp(self):
        self.routes = [
            dict(dst="default", dev="eth0", metric=120, gateway="192.168.8.1"),
            dict(dst="192.168.8.0/24", dev="eth0", scope="253", prefsrc="192.168.8.44"),
            dict(dst="0.0.0.0/1", dev="vpn0", metric=1),
            dict(dst="default", dev="vpn1", gateway="10.0.0.1"),
            dict(dst="default", dev="eth0", table="2022", gateway="192.168.8.33"),
        ]

    def plan(self):
        return ssh.plan(self.routes, 22, lambda d: d == "eth0")

    def test_reply_only(self):
        lan, default, rule = self.plan()
        self.assertEqual(lan[1], "192.168.8.0/24")
        self.assertEqual(default[3], "192.168.8.1")
        self.assertEqual(rule[3:13], ("from", "192.168.8.44/32", "iif", "lo", "ipproto", "tcp", "sport", "22", "lookup", ssh.TABLE))
        self.assertNotIn("dport", rule)
        self.routes[1]["prefsrc"] = "192.168.8.55"
        self.assertIn("192.168.8.55/32", self.plan()[-1])
        self.routes[0]["flags"] = ["linkdown"]
        self.assertEqual(self.plan(), [])

    def test_foreign_state(self):
        for rules, routes in [([{"priority": 8749}], []), ([{"table": ssh.TABLE}], []), ([], [{"table": 51876}])]:
            with self.assertRaises(RuntimeError):
                ssh.vacant(rules, routes)

    def test_unwind_only_owned(self):
        run = Mock(side_effect=["", RuntimeError("File exists"), ""])
        owned = []
        with self.assertRaises(RuntimeError):
            ssh.install(owned, self.plan(), run)
        self.assertEqual(owned, [])
        self.assertEqual(run.call_args.args, ("route", "del", *self.plan()[0][1:]))

    def test_stop_in_reverse_order(self):
        run = Mock()
        owned = []
        ssh.install(owned, self.plan(), run)
        ssh.remove(owned, run)
        self.assertEqual(owned, [])
        self.assertEqual([c.args for c in run.call_args_list[3:]], [(k, "del", *args) for k, *args in reversed(self.plan())])


class ControllerTests(unittest.TestCase):
    def setUp(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "settings.json"
        self.installed = []
        self.c = ssh.Controller(self.path, self.run_ip, lambda dev: True)

    def run_ip(self, *args):
        import json
        if args[0] == "-j":
            if args[1] == "rule":
                return json.dumps([dict(src="192.168.8.44", table=ssh.TABLE, protocol=ssh.PROTOCOL,
                                        sport=int(line[10])) for line in self.installed if line[0]=="rule"])
            if args[-1] == "all":
                return json.dumps([dict(dst="default", dev="eth0", gateway="192.168.8.1"),
                                   dict(dst="192.168.8.0/24", dev="eth0", scope="253", prefsrc="192.168.8.44")])
            return json.dumps([dict(dst="default", protocol=ssh.PROTOCOL, dev="eth0", gateway="192.168.8.1")])
        line = (args[0], *args[2:])
        if args[1] == "add":
            self.installed.append(line)
        else:
            self.installed.remove(line)

    def send(self, action, **kw):
        return self.c.request(dict(action=action, revision=self.c.revision(), **kw))

    def test_lifecycle(self):
        self.assertFalse(self.c.status()["configured"])
        old = self.c.revision()
        self.assertTrue(self.send("enable", port=22)["active"])
        with self.assertRaises(ValueError):
            self.c.request(dict(action="remove", revision=old))
        self.assertEqual(self.send("enable", port=2222)["port"], 2222)
        self.assertEqual(len(self.installed), 3)
        ssh.remove(self.c.owned, self.run_ip)
        self.c = ssh.Controller(self.path, self.run_ip, lambda dev: True)
        self.c.sync(self.c.settings)
        self.assertTrue(self.c.status()["active"])
        self.assertEqual(self.send("disable")["port"], 2222)
        self.assertEqual(self.installed, [])
        self.assertTrue(self.path.exists())
        self.assertFalse(self.send("remove")["configured"])
        self.assertFalse(self.path.exists())

    def test_reject_arbitrary_arguments(self):
        for p in (0, -1, 65536, 1.25, "22", True, None):
            with self.assertRaises(ValueError):
                self.send("enable", port=p)
        with self.assertRaises(ValueError):
            self.send("enable", port=22, gateway="1.1.1.1")
        self.assertEqual(self.installed, [])

    def test_restore_on_failure(self):
        self.send("enable", port=22)
        with unittest.mock.patch.object(self.c, "save", side_effect=OSError):
            with self.assertRaises(OSError):
                self.send("enable", port=2222)
        self.assertTrue(self.c.status()["active"])
        self.assertEqual(self.c.status()["port"], 22)
