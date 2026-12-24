from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import managed_vpn as m


class TestManagedVPN(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy"
        self.policy = m.Policy(self.path)
        self.profile = dict(adapter=m.NGate.kind, id="test", unit="helper.service",
                            address="8.8.8.8", host="vpn.example.org")

    def test_no_repeat_after_crash_or_denial(self):
        self.policy.begin(1000)
        self.assertFalse(m.Policy(self.path).wanted)
        self.policy.ended(False)
        self.assertFalse(self.policy.wanted)
        with self.assertRaises(ValueError):
            self.policy.action("connect", False, 1040)
        self.policy.action("connect", False, 1060)
        self.assertTrue(self.policy.wanted)

    def test_manual_pause(self):
        self.policy.action("disconnect", True, 1000)
        self.assertFalse(m.Policy(self.path).wanted)
        self.policy.action("connect", False, 1060)
        self.assertTrue(m.Policy(self.path).wanted)
        self.policy.action("disable", True, 1200)
        self.assertTrue(self.policy.wanted)
        self.assertFalse(m.Policy(self.path).wanted)
        self.policy.ended(True)
        self.assertFalse(self.policy.wanted)

    def test_renew_once(self):
        self.policy.begin(1000)
        self.policy.ended(True)
        self.assertTrue(self.policy.wanted)
        self.policy.begin(2000)
        self.policy.ended(False)
        self.assertFalse(self.policy.wanted)
        self.policy.action("enable", False, 2200)
        self.assertFalse(self.policy.wanted)

    def test_binding(self):
        cfg = dict(exits={"test":dict(type="vpn", service="helper.service",
                    autoLink="unit:helper.service", transport="direct"), "direct": dict(type="physical")},
                   systemRoutes=[dict(disabled=True), dict(kind="gateway", auto=True, exit="test")])
        self.assertEqual(m.profile_slot(cfg, self.profile), 0)
        cfg["exits"]["test"]["service"] = "renamed.service"
        self.assertIsNone(m.profile_slot(cfg, self.profile))

    def test_control_scope(self):
        ctl = m.Controller(self.profile, self.policy)
        for q in [dict(id="other",action="disconnect"),dict(id="test",action="connect",url="alternate"),
                  dict(action="run",id="test")]:
            with self.assertRaises(ValueError):
                ctl.handle(q)
        self.assertTrue(self.policy.wanted)
        self.assertNotIn("address", ctl.status())

    def test_no_credentials_in_commands(self):
        with patch.dict(m.os.environ, CREDENTIALS_DIRECTORY=str(self.path.parent)), \
             patch.object(m, "safe_binary"), patch.object(m.subprocess, "Popen") as popen:
            (self.path.parent / "client.ini").write_text("placeholder")
            m.NGate.start()
            args = popen.call_args.args[0]
            self.assertNotIn("-p", args)
            self.assertNotIn("-K", args)
            self.assertIn("-N", args)
        with self.assertRaises(ValueError):
            m.NGate.ini(self.profile, "test", "a\nurl=invalid")
        self.assertIn(b'password="@@a;#=\\\\"', m.NGate.ini(self.profile, "test", "@a;#=\\"))

    def test_direct_only(self):
        self.assertFalse(m.valid_endpoint("vpn.example.org", "127.0.0.1"))
        self.assertFalse(m.valid_endpoint("x\nx.example.org", "8.8.8.8"))
        self.assertTrue(m.valid_endpoint("vpn.example.org", "8.8.8.8"))

    def test_reconnect_only_after_confirmed_login(self):
        self.policy.begin(1000)
        with self.assertRaises(ValueError):
            self.policy.action("reconnect", True, 1100)
        self.policy.save(blocked=False)
        with self.assertRaises(ValueError):
            self.policy.action("reconnect", False, 1100)
        with self.assertRaises(ValueError):
            self.policy.action("reconnect", True, 1010)
        self.policy.action("reconnect", True, 1100)
        self.assertTrue(self.policy.wanted)
        self.policy.begin(1101)
        self.assertFalse(m.Policy(self.path).wanted)

    def test_stop_after_ack_and_reject_duplicate(self):
        ctl = m.Controller(self.profile, self.policy)
        ctl.process = object()
        ctl.phase = "connected"
        cmd = dict(action="reconnect", id="test")
        with self.assertRaises(ValueError):
            ctl.handle(cmd)
        ctl.confirmed = True
        self.assertEqual(ctl.handle(cmd)["phase"], "preparing")
        self.assertTrue(ctl.restart_requested)
        with self.assertRaises(ValueError):
            ctl.handle(cmd)
        self.assertIsNotNone(ctl.process)
