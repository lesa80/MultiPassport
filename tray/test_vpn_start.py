import unittest
from unittest.mock import patch

import vpn_start as vpn


class LoginTests(unittest.TestCase):
    def setUp(self):
        self.login = vpn.Login()
        self.config = {k: {"type": "vpn", "trayExecutable": "/example/" + k, "transport": "direct"}
                       for k in ("vpn-41", "vpn-42")}
        self.config["vpn-42"]["transport"] = "vpn-41"
        self.config["secure"] = {"type": "vpn", "gatewayClient": "/example/console"}
        self.config["modern"] = {"type": "vpn", "autoLink": "unit:demo.service"}
        self.data = {"revision": "v1", "config": {"exits": self.config},
                     "exits": [{"id": "direct", "devices": ["en0"]}]}
        mock = patch.object(vpn, "request")
        self.request = mock.start()
        self.addCleanup(mock.stop)

    def test_waits_for_parent_and_sends_once(self):
        self.login.update(self.data)
        self.login.update(self.data)
        self.assertEqual(self.request.call_count, 3)
        self.data["exits"].append({"id": "vpn-41", "devices": ["tun3"]})
        self.data["revision"] = "v2"
        self.login.update(self.data)
        commands = [c.args[1] for c in self.request.call_args_list]
        self.assertEqual(commands, [
            dict(id=name, action=action, revision=revision, apply=apply)
            for name, revision in [("vpn-41", "v1"), ("vpn-42", "v2")]
            for action, apply in [("launch", True), ("connect", False), ("connect", True)]])
        self.data["exits"].append({"id": "vpn-42", "devices": ["amn0"]})
        self.login.update(self.data)
        self.assertFalse(self.login.pending)

    def test_attached_and_ready_are_not_toggled(self):
        self.data["exits"].extend([{"id": "vpn-41", "devices": ["tun0"]},
                                   {"id": "vpn-42", "attached": True, "error": "DNS"}])
        self.login.update(self.data)
        self.request.assert_not_called()
        self.assertEqual(list(self.login.pending), ["vpn-42"])

    def test_never_executes_profile_command_and_does_not_retry_ambiguous_connect(self):
        self.config["vpn-41"]["trayExecutable"] = "/tmp/custom"
        self.request.side_effect = ["verified", OSError("menu busy"), "ok", TimeoutError()]
        with patch.object(vpn.subprocess, "run") as run:
            for _ in range(3):
                self.login.update(self.data)
            run.assert_not_called()
        self.assertNotIn("/tmp/custom", str(self.request.call_args_list))
        self.assertEqual([c.args[1]["apply"] for c in self.request.call_args_list], [True, False, False, True])
