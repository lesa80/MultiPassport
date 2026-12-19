import unittest
from unittest.mock import call, patch

import vpn_start as vpn


class LoginTests(unittest.TestCase):
    def setUp(self):
        self.login = vpn.Login()
        self.config = {key: {"trayExecutable": paths[0], "transport": "direct"}
                       for key, paths in vpn.CLIENTS.items()}
        self.config["ngate"] = {"gatewayClient": "/opt/cprongate/ngateclient"}
        self.config["amnezia"]["transport"] = "sota"
        self.data = {"revision": "v1", "config": {"exits": self.config},
                     "exits": [{"id": "direct", "devices": ["en0"]}]}
        for name in ("launch", "request"):
            mock = patch.object(vpn, name)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)

    def test_waits_for_parent_and_sends_once(self):
        self.login.update(self.data)
        self.login.update(self.data)
        self.assertEqual(self.launch.call_args_list, [call("sota"), call("amnezia")])
        self.assertEqual(self.request.call_count, 2)
        self.data["exits"].append({"id": "sota", "devices": ["tun3"]})
        self.data["revision"] = "v2"
        self.login.update(self.data)
        self.assertEqual(self.request.call_args_list, [
            call("vpn", dict(id=name, action="connect", revision=revision, apply=apply))
            for name, revision in [("sota", "v1"), ("amnezia", "v2")]
            for apply in [False, True]])
        self.data["exits"].append({"id": "amnezia", "devices": ["amn0"]})
        self.login.update(self.data)
        self.assertFalse(self.login.pending)

    def test_attached_and_ready_are_not_toggled(self):
        self.data["exits"].extend([{"id": "sota", "devices": ["tun0"]},
                                   {"id": "amnezia", "attached": True, "error": "DNS"}])
        self.login.update(self.data)
        self.request.assert_not_called()
        self.assertEqual(list(self.login.pending), ["amnezia"])

    def test_no_untrusted_launch_and_preview_retry(self):
        self.config["sota"]["trayExecutable"] = "/tmp/custom"
        self.config["amnezia"]["transport"] = "direct"
        self.request.side_effect = [OSError("menu busy"), "ok", TimeoutError()]
        for _ in range(3):
            self.login.update(self.data)
        self.launch.assert_called_once_with("amnezia")
        self.assertEqual([c.args[1]["apply"] for c in self.request.call_args_list],
                         [False, False, True])


class LauncherTests(unittest.TestCase):
    def test_vendor_binary_without_local_symlink(self):
        with patch.object(vpn.Path, "glob", return_value=[]), patch.object(vpn.Path, "is_file", return_value=False), \
                patch.object(vpn.subprocess, "run") as run:
            vpn.launch("amnezia")
            self.assertEqual(run.call_args.args[0][-1], "/opt/AmneziaVPN/bin/AmneziaVPN")
