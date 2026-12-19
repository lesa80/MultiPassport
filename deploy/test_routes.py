import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import routes


class RouteTests(unittest.TestCase):
    def test_independent_ssh(self):
        a = routes.parse(["--ssh"])
        self.assertFalse(a.apply)
        with patch.object(Path, "read_text", return_value="SocketUser=@USER@"):
            files, starts = routes.system_files(a, 1001)
        self.assertEqual(starts, [routes.SSH])
        self.assertEqual(len(files), 2)
        self.assertIn("SocketUser=1001", files[routes.SYSTEM / "multipassport-ssh-return.socket"])
        self.assertEqual(routes.plan(a, {"exits": {}}), {})

    def test_validate_pins(self):
        for args in ([], ["--gateway", "https://host.invalid"], ["--gateway", "a.b\nExecStart=x"],
                     ["--gateway", "10.0.0.1"], ["--peer", "127.0.0.1"], ["--peer", "192.168.1.1"],
                     ["--sota", "172.19.0.1"], ["--peer", "224.0.0.1"]):
            with self.subTest(args=args), self.assertRaises(ValueError):
                routes.parse(args)

    def test_minimal_peer(self):
        a = routes.parse(["--peer", "1.1.1.1", "--sota", "172.19.0.1"])
        cfg = json.loads(routes.policy(peer=a.peer, sota=a.sota))
        files = routes.plan(a, cfg)
        self.assertIn("-route-peer amnezia", next(iter(files.values())))
        self.assertNotIn("ngate", cfg["exits"])
        cfg["exits"]["amnezia"]["peer"] = "8.8.8.8"
        with self.assertRaises(ValueError):
            routes.plan(a, cfg)

    def test_owned_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "test.conf"
            created = []
            data = {p: "ok"}
            routes.write_new(routes.new_files(data), created)
            self.assertEqual(created, [p])
            self.assertEqual(routes.new_files(data), {})
            with self.assertRaises(ValueError):
                routes.new_files({p: "changed"})
            link = p.with_suffix(".link")
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                routes.new_files({link: "ok"})
            self.assertEqual(p.read_text(), "ok")

    def test_service_start_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            f = root / routes.SSH
            a = routes.parse(["--ssh", "--apply"])
            with patch.object(routes, "SYSTEM", root), patch.object(routes.os, "getuid", return_value=0), \
                    patch.object(routes.os, "umask"), patch.dict(routes.os.environ, SUDO_UID="1000"), \
                    patch.object(routes, "system_files", return_value=({f: "new"}, [routes.SSH])), \
                    patch.object(routes, "PINS", root / "absent"), patch.object(routes, "LIB", root / "absent"), \
                    patch.object(routes.subprocess, "check_output", return_value=""), \
                    patch.object(routes.subprocess, "run") as run, patch.object(routes.os.path, "lexists", return_value=False):
                run.side_effect = [None, OSError("failure"), None, None]
                with self.assertRaises(OSError):
                    routes.system(a)
                self.assertFalse(f.exists())
                self.assertIn("disable", run.call_args_list[2].args[0])

    def test_preview_and_login_after_setup(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            profile = base / "profile"
            profile.mkdir()
            (profile / "listener.env").write_text("MP_LISTEN=192.168.10.5:18784\n")
            path = profile / "exits.json"
            path.write_text(routes.policy(peer="1.1.1.1"))
            before = path.read_bytes()
            with patch.object(routes, "PROFILE", profile), patch.object(routes, "USER", base), \
                    patch.object(routes.os, "umask"), patch.object(routes.os, "getuid", return_value=1001), \
                    patch.object(routes.subprocess, "run") as run, \
                    patch.object(routes.subprocess, "check_output", return_value=""):
                flags = ["--peer", "1.1.1.1", "--vpn-start"]
                routes.user(routes.parse(flags), flags)
                self.assertEqual(run.call_count, 1)
                self.assertIn("-check", run.call_args.args[0])
                self.assertFalse((base / (routes.UNIT + ".d")).exists())
                flags.append("--apply")
                routes.user(routes.parse(flags), flags)
                drop = base / (routes.UNIT + ".d/30-peer.conf")
                self.assertIn("-route-peer amnezia", drop.read_text())
                self.assertIn("${MP_LISTEN}", drop.read_text())
                self.assertEqual(run.call_args.args[0][-2:], ["enable", routes.LOGIN])
                self.assertEqual(path.read_bytes(), before)

    def test_gateway_profile_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            (base / "listener.env").write_text("MP_LISTEN=192.168.10.5:18784\n")
            path = base / "exits.json"
            cfg = json.loads(routes.policy(gateway="vpn.example.org"))
            del cfg["exits"]["ngate"]["gatewayHost"]
            path.write_text(json.dumps(cfg))
            original = path.read_bytes()
            (base / "units").mkdir()
            (base / "units/20-ngate.conf").write_text("[Unit]\n")
            flags = ["--gateway", "vpn.example.org", "--apply"]
            with patch.object(routes, "PROFILE", base), patch.object(routes, "USER", base), \
                    patch.object(routes, "LIB", base), patch.object(routes.os, "getuid", return_value=1001), \
                    patch.object(routes.os, "umask"), patch.object(routes.subprocess, "run") as run, \
                    patch.object(routes.subprocess, "check_output", return_value=""):
                run.side_effect = [None, None, None, OSError("restart"), None, None]
                with self.assertRaisesRegex(OSError, "restart"):
                    routes.user(routes.parse(flags), flags)
                self.assertEqual(path.read_bytes(), original)
                self.assertFalse((base / (routes.UNIT + ".d/20-ngate.conf")).exists())
