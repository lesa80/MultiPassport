import os
from pathlib import Path
import tempfile
import unittest

from unittest.mock import MagicMock, patch

from link_owners import owners, serve, unit_for


class LinkOwnersTest(unittest.TestCase):
    def test_cache_tracks_link_generation(self):
        listener = MagicMock()
        client = MagicMock()
        listener.accept.side_effect = [(client, None)] * 4 + [TimeoutError()]
        first = {"tun0": 2}
        with patch("link_owners.time.monotonic", return_value=1), \
                patch("link_owners.tun_links", side_effect=[
                    first, first.copy(), {"tun0": 3}, {}]), \
                patch("link_owners.owners", return_value=[]) as scan:
            serve(listener)
        self.assertEqual(scan.call_count, 3)
        self.assertEqual(client.sendall.call_count, 4)

    def test_system_units_only(self):
        self.assertEqual(unit_for("0::/system.slice/tunnels.slice/new@home.service"), "new@home.service")
        self.assertEqual(unit_for("0::/user.slice/user@1000.service/app.slice/my.service"), "")
        self.assertEqual(unit_for("0::/system.slice/test.scope"), "")

    def test_descriptor_and_namespace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / "proc"
            ns = proc / "self/ns/net"
            ns.parent.mkdir(parents=True)
            ns.touch()
            net = root / "net"
            link = net / "tun4"
            link.mkdir(parents=True)
            (link / "ifindex").write_text("16")
            (link / "tun_flags").touch()

            def add(pid, unit, other=False):
                task = proc / str(pid)
                for path in ("fd", "fdinfo", "ns"):
                    (task / path).mkdir(parents=True)
                if other:
                    (task / "ns/net").touch()
                else:
                    os.link(ns, task / "ns/net")
                (task / "cgroup").write_text("0::/system.slice/" + unit)
                (task / "fd/3").symlink_to("/dev/net/tun")
                (task / "fdinfo/3").write_text("pos: 0\niff:\ttun4\n")

            add(1, "a.service")
            add(2, "a.service")
            add(3, "elsewhere.service", other=True)
            self.assertEqual(owners(proc, net), [dict(device="tun4", index=16, unit="a.service")])
            (proc / "net").mkdir()
            (proc / "net/unix").write_text("0: 2 0 0 0001 03 456 /run/socket\n0: 2 0 0 0001 01 888 /run/listener\n")
            (proc / "1/fd/4").symlink_to("socket:[456]")
            (proc / "1/fd/5").symlink_to("socket:[888]")
            self.assertEqual(owners(proc, net)[0]["streams"], ["456"])
            add(4, "b.service")
            self.assertEqual(owners(proc, net), [])
