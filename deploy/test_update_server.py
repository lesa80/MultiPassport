from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import hashlib
import unittest
from unittest.mock import patch

import update_server as update


class TargetTest(unittest.TestCase):
    def test_expected_host_and_admin_are_required(self):
        with TemporaryDirectory() as folder, patch.object(update, "STAGE", Path(folder)), \
                patch.object(update.socket, "gethostname", return_value="edge-02"):
            path = Path(folder) / "expected-host"
            with self.assertRaises(FileNotFoundError):
                update.target()
            for invalid in ["", "other", "-oProxy", "edge-02;id"]:
                path.write_text(invalid)
                with self.assertRaises(RuntimeError):
                    update.target()
            path.write_text("edge-02")
            for host, role in [("other", "admin"), ("edge-02", "client"), ("edge-02", "admin")]:
                response = update.json.dumps(dict(host=host, access=dict(role=role), config={}, devices={}, clients=[]))
                with patch.object(update, "get", return_value=response):
                    if host == "edge-02" and role == "admin":
                        self.assertEqual(update.snapshot(), ({}, {}, {}))
                    else:
                        with self.assertRaises(RuntimeError):
                            update.snapshot()

    def test_empty_initial_profile(self):
        with patch.object(update, "target", return_value="edge-02"), \
                patch.object(update.os, "uname", return_value=SimpleNamespace(machine="x86_64")), \
                patch.object(update, "running", return_value=("123", [])), \
                patch.object(update.subprocess, "run"), \
                patch.object(update, "snapshot", return_value=({"groups": {}}, {}, {})):
            self.assertEqual(update.check()[0], "123")

    def test_binding_check_ignores_live_counters(self):
        row = dict(id="example", serial=1, role="client", paired=True, active=3)
        state = dict(host="edge-02", access=dict(role="admin"), config={}, devices={}, clients=[row])
        with patch.object(update, "target", return_value=state["host"]), \
                patch.object(update, "get", side_effect=lambda _: update.json.dumps(state)):
            initial = update.snapshot()
            row.update(active=0, online=False)
            self.assertEqual(initial, update.snapshot())
            for field, value in (("serial", 2), ("role", "admin"), ("paired", False)):
                with patch.dict(row, {field: value}):
                    self.assertNotEqual(initial, update.snapshot())
            state["clients"].clear()
            self.assertNotEqual(initial, update.snapshot())


class UpdateTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(TemporaryDirectory()))
        self.stage = root / "update.case"
        self.stage.mkdir()
        self.live = root / "server"
        self.live.write_bytes(b"previous")
        self.notices = root / "NOTICES.txt"
        self.notices.write_bytes(b"old")
        (self.stage / "NOTICES.txt").write_bytes(b"current")
        (self.stage / "server").write_bytes(b"next")
        (self.stage / "web.sha").write_text(hashlib.sha256(b"js").hexdigest())
        self.before = ({"rules": [1]}, {"device": "default"}, {})
        self.restarts = []
        self.restart_error = False
        self.confirm = True
        self.js = b"js"

        def restart(_before):
            self.restarts.append(self.live.read_bytes())
            if self.restart_error and len(self.restarts) == 1:
                raise RuntimeError("restart")

        def wait(_seconds):
            if self.confirm:
                update.report()

        stack.enter_context(patch.multiple(
            update, SERVER=self.live, STAGE=self.stage,
            check=lambda: ("pid", self.before), running=lambda: ("pid", []),
            snapshot=lambda: self.before, get=lambda path: self.js, restart=restart,
        ))
        stack.enter_context(patch.object(update.time, "sleep", wait))
        stack.enter_context(patch.object(update.time, "monotonic", side_effect=[1, 2, 92]))

    def test_confirm(self):
        update.apply()
        self.assertEqual(self.notices.read_bytes(), b"current")
        self.assertEqual(self.restarts, [b"next"])
        self.assertEqual((self.stage / "status").read_text(), "done")
        self.assertEqual((self.live.parent / "server.before-update.case").read_bytes(), b"previous")

    def test_missing_notices(self):
        (self.stage / "NOTICES.txt").unlink()
        self.check_rollback()

    def check_rollback(self):
        with self.assertRaises(RuntimeError):
            update.apply()
        self.assertEqual(self.notices.read_bytes(), b"old")
        self.assertEqual(self.restarts, [b"next", b"previous"])
        self.assertEqual((self.stage / "status").read_text(), "rolled-back")
        self.assertEqual(self.live.read_bytes(), b"previous")

    def test_no_confirmation(self):
        self.confirm = False
        self.check_rollback()

    def test_restart_failure(self):
        self.restart_error = True
        self.check_rollback()

    def test_wrong_panel(self):
        self.js = b"old"
        self.check_rollback()

    def test_settings_changed(self):
        with patch.object(update, "snapshot", return_value=({}, {}, {})):
            with self.assertRaises(RuntimeError):
                update.apply()
        self.assertEqual(self.restarts, [])
        self.assertEqual(self.live.read_bytes(), b"previous")


if __name__ == "__main__":
    unittest.main()
