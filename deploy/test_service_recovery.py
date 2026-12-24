from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import service_recovery as r


class TestServiceRecovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        for field, value in (("CONFIG", self.base), ("STATE", self.base)):
            ctx = patch.object(r, field, value)
            ctx.start()
            self.addCleanup(ctx.stop)
        for field in ("trusted", "identity", "system"):
            ctx = patch.object(r, field)
            setattr(self, field, ctx.start())
            self.addCleanup(ctx.stop)
        self.identity.return_value = ("digest", 123)
        self.grant = (1150, "random-id", "random.service")
        self.req = dict(id=self.grant[1], unit=self.grant[2], action="restart")
        r.administer("allow", *self.grant)

    def test_check_is_passive(self):
        for _ in range(2):
            self.assertEqual(r.handle(1150, dict(self.req, action="check")), "ready")
        self.system.assert_not_called()

    def test_single_unit_and_pause(self):
        self.identity.side_effect = [("digest", 123), ("digest", 124), ("digest", 124)]
        self.assertEqual(r.handle(1150, self.req), "restarted")
        self.assertEqual(r.handle(1150, self.req), "cooldown")
        self.system.assert_called_once_with("try-restart", "--", self.grant[2])

    def test_failed_restart_consumes_budget(self):
        with self.assertRaises(ValueError):
            r.handle(1150, self.req)
        self.assertEqual(r.handle(1150, self.req), "cooldown")
        self.assertEqual(self.system.call_count, 1)

    def test_no_arbitrary_requests(self):
        for extra in (dict(id="other"), dict(unit="other.service"), dict(unit="../other.service"),
                      dict(action="start"), dict(shell="echo"), dict(unit="--all.service")):
            with self.assertRaises((ValueError, FileNotFoundError)):
                r.handle(1150, dict(self.req, **extra))
        with self.assertRaises(FileNotFoundError):
            r.handle(1250, self.req)
        self.identity.return_value = ("changed", 123)
        with self.assertRaises(ValueError):
            r.handle(1150, self.req)
        r.administer("revoke", *self.grant)
        with self.assertRaises(FileNotFoundError):
            r.handle(1150, self.req)
        self.system.assert_not_called()

    def test_inactive_or_ambiguous(self):
        data = dict(Id="random.service", FragmentPath="/usr/lib/systemd/system/random.service",
                    LoadState="loaded", ActiveState="active", NeedDaemonReload="no", MainPID="123", DropInPaths="")
        for change in (dict(Id="alias.service"), dict(ActiveState="inactive"),
                       dict(DropInPaths="override"), dict(NeedDaemonReload="yes"), dict(MainPID="0")):
            self.system.return_value = "\n".join(f"{k}={v}" for k,v in dict(data, **change).items())
            with self.assertRaises(ValueError):
                real_identity(self.grant[2])


real_identity = r.identity
