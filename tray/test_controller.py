import json
import unittest
from pathlib import Path
from unittest.mock import patch

from controller import Controller, ControlError, GATEWAY, PROXY, State


class Model:
    def __init__(self, proxy=True, gateway=True):
        self.online = {PROXY: proxy, GATEWAY: gateway}
        self.changes = []
        self.cancel = False
        self.invalid = False
        self.fail_proxy = False
        self.server = str(Path.home() / ".local/share/multipassport/bin/server")
        self.argv = [self.server, "-config", "/path with spaces/exits.json",
                     "-device", "/first", "-device", "/second", "-route-peer", "external"]
        self.checked = None

    def __call__(self, *args):
        if args[0] == "/usr/bin/busctl":
            if "call" in args:
                assert args[-1] == PROXY
                return json.dumps({"data": ["/unit"]})
            assert args[-1] == "ExecStart"
            return json.dumps({"data": [[self.server, self.argv, False]]})
        if "-check" in args:
            self.checked = args
            if self.invalid:
                raise ControlError("profile")
        elif "show" in args and args[0] != "ip":
            return "active" if self.online[args[-1]] else "inactive"
        elif args[0] == "ip":
            if not self.online[GATEWAY]:
                return ""
            return "lookup 51874 proto 242" if "rule" in args else "1.1.1.1 via router"
        elif args[0] == "/usr/bin/pkexec":
            if self.cancel:
                raise ControlError("cancel")
            assert args[-2:] == ("--now", GATEWAY)
            self.online[GATEWAY] = args[-3] == "enable"
            self.changes.append(args[-3])
        else:
            assert args[-1] == PROXY
            if self.fail_proxy:
                raise ControlError("proxy")
            self.online[PROXY] = args[-2] != "stop"
            self.changes.append(args[-2])
        return ""


class TestController(unittest.TestCase):
    def setUp(self):
        managed = patch("controller.gateway_managed", return_value=True)
        self.managed = managed.start()
        self.addCleanup(managed.stop)

    def test_physical_only(self):
        self.managed.return_value = False
        model = Model()
        def execute(*args):
            self.assertNotIn(GATEWAY, args)
            self.assertNotIn(args[0], ("ip", "/usr/bin/pkexec"))
            return model(*args)

        control = Controller(execute)
        self.assertEqual(control.state().title, "Сервер включён")
        control.restart()
        control.switch(False, State(True, None))
        control.switch(True, State(False, None))
        self.assertEqual(model.changes, ["restart", "stop", "start"])

    def test_check_uses_unit_arguments(self):
        model = Model()
        Controller(model).check_profile()
        self.assertEqual(model.checked, (model.server, "-check", *model.argv[1:]))

    def test_check_refuses_other_commands_and_overrides(self):
        for argv in (["/bin/sh"], ["--check=false"]):
            model = Model()
            model.argv = argv if argv[0].startswith("/") else [model.server, *argv]
            with self.assertRaises(ControlError):
                Controller(model).restart()
            self.assertIsNone(model.checked)
            self.assertEqual(model.changes, [])

    def test_restart_restores_missing_gateway_before_restarting_proxy(self):
        model = Model(gateway=False)
        control = Controller(model)
        control.restart()
        self.assertEqual(control.state(), State(True, True))
        self.assertEqual(model.changes, ["enable", "restart"])

    def test_restart_cancel_or_invalid_profile_keeps_proxy(self):
        for reason in ("cancel", "invalid"):
            with self.subTest(reason=reason):
                model = Model(gateway=False)
                setattr(model, reason, True)
                control = Controller(model)
                with self.assertRaises(ControlError):
                    control.restart()
                self.assertEqual(control.state(), State(True, False))
                self.assertEqual(model.changes, [])

    def test_prepare_for_systemd_does_not_start_or_restart_proxy(self):
        model = Model(False, False)
        control = Controller(model)
        control.prepare_gateway()
        control.prepare_gateway()
        self.assertEqual(control.state(), State(False, True))
        self.assertEqual(model.changes, ["enable"])

    def test_startup_allows_gateway_refresh_after_wifi_appears(self):
        model = Model(False, True)
        with patch("controller.time.sleep") as sleep:
            def delayed(*args):
                if args[0] == "ip" and sleep.call_count < 51:
                    return ""
                return model(*args)
            control = Controller(delayed)
            control.ensure_gateway()
            sleep.assert_not_called()
            control.verify_startup_routes()
            self.assertEqual(sleep.call_count, 51)
            self.assertEqual(model.changes, [])

    def test_background_check_reports_missing_routes_without_reenabling_gateway(self):
        model = Model(False, False)
        with patch("controller.time.sleep") as sleep:
            with self.assertRaisesRegex(ControlError, "маршрутов"):
                Controller(model).verify_startup_routes()
            self.assertEqual(sleep.call_count, 120)
            self.assertEqual(model.changes, [])

    def test_restart_requires_routes_even_when_gateway_active(self):
        model = Model()
        def no_routes(*args):
            if args[0] == "ip" and "route" in args:
                return "unreachable 1.1.1.1 proto 242"
            return model(*args)
        with patch("controller.time.sleep"), self.assertRaisesRegex(ControlError, "маршрутов"):
            Controller(no_routes).restart()
        self.assertEqual(model.changes, [])

    def test_restart_reports_gateway_lost_during_restart(self):
        model = Model()
        def lose_gateway(*args):
            result = model(*args)
            if "restart" in args:
                model.online[GATEWAY] = False
            return result
        with self.assertRaisesRegex(ControlError, "служба маршрутов"):
            Controller(lose_gateway).restart()

    def test_disable_enable_and_restart(self):
        model = Model()
        control = Controller(model)
        control.switch(False, control.state())
        self.assertEqual(control.state(), State(False, False))
        control.switch(True, control.state())
        control.restart()
        self.assertEqual(control.state(), State(True, True))
        self.assertEqual(model.changes, ["disable", "stop", "enable", "start", "restart"])

    def test_cancel_preserves_proxy(self):
        model = Model()
        model.cancel = True
        control = Controller(model)
        with self.assertRaisesRegex(ControlError, "cancel"):
            control.switch(False, control.state())
        self.assertEqual(model.changes, [])

    def test_bad_profile(self):
        model = Model(False, False)
        model.invalid = True
        control = Controller(model)
        with self.assertRaisesRegex(ControlError, "profile"):
            control.switch(True, control.state())
        self.assertEqual(model.changes, [])

    def test_partial_state_and_race(self):
        model = Model(False, True)
        control = Controller(model)
        with self.assertRaises(ControlError):
            control.switch(False, State(True, True))
        control.switch(True, control.state())
        self.assertEqual(model.changes, ["start"])

    def test_rollback(self):
        model = Model()
        model.fail_proxy = True
        control = Controller(model)
        with self.assertRaisesRegex(ControlError, "proxy"):
            control.switch(False, control.state())
        self.assertEqual(control.state(), State(True, True))
        self.assertEqual(model.changes, ["disable", "enable"])

    def test_incomplete_cleanup(self):
        with patch("controller.time.sleep"):
            with self.assertRaises(ControlError):
                Controller(Model()).verify_routes(False)
