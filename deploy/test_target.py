import os
from pathlib import Path
import subprocess
import unittest


class TargetEnvironmentTest(unittest.TestCase):
    def target(self, alias, expected=None):
        env = dict(os.environ, MP_HOST=alias)
        env.pop("MP_EXPECTED_HOST", None)
        if expected is not None:
            env["MP_EXPECTED_HOST"] = expected
        return subprocess.run(
            ["bash", "-ec", 'source ./target.sh && echo "$expected"'],
            env=env, cwd=Path(__file__).parent, text=True, capture_output=True,
        )

    def test_default_and_custom_hostname(self):
        self.assertEqual(self.target("node-1").stdout.strip(), "node-1")
        self.assertEqual(self.target("alias", "edge.example.org").stdout.strip(), "edge.example.org")

    def test_refuse_invalid_values_before_ssh(self):
        for name in ("", "-oProxyCommand=bad", "foo;bar", "x y", "$(echo bad)", "a" * 254):
            self.assertNotEqual(self.target(name).returncode, 0)
            if name:
                self.assertNotEqual(self.target("alias", name).returncode, 0)
