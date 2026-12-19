import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import release_update as update


def release(tag, prerelease=True):
    return dict(tag_name=tag, prerelease=prerelease, assets=[dict(name=f) for f in
                (update.filename(tag, "amd64"), "SHA256SUMS", "SHA256SUMS.sig", "release-public.pem")])


class UpdateTests(unittest.TestCase):
    def test_local_deb_uses_base_for_comparison_only(self):
        with patch.object(update, "command", return_value="installed 2.3.0~rc3+local1"):
            self.assertEqual(update.installed(), "v2.3.0-rc.3")
        with self.assertRaises(update.UpdateError):
            update.order("v2.3.0-rc.3+local1")

    def test_channels_and_architecture(self):
        rows = [release("v2.3.0-rc.10"), release("v2.3.0-rc.2"), release("android-v5.0.0-14", False),
                release("macos-v8.0.0-1"), dict(release("v9.0.0", False), draft=True),
                dict(release("v8.0.0", False), assets=[])]
        self.assertEqual(update.select(rows, "v2.3.0-rc.1", "amd64"), "v2.3.0-rc.10")
        self.assertEqual(update.select(rows, "v2.2.0", "amd64"), "")
        self.assertEqual(update.select(rows, "v2.3.0-rc.1", "arm64"), "")
        rows.append(release("v2.3.0", False))
        self.assertEqual(update.select(rows, "v2.3.0-rc.1", "amd64"), "v2.3.0")
        self.assertEqual(update.deb_version("v2.3.0-rc.2"), "2.3.0~rc2")
        for tag in ("v2.3.0;id", "v2.3.0/../x", "v2.3.0-rc.0", "v2.3.0\n"):
            with self.assertRaises(update.UpdateError):
                update.order(tag)

    def test_snapshot_preserves_profile(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)):
            root = update.profile()
            root.mkdir(parents=True)
            for name in ("listener.env", "clients.pem", "clients.json", "exits.json"):
                (root / name).write_text(name)
            backup = update.snapshot()
            self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
            for src in root.iterdir():
                self.assertEqual(src.read_bytes(), (backup / "profile" / src.name).read_bytes())
            (root / "link").symlink_to(root)
            with self.assertRaises(update.UpdateError):
                update.snapshot()

    def test_rollback_and_preflight(self):
        failure = update.UpdateError("broken")
        with patch.multiple(update, installed=Mock(return_value="v2.3.0-rc.1"),
                            active=Mock(return_value=True), architecture=Mock(return_value="amd64"),
                            user_command=Mock(), install=Mock(side_effect=[failure, None]),
                            verified_package=Mock(side_effect=["new", "old"])):
            with self.assertRaisesRegex(update.UpdateError, "Восстановлена"):
                update.upgrade(1000, "v2.3.0-rc.2", Mock())
            self.assertEqual([c.args[1] for c in update.install.call_args_list], ["new", "old"])
            update.install.reset_mock()
            update.verified_package.side_effect = ["new", failure]
            with self.assertRaises(update.UpdateError):
                update.upgrade(1000, "v2.3.0-rc.2", Mock())
            with self.assertRaises(update.UpdateError):
                update.upgrade(1000, "v2.3.0-rc.1", Mock())
            update.install.assert_not_called()
