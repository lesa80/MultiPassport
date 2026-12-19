import json
import unittest

import release


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.base = json.loads((release.ROOT / "web/package.json").read_text())["version"]

    def test_debian_versions(self):
        tag = "v" + self.base
        self.assertEqual(release.version(tag), self.base)
        self.assertEqual(release.version(tag + "-preview.1"), self.base + "~preview1")
        self.assertEqual(release.version(tag + "-rc.10"), self.base + "~rc10")

    def test_invalid_tag(self):
        for tag in ["v0.0.0", "main", "v1", "v" + self.base + "-rc.01", "v" + self.base + "/bad"]:
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.version(tag)

    def test_invalid_repository(self):
        with self.assertRaises(ValueError):
            release.prepare("owner/bad'name", "v" + self.base, None, None, None)

    def test_version_pinned(self):
        text = release.notes("sample/server", "v" + self.base, "a" * 64, "b" * 64)
        self.assertIn("/releases/download/v" + self.base + "/install.sh", text)
        self.assertNotIn("/latest/", text)
        self.assertIn("multipassport update --check", text)
        self.assertIn("--network", text)
        self.assertIn("--updates", text)
        self.assertLess(text.index("sha256sum -c"), text.index('bash "$f"'))
        self.assertIn("a" * 64, text)
