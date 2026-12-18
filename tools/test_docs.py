import unittest

from check_docs import check_docs, check_links


class DocumentationTests(unittest.TestCase):
    def test_local_links_and_fragments(self):
        docs = {
            "README.md": "# Start\n[Guide](docs/setup.md#настройка-vpn)\n[Here](#start)",
            "docs/setup.md": "## Настройка VPN\n[Source](../cmd)\n[External](https://example.org/)",
        }
        self.assertEqual(check_links(docs, set(docs) | {"cmd/server/main.go"}), 3)

    def test_missing_file_or_heading(self):
        for target in ("../untracked.md", "Guide.md", "#old-name", "guide.md#removed"):
            docs = {"guide.md": f"# Guide\n[Broken]({target})"}
            with self.subTest(target=target), self.assertRaises(ValueError):
                check_links(docs, set(docs))

    def test_stale_build_in_readme(self):
        files = {
            "macclient/build.sh": (0, b"<key>CFBundleVersion</key><string>1</string>"),
            "android/app/build.gradle": (0, b"versionCode 2\nversionName '1.0.0'"),
            "web/package.json": (0, b'{"version":"1.0.0"}'),
            "README.md": (0, b"server 1.0.0, macOS build 1 and Android pilot 1."),
        }
        with self.assertRaisesRegex(ValueError, "Android pilot 2"):
            check_docs(files)
