import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from notices import PRODUCTS, inventory, render, verify


class NoticeTest(unittest.TestCase):
    def test_targets(self):
        data = inventory()
        for product in PRODUCTS:
            with self.subTest(product=product):
                text = render(product, data)
                for attribution in ("MultiPassport contributors", "BRANDING.md", "The Go Authors"):
                    self.assertIn(attribution, text)
                for entry in ("Project Nayuki", "Feather", "Anton Korzunov", "qrcode.react"):
                    self.assertEqual(entry in text, product == "Linux", entry)
                for entry in ("tun2socks", "gvisor.dev", "Some files carry"):
                    self.assertEqual(entry in text, product != "Linux", entry)
                for entry in ("zxing-android-embedded", "graphics-path", "golang.org/x/mobile"):
                    self.assertEqual(entry in text, product == "Android", entry)

    def test_incomplete_package_is_rejected(self):
        data = inventory()
        with TemporaryDirectory() as folder:
            apk = Path(folder) / "test.apk"
            with ZipFile(apk, "w") as archive:
                archive.writestr("assets/NOTICES.txt", "MIT")
            with self.assertRaisesRegex(ValueError, "APK notices"):
                verify("Android", apk, render("Android", data), data)

    def test_manifest_cannot_reference_unreviewed_text(self):
        data = inventory()
        data["web"]["react"]["texts"] = ["unreviewed.txt"]
        with self.assertRaisesRegex(ValueError, "unreviewed"):
            render("Linux", data)


if __name__ == "__main__":
    unittest.main()
