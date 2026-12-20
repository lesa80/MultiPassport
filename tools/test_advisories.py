import unittest

from check_advisories import ROOT, findings, packages


class AdvisoryChecks(unittest.TestCase):
    def test_coordinates(self):
        entries = packages(ROOT)
        self.assertEqual(len(entries), len(set(entries)))
        self.assertFalse(any("multipassport.local" in name for _, name, _ in entries))
        self.assertTrue({"toolchain", "stdlib", "react", "golang.org/x/mobile", "fyne.io/fyne/v2"} <=
                        {name for _, name, _ in entries})

    def test_results(self):
        batch = [("npm", "sample", "1.0.0")]
        self.assertEqual(findings(batch, [{}]), [])
        self.assertIn("TEST-1", findings(batch, [{"vulns": [{"id": "TEST-1"}]}])[0])
        for broken in ([], [{"error": "offline"}], [{"next_page_token": "more"}]):
            with self.assertRaises(ValueError):
                findings(batch, broken)
