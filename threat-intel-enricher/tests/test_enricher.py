import unittest

from enricher.cli import enrich
from enricher.ioc import classify, load_iocs, refang
from enricher.providers import Mock
from enricher.scoring import verdict


class IocTests(unittest.TestCase):
    def test_refang(self):
        self.assertEqual(refang("hxxps://evil[.]com/a"), "https://evil.com/a")

    def test_classify(self):
        self.assertEqual(classify("8.8.8.8"), "ip")
        self.assertEqual(classify("10.0.0.5"), "private_ip")
        self.assertEqual(classify("example.com"), "domain")
        self.assertEqual(classify("http://example.com/x"), "url")
        self.assertEqual(classify("d41d8cd98f00b204e9800998ecf8427e"), "md5")
        self.assertEqual(classify("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256")
        self.assertEqual(classify("hello"), "unknown")

    def test_load_dedup_and_comments(self):
        got = list(load_iocs(["1.1.1.1 # dns", "", "# note", "1.1.1.1", "evil[.]test"]))
        self.assertEqual(got, [("1.1.1.1", "ip"), ("evil.test", "domain")])


class ScoringTests(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(verdict({"vt_malicious": 10, "vt_found": True})[0], "malicious")
        self.assertEqual(verdict({"abuse_score": 30})[0], "suspicious")
        self.assertEqual(verdict({"vt_found": True, "vt_malicious": 0})[0], "clean")
        self.assertEqual(verdict({})[0], "unknown")


class PipelineTests(unittest.TestCase):
    def test_skips_private_and_unknown(self):
        rows = enrich([("10.0.0.1", "private_ip"), ("x", "unknown")], [Mock()])
        self.assertTrue(all(r["verdict"] == "skipped" for r in rows))

    def test_mock_enrichment(self):
        rows = enrich([("198.51.100.23", "ip")], [Mock()])
        self.assertIn(rows[0]["verdict"], {"malicious", "suspicious", "clean"})


if __name__ == "__main__":
    unittest.main()
