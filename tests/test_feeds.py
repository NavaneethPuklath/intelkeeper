import json
import unittest

from intelkeeper import feeds

KEV = {"cveID": "CVE-2026-0001", "vendorProject": "Acme", "product": "VPN", "vulnerabilityName": "Bug",
       "dateAdded": "2026-01-01", "knownRansomwareCampaignUse": "Known"}
C2 = {"ip_address": "8.8.4.4", "port": 443, "status": "online", "malware": "QakBot", "last_online": "2026-01-01"}


class Feeds(unittest.TestCase):
    def test_kev_is_context_not_detection(self):
        [i], bad = feeds.load("cisa-kev", json.dumps({"vulnerabilities": [KEV]}))
        self.assertFalse(i.detect)
        self.assertIn("ransomware", i.comment)
        self.assertEqual(bad, 0)

    def test_bad_cve_is_counted(self):
        rows = [KEV, {**KEV, "cveID": "CVE-1; DROP"}]
        found, bad = feeds.load("cisa-kev", json.dumps({"vulnerabilities": rows}))
        self.assertEqual((len(found), bad), (1, 1))

    def test_private_and_invalid_ips_are_refused(self):
        rows = [C2] + [{**C2, "ip_address": ip} for ip in ("10.0.0.1", "127.0.0.1", "192.168.1.1", "nope")]
        found, bad = feeds.load("feodo-tracker", json.dumps(rows))
        self.assertEqual(([i.value for i in found], bad), (["8.8.4.4"], 4))

    def test_urls_are_validated_and_deduplicated(self):
        text = "https://a.example/x\nhttps://a.example/x\njavascript:alert(1)\nhttp://localhost/\nhttp://[bad\n\n"
        found, bad = feeds.load("openphish", text)
        self.assertEqual(([i.value for i in found], bad), (["https://a.example/x"], 3))

    def test_empty_feed_is_a_failure(self):
        with self.assertRaises(feeds.FeedError):
            feeds.load("openphish", "\n")

    def test_error_page_is_a_failure(self):
        for name in ("cisa-kev", "feodo-tracker"):
            with self.assertRaises(feeds.FeedError):
                feeds.load(name, "<html>410 Gone</html>")

    def test_changed_schema_is_a_failure(self):
        with self.assertRaises(feeds.FeedError):
            feeds.load("cisa-kev", '{"items": []}')

    def test_feed_text_cannot_add_lines(self):
        self.assertEqual(feeds.clean("a\nb\x1b[31m  c"), "a b [31m c")
