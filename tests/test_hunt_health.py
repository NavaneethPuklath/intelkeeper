import unittest

from intelkeeper.health import evaluate
from intelkeeper.hunt import hunt


def ioc(type, value):
    return {"type": type, "value": value, "comment": "c", "source": "s"}


IOCS = [ioc("ip-dst", "8.8.4.4"), ioc("url", "https://evil.example/Login"), ioc("url", "https://u.to/abc")]


def levels(line):
    return [(h["level"], h["match"]) for h in hunt([line], IOCS)]


class Hunt(unittest.TestCase):
    def test_exact_url(self):
        self.assertEqual(levels('GET "HTTPS://EVIL.example:443/Login" 200'), [("alert", "https://evil.example/Login")])

    def test_ip(self):
        self.assertEqual(levels("src=10.0.0.5 dst=8.8.4.4 port=443"), [("alert", "8.8.4.4")])

    def test_ip_inside_a_longer_number_is_ignored(self):
        self.assertEqual(levels("18.8.4.4 8.8.4.40 1.8.8.4.4"), [])

    def test_same_host_other_path_needs_review(self):
        self.assertEqual(levels("https://evil.example/other"), [("review", "evil.example")])

    def test_dns_log_needs_review(self):
        self.assertEqual(levels("query: evil.example IN A"), [("review", "evil.example")])

    def test_shared_host_alone_is_ignored(self):
        self.assertEqual(levels("query: u.to IN A"), [])
        self.assertEqual(levels("https://u.to/other"), [])
        self.assertEqual(levels("https://u.to/abc"), [("alert", "https://u.to/abc")])

    def test_lookalike_host_is_ignored(self):
        self.assertEqual(levels("notevil.example evil.example.org"), [])


class Health(unittest.TestCase):
    NOW = 1_000_000_000

    def run_checks(self, version="3", feed=None, backup=0):
        state = {"f": {"last_success": self.NOW - 3600, "total": 5} if feed is None else feed}
        found = evaluate(version, state, ["f"], None if backup is None else self.NOW - backup * 3600, self.NOW)
        return [name for ok, name, _ in found if not ok]

    def test_all_good(self):
        self.assertEqual(self.run_checks(), [])

    def test_server_down(self):
        self.assertEqual(self.run_checks(version=None), ["misp"])

    def test_stale_never_and_held_feeds_fail(self):
        for feed in ({"last_success": self.NOW - 30 * 3600}, {}, {"last_success": self.NOW, "held": 9}):
            self.assertEqual(self.run_checks(feed=feed), ["f"])

    def test_old_or_missing_backup_fails(self):
        self.assertEqual(self.run_checks(backup=24 * 9), ["backup"])
        self.assertEqual(self.run_checks(backup=None), ["backup"])
