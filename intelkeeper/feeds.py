"""Download and parse public threat feeds. Feed content is untrusted: every value is validated."""
import ipaddress
import json
import re
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_BYTES = 20_000_000
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


@dataclass(frozen=True)
class Indicator:
    type: str       # MISP attribute type
    value: str
    comment: str
    detect: bool    # True: safe to alert on. False: context only.


class FeedError(Exception):
    pass


def clean(text, limit=300):
    """One printable line, so feed text cannot forge log lines or reports."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())[:limit]


def parse_kev(text):
    for v in json.loads(text)["vulnerabilities"]:
        if not CVE.fullmatch(v["cveID"]):
            yield None
            continue
        note = f"{v['vendorProject']} {v['product']}: {v['vulnerabilityName']}; added {v['dateAdded']}"
        if v.get("knownRansomwareCampaignUse") == "Known":
            note += "; used in ransomware campaigns"
        yield Indicator("vulnerability", v["cveID"], clean(note), False)


def parse_feodo(text):
    for row in json.loads(text):
        try:
            ip = ipaddress.ip_address(row["ip_address"])
        except ValueError:
            yield None
            continue
        # A poisoned feed must not make us alert on our own network.
        if not ip.is_global:
            yield None
            continue
        note = f"{row['malware']} C2, port {row['port']}, {row['status']}, last online {row['last_online']}"
        yield Indicator("ip-dst", str(ip), clean(note), True)


def parse_openphish(text):
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            url = urlsplit(line)
            ok = url.scheme in ("http", "https") and "." in (url.hostname or "") and line.isprintable() and " " not in line
        except ValueError:
            ok = False
        yield Indicator("url", line, "Phishing page", True) if ok and len(line) < 2000 else None


FEEDS = {
    "cisa-kev": ("CISA Known Exploited Vulnerabilities", parse_kev,
                 "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
    "feodo-tracker": ("Feodo Tracker botnet C2 servers", parse_feodo,
                      "https://feodotracker.abuse.ch/downloads/ipblocklist.json"),
    "openphish": ("OpenPhish community phishing URLs", parse_openphish, "https://openphish.com/feed.txt"),
}


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "intelkeeper/0.1"})
    with urllib.request.urlopen(request, timeout=60) as response:
        if not response.url.startswith("https://"):
            raise FeedError("redirected to a page without TLS")
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise FeedError("feed is larger than the size limit")
    return body.decode("utf-8")


def load(name, text):
    """Return (unique indicators, rejected row count). An empty feed counts as a failure."""
    parser = FEEDS[name][1]
    try:
        rows = list(parser(text))
    except (ValueError, KeyError, TypeError) as error:
        raise FeedError(f"unexpected format: {type(error).__name__}") from error
    unique = {(i.type, i.value): i for i in rows if i}
    if not unique:
        raise FeedError("no valid indicators")
    return list(unique.values()), rows.count(None)
