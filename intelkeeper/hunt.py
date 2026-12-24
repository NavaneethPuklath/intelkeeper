"""Search log files for indicators exported from MISP."""
import re
from urllib.parse import urlsplit

URL = re.compile(r"https?://[^\s\"'<>|,]+", re.I)
IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
HOST = re.compile(r"(?<![\w.-])(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z][a-z0-9-]+(?![\w-])", re.I)

# Anyone can publish on these, so a hit on the host alone says nothing about the page.
SHARED = {"google.com", "docs.google.com", "sites.google.com", "drive.google.com", "forms.gle", "github.com", "github.io",
          "gitbook.io", "u.to", "t.co", "bit.ly", "tinyurl.com", "dropbox.com", "sharepoint.com", "notion.site",
          "amazonaws.com", "s3.amazonaws.com", "storage.googleapis.com", "facebook.com", "t.me", "telegra.ph",
          "medium.com", "linktr.ee", "canva.com", "ipfs.io", "webflow.io", "framer.app", "wixsite.com", "weebly.com"}


def normalize(url):
    """Lowercase scheme and host only: paths are case sensitive."""
    try:
        p = urlsplit(url)
        host = (p.hostname or "").rstrip(".")
        port = f":{p.port}" if p.port and p.port != {"http": 80, "https": 443}.get(p.scheme) else ""
    except ValueError:
        return None, None
    return f"{p.scheme}://{host}{port}{p.path or '/'}" + (f"?{p.query}" if p.query else ""), host


def build(indicators):
    exact, hosts = {}, {}
    for i in indicators:
        if i["type"] == "ip-dst":
            exact[i["value"]] = i
        else:
            url, host = normalize(i["value"])
            if url:
                exact[url] = i
                if host not in SHARED:
                    hosts.setdefault(host, i)
    return exact, hosts


def hunt(lines, indicators):
    """Yield one hit per line and indicator. "alert" is an exact match, "review" is the host only."""
    exact, hosts = build(indicators)
    for number, line in enumerate(lines, 1):
        seen = set()
        urls = [normalize(u) for u in URL.findall(line)]
        for value in [u for u, _ in urls] + IP.findall(line):
            if value in exact and value not in seen:
                seen.add(value)
                yield {"line": number, "level": "alert", "match": value, **pick(exact[value])}
        alerted = {normalize(v)[1] for v in seen}
        for host in {h.lower() for h in HOST.findall(line)} | {h for _, h in urls if h}:
            if host in hosts and host not in alerted:
                yield {"line": number, "level": "review", "match": host, **pick(hosts[host])}


def pick(indicator):
    return {"reason": indicator["comment"], "source": indicator["source"]}
