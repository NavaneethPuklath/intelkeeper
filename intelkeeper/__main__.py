import argparse
import json
import os
import pathlib
import sys
import time

from . import feeds, health, hunt, sync

RUN = pathlib.Path(os.environ.get("INTELKEEPER_RUN", "run"))
STATE = RUN / "state.json"


def settings():
    values = dict(os.environ)
    path = RUN / "client.env"
    if path.exists():
        values = dict(l.split("=", 1) for l in path.read_text().splitlines() if "=" in l) | values
    return values


def connect():
    from pymisp import PyMISP
    s = settings()
    if not s.get("MISP_KEY"):
        sys.exit("No MISP key. Run deploy/misp.sh up, or set MISP_URL, MISP_KEY and MISP_CA.")
    return PyMISP(s["MISP_URL"], s["MISP_KEY"], ssl=s.get("MISP_CA") or True, timeout=300)


def read_state():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def write_state(state):
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(STATE)


def cmd_sync(args):
    misp, state, failed = connect(), read_state(), False
    for name in args.feed or feeds.FEEDS:
        entry = state.setdefault(name, {})
        try:
            indicators, rejected = feeds.load(name, feeds.fetch(feeds.FEEDS[name][2]))
            result = sync.apply(misp, name, indicators)
        except Exception as error:   # one broken feed must not stop the others
            entry["error"] = feeds.clean(f"{type(error).__name__}: {error}")
            print(f"{name}: FAILED {entry['error']}", file=sys.stderr)
            failed = True
        else:
            state[name] = {"last_success": time.time(), "invalid": rejected, **result}
            print(f"{name}: " + ", ".join(f"{k} {v}" for k, v in {"invalid": rejected, **result}.items()))
        write_state(state)
    return failed


def cmd_health(args):
    try:
        version = connect().misp_instance_version.get("version")
    except Exception:
        version = None
    backups = [p.stat().st_mtime for p in (RUN / "backups").glob("*.tar.gz")]
    checks = health.evaluate(version, read_state(), feeds.FEEDS, max(backups, default=None))
    for ok, name, detail in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")
    return not all(ok for ok, _, _ in checks)


def cmd_export(args):
    found = sync.detections(connect())
    pathlib.Path(args.out).write_text(json.dumps(found, indent=1))
    print(f"{len(found)} indicators written to {args.out}")


def cmd_hunt(args):
    indicators = json.loads(pathlib.Path(args.indicators).read_text())
    alerts = 0
    with open(args.log, encoding="utf-8", errors="replace") as lines:
        for hit in hunt.hunt(lines, indicators):
            alerts += hit["level"] == "alert"
            print(json.dumps(hit))
    return alerts > 0


def main():
    parser = argparse.ArgumentParser(prog="intelkeeper", description=__doc__)
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser("sync", help="load the feeds into MISP")
    p.add_argument("--feed", action="append", choices=feeds.FEEDS)
    p.set_defaults(run=cmd_sync)
    sub.add_parser("health", help="check server, feeds and backups").set_defaults(run=cmd_health)
    p = sub.add_parser("export", help="write the detection indicators held in MISP to a file")
    p.add_argument("out")
    p.set_defaults(run=cmd_export)
    p = sub.add_parser("hunt", help="search a log for exported indicators; exit 1 on an exact match")
    p.add_argument("indicators")
    p.add_argument("log")
    p.set_defaults(run=cmd_hunt)
    args = parser.parse_args()
    sys.exit(int(bool(args.run(args))))


if __name__ == "__main__":
    main()
