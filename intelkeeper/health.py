"""Decide whether the service is healthy: server, feeds, backups."""
import time

FEED_MAX_HOURS = 26      # daily job plus slack
BACKUP_MAX_HOURS = 24 * 8


def evaluate(version, state, feeds, newest_backup, now=None):
    """Return [(ok, name, detail)]. version is None when MISP did not answer."""
    now = now or time.time()
    checks = [(version is not None, "misp", f"version {version}" if version else "no answer")]
    for feed in feeds:
        s = state.get(feed, {})
        age = (now - s["last_success"]) / 3600 if "last_success" in s else None
        if age is None:
            checks.append((False, feed, "never synced"))
        elif age > FEED_MAX_HOURS:
            checks.append((False, feed, f"stale: last success {age:.0f} h ago. {s.get('error', '')}".strip()))
        elif s.get("held"):
            checks.append((False, feed, f"{s['held']} retirements held: the feed shrank by more than half"))
        else:
            checks.append((True, feed, f"synced {age:.1f} h ago, {s.get('total', 0)} indicators"))
    if newest_backup is None:
        checks.append((False, "backup", "none found"))
    else:
        age = (now - newest_backup) / 3600
        checks.append((age <= BACKUP_MAX_HOURS, "backup", f"newest is {age:.1f} h old"))
    return checks
