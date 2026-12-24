# Runbook: care and feeding

## Schedule

Load the feeds daily, check health hourly, back up weekly. Example crontab (use your own path):

```cron
15 6 * * *  cd /opt/intelkeeper && .venv/bin/python -m intelkeeper sync   || logger -t intelkeeper "sync failed"
30 * * * *  cd /opt/intelkeeper && .venv/bin/python -m intelkeeper health || logger -t intelkeeper "unhealthy"
0  5 * * 0  cd /opt/intelkeeper && deploy/misp.sh backup                  || logger -t intelkeeper "backup failed"
```

Copy backups to another machine. They contain the server's keys, so encrypt them and limit who can read them.

## When health fails

| Message | Meaning | Do this |
|---|---|---|
| `misp: no answer` | Server down, or key or certificate problem | `deploy/misp.sh status`, then `deploy/misp.sh up`. The certificate lasts 365 days. |
| `<feed>: stale` | No successful load for 26 hours | Read the error in the message. A format error usually means the publisher changed the feed. |
| `<feed>: retirements held` | The feed lost more than half its indicators | Open the feed. If the drop is real, retire the old values in MISP. If not, wait for the feed to recover. |
| `backup: none found` or too old | Backups stopped | Run `deploy/misp.sh backup` and check free disk space. |

## Triage of a hunt result

- `alert`: the exact URL or IP address was seen. Check the comment for the malware family and last online date, then look at the host.
- `review`: only the host name matched. The site may be legitimate but hacked. Confirm the full URL before acting.
- False positive: turn off the IDS flag on the attribute in MISP. Later syncs respect that. Report it to the feed's publisher.

## Upgrade

1. Read the MISP release notes.
2. `deploy/misp.sh backup`
3. Change `COMMIT`, `CORE` and `MODULES` in `deploy/misp.sh`, and let CI pass.
4. On the server, move `run/misp-docker` to the new commit, change the two `RUNNING_TAG` lines in its `.env`, and run `deploy/misp.sh up`.
5. If it fails, go back to the old versions and run `deploy/misp.sh restore <file>`.
