# IntelKeeper

[![tests](https://github.com/NavaneethPuklath/intelkeeper/actions/workflows/tests.yml/badge.svg)](https://github.com/NavaneethPuklath/intelkeeper/actions/workflows/tests.yml)

IntelKeeper deploys a [MISP](https://www.misp-project.org/) threat intelligence server and does the daily work that keeps it useful: loading feeds, retiring old indicators, checking health, backing up and restoring.

It is meant for a small security team setting up threat intelligence for the first time.

## What it does

| Job | Command |
|---|---|
| Deploy MISP from pinned official containers, with generated secrets, TLS, and access from localhost only | `deploy/misp.sh up` |
| Load CISA KEV, Feodo Tracker and OpenPhish into MISP | `python -m intelkeeper sync` |
| Check the server, feed freshness and backup age | `python -m intelkeeper health` |
| Export indicators and search a log for them | `python -m intelkeeper export`, `hunt` |
| Back up and restore the database, settings and keys | `deploy/misp.sh backup`, `restore` |

[RUNBOOK.md](RUNBOOK.md) covers the schedule, failures, triage and upgrades.

## Tested on a real server

Every push starts a MISP 3.0.1 server in GitHub Actions and runs [`tests/lifecycle.sh`](tests/lifecycle.sh). Results from 24 December 2026:

| Step | Result |
|---|---|
| Load the live feeds | 2,172 entries: 1,867 exploited vulnerabilities, 300 phishing URLs, 5 botnet servers |
| Load them again | Nothing added or changed |
| Search a synthetic log of 1,000 lines | 2 of 2 planted hits found, no false alerts |
| Delete the server and its database, then restore | All 305 detection indicators identical, in 96 and 141 seconds over two runs |

The log is synthetic and simple, so this shows that the parts work together. It does not measure detection quality. There are also 28 unit tests.

## Design choices

- **Feeds are untrusted input.** Every value is validated, and private IP addresses are refused, so a poisoned feed cannot raise alerts on your own network.
- **A broken feed must not switch off detection.** If a feed loses more than half its indicators, nothing is retired and the health check fails.
- **Retire, do not delete.** Old indicators stop raising alerts but stay searchable.
- **Analysts win.** If someone switches off a false positive in MISP, the next sync leaves it off.
- **Exact matches alert, host matches need review.** Phishing pages often sit on hacked or shared sites, so a host name alone is weak evidence. Common shared hosts are skipped.
- **Context is not detection.** KEV entries inform patching and never raise alerts.

## Quick start

Needs Docker with Compose, Python 3.11 to 3.15, OpenSSL and about 8 GB of memory.

```bash
git clone https://github.com/NavaneethPuklath/intelkeeper.git
cd intelkeeper
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
deploy/misp.sh up                 # the login is in run/misp-docker/.env
python -m intelkeeper sync
deploy/misp.sh backup
python -m intelkeeper health
```

## Limits

- One host and one administrator key. A team server needs named users, single sign-on, and a role with fewer rights for the sync job.
- It has run in CI and has not been used in production.
- Backups are checksummed but not encrypted.
- An indicator that an analyst switched off comes back on if the feed drops it and later lists it again.
- `hunt` reads text logs. It is not a SIEM integration.
- Check each feed's terms before commercial use. OpenPhish's community feed has restrictions.

Built with Claude Code. MIT license.
