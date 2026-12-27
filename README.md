# Loghunt

Local SSH log analysis with a Flask dashboard and explainable brute-force alerts.

## Quick start

Requires Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
loghunt import samples/ssh-demo.log
loghunt serve
```

Open http://127.0.0.1:5000. The demo contains synthetic documentation IP addresses only.
To run without installing the package, use `python -m loghunt.cli` instead of `loghunt`.

```bash
loghunt --db instance/custom.db import /path/to/auth.log --year 2026
loghunt --db instance/custom.db serve --threshold 5 --window 300
python -m pytest -q
```

## Supported input

OpenSSH `Failed/Accepted password/publickey` messages prefixed with either an ISO 8601 timestamp including its offset or a traditional syslog timestamp. Legacy syslog requires `--year` and assumes UTC; split files spanning New Year before importing. IPv4 and IPv6 are supported. Other lines are counted as ignored. Missing syslog year aborts the entire import before writing.

## Detection

The default rule flags an IP when it reaches 5 failed logins in an inclusive 300-second rolling window. A sustained run generates one alert; a subsequent failure can trigger a new alert once the prior count has dropped below the threshold. Successes remain visible but do not reset failures. Alerts mark threshold crossings, not final incident totals. Events are sorted before detection.

## Scope and limits

- Manual file imports; refresh the dashboard after importing.
- Read-only dashboard and JSON endpoint `/api/alerts`, bound to localhost by the CLI.
- No authentication, automatic blocking, live tailing or production deployment in v0.1.
- Re-importing the exact same bytes with the same `--year` is idempotent. Modified files, overlapping exports and appended snapshots can duplicate events. Import disjoint files.
- Parsing and detection load data in memory; intended for small local datasets. Entire history is scanned per request; no retention policy yet.
- A shared NAT address or user mistakes can cause false positives. Distributed or slow attacks may evade this rule.

## Repository layout

```text
loghunt/          Parser, detection, persistence, CLI and web UI
samples/          Synthetic demonstration input
tests/            Parser, detection and integration checks
.github/workflows/ Automated checks
```

Versions follow `vMAJOR.MINOR.PATCH`. Use `feat/`, `fix/` or `chore/` branches and focused commits. Personal learning notes live outside this repository.

