from contextlib import closing
from datetime import datetime
from pathlib import Path
import hashlib
import sqlite3
from .parser import Event, parse_line

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    source TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    ip TEXT NOT NULL,
    username TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('failed', 'accepted')),
    PRIMARY KEY(source, line_number)
);
"""


def connect(path: str):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute(_SCHEMA)
    return connection


def import_file(path: str, database: str, *, year: int | None = None) -> dict:
    # Include interpretation in the identity: syslog year affects event timestamps.
    payload = Path(path).read_bytes()
    identity = hashlib.sha256(payload + f'|year={year}'.encode()).hexdigest()
    parsed = []
    ignored = 0
    for number, line in enumerate(payload.decode('utf-8', errors='replace').splitlines(), 1):
        event = parse_line(line, year=year)
        if event is None:
            ignored += 1
        else:
            parsed.append((identity, number, event.timestamp.isoformat(), event.ip,
                           event.username, event.outcome))
    with closing(connect(database)) as connection, connection:
        before = connection.total_changes
        connection.executemany('INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, ?)', parsed)
        added = connection.total_changes - before
    return {'added': added, 'duplicates': len(parsed) - added, 'ignored': ignored}


def read_events(database: str) -> list[Event]:
    with closing(connect(database)) as connection:
        rows = connection.execute('SELECT timestamp, ip, username, outcome FROM events ORDER BY timestamp').fetchall()
    return [Event(datetime.fromisoformat(stamp), ip, user, outcome) for stamp, ip, user, outcome in rows]
