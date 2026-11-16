from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
import re


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    ip: str
    username: str
    outcome: str


_PREFIX = re.compile(r"^(?P<stamp>\S+)\s+\S+\s+sshd\[\d+\]:\s+(?P<message>.*)$")
_SYSLOG = re.compile(r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<message>.*)$")
_AUTH = re.compile(r"^(?P<result>Failed|Accepted) (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+(?: ssh2)?(?:[: ].*)?$")
_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def parse_line(line: str, *, year: int | None = None) -> Event | None:
    """Parse supported sshd authentication lines; timestamps normalize to UTC.

    Legacy syslog timestamps require an explicit year and assume UTC.
    ISO timestamps must include an offset. Unsupported lines return None.
    """
    match = _SYSLOG.match(line)
    try:
        if match:
            if year is None:
                raise ValueError("Legacy syslog requires --year (timestamps assumed UTC)")
            month, day, clock = match['stamp'].split()
            hour, minute, second = map(int, clock.split(':'))
            stamp = datetime(year, _MONTHS[month], int(day), hour, minute, second, tzinfo=timezone.utc)
        else:
            match = _PREFIX.match(line)
            if not match:
                return None
            stamp = datetime.fromisoformat(match['stamp'].replace('Z', '+00:00'))
            if stamp.tzinfo is None:
                return None
        auth = _AUTH.match(match['message'])
        if not auth:
            return None
        address = str(ip_address(auth['ip']))
    except ValueError:
        if match and _SYSLOG.match(line) and year is None:
            raise
        return None
    return Event(stamp.astimezone(timezone.utc), address, auth['user'],
                 'failed' if auth['result'] == 'Failed' else 'accepted')
