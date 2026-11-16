from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from .parser import Event


@dataclass(frozen=True)
class Alert:
    ip: str
    timestamp: datetime
    window_start: datetime
    failures: int


def detect(events: list[Event], *, threshold: int = 5, window_seconds: int = 300) -> list[Alert]:
    """One alert at each crossing of the failure threshold per IP.

    The interval includes both boundaries. Successful logins do not clear failures.
    Events are sorted so imports can arrive out of order.
    """
    if threshold < 2 or window_seconds < 1:
        raise ValueError('threshold must be >= 2 and window_seconds >= 1')
    queues = defaultdict(deque)
    active = defaultdict(bool)
    alerts = []
    for event in sorted(events, key=lambda item: item.timestamp):
        if event.outcome != 'failed':
            continue
        queue = queues[event.ip]
        cutoff = event.timestamp - timedelta(seconds=window_seconds)
        while queue and queue[0] < cutoff:
            queue.popleft()
        if len(queue) < threshold:
            active[event.ip] = False
        queue.append(event.timestamp)
        if len(queue) >= threshold and not active[event.ip]:
            alerts.append(Alert(event.ip, event.timestamp, queue[0], len(queue)))
            active[event.ip] = True
    return alerts
