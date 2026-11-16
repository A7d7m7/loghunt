from datetime import datetime, timedelta, timezone
import pytest
from loghunt.parser import Event, parse_line
from loghunt.detection import detect
from loghunt.storage import import_file, read_events
from loghunt.web import create_app

BASE = datetime(2026, 11, 16, tzinfo=timezone.utc)


def failed(second, ip='192.0.2.1', outcome='failed'):
    return Event(BASE + timedelta(seconds=second), ip, 'admin', outcome)


@pytest.mark.parametrize('address', ['192.0.2.1', '2001:db8::1'])
def test_iso_and_addresses(address):
    event = parse_line(f'2026-11-16T02:00:00+02:00 host sshd[1]: Failed password for invalid user admin from {address} port 22 ssh2')
    assert event == Event(BASE, address, 'admin', 'failed')


def test_syslog_year():
    line = 'Nov 16 00:00:00 host sshd[1]: Accepted publickey for user from 192.0.2.1 port 22 ssh2: ED25519 SHA256:example'
    with pytest.raises(ValueError, match='year'):
        parse_line(line)
    assert parse_line(line, year=2026).timestamp == BASE
    assert parse_line(line, year=2026).outcome == 'accepted'


@pytest.mark.parametrize('line', [
    'garbage',
    '2026-11-16T00:00:00Z host other[1]: Failed password for a from 192.0.2.1 port 22 ssh2',
    '2026-11-16T00:00:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2',
    '2026-11-16T00:00:00Z host sshd[1]: Failed password for a from bad.ip port 22 ssh2',
    'Nov 99 00:00:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2',
])
def test_ignored(line):
    assert parse_line(line, year=2026) is None


def test_inclusive_boundary_and_out_of_order():
    assert len(detect([failed(300), failed(0)], threshold=2)) == 1
    assert detect([failed(301), failed(0)], threshold=2) == []


def test_ip_isolation_and_success_does_not_reset():
    assert detect([failed(0), failed(1, '192.0.2.2')], threshold=2) == []
    events = [failed(0), failed(1, outcome='accepted'), failed(2)]
    assert len(detect(events, threshold=2)) == 1


def test_one_alert_for_burst_and_new_alert_after_expiry():
    events = [failed(s) for s in [0, 1, 2, 3, 4, 5, 6, 1000, 1001, 1002, 1003, 1004]]
    assert [a.timestamp for a in detect(events)] == [BASE + timedelta(seconds=4), BASE + timedelta(seconds=1004)]


@pytest.mark.parametrize('threshold,window', [(1, 300), (5, 0)])
def test_invalid_parameters(threshold, window):
    with pytest.raises(ValueError):
        detect([], threshold=threshold, window_seconds=window)


def test_import_demo_idempotent_dashboard(tmp_path):
    database = str(tmp_path/'events.db')
    assert import_file('samples/ssh-demo.log', database) == {'added': 9, 'duplicates': 0, 'ignored': 0}
    assert import_file('samples/ssh-demo.log', database)['duplicates'] == 9
    client = create_app(database).test_client()
    page = client.get('/')
    assert page.status_code == 200
    assert b'192.0.2.10' in page.data
    assert page.headers['Cache-Control'] == 'no-store'
    alerts = client.get('/api/alerts').get_json()
    assert len(alerts) == 1
    assert alerts[0]['failures'] == 5


def test_missing_year_rolls_back_whole_import(tmp_path):
    source = tmp_path/'mixed.log'
    source.write_text('2026-11-16T00:00:00Z host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2\nNov 16 00:00:01 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2\n')
    database = str(tmp_path/'events.db')
    with pytest.raises(ValueError):
        import_file(str(source), database)
    assert read_events(database) == []


def test_usernames_are_escaped_and_sql_is_parameterized(tmp_path):
    source = tmp_path/'input.log'
    source.write_text("2026-11-16T00:00:00Z host sshd[1]: Failed password for <script>alert(1)</script> from 192.0.2.1 port 22 ssh2\n")
    database = str(tmp_path/'events.db')
    import_file(str(source), database)
    page = create_app(database).test_client().get('/').data
    assert b'<script>' not in page
    assert b'&lt;script&gt;' in page
    assert len(read_events(database)) == 1
