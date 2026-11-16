from flask import Flask, jsonify, render_template
from .detection import detect
from .storage import read_events


def create_app(database: str = 'instance/loghunt.db', *, threshold: int = 5, window_seconds: int = 300):
    if threshold < 2 or window_seconds < 1:
        raise ValueError('threshold must be >= 2 and window_seconds >= 1')
    app = Flask(__name__)

    def snapshot():
        events = read_events(database)
        alerts = detect(events, threshold=threshold, window_seconds=window_seconds)
        return events, alerts

    @app.get('/')
    def dashboard():
        events, alerts = snapshot()
        return render_template('dashboard.html', events=events[-100:][::-1], alerts=alerts[::-1],
                               total=len(events), failed=sum(e.outcome == 'failed' for e in events),
                               threshold=threshold, window=window_seconds)

    @app.get('/api/alerts')
    def api_alerts():
        _, alerts = snapshot()
        return jsonify([{'ip': a.ip, 'timestamp': a.timestamp.isoformat(),
                         'window_start': a.window_start.isoformat(), 'failures': a.failures} for a in alerts])

    @app.after_request
    def headers(response):
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Cache-Control'] = 'no-store'
        return response

    return app
