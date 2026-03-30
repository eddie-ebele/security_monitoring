# app.py
from flask import Flask, render_template
from flask_socketio import SocketIO
import json
import time
import threading
from collections import Counter

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
socketio = SocketIO(app, cors_allowed_origins="*")


# Load alerts from JSON
def load_alerts():
    try:
        with open('alerts.json') as f:
            alerts = json.load(f)

        # Sort newest first
        return sorted(alerts, key=lambda x: x.get("last_attempt", ""), reverse=True)

    except:
        return []


# ✅ Compute analytics
def compute_counts(alerts):
    ip_counts = Counter()
    type_counts = Counter()
    attacker_counts = Counter()

    brute_force_attempts = 0

    for a in alerts:
        ip_counts[a.get("ip", "unknown")] += 1
        attacker_counts[a.get("attacker_type", "unknown")] += 1

        alert_type = a.get("type", "UNKNOWN")

        if alert_type == "BRUTE_FORCE":
            brute_force_attempts += a.get("attempts", 0)
        else:
            type_counts[alert_type] += 1

    type_counts["BRUTE_FORCE"] = brute_force_attempts

    return ip_counts, type_counts, attacker_counts


# Background updates (unchanged)
def alert_emitter():
    while True:
        alerts = load_alerts()
        socketio.emit('alert_update', alerts)
        time.sleep(5)


# ✅ DASHBOARD ROUTE (FIXED)
@app.route('/')
def index():
    alerts = load_alerts()
    ip_counts, type_counts, attacker_counts = compute_counts(alerts)

    return render_template(
        'dashboard.html',
        alerts=alerts,
        ip_counts=ip_counts,
        type_counts=type_counts,
        attacker_counts=attacker_counts
    )

@app.route('/alerts')
def alerts_page():
    alerts = load_alerts()
    ip_counts, type_counts, attacker_counts = compute_counts(alerts)

    return render_template(
        'dashboard.html',
        alerts=alerts,
        ip_counts=ip_counts,
        type_counts=type_counts,
        attacker_counts=attacker_counts
    )

# ✅ ANALYTICS ROUTE (NEW - THIS FIXES YOUR ERROR)
@app.route('/analytics')
def analytics():
    alerts = load_alerts()
    ip_counts, type_counts, attacker_counts = compute_counts(alerts)

    return render_template(
        'analytics.html',
        ip_counts=ip_counts,
        type_counts=type_counts,
        attacker_counts=attacker_counts
    )


if __name__ == '__main__':
    thread = threading.Thread(target=alert_emitter)
    thread.daemon = True
    thread.start()

    socketio.run(app, host='0.0.0.0', port=5000)
