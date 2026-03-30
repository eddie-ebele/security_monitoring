import json
import os
from collections import Counter


ALERTS_FILE = "alerts.json"


def load_alerts():
    if not os.path.exists(ALERTS_FILE):
        return []

    try:
        with open(ALERTS_FILE, "r") as f:
            return json.load(f)
    except:
        return []


def save_alert(alert):
    alerts = load_alerts()

    # avoid exact duplicates
    if alert not in alerts:
        alerts.append(alert)

    with open(ALERTS_FILE, "w") as f:
        json.dump(alerts, f, indent=4)


def compute_live_counts(alerts):
    type_counts = Counter(a.get("type", "UNKNOWN") for a in alerts)
    ip_counts = Counter(a.get("ip", "unknown") for a in alerts)
    attacker_counts = Counter(a.get("attacker_type", "unknown") for a in alerts)

    return type_counts, ip_counts, attacker_counts

def emit_new_alert(socketio, alert):
    save_alert(alert)

    alerts = load_alerts()
    type_counts, ip_counts, attacker_counts = compute_live_counts(alerts)

    brute_force_count = type_counts.get("BRUTE_FORCE", 0)

    socketio.emit("new_alert", {
        "alert": alert,
        "brute_force_count": brute_force_count,
        "type_counts": dict(type_counts),
        "ip_counts": dict(ip_counts),
        "attacker_counts": dict(attacker_counts)
    })