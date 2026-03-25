# socket_events.py

from flask_socketio import SocketIO

socketio = SocketIO(cors_allowed_origins="*")

alerts_cache = []


def compute_metrics(alerts):
    brute_force_count = 0
    type_counts = {}
    ip_counts = {}
    attacker_counts = {}

    for alert in alerts:
        alert_type = alert.get("type", "UNKNOWN")
        attacker_type = alert.get("attacker_type", "unknown")
        ip = alert.get("ip", "0.0.0.0")

        type_counts[alert_type] = type_counts.get(alert_type, 0) + 1

        if alert_type == "BRUTE_FORCE":
            brute_force_count += 1

        ip_counts[ip] = ip_counts.get(ip, 0) + 1
        attacker_counts[attacker_type] = attacker_counts.get(attacker_type, 0) + 1

    return brute_force_count, type_counts, ip_counts, attacker_counts


def push_new_alert(alert):
    global alerts_cache

    alerts_cache.append(alert)

    brute_force_count, type_counts, ip_counts, attacker_counts = compute_metrics(alerts_cache)

    socketio.emit("new_alert", {
        "alert": alert,
        "brute_force_count": brute_force_count,
        "type_counts": type_counts,
        "ip_counts": ip_counts,
        "attacker_counts": attacker_counts
    })