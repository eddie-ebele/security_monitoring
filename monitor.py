# monitor.py
from flask import Flask, render_template
from alerts_utils import load_alerts

app = Flask(__name__)

@app.route("/")
def dashboard():
    alerts = load_alerts()
    ip_counts = {}
    type_counts = {}
    attacker_counts = {}

    for alert in alerts:
        ip = alert.get("ip")
        if ip:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

        t = alert.get("type", "UNKNOWN")
        type_counts[t] = type_counts.get(t, 0) + 1

        attacker = alert.get("attacker_type", "unknown")
        attacker_counts[attacker] = attacker_counts.get(attacker, 0) + 1

    return render_template(
        "dashboard.html",
        alerts=alerts,
        ip_counts=ip_counts,
        type_counts=type_counts,
        attacker_counts=attacker_counts
    )

if __name__ == "__main__":
    app.run(debug=True)
