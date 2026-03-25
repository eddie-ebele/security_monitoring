# alerts.py
from geoip import get_geoip
from storage import save_alert
from notifier import send_email
from siem import forward_to_siem
from data_generator import USERS
from alerts_utils import load_alerts, save_alerts
import random

def log_local(alert):
    """Backup log to local file."""
    try:
        with open("alerts.log", "a") as f:
            f.write(
                f"{alert['last_attempt']} | user={alert['username']} | ip={alert['ip']} | "
                f"attempts={alert.get('attempts', 'N/A')} | type={alert.get('type', 'N/A')} | "
                f"attacker={alert.get('attacker_type', 'unknown')} | "
                f"country={alert.get('country', 'Unknown')}\n"
            )
        print(f"[LOCAL LOG] Alert logged for IP: {alert['ip']}")
    except Exception as e:
        print(f"[LOCAL LOG ERROR] {e}")

def send_alert(alert):
    """Full alert pipeline."""
    try:
        # Ensure username
        if not alert.get("username"):
            alert["username"] = random.choice(USERS)
        if not alert.get("users_targeted"):
            alert["users_targeted"] = [alert["username"]]

        # GeoIP enrichment
        geo = get_geoip(alert.get("ip"))
        alert["country"] = geo.get("country", "Unknown")
        alert["city"] = geo.get("city", "Unknown")
        alert["isp"] = geo.get("isp", "Unknown")

        # Save alert
        save_alert(alert)
        alerts = load_alerts()
        alerts.append(alert)
        save_alerts(alerts)

        # Backup
        log_local(alert)

        # Email & SIEM
        send_email(alert)
        forward_to_siem(alert)

        # Console output
        print(f"🚨 ALERT: {alert['username']} @ {alert['ip']} ({alert.get('type', 'INFO')})")

    except Exception as e:
        print(f"[ALERT ERROR] {e}")
