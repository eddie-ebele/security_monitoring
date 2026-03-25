# main.py
from parser import parse_log_line
from detector import BruteForceDetector
from alerts import send_alert
from firewall import block_ip
from fail2ban_integration import log_for_fail2ban
from data_generator import USERS
from alerts_utils import load_alerts
from datetime import datetime
import random

COUNTRIES = ["USA", "UK", "Germany", "India", "Canada", "Brazil", "Kenya", "Uganda"]

def run(log_file):
    detector = BruteForceDetector()
    blocked_ips = set()

    try:
        with open(log_file, "r") as f:
            for line in f:
                log = parse_log_line(line)
                if not log:
                    continue

                alerts = detector.process_log(log)
                if alerts:
                    for alert in alerts:
                        send_alert(alert)
                        ip = alert.get("ip")
                        if ip and ip not in blocked_ips:
                            block_ip(ip)
                            blocked_ips.add(ip)
                        log_for_fail2ban(alert)

        # Ensure all users are in alerts.json
        existing_alerts = load_alerts()
        existing_usernames = {a.get("username") for a in existing_alerts if a.get("username")}
        for user in USERS:
            if user not in existing_usernames:
                send_alert({
                    "username": user,
                    "ip": f"192.168.1.{abs(hash(user)) % 254 + 1}",
                    "last_attempt": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "type": "INFO",
                    "attacker_type": "system_generated",
                    "attempts": 0,
                    "country": random.choice(COUNTRIES),
                    "city": "Unknown",
                    "isp": "Unknown"
                })

        print("✅ Logs processed and all users ensured in alerts.json")

    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {log_file}")
    except Exception as e:
        print(f"[ERROR] Unexpected error: {e}")

if __name__ == "__main__":
    run("sample_logs.txt")
