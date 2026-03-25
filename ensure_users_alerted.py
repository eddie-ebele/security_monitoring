# ensure_users_alerted.py

from data_generator import USERS
from alerts import send_alert
from monitor import load_alerts
from datetime import datetime
import random

# Define once (cleaner)
COUNTRIES = ["USA", "UK", "Germany", "India", "Canada", "Brazil", "Kenya", "Uganda"]

def ensure_all_users_alerted():
    """
    Make sure every user appears at least once in alerts.json
    """
    existing_alerts = load_alerts()
    existing_usernames = {a.get("username") for a in existing_alerts if a.get("username")}

    added_users = []  # For reporting

    for user in USERS:
        if user not in existing_usernames:
            # Assign deterministic IP
            ip_octet = (abs(hash(user)) % 250) + 1
            fake_ip = f"192.168.1.{ip_octet}"

            # Assign random country
            country = random.choice(COUNTRIES)

            # Create alert WITH country
            send_alert({
                "username": user,
                "ip": fake_ip,
                "country": country,
                "city": "Unknown",
                "isp": "Unknown",
                "last_attempt": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "type": "INFO",
                "attacker_type": "system_generated",
                "attempts": 0
            })

            added_users.append(user)

    # Reporting
    if added_users:
        print(f"✅ Added alerts for: {', '.join(added_users)}")
    else:
        print("ℹ️ All users already had alerts.")

if __name__ == "__main__":
    ensure_all_users_alerted()
