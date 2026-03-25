import json
from datetime import datetime

# Path to your alerts.json
file_path = "alerts.json"

# New alert to add
new_alert = {
    "ip": "41.190.2.1",
    "type": "BRUTE_FORCE",
    "username": "alice",
    "last_attempt": datetime.now().isoformat()
}

# Load existing alerts
try:
    with open(file_path, "r") as f:
        alerts = json.load(f)
except FileNotFoundError:
    alerts = []

# Append new alert
alerts.append(new_alert)

# Save back to file
with open(file_path, "w") as f:
    json.dump(alerts, f, indent=4)

print("Alert added successfully!")
