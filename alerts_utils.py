# alerts_utils.py
import json
import os

ALERTS_FILE = "alerts.json"

def load_alerts():
    """Load alerts from JSON, return empty list if file missing."""
    if not os.path.exists(ALERTS_FILE):
        return []
    with open(ALERTS_FILE, "r") as f:
        return json.load(f)

def save_alerts(alerts):
    """Save list of alerts to JSON."""
    with open(ALERTS_FILE, "w") as f:
        json.dump(alerts, f, default=str, indent=4)
