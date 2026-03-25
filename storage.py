import json
import csv
import os

JSON_FILE = "alerts.json"
CSV_FILE = "alerts.csv"

def is_duplicate(alert, data):
    """
    Check if alert already exists (based on key fields)
    """
    for existing in data:
        if (
            existing.get("username") == alert.get("username") and
            existing.get("ip") == alert.get("ip") and
            str(existing.get("last_attempt")) == str(alert.get("last_attempt"))
        ):
            return True
    return False


def save_alert(alert):
    """
    Save alert to JSON and CSV with deduplication
    """
    data = []

    # Load existing JSON data
    if os.path.exists(JSON_FILE):
        with open(JSON_FILE, "r") as f:
            try:
                data = json.load(f)
            except Exception:
                data = []

    # Deduplication check
    if not is_duplicate(alert, data):
        data.append(alert)

        # Save JSON
        with open(JSON_FILE, "w") as f:
            json.dump(data, f, default=str, indent=4)

        # Save CSV
        file_exists = os.path.isfile(CSV_FILE)

        with open(CSV_FILE, "a", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=alert.keys())

            if not file_exists:
                writer.writeheader()

            writer.writerow(alert)

        print("[STORAGE] Alert saved")

    else:
        print("[STORAGE] Duplicate alert skipped")
