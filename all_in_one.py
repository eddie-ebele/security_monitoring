#add_alert.py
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
 

 #alerts.py 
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

#alerts_utils.py 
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


#app.py 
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
            return json.load(f)
    except:
        return []


# ✅ Compute analytics
def compute_counts(alerts):
    ip_counts = Counter()
    type_counts = Counter()
    attacker_counts = Counter()

    for a in alerts:
        if a.get("ip"):
            ip_counts[a["ip"]] += 1

        if a.get("type"):
            type_counts[a["type"]] += 1

        if a.get("attacker_type"):
            attacker_counts[a["attacker_type"]] += 1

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
 

#config.py 
# Configuration settings

FAILED_THRESHOLD = 5          # Number of failed attempts before flagging
TIME_WINDOW = 300             # Time window in seconds (5 minutes)

ALERT_EMAIL = "admin@example.com"

# Log format example:
# 2026-03-18 12:01:05 | username=john | ip=192.168.1.1 | status=FAILED
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# Firewall command (Linux example using iptables)
BLOCK_COMMAND = "sudo ufw deny from {ip}"
FAIL2BAN_LOG = "fail2ban_trigger.log"

# Email (SMTP)
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
EMAIL_SENDER = "chatgpt.themboeddp@gmail.com"
EMAIL_PASSWORD = "oniveqebegaqkflx"
EMAIL_RECEIVER = "themboeddp@outlook.com"

# Telegram
#TELEGRAM_BOT_TOKEN = "YOUR_BOT_TOKEN"
#TELEGRAM_CHAT_ID = "YOUR_CHAT_ID"

# SIEM log file
SIEM_LOG_FILE = "siem.log"

# ML Detection Thresholds
ANOMALY_THRESHOLD = 3     # Unusual rapid attempts
MULTI_ACCOUNT_THRESHOLD = 3  # Same IP attacking multiple users

# Attack profiles (simulation + detection use)

ATTACKERS = {
    "botnet": ["203.0.113.5", "102.89.33.4"],
    "internal": ["192.168.1.1"],
    "external": ["8.8.8.8", "41.190.2.1"]
}


#data_generator.py 
import random
import csv
from datetime import datetime, timedelta
from config import ATTACKERS

# Users in the system
USERS = ["john", "jane", "admin", "alice", "bob", "charlie", "david"]

# Attack types
ATTACK_TYPES = ["NORMAL", "BRUTE_FORCE", "MULTI_ACCOUNT", "ANOMALY"]

LOG_FILE = "sample_logs.txt"
DATASET_FILE = "dataset.csv"


def generate_timestamp(start_time, step_seconds=30):
    """
    Generate incremental timestamps
    """
    return start_time + timedelta(seconds=step_seconds)


def generate_logs(num_entries=200):
    """
    Generate realistic log data with mixed behavior
    """
    logs = []
    dataset = []

    current_time = datetime.now()

    for _ in range(num_entries):

        # Randomly decide behavior
        attack_type = random.choices(
            ATTACK_TYPES,
            weights=[60, 20, 10, 10],  # mostly normal traffic
            k=1
        )[0]

        if attack_type == "NORMAL":
            ip = f"192.168.1.{random.randint(2, 254)}"
            user = random.choice(USERS)
            status = random.choice(["SUCCESS", "FAILED"])

        elif attack_type == "BRUTE_FORCE":
            ip = random.choice(ATTACKERS["botnet"])
            user = random.choice(USERS)
            status = "FAILED"

        elif attack_type == "MULTI_ACCOUNT":
            ip = random.choice(ATTACKERS["external"])
            user = random.choice(USERS)
            status = "FAILED"

        elif attack_type == "ANOMALY":
            ip = random.choice(ATTACKERS["botnet"] + ATTACKERS["external"])
            user = random.choice(USERS)
            status = "FAILED"

        # Generate timestamp
        current_time = generate_timestamp(current_time, random.randint(5, 60))

        # Log line for detection engine
        log_line = (
            f"{current_time.strftime('%Y-%m-%d %H:%M:%S')} | "
            f"username={user} | ip={ip} | status={status}"
        )
        logs.append(log_line)

        # Dataset for ML
        dataset.append({
            "timestamp": current_time.strftime('%Y-%m-%d %H:%M:%S'),
            "username": user,
            "ip": ip,
            "status": status,
            "attack_type": attack_type
        })

    return logs, dataset


def save_logs(logs):
    """
    Save logs to text file (used by detection engine)
    """
    with open(LOG_FILE, "w") as f:
        for log in logs:
            f.write(log + "\n")
    print(f"[DATA GENERATOR] Logs saved to {LOG_FILE}")


def save_dataset(dataset):
    """
    Save dataset to CSV (used for ML training)
    """
    with open(DATASET_FILE, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["timestamp", "username", "ip", "status", "attack_type"]
        )
        writer.writeheader()
        writer.writerows(dataset)
    print(f"[DATA GENERATOR] Dataset saved to {DATASET_FILE}")


def run():
    """
    Main execution
    """
    logs, dataset = generate_logs(300)

    # Ensure all users appear at least once
    current_time = datetime.now()
    for user in USERS:
        ip = f"192.168.1.{random.randint(2, 254)}"
        current_time = generate_timestamp(current_time, 10)  # incremental timestamp
        logs.append(f"{current_time.strftime('%Y-%m-%d %H:%M:%S')} | username={user} | ip={ip} | status=FAILED")
        dataset.append({
            "timestamp": current_time.strftime('%Y-%m-%d %H:%M:%S'),
            "username": user,
            "ip": ip,
            "status": "FAILED",
            "attack_type": "NORMAL_FAILED"
        })

    # Save all data
    save_logs(logs)
    save_dataset(dataset)


if __name__ == "__main__":
    run()   


#detector.py 
from collections import defaultdict
from datetime import timedelta
from config import FAILED_THRESHOLD, TIME_WINDOW
from ml_detector import MLAnomalyDetector
from pattern_detector import PatternDetector

class BruteForceDetector:
    def __init__(self):
        self.failed_attempts = defaultdict(list)
        self.anomaly_detector = MLAnomalyDetector()
        self.pattern_detector = PatternDetector()

    def process_log(self, log):
        alerts = []

        # 🚨 Brute force detection
        if log["status"] == "FAILED":
            key = (log["username"], log["ip"])
            self.failed_attempts[key].append(log["timestamp"])

            brute_alert = self._check_brute_force(key)
            if brute_alert:
                brute_alert["type"] = "BRUTE_FORCE"
                alerts.append(brute_alert)

        # 🧠 ML anomaly detection
        anomaly = self.anomaly_detector.check_anomaly(log)
        if anomaly:
            alerts.append(anomaly)

        # 🔍 Pattern detection
        pattern = self.pattern_detector.check_pattern(log)
        if pattern:
            alerts.append(pattern)

        return alerts if alerts else None

    def _check_brute_force(self, key):
        attempts = self.failed_attempts[key]
        now = attempts[-1]

        window_start = now - timedelta(seconds=TIME_WINDOW)
        attempts = [t for t in attempts if t >= window_start]
        self.failed_attempts[key] = attempts

        if len(attempts) >= FAILED_THRESHOLD:
         return {
         "username": key[0],
         "ip": key[1],
         "attempts": len(attempts),
         "last_attempt": now,
         "users_targeted": [key[0]],
         "attacker_type": "BRUTE_FORCE"
         }

        return None


#ensure_users_alerted.py 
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


#fail2ban_integration.py 
from config import FAIL2BAN_LOG

def log_for_fail2ban(alert):
    """
    Writes alert to a log file that Fail2Ban can monitor
    """
    try:
        with open(FAIL2BAN_LOG, "a") as f:
            f.write(
                f"{alert['last_attempt']} | "
                f"user={alert['username']} | "
                f"ip={alert['ip']} | "
                f"action=BRUTE_FORCE\n"
            )
        print("[FAIL2BAN] Event logged for Fail2Ban")
    except Exception as e:
        print(f"[FAIL2BAN ERROR] {e}")


#feature_engineering.py 
#still empty 

#firewall.py 
import subprocess
from config import BLOCK_COMMAND

def block_ip(ip):
    """
    Blocks an IP using system firewall (iptables/ufw)
    """
    try:
        command = BLOCK_COMMAND.format(ip=ip)
        subprocess.run(command, shell=True, check=True)
        print(f"[FIREWALL] Blocked IP: {ip}")
    except Exception as e:
        print(f"[FIREWALL ERROR] Could not block IP {ip}: {e}")


#geoip.py 
import json
import urllib.request

def get_geoip(ip):
    """
    Fetch Geo-IP info from a public API
    """
    try:
        url = f"http://ip-api.com/json/{ip}"
        with urllib.request.urlopen(url, timeout=5) as response:
            data = json.loads(response.read().decode())

        return {
            "country": data.get("country"),
            "city": data.get("city"),
            "isp": data.get("isp")
        }
    except Exception:
        return {
            "country": "Unknown",
            "city": "Unknown",
            "isp": "Unknown"
        }


#main.py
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


#ml_detector.py 
import numpy as np
from sklearn.ensemble import IsolationForest
from collections import defaultdict
from datetime import timedelta
from config import TIME_WINDOW
from monitor import load_alerts


class MLAnomalyDetector:
    def __init__(self):
        # ML model
        self.model = IsolationForest(contamination=0.1, random_state=42)

        # Data storage for training
        self.data = []
        self.trained = False

        # Track activity per IP
        self.ip_activity = defaultdict(list)

    def extract_features(self, log):
        """
        Convert log into ML-friendly numeric features
        """
        ip = log.get("ip")
        timestamp = log.get("timestamp")

        # Count attempts in time window
        attempts = len(self.ip_activity[ip])

        return [
            int(timestamp.timestamp()),      # time feature
            hash(ip) % 1000,                 # encoded IP
            1 if log.get("status") == "FAILED" else 0,
            attempts                         # behavioral feature ✅
        ]

    def train(self):
        """
        Train ML model when enough data is available
        """
        if len(self.data) < 30:
            return

        X = np.array(self.data)
        self.model.fit(X)
        self.trained = True
        print("[ML] Model trained with dataset")

    def check_anomaly(self, log):
        """
        Detect anomaly using Isolation Forest
        """
        ip = log.get("ip")
        timestamp = log.get("timestamp")

        if not ip or not timestamp:
            return None

        # Track activity
        self.ip_activity[ip].append(timestamp)

        # ⏱️ Keep only recent activity (time window)
        window_start = timestamp - timedelta(seconds=TIME_WINDOW)
        self.ip_activity[ip] = [
            t for t in self.ip_activity[ip] if t >= window_start
        ]

        # Extract features AFTER updating activity
        features = self.extract_features(log)
        self.data.append(features)

        # Train gradually
        if not self.trained and len(self.data) >= 30:
            self.train()

        if not self.trained:
            return None

        # Predict anomaly
        prediction = self.model.predict([features])

        if prediction[0] == -1:
         return {
        "type": "ML_ANOMALY",
        "username": log.get("username") or "unknown",  # ✅ ensure username
        "ip": ip,
        "attempts": len(self.ip_activity[ip]),
        "last_attempt": timestamp,
        "confidence": "high",
        "users_targeted": [log.get("username") or "unknown"]
    }

        return None


#monitor.py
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


#notifier.py
import smtplib
from email.mime.text import MIMEText
from config import (
    SMTP_SERVER, SMTP_PORT,
    EMAIL_SENDER, EMAIL_PASSWORD, EMAIL_RECEIVER
)

def send_email(alert):
    try:
        subject = "🚨 Brute Force Alert"

        body = f"""
Brute Force Attack Detected

User: {alert['username']}
IP: {alert['ip']}
Attempts: {alert['attempts']}
Time: {alert['last_attempt']}
Location: {alert.get('city')}, {alert.get('country')}
ISP: {alert.get('isp')}
        """

        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = EMAIL_SENDER
        msg["To"] = EMAIL_RECEIVER

        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(EMAIL_SENDER, EMAIL_PASSWORD)
        server.send_message(msg)
        server.quit()

        print("[EMAIL] Alert sent successfully")

    except Exception as e:
        print(f"[EMAIL ERROR] {e}")


#pattern_detector.py
from collections import defaultdict
from datetime import timedelta
from config import MULTI_ACCOUNT_THRESHOLD, TIME_WINDOW, ATTACKERS


class PatternDetector:
    def __init__(self):
        # Track users per IP
        self.ip_users = defaultdict(set)

        # Track timestamps per IP
        self.ip_timestamps = defaultdict(list)

        # Prevent alert flooding
        self.last_alert_time = {}

    def check_pattern(self, log):
        """
        Detect multi-account attack patterns:
        Same IP attacking multiple usernames within time window
        """

        ip = log.get("ip")
        user = log.get("username")
        timestamp = log.get("timestamp")

        if not ip or not user or not timestamp:
            return None

        # Track activity
        self.ip_users[ip].add(user)
        self.ip_timestamps[ip].append(timestamp)

        # ⏱️ Keep only recent timestamps
        window_start = timestamp - timedelta(seconds=TIME_WINDOW)
        self.ip_timestamps[ip] = [
            t for t in self.ip_timestamps[ip] if t >= window_start
        ]

        # 🧹 Clean unused memory
        if not self.ip_timestamps[ip]:
            self.ip_users[ip].clear()
            return None

        unique_users = len(self.ip_users[ip])
        attempts = len(self.ip_timestamps[ip])

        # 🚨 Detection condition
        if unique_users >= MULTI_ACCOUNT_THRESHOLD:

            # 🛑 Prevent duplicate alerts within window
            last_alert = self.last_alert_time.get(ip)
            if last_alert and (timestamp - last_alert).seconds < TIME_WINDOW:
                return None

            self.last_alert_time[ip] = timestamp

            return {
              "type": "MULTI_ACCOUNT_ATTACK",
              "username": user,  # last targeted user
              "ip": ip,
              "users_targeted": list(self.ip_users[ip]) or [user],  # always a list
              "attempts": attempts,
              "unique_users": unique_users,
              "last_attempt": timestamp,
              "attacker_type": self.get_attacker_type(ip),
              "severity": self.get_severity(unique_users, attempts)
                  }

        return None

    def get_attacker_type(self, ip):
        """
        Classify attacker based on predefined profiles
        """
        for profile, ip_list in ATTACKERS.items():
            if ip in ip_list:
                return profile

        return "unknown"

    def get_severity(self, users, attempts):
        """
        Assign severity level based on attack intensity
        """
        if users >= 5 or attempts >= 15:
            return "HIGH"
        elif users >= 3:
            return "MEDIUM"
        return "LOW"


#shared.py
def push_new_alert(alert):
    # logic here
    print("[NEW ALERT]", alert)

def load_all_alerts():
    # logic here
    return [] 


#siem.py 
from config import SIEM_LOG_FILE

def forward_to_siem(alert):
    try:
        with open(SIEM_LOG_FILE, "a") as f:
            f.write(
                f"{alert['last_attempt']} | "
                f"user={alert['username']} | "
                f"ip={alert['ip']} | "
                f"attempts={alert['attempts']} | "
                f"country={alert.get('country')} | "
                f"event=BRUTE_FORCE\n"
            )
        print("[SIEM] Event forwarded")

    except Exception as e:
        print(f"[SIEM ERROR] {e}")


#socket_events.py 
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


#storage.py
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



########### these files are to be update upon significant milestone on the project functionality 