from collections import defaultdict
from datetime import datetime, timedelta
import time
from threading import Thread
from config import FAILED_THRESHOLD, TIME_WINDOW
from ml_detector import MLAnomalyDetector
from pattern_detector import PatternDetector


class BruteForceDetector:
    def __init__(self):
        self.failed_attempts = defaultdict(list)  # {ip: [{"timestamp":..., "username":...}, ...]}
        self.last_alert_time = {}                 # window-aware suppression
        self.anomaly_detector = MLAnomalyDetector()
        self.pattern_detector = PatternDetector()
        self.brute_force_index = 0

        # Start the background loop to continuously recalc the BF index
        self._start_realtime_index_loop()

    # -----------------------------
    # Log processing entry point
    # -----------------------------
    def process_log(self, log):
        alerts = []

        # 🚨 Brute force detection
        if log.get("status") == "FAILED":
            ip = log["ip"]
            self.failed_attempts[ip].append({
                "timestamp": log["timestamp"],
                "username": log["username"]
            })

            brute_alert = self._check_brute_force(ip)
            if brute_alert:
                alerts.append(brute_alert)

        # 🧠 ML anomaly detection
        anomaly = self.anomaly_detector.check_anomaly(log)
        if anomaly:
            alerts.append(anomaly)

        # 🔍 Multi-account attack detection
        pattern = self.pattern_detector.check_pattern(log)
        if pattern:
            alerts.append(pattern)

        return alerts if alerts else None

    # -----------------------------
    # Dynamic brute force alert based on sliding index
    # -----------------------------
    def _check_brute_force(self, ip):
        now = datetime.now()

        # Clean up old attempts for this IP
        attempts = [
            a for a in self.failed_attempts[ip]
            if now - a["timestamp"] <= timedelta(seconds=TIME_WINDOW)
        ]
        self.failed_attempts[ip] = attempts

        if not attempts:
            return None

        # Calculate real-time BF index for this IP
        ip_index = len(attempts) + 1  # simple local weight; could adjust weighting if needed
        unique_users = list(set(a["username"] for a in attempts))

        # Trigger alert dynamically based on current BF index
        # You can adjust thresholds dynamically, e.g., severity increases with higher index
        if ip_index >= FAILED_THRESHOLD:
            last_alert = self.last_alert_time.get(ip)

            # Only alert again after TIME_WINDOW passes
            if last_alert and (now - last_alert).total_seconds() < TIME_WINDOW:
                return None

            self.last_alert_time[ip] = now

            severity = "MEDIUM" if ip_index < 2 * FAILED_THRESHOLD else "HIGH"
            attacker_type = "botnet" if len(unique_users) > 2 else "external"

            return {
                "username": unique_users[0],
                "ip": ip,
                "attempts": len(attempts),
                "users_targeted": unique_users,
                "last_attempt": now.strftime("%Y-%m-%d %H:%M:%S"),
                "attacker_type": attacker_type,
                "severity": severity,
                "type": "BRUTE_FORCE",
                "dynamic_index": ip_index  # include the real-time sliding index
            }

        return None

    # -----------------------------
    # Real-time Brute Force Index
    # -----------------------------
    def calculate_brute_force_index(self):
        now = datetime.now()
        total_attempts = 0
        unique_ips = set()
        unique_users = set()

        # Clean up old events and calculate index
        for ip, attempts in list(self.failed_attempts.items()):
            recent_attempts = [
                a for a in attempts
                if now - a["timestamp"] <= timedelta(seconds=TIME_WINDOW)
            ]
            if recent_attempts:
                self.failed_attempts[ip] = recent_attempts
                total_attempts += len(recent_attempts)
                unique_ips.add(ip)
                unique_users.update(a["username"] for a in recent_attempts)
            else:
                # Remove stale IPs
                del self.failed_attempts[ip]

        # Weighted index: attempts + unique IPs + unique users
        self.brute_force_index = min(total_attempts + len(unique_ips) + len(unique_users), 100)
        return self.brute_force_index

    # -----------------------------
    # Background loop to recalc index every second
    # -----------------------------
    def _realtime_index_loop(self):
        while True:
            self.calculate_brute_force_index()
            time.sleep(1)  # recalculation interval

    def _start_realtime_index_loop(self):
        t = Thread(target=self._realtime_index_loop, daemon=True)
        t.start()