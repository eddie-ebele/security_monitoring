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
