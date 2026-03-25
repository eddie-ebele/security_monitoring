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
