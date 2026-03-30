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
