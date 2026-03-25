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
