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
