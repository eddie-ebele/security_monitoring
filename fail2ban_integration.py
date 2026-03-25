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
