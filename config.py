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
