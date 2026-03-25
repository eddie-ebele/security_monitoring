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
