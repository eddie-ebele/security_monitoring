from datetime import datetime
from config import TIME_FORMAT

def parse_log_line(line):
    """
    Parses a single log line into structured data
    """
    try:
        parts = line.strip().split("|")
        timestamp = parts[0].strip()
        username = parts[1].split("=")[1].strip()
        ip = parts[2].split("=")[1].strip()
        status = parts[3].split("=")[1].strip()

        return {
            "timestamp": datetime.strptime(timestamp, TIME_FORMAT),
            "username": username,
            "ip": ip,
            "status": status
        }
    except Exception:
        return None
