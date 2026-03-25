import subprocess
from config import BLOCK_COMMAND

def block_ip(ip):
    """
    Blocks an IP using system firewall (iptables/ufw)
    """
    try:
        command = BLOCK_COMMAND.format(ip=ip)
        subprocess.run(command, shell=True, check=True)
        print(f"[FIREWALL] Blocked IP: {ip}")
    except Exception as e:
        print(f"[FIREWALL ERROR] Could not block IP {ip}: {e}")
