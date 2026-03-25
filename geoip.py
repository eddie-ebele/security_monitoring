import json
import urllib.request

def get_geoip(ip):
    """
    Fetch Geo-IP info from a public API
    """
    try:
        url = f"http://ip-api.com/json/{ip}"
        with urllib.request.urlopen(url, timeout=5) as response:
            data = json.loads(response.read().decode())

        return {
            "country": data.get("country"),
            "city": data.get("city"),
            "isp": data.get("isp")
        }
    except Exception:
        return {
            "country": "Unknown",
            "city": "Unknown",
            "isp": "Unknown"
        }
