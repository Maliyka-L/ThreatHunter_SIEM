import json
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED_FIELDS = ("type", "severity", "reason")
SEVERITIES = {"low", "medium", "high", "critical"}


def load_alerts(path):
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)

    if not os.path.exists(path):
        return []

    try:
        with open(path, "r", encoding="utf-8") as file:
            data = json.load(file)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []

    if not isinstance(data, list):
        return []

    alerts = []

    for alert in data:
        if not isinstance(alert, dict) or not all(alert.get(f) for f in REQUIRED_FIELDS):
            continue

        severity = str(alert["severity"]).lower()

        alerts.append({
            "source": "network_threat_mapper",
            "ip": alert.get("ip", ""),
            "time": alert.get("time", ""),
            "type": alert["type"],
            "severity": severity if severity in SEVERITIES else "medium",
            "reason": alert["reason"],
            "title": alert.get("title", ""),
            "mitre": alert.get("mitre", "")
        })

    return alerts