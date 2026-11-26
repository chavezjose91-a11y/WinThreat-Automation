from collections import defaultdict, deque
from datetime import datetime, timedelta
from log_parser import load_windows_logs, load_sysmon_logs


# Create a standardized security alert
def create_alert(event, severity, rule, details):
    return {
        "timestamp": event["timestamp"],
        "event_id": event["event_id"],
        "username": event["username"],
        "source_ip": event.get("source_ip", ""),
        "process_name": event.get("process_name", ""),
        "severity": severity,
        "rule": rule,
        "details": details
    }


# Rule 1: Detect failed authentication attempts
def detect_failed_logins(events):
    alerts = []

    for event in events:
        if event["event_id"] == "4625":
            alerts.append(create_alert(
                event,
                "LOW",
                "Failed Authentication",
                f"Failed login from {event['source_ip']}"
            ))

    return alerts


# Rule 2: Detect potential brute-force attacks
def detect_brute_force(events, threshold=5, minutes=5):
    alerts = []
    attempts = defaultdict(deque)
    window = timedelta(minutes=minutes)

    for event in sorted(events, key=lambda e: e["timestamp"]):
        if event["event_id"] != "4625":
            continue

        ip = event["source_ip"]

        if not ip or ip == "-":
            continue

        timestamp = datetime.fromisoformat(event["timestamp"])
        history = attempts[ip]

        while history and timestamp - history[0] > window:
            history.popleft()

        history.append(timestamp)

        if len(history) == threshold:
            alerts.append(create_alert(
                event,
                "HIGH",
                "Potential Brute Force",
                f"{threshold} failed logins from {ip} "
                f"within {minutes} minutes"
            ))

    return alerts


# Rule 3: Detect suspicious process execution
def detect_suspicious_processes(events):
    alerts = []

    for event in events:
        if event["event_id"] != "1":
            continue

        process = event["process_name"].lower()
        command = event["command_line"].lower()

        reason = None

        if process == "powershell.exe" and "-encodedcommand" in command:
            reason = "Encoded PowerShell command"

        elif process == "certutil.exe" and "-decode" in command:
            reason = "Certutil decoding activity"

        elif process == "mshta.exe":
            reason = "Potentially suspicious MSHTA execution"

        if reason:
            alerts.append(create_alert(
                event,
                "MEDIUM",
                "Suspicious Process",
                reason
            ))

    return alerts


# Combine all detection rules
def analyze_events(windows_events, sysmon_events):
    alerts = []

    alerts.extend(detect_failed_logins(windows_events))
    alerts.extend(detect_brute_force(windows_events))
    alerts.extend(detect_suspicious_processes(sysmon_events))

    return alerts


# Test detection rules independently
if __name__ == "__main__":
    print("=== WinThreat-Automation Detection Engine ===")

    windows_events = load_windows_logs()
    sysmon_events = load_sysmon_logs()

    alerts = analyze_events(windows_events, sysmon_events)

    print("\n=== SECURITY ALERTS ===")

    for alert in alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['rule']} - {alert['details']}"
        )

    print(f"\nTotal alerts: {len(alerts)}")
