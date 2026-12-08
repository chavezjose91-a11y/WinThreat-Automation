"""Write security alerts to a CSV report and print a severity summary.
"""
import csv
from pathlib import Path
from collections import Counter
from log_parser import load_windows_logs, load_sysmon_logs
from detection_rules import analyze_events


# Define the report directory
BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"


def generate_report(alerts):
    """Generate a CSV report containing security alerts."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "security_alerts.csv"

    fieldnames = [
        "timestamp",
        "event_id",
        "username",
        "source_ip",
        "process_name",
        "severity",
        "rule",
        "details"
    ]

    try:
        with open(
            report_path,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames
            )

            writer.writeheader()
            writer.writerows(alerts)

        print(f"[SUCCESS] Report generated: {report_path}")
        return report_path

    except OSError as error:
        print(f"[ERROR] Report generation failed: {error}")
        return None


def print_summary(alerts):
    """Display a summary of detected security alerts."""
    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    print("\n=== SECURITY REPORT SUMMARY ===")
    print(f"Total alerts: {len(alerts)}")
    print(f"High severity: {severity_counts['HIGH']}")
    print(f"Medium severity: {severity_counts['MEDIUM']}")
    print(f"Low severity: {severity_counts['LOW']}")


# Test report generation independently
if __name__ == "__main__":
    print("=== WinThreat-Automation Report Generator ===")

    windows_events = load_windows_logs()
    sysmon_events = load_sysmon_logs()

    alerts = analyze_events(
        windows_events,
        sysmon_events
    )

    generate_report(alerts)
    print_summary(alerts)
