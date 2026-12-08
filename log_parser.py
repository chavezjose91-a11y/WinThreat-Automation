"""Load exported Windows Security and Sysmon CSV logs into dictionaries.
"""
import csv
from pathlib import Path


# Define the location of the sample log files
BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "sample_logs"


def read_logs(file_path):
    """Read security events from a CSV file."""
    events = []

    try:
        with open(file_path, "r", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)

            for row in reader:
                events.append(row)

        print(f"[SUCCESS] Loaded {len(events)} events from {file_path.name}")

    except FileNotFoundError:
        print(f"[ERROR] File not found: {file_path}")

    except (OSError, csv.Error) as error:
        print(f"[ERROR] Unable to read file: {error}")

    return events


def load_windows_logs():
    """Load Windows Security events."""
    return read_logs(LOG_DIR / "windows_security.csv")


def load_sysmon_logs():
    """Load Sysmon events."""
    return read_logs(LOG_DIR / "sysmon_events.csv")


# Test the log parser independently
if __name__ == "__main__":
    print("=== WinThreat-Automation Log Parser ===")

    windows_events = load_windows_logs()
    sysmon_events = load_sysmon_logs()

    print(f"\nWindows Security events: {len(windows_events)}")
    print(f"Sysmon events: {len(sysmon_events)}")
    print(f"Total events: {len(windows_events) + len(sysmon_events)}")
