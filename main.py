"""Entry point for WinThreat-Automation.

Runs the full workflow: load logs, apply detection rules, write the CSV
report, and print a summary. Returns exit code 0 on success and 1 on failure.
"""
from datetime import datetime
from log_parser import load_windows_logs, load_sysmon_logs
from detection_rules import analyze_events
from report_generator import generate_report, print_summary


def display_banner():
    """Display the application banner."""
    print("=" * 60)
    print("           WINTHREAT-AUTOMATION")
    print("     Windows Security Threat Detection Tool")
    print("                  Version 1.0")
    print("=" * 60)
    print(f"Scan started: {datetime.now():%Y-%m-%d %H:%M:%S}")


def main():
    """Execute the security analysis workflow."""
    display_banner()

    try:
        # Step 1: Load security event logs
        print("\n[STEP 1] Loading security event logs...")

        windows_events = load_windows_logs()
        sysmon_events = load_sysmon_logs()

        if not windows_events or not sysmon_events:
            print("[ERROR] One or more log files are empty or unavailable.")
            return 1

        total_events = len(windows_events) + len(sysmon_events)
        print(f"Total events loaded: {total_events}")

        # Step 2: Analyze events for suspicious activity
        print("\n[STEP 2] Analyzing security events...")

        alerts = analyze_events(
            windows_events,
            sysmon_events
        )

        # Display detected security alerts
        print("\n=== DETECTED SECURITY ALERTS ===")

        for alert in alerts:
            print(
                f"[{alert['severity']}] "
                f"{alert['rule']} - {alert['details']}"
            )

        if not alerts:
            print("No suspicious activity detected by current rules.")

        # Step 3: Generate the security report
        print("\n[STEP 3] Generating security report...")

        report_path = generate_report(alerts)

        if report_path is None:
            return 1

        # Step 4: Display the final summary
        print_summary(alerts)

        print("\n" + "=" * 60)
        print("[SUCCESS] Security analysis completed.")
        print(f"Report saved to: {report_path}")
        print("=" * 60)

        return 0

    except Exception as error:
        print(f"[ERROR] Application failed: {error}")
        return 1

    except KeyboardInterrupt:
        print("\n[WARNING] Analysis cancelled by user.")
        return 130


# Application entry point
if __name__ == "__main__":
    raise SystemExit(main())
