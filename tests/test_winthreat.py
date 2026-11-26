import unittest
import csv
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from log_parser import (
    read_logs,
    load_windows_logs,
    load_sysmon_logs
)

from detection_rules import (
    detect_failed_logins,
    detect_brute_force,
    detect_suspicious_processes,
    analyze_events
)

from report_generator import generate_report
from main import main


class TestWinThreatAutomation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.windows_events = load_windows_logs()
        cls.sysmon_events = load_sysmon_logs()

    # Test 1: Windows Security log parsing
    def test_windows_log_parsing(self):
        self.assertEqual(len(self.windows_events), 10)

    # Test 2: Sysmon log parsing
    def test_sysmon_log_parsing(self):
        self.assertEqual(len(self.sysmon_events), 10)

    # Test 3: Failed authentication detection
    def test_failed_logins(self):
        alerts = detect_failed_logins(self.windows_events)
        self.assertEqual(len(alerts), 6)

    # Test 4: Brute-force detection
    def test_brute_force(self):
        alerts = detect_brute_force(self.windows_events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(
            alerts[0]["source_ip"],
            "192.168.1.50"
        )

    # Test 5: Suspicious process detection
    def test_suspicious_processes(self):
        alerts = detect_suspicious_processes(
            self.sysmon_events
        )
        self.assertEqual(len(alerts), 3)

    # Test 6: Combined threat detection
    def test_total_alerts(self):
        alerts = analyze_events(
            self.windows_events,
            self.sysmon_events
        )
        self.assertEqual(len(alerts), 10)

    # Test 7: Severity classification
    def test_severity_classification(self):
        alerts = analyze_events(
            self.windows_events,
            self.sysmon_events
        )

        counts = Counter(
            alert["severity"] for alert in alerts
        )

        self.assertEqual(counts["HIGH"], 1)
        self.assertEqual(counts["MEDIUM"], 3)
        self.assertEqual(counts["LOW"], 6)

    # Test 8: Missing file error handling
    def test_missing_file(self):
        with TemporaryDirectory() as directory:
            missing_file = Path(directory) / "missing.csv"
            events = read_logs(missing_file)
            self.assertEqual(events, [])

    # Test 9: Empty event detection
    def test_empty_events(self):
        alerts = analyze_events([], [])
        self.assertEqual(alerts, [])

    # Test 10: Automated report generation
    def test_report_generation(self):
        alerts = analyze_events(
            self.windows_events,
            self.sysmon_events
        )

        with TemporaryDirectory() as directory:
            with patch(
                "report_generator.REPORT_DIR",
                Path(directory)
            ):
                report_path = generate_report(alerts)

                self.assertIsNotNone(report_path)
                self.assertTrue(report_path.exists())

                with open(
                    report_path,
                    encoding="utf-8"
                ) as file:
                    rows = list(csv.DictReader(file))

                self.assertEqual(len(rows), 10)

    # Test 11: Application error handling
    def test_application_missing_logs(self):
        with patch(
            "main.load_windows_logs",
            return_value=[]
        ):
            self.assertEqual(main(), 1)


if __name__ == "__main__":
    unittest.main()
