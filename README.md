# WinThreat-Automation

## Project Overview

WinThreat-Automation is a Python-based cybersecurity
automation tool designed to analyze Windows Security
Event Logs and Microsoft Sysmon data.

The application identifies potentially suspicious
activity, classifies security alerts by severity,
and automatically generates CSV security reports.

## Project Objectives

- Automate Windows security log analysis.
- Detect failed authentication attempts.
- Identify potential brute-force attacks.
- Detect suspicious process execution.
- Classify security alerts by severity.
- Generate automated security reports.
- Demonstrate Python testing and error handling.

## Features

- Windows Security and Sysmon CSV log parsing
- Failed authentication detection
- Brute-force detection using a five-minute window
- Encoded PowerShell command detection
- Suspicious Certutil activity detection
- Potentially suspicious MSHTA execution detection
- High, medium, and low severity classifications
- Automated CSV report generation
- Exception handling and application exit codes
- Eleven automated unit tests

## Technologies Used

- Python 3.13
- Visual Studio Code
- Windows PowerShell
- Git and GitHub
- Python unittest
- Windows Security Event Logs
- Microsoft Sysmon
- CSV data processing

## Project Structure

    WinThreat-Automation/
    |-- main.py
    |-- log_parser.py
    |-- detection_rules.py
    |-- report_generator.py
    |-- requirements.txt
    |-- README.md
    |-- .gitignore
    |-- sample_logs/
    |   |-- windows_security.csv
    |   |-- sysmon_events.csv
    |-- reports/
    |   |-- security_alerts.csv
    |-- tests/
        |-- test_winthreat.py

## Installation

Clone the repository:

    git clone https://github.com/chavezjose91-a11y/WinThreat-Automation.git

Navigate to the project directory:

    cd WinThreat-Automation

Create a Python virtual environment:

    python -m venv .venv

Activate the environment in Windows PowerShell:

    .\.venv\Scripts\Activate.ps1

The application uses Python's standard library
and does not require external Python packages.

## Running the Application

    python main.py

The application loads the sample security logs,
analyzes events, displays security alerts, and
generates a CSV report in the reports directory.

## Running Automated Tests

    python -m unittest discover -s tests -v

## Demonstration Results

| Metric | Result |
|---|---:|
| Windows Security events | 10 |
| Sysmon events | 10 |
| Total events analyzed | 20 |
| Total security alerts | 10 |
| High severity alerts | 1 |
| Medium severity alerts | 3 |
| Low severity alerts | 6 |
| Automated tests passed | 11/11 |
| Test success rate | 100% |
| Test execution time | 0.033 seconds |
| Successful application exit code | 0 |

## Security Detection Rules

| Detection Rule | Severity |
|---|---|
| Failed authentication | LOW |
| Potential brute-force attack | HIGH |
| Encoded PowerShell command | MEDIUM |
| Certutil decoding activity | MEDIUM |
| Potentially suspicious MSHTA execution | MEDIUM |

## AI Assistance

ChatGPT was used to assist with project planning,
Python development, troubleshooting, documentation,
and automated test design.

The application was executed and validated locally
using Visual Studio Code and Windows PowerShell.

## Security Considerations

- All sample logs are synthetic; no real usernames, hosts, or credentials are included.
- The tool needs no API keys or secrets. `.env` files and raw `.evtx` exports are
  excluded by `.gitignore` so sensitive data is never committed.
- Generated reports (`reports/*.csv`) are also excluded from version control.

## Limitations

This version uses simulated CSV security logs for
educational and demonstration purposes.

It does not perform real-time Windows event
monitoring. Detection rules identify potentially
suspicious activity and do not independently
confirm malicious behavior.

## Future Enhancements

- Live Windows Event Log collection
- Native EVTX file support
- Additional Sysmon detection rules
- MITRE ATT&CK technique mapping
- Configurable detection thresholds
- Security visualization dashboard
- Automated email notifications
- SIEM integration

## Author

Jose Chavez

National University

CYB 333 - Security Automation

## Version

1.0
