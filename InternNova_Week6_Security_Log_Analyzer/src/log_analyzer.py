"""
InternNova Week 6 - Security Log Analyzer
Reads a simple training authentication log and reports suspicious patterns.
Uses only Python's standard library.
"""

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG = PROJECT_ROOT / "data" / "sample_auth.log"
OUTPUT_DIR = PROJECT_ROOT / "output"

# Expected format:
# 2026-12-16T10:01:00Z src=203.0.113.10 event=login status=failed user=demo
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+"
    r"src=(?P<ip>\S+)\s+"
    r"event=(?P<event>\S+)\s+"
    r"status=(?P<status>\S+)\s+"
    r"user=(?P<user>\S+)$"
)

FAILED_LOGIN_THRESHOLD = 5
SUCCESS_AFTER_FAILURE_THRESHOLD = 3


def parse_log_line(line):
    """Return a dictionary for a valid line, otherwise return None."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    return match.groupdict()


def analyse_events(events):
    """Apply simple rules and return alerts plus basic statistics."""
    failed_by_ip = Counter()
    alerts = []

    # Rule 1: repeated failed logins from the same source IP.
    for event in events:
        if event["event"] == "login" and event["status"] == "failed":
            failed_by_ip[event["ip"]] += 1

    for ip, count in sorted(failed_by_ip.items()):
        if count >= FAILED_LOGIN_THRESHOLD:
            alerts.append({
                "timestamp": "Multiple events",
                "source_ip": ip,
                "event_type": "Repeated failed logins",
                "severity": "High",
                "evidence": f"{count} failed login attempts in the analysed log",
                "recommended_action": "Review the source, verify account activity and consider rate limiting."
            })

    # Rule 2: a successful login after several failures from the same IP.
    failures_seen = Counter()
    success_alerted = set()
    for event in events:
        if event["event"] != "login":
            continue
        ip = event["ip"]
        if event["status"] == "failed":
            failures_seen[ip] += 1
        elif (
            event["status"] == "success"
            and failures_seen[ip] >= SUCCESS_AFTER_FAILURE_THRESHOLD
            and ip not in success_alerted
        ):
            alerts.append({
                "timestamp": event["timestamp"],
                "source_ip": ip,
                "event_type": "Successful login after repeated failures",
                "severity": "Medium",
                "evidence": (
                    f"{failures_seen[ip]} earlier failed login attempts "
                    f"from this IP, followed by a successful login"
                ),
                "recommended_action": "Verify the login with the account owner and review authentication history."
            })
            success_alerted.add(ip)

    stats = {
        "total_events": len(events),
        "failed_logins": sum(failed_by_ip.values()),
        "unique_source_ips": len({event["ip"] for event in events}),
        "alerts_generated": len(alerts),
    }
    return alerts, stats


def write_reports(alerts, stats, invalid_lines):
    """Write the analysis results to CSV, JSON and TXT files."""
    OUTPUT_DIR.mkdir(exist_ok=True)

    json_path = OUTPUT_DIR / "alerts.json"
    with json_path.open("w", encoding="utf-8") as file:
        json.dump({"statistics": stats, "alerts": alerts}, file, indent=4)

    csv_path = OUTPUT_DIR / "alerts.csv"
    fieldnames = [
        "timestamp", "source_ip", "event_type", "severity",
        "evidence", "recommended_action"
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    summary_path = OUTPUT_DIR / "summary.txt"
    with summary_path.open("w", encoding="utf-8") as file:
        file.write("SECURITY LOG ANALYSIS SUMMARY\n")
        file.write("=" * 32 + "\n")
        file.write(f"Total valid events: {stats['total_events']}\n")
        file.write(f"Failed login events: {stats['failed_logins']}\n")
        file.write(f"Unique source IPs: {stats['unique_source_ips']}\n")
        file.write(f"Alerts generated: {stats['alerts_generated']}\n")
        file.write(f"Invalid lines skipped: {invalid_lines}\n\n")

        if not alerts:
            file.write("No alert matched the configured demonstration rules.\n")
        else:
            for number, alert in enumerate(alerts, start=1):
                file.write(f"{number}. [{alert['severity']}] {alert['event_type']}\n")
                file.write(f"   Source IP: {alert['source_ip']}\n")
                file.write(f"   Evidence: {alert['evidence']}\n")
                file.write(f"   Suggested action: {alert['recommended_action']}\n")
    return csv_path, json_path, summary_path


def run_analyzer(log_path=DEFAULT_LOG):
    """Load the log, analyse valid entries and save reports."""
    log_path = Path(log_path)
    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    events = []
    invalid_lines = 0

    with log_path.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            event = parse_log_line(line)
            if event is None:
                invalid_lines += 1
            else:
                events.append(event)

    alerts, stats = analyse_events(events)
    report_paths = write_reports(alerts, stats, invalid_lines)
    return alerts, stats, invalid_lines, report_paths


if __name__ == "__main__":
    try:
        alerts, stats, invalid_lines, report_paths = run_analyzer()
        print("Security Log Analyzer completed successfully.")
        print(f"Valid events: {stats['total_events']}")
        print(f"Alerts generated: {stats['alerts_generated']}")
        print(f"Invalid lines skipped: {invalid_lines}")
        print("Reports saved:")
        for path in report_paths:
            print(f" - {path.relative_to(PROJECT_ROOT)}")
    except (OSError, ValueError) as error:
        print(f"Error: {error}")
