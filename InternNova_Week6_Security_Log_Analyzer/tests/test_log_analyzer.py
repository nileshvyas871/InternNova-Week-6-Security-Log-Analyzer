import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from log_analyzer import parse_log_line, analyse_events


class LogAnalyzerTests(unittest.TestCase):
    def test_valid_line_is_parsed(self):
        line = "2026-12-16T10:00:00Z src=192.0.2.5 event=login status=failed user=test"
        result = parse_log_line(line)
        self.assertEqual(result["ip"], "192.0.2.5")
        self.assertEqual(result["status"], "failed")

    def test_invalid_line_is_ignored(self):
        self.assertIsNone(parse_log_line("this is not a valid log"))

    def test_repeated_failures_create_high_alert(self):
        events = [
            {"timestamp": f"2026-12-16T10:0{i}:00Z", "ip": "203.0.113.9",
             "event": "login", "status": "failed", "user": "demo"}
            for i in range(5)
        ]
        alerts, stats = analyse_events(events)
        self.assertTrue(any(a["severity"] == "High" for a in alerts))
        self.assertEqual(stats["failed_logins"], 5)


if __name__ == "__main__":
    unittest.main()
