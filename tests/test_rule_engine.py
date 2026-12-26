
import unittest
from datetime import datetime, timedelta

from src.rule_engine import run_detection_engine


class TestRuleEngine(unittest.TestCase):

    def create_record(self, event_type, username="ali",
                      source_ip="192.168.1.10", minutes=0):

        return {
            "timestamp": datetime(2026, 12, 26, 8, 0) +
                         timedelta(minutes=minutes),
            "source": "auth",
            "event_type": event_type,
            "username": username,
            "source_ip": source_ip,
            "message": "Test security event"
        }

    def test_repeated_failed_logins(self):
        records = [
            self.create_record("login_failed", minutes=0),
            self.create_record("login_failed", minutes=1),
            self.create_record("login_failed", minutes=2)
        ]

        alerts = run_detection_engine(records)

        self.assertIn("R001", [a["rule_id"] for a in alerts])

    def test_success_after_failed_logins(self):
        records = [
            self.create_record("login_failed", minutes=0),
            self.create_record("login_failed", minutes=1),
            self.create_record("login_failed", minutes=2),
            self.create_record("login_success", minutes=3)
        ]

        alerts = run_detection_engine(records)

        self.assertIn("R002", [a["rule_id"] for a in alerts])

    def test_privilege_change(self):
        records = [
            self.create_record("privilege_change")
        ]

        alerts = run_detection_engine(records)

        self.assertIn("R003", [a["rule_id"] for a in alerts])

    def test_repeated_access_denied(self):
        records = [
            self.create_record("access_denied", minutes=0),
            self.create_record("access_denied", minutes=1),
            self.create_record("access_denied", minutes=2)
        ]

        alerts = run_detection_engine(records)

        self.assertIn("R004", [a["rule_id"] for a in alerts])

    def test_normal_activity_generates_no_alerts(self):
        records = [
            self.create_record("login_success"),
            self.create_record("login_success", username="sara", minutes=1)
        ]

        alerts = run_detection_engine(records)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
