
from collections import defaultdict
from datetime import timedelta


# Detection thresholds
FAILED_LOGIN_THRESHOLD = 3
ACCESS_DENIED_THRESHOLD = 3
TIME_WINDOW_MINUTES = 5


def detect_repeated_failed_logins(records):
    alerts = []
    grouped_records = defaultdict(list)

    # Group failed logins by username and IP
    for record in records:
        if record["event_type"] == "login_failed":
            key = (record["username"], record["source_ip"])
            grouped_records[key].append(record)

    for (username, source_ip), events in grouped_records.items():
        events.sort(key=lambda x: x["timestamp"])

        for i in range(len(events)):
            window = events[i]["timestamp"] + timedelta(
                minutes=TIME_WINDOW_MINUTES
            )

            matching_events = [
                event for event in events
                if events[i]["timestamp"] <= event["timestamp"] <= window
            ]

            if len(matching_events) >= FAILED_LOGIN_THRESHOLD:
                alerts.append({
                    "rule_id": "R001",
                    "rule_name": "Repeated Failed Logins",
                    "severity": "HIGH",
                    "username": username,
                    "source_ip": source_ip,
                    "evidence": (
                        f"{len(matching_events)} failed login attempts "
                        f"within {TIME_WINDOW_MINUTES} minutes"
                    )
                })
                break

    return alerts


def detect_success_after_failures(records):
    alerts = []
    grouped_records = defaultdict(list)

    # Group all login events by username and IP
    for record in records:
        if record["event_type"] in ["login_failed", "login_success"]:
            key = (record["username"], record["source_ip"])
            grouped_records[key].append(record)

    for (username, source_ip), events in grouped_records.items():
        events.sort(key=lambda x: x["timestamp"])

        for i, event in enumerate(events):
            if event["event_type"] != "login_success":
                continue

            window_start = event["timestamp"] - timedelta(
                minutes=TIME_WINDOW_MINUTES
            )

            previous_failures = [
                item for item in events[:i]
                if item["event_type"] == "login_failed"
                and window_start <= item["timestamp"] < event["timestamp"]
            ]

            if len(previous_failures) >= FAILED_LOGIN_THRESHOLD:
                alerts.append({
                    "rule_id": "R002",
                    "rule_name": "Successful Login After Repeated Failures",
                    "severity": "CRITICAL",
                    "username": username,
                    "source_ip": source_ip,
                    "evidence": (
                        f"Successful login after "
                        f"{len(previous_failures)} failed attempts"
                    )
                })

    return alerts


def detect_privilege_changes(records):
    alerts = []

    for record in records:
        if record["event_type"] == "privilege_change":
            alerts.append({
                "rule_id": "R003",
                "rule_name": "Privileged Account Change",
                "severity": "HIGH",
                "username": record["username"],
                "source_ip": record["source_ip"],
                "evidence": record["message"]
            })

    return alerts


def detect_repeated_access_denied(records):
    alerts = []
    grouped_records = defaultdict(list)

    # Group access denied events by username and IP
    for record in records:
        if record["event_type"] == "access_denied":
            key = (record["username"], record["source_ip"])
            grouped_records[key].append(record)

    for (username, source_ip), events in grouped_records.items():
        events.sort(key=lambda x: x["timestamp"])

        for i in range(len(events)):
            window = events[i]["timestamp"] + timedelta(
                minutes=TIME_WINDOW_MINUTES
            )

            matching_events = [
                event for event in events
                if events[i]["timestamp"] <= event["timestamp"] <= window
            ]

            if len(matching_events) >= ACCESS_DENIED_THRESHOLD:
                alerts.append({
                    "rule_id": "R004",
                    "rule_name": "Repeated Access Denied",
                    "severity": "MEDIUM",
                    "username": username,
                    "source_ip": source_ip,
                    "evidence": (
                        f"{len(matching_events)} access denied events "
                        f"within {TIME_WINDOW_MINUTES} minutes"
                    )
                })
                break

    return alerts


def run_detection_engine(records):
    alerts = []

    alerts.extend(detect_repeated_failed_logins(records))
    alerts.extend(detect_success_after_failures(records))
    alerts.extend(detect_privilege_changes(records))
    alerts.extend(detect_repeated_access_denied(records))

    return alerts
