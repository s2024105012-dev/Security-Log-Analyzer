
from datetime import datetime


def normalize_record(record):
    normalized = {}

    # Standardize timestamp
    normalized["timestamp"] = datetime.strptime(
        record["timestamp"].strip(),
        "%Y-%m-%d %H:%M:%S"
    )

    # Standardize text fields
    normalized["source"] = record["source"].strip().lower()
    normalized["event_type"] = record["event_type"].strip().lower()
    normalized["username"] = record["username"].strip().lower()
    normalized["source_ip"] = record["source_ip"].strip()
    normalized["message"] = record["message"].strip()

    return normalized


def normalize_records(records):
    normalized_records = []

    for record in records:
        normalized_records.append(normalize_record(record))

    return normalized_records
