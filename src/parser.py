
import csv
from datetime import datetime


REQUIRED_FIELDS = [
    "timestamp",
    "source",
    "event_type",
    "username",
    "source_ip",
    "message"
]


def parse_csv(file_path):
    valid_records = []
    invalid_records = []

    try:
        with open(file_path, "r", newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)

            # Check whether the CSV has the required columns
            if not reader.fieldnames:
                raise ValueError("CSV file is empty or has no header.")

            missing_fields = [
                field for field in REQUIRED_FIELDS
                if field not in reader.fieldnames
            ]

            if missing_fields:
                raise ValueError(
                    f"Missing required columns: {missing_fields}"
                )

            for row_number, row in enumerate(reader, start=2):
                try:
                    # Check for missing values
                    if any(
                        not row.get(field) or not row[field].strip()
                        for field in REQUIRED_FIELDS
                    ):
                        raise ValueError("Incomplete record")

                    # Validate timestamp
                    datetime.strptime(
                        row["timestamp"],
                        "%Y-%m-%d %H:%M:%S"
                    )

                    valid_records.append(row)

                except (ValueError, AttributeError) as error:
                    invalid_records.append({
                        "row": row_number,
                        "error": str(error)
                    })

    except (OSError, UnicodeError, csv.Error) as error:
        raise RuntimeError(f"Could not read CSV file: {error}") from error

    return valid_records, invalid_records
