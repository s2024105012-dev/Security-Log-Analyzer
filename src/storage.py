
import json
import csv
import os


def save_alerts(alerts, output_dir="output"):
    os.makedirs(output_dir, exist_ok=True)

    # Save alerts as JSON
    json_path = os.path.join(output_dir, "alerts.json")

    with open(json_path, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    print(f"JSON alerts saved to {json_path}")

    # Save alerts as CSV
    csv_path = os.path.join(output_dir, "alerts.csv")

    if alerts:
        with open(csv_path, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=alerts[0].keys()
            )

            writer.writeheader()
            writer.writerows(alerts)

    print(f"CSV alerts saved to {csv_path}")
