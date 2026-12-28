
from collections import Counter

from src.parser import parse_csv
from src.normalizer import normalize_records
from src.rule_engine import run_detection_engine
from src.alert_generator import generate_alerts
from src.storage import save_alerts


# Step 1: Parse logs
valid_records, invalid_records = parse_csv("data/sample_logs.csv")

print("Valid records:", len(valid_records))
print("Invalid records:", len(invalid_records))


# Step 2: Normalize logs
normalized_records = normalize_records(valid_records)


# Step 3: Detect suspicious activities
detection_results = run_detection_engine(normalized_records)

print("\nDetection alerts:", len(detection_results))


# Step 4: Generate complete alerts
alerts = generate_alerts(detection_results)


# Step 5: Save alerts
save_alerts(alerts)


# Step 6: Generate evaluation summary
severity_counts = Counter(
    alert["severity"] for alert in alerts
)

print("\n========== EVALUATION SUMMARY ==========")
print("Total valid logs:", len(valid_records))
print("Total invalid logs:", len(invalid_records))
print("Total alerts:", len(alerts))

print("\nAlerts by severity:")
print("CRITICAL:", severity_counts.get("CRITICAL", 0))
print("HIGH:", severity_counts.get("HIGH", 0))
print("MEDIUM:", severity_counts.get("MEDIUM", 0))
print("LOW:", severity_counts.get("LOW", 0))


print("\n========== FINAL SUMMARY ==========")
print("Total logs processed:", len(valid_records) + len(invalid_records))
print("Total alerts generated:", len(alerts))
