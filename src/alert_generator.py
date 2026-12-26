
import uuid
from datetime import datetime


def generate_alerts(detection_results):
    generated_alerts = []

    for result in detection_results:
        alert = {
            "alert_id": str(uuid.uuid4()),
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "rule_id": result["rule_id"],
            "rule_name": result["rule_name"],
            "severity": result["severity"],
            "affected_entity": result["username"],
            "source_ip": result["source_ip"],
            "evidence": result["evidence"]
        }

        generated_alerts.append(alert)

    return generated_alerts
