
# Security Log Analyzer and Automated Alert System

## 1. Project Overview

This project is a Python-based Security Log Analyzer that processes authentication logs and identifies potentially suspicious activities using predefined detection rules.

The system validates log records, normalizes data, detects suspicious patterns, generates security alerts, and saves alerts in JSON and CSV formats.

This is an educational prototype and is not intended to replace a production SIEM system.

## 2. Features

- CSV log file processing
- Validation of log records
- Handling of malformed and incomplete records
- Log normalization
- Four rule-based detection mechanisms
- Automatic alert generation
- JSON and CSV alert storage
- Automated unit testing

## 3. Detection Rules

| Rule ID | Detection Rule | Severity |
|---------|----------------|----------|
| R001 | Repeated Failed Logins | HIGH |
| R002 | Successful Login After Repeated Failures | CRITICAL |
| R003 | Privileged Account Change | HIGH |
| R004 | Repeated Access Denied | MEDIUM |

### Detection Thresholds

- Failed login threshold: 3 attempts
- Access denied threshold: 3 events
- Time window: 5 minutes

## 4. Project Structure

```text
Security-Log-Analyzer/
│
├── data/
│   ├── sample_logs.csv
│   └── malformed_logs.csv
│
├── src/
│   ├── parser.py
│   ├── normalizer.py
│   ├── rule_engine.py
│   ├── alert_generator.py
│   └── storage.py
│
├── output/
│   ├── alerts.json
│   └── alerts.csv
│
├── tests/
│   ├── test_parser.py
│   └── test_rule_engine.py
│
├── main.py
├── requirements.txt
└── README.md
```

## 5. Technologies Used

- Python 3
- CSV and JSON
- Regular Python modules
- unittest for automated testing

## 6. How to Run

First, activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Run the application:

```powershell
python main.py
```

The generated alerts are saved in the output folder.

## 7. Running Tests

Run parser tests:

```powershell
python -m unittest tests.test_parser -v
```

Run detection rule tests:

```powershell
python -m unittest tests.test_rule_engine -v
```

Run all tests:

```powershell
python -m unittest discover -s tests -v
```

## 8. Sample Results

The sample dataset contains:

- 11 valid log records
- 0 invalid log records
- 4 generated security alerts

The malformed dataset contains:

- 1 valid record
- 2 invalid records

Automated tests verify all four detection rules and normal activity.

## 9. Limitations

- The system currently processes CSV input.
- Detection is based on predefined rules and thresholds.
- It does not monitor systems in real time.
- It does not automatically block IP addresses or users.
- Generated alerts indicate potentially suspicious activity, not confirmed attacks.

## 10. Security and Ethical Considerations

The project uses sample authentication logs for educational purposes.

It does not collect logs from unauthorized systems or perform automated defensive actions.

Its purpose is to demonstrate basic security log analysis and rule-based alert generation.
